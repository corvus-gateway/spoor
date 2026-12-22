package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/i18n"
	"github.com/corvus-gateway/spoor/internal/scan"
)

// relatedSample is a scan in which several checks report the same things:
// a miner in /dev/shm (four checks, three grades), a crontab written through
// Redis (two checks) and a service script others can change (two checks).
func relatedSample() *scan.Result {
	r := sample()
	r.Checks = r.Checks[:1]
	r.Findings = []check.Finding{
		{ID: "known-malware-aaaaaaaa", Check: "known-malware", Severity: check.Malicious, Key: "/dev/shm/.x/kdevtmpfsi", Path: "/dev/shm/.x/kdevtmpfsi", Title: "File /dev/shm/.x/kdevtmpfsi matches a known malware hash", Reason: "Its SHA-256 is on a list of known malware.", Verify: "sha256sum /dev/shm/.x/kdevtmpfsi", Evidence: map[string]string{"pids": "4242"}},
		{ID: "accounts-bbbbbbbb", Check: "accounts", Severity: check.Suspicious, Key: "uid0:toor", Path: "/etc/passwd", Title: "Account \"toor\" has UID 0", Reason: "A second root account is a classic backdoor."},
		{ID: "cron-cccccccc", Check: "cron", Severity: check.Suspicious, Key: "/var/spool/cron/root#1", Path: "/var/spool/cron/root", Title: "Cron job downloads and runs a script", Reason: "It pipes a download into a shell."},
		{ID: "proc-location-dddddddd", Check: "proc-location", Severity: check.Suspicious, Key: "exe:/dev/shm/.x/kdevtmpfsi", PID: 4242, Title: "kdevtmpfsi (PID 4242) runs from /dev/shm", Reason: "Programs do not normally run from shared memory."},
		{ID: "redis-abuse-eeeeeeee", Check: "redis-abuse", Severity: check.Suspicious, Key: "/var/spool/cron/root", Path: "/var/spool/cron/root", Title: "A Redis dump was written as root's crontab", Reason: "This is how an open Redis is turned into a root shell."},
		{ID: "temp-files-ffffffff", Check: "temp-files", Severity: check.Suspicious, Key: "/dev/shm/.x/kdevtmpfsi", Path: "/dev/shm/.x/kdevtmpfsi", Title: "Program /dev/shm/.x/kdevtmpfsi in a temporary directory", Reason: "Nothing normally keeps programs in /dev/shm."},
		{ID: "file-attrs-11111111", Check: "file-attrs", Severity: check.Review, Key: "/dev/shm/.x/kdevtmpfsi", Path: "/dev/shm/.x/kdevtmpfsi", Title: "File /dev/shm/.x/kdevtmpfsi cannot be changed or deleted (immutable)", Reason: "Intruders lock their files so cleaning up fails."},
		{ID: "ssh-keys-22222222", Check: "ssh-keys", Severity: check.Review, Key: "key:1", Path: "/root/.ssh/authorized_keys", Title: "SSH key for root", Reason: "Make sure you know whose key it is."},
		{ID: "systemd-units-33333333", Check: "systemd-units", Severity: check.Review, Key: "/etc/systemd/system/app.service", Path: "/etc/systemd/system/app.service", Title: "systemd service app.service runs a program no package installed", Reason: "Look at what it runs.", Evidence: map[string]string{"program": "/opt/app/run.sh"}},
		{ID: "writable-exec-44444444", Check: "writable-exec", Severity: check.Review, Key: "/opt/app/run.sh", Path: "/opt/app/run.sh", Title: "User app can change /opt/app/run.sh, which systemd runs as root", Reason: "Whoever can change it can run commands as root."},
		{ID: "listening-ports-55555555", Check: "listening-ports", Severity: check.Info, Key: "tcp:3333", Title: "TCP port 3333 is open", Evidence: map[string]string{"pids": "4242"}},
	}
	scan.SortFindings(r.Findings)
	r.Relate()
	r.Recount()
	return r
}

func TestAlsoLines(t *testing.T) {
	out := render(t, relatedSample(), TextOptions{Lang: i18n.EN})
	// report order: the malware; then per grade, related findings together
	for i, id := range []string{
		"known-malware-aaaaaaaa",
		"accounts-bbbbbbbb", "cron-cccccccc", "redis-abuse-eeeeeeee", "proc-location-dddddddd", "temp-files-ffffffff",
		"file-attrs-11111111", "ssh-keys-22222222", "systemd-units-33333333", "writable-exec-44444444",
	} {
		// numbers are sequential in the order printed
		if want := fmt.Sprintf("\n[%d] %s%s  ", i+1, strings.Repeat(" ", 2-len(fmt.Sprint(i+1))), id); !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	also := map[string]string{}
	for _, block := range strings.Split(out, "\n\n") {
		m := regexp.MustCompile(`^\[\d+\] +(\S+)`).FindStringSubmatch(block)
		if m == nil {
			continue
		}
		if i := strings.Index(block, "     also:"); i >= 0 {
			also[m[1]] = strings.Join(strings.Fields(block[i+len("     also:"):]), " ")
		} else {
			also[m[1]] = ""
		}
	}
	for id, want := range map[string]string{
		// the info finding about PID 4242 is not listed without --all
		"known-malware-aaaaaaaa": "[5] proc-location (suspicious), [6] temp-files (suspicious), [7] file-attrs (needs review), and 1 not listed here",
		"cron-cccccccc":          "[4] redis-abuse (suspicious)",
		"redis-abuse-eeeeeeee":   "[3] cron (suspicious)",
		"temp-files-ffffffff":    "[1] known-malware (known malicious), [7] file-attrs (needs review)",
		"proc-location-dddddddd": "[1] known-malware (known malicious), and 1 not listed here",
		"file-attrs-11111111":    "[1] known-malware (known malicious), [6] temp-files (suspicious)",
		"systemd-units-33333333": "[10] writable-exec (needs review)",
		"writable-exec-44444444": "[9] systemd-units (needs review)",
		"accounts-bbbbbbbb":      "",
		"ssh-keys-22222222":      "",
	} {
		if got, ok := also[id]; !ok || got != want {
			t.Errorf("%s: also %q, want %q", id, got, want)
		}
	}
	if !strings.Contains(out, "   The 10 findings above Info concern 5 separate objects. Findings about the\n   same object point at each other in their \"also:\" line.\n") {
		t.Errorf("summary lacks the objects line:\n%s", out)
	}
	// with --all the info finding has a number and is listed
	all := render(t, relatedSample(), TextOptions{Lang: i18n.EN, ShowAll: true})
	if !strings.Contains(all, "[5]  proc-location (suspicious), [11] listening-ports (info)") && !strings.Contains(all, "[11] listening-ports (info)") {
		t.Errorf("--all does not list the related info finding:\n%s", all)
	}
	if strings.Contains(all, "not listed here") {
		t.Errorf("--all still hides related findings:\n%s", all)
	}
	// the summary counts are those of the findings, not of the objects
	for _, want := range []string{"Known malicious    1", "Suspicious         5", "Needs review       4", "Info               1"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
	// color: the also line is dim and has the same text
	if c := render(t, relatedSample(), TextOptions{Lang: i18n.EN, Color: true}); regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(c, "") != out {
		t.Error("colored output differs from plain output in more than color")
	}
}

// A report without related findings has no "also" line and no objects line:
// an ordinary server's report is what it was.
func TestNoRelationsNoAlso(t *testing.T) {
	for _, o := range []TextOptions{{Lang: i18n.EN}, {Lang: i18n.EN, ShowAll: true}, {Lang: i18n.KO, Unicode: true}} {
		out := render(t, longSample(), o)
		for _, bad := range []string{"also:", "관련:", "objects", "대상"} {
			if strings.Contains(out, bad) {
				t.Errorf("report without relations contains %q:\n%s", bad, out)
			}
		}
	}
}

func TestObjectsLineOneObject(t *testing.T) {
	r := relatedSample()
	var keep []check.Finding
	for _, f := range r.Findings {
		if f.Check == "cron" || f.Check == "redis-abuse" {
			keep = append(keep, f)
		}
	}
	r.Findings = keep
	r.Relate()
	r.Recount()
	out := render(t, r, TextOptions{Lang: i18n.EN})
	if !strings.Contains(out, "The 2 findings above Info all concern one object.") {
		t.Errorf("output:\n%s", out)
	}
	// relations to info findings alone do not make an objects line
	r = relatedSample()
	keep = nil
	for _, f := range r.Findings {
		if f.Check == "proc-location" || f.Check == "listening-ports" {
			keep = append(keep, f)
		}
	}
	r.Findings = keep
	r.Relate()
	r.Recount()
	if out := render(t, r, TextOptions{Lang: i18n.EN}); strings.Contains(out, "concern") || strings.Contains(out, "also:") {
		t.Errorf("a relation to a hidden info finding alone is shown:\n%s", out)
	}
}

func TestAlsoKorean(t *testing.T) {
	out := render(t, relatedSample(), TextOptions{Lang: i18n.KO, Unicode: true})
	for _, want := range []string{
		"     관련:        [4] redis-abuse (의심)\n",
		"[1] known-malware (알려진 악성), [7] file-attrs (확인 필요)",
		"정보를 뺀 10건은 서로 다른 대상 5개에 관한 것입니다.",
		"\"관련:\" 줄",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Korean output lacks %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if width(line) > 80 {
			t.Errorf("line wider than 80: %q", line)
		}
	}
}

// Many related findings: the line is capped.
func TestAlsoCapped(t *testing.T) {
	r := sample()
	r.Findings = []check.Finding{{ID: "writable-exec-1", Check: "writable-exec", Severity: check.Review, Path: "/opt/node", Title: "node can be changed"}}
	for i := 0; i < 12; i++ {
		r.Findings = append(r.Findings, check.Finding{ID: fmt.Sprintf("listening-ports-%02d", i), Check: "listening-ports", Severity: check.Review, Key: fmt.Sprint(i), Path: "/opt/node", Title: "port"})
	}
	scan.SortFindings(r.Findings)
	r.Relate()
	r.Recount()
	out := render(t, r, TextOptions{Lang: i18n.EN})
	if n := strings.Count(out, "] listening-ports (needs review)"); n != maxAlso {
		t.Errorf("%d related findings listed, want %d", n, maxAlso)
	}
	if !strings.Contains(out, "and 4 not listed here") {
		t.Errorf("no remainder:\n%s", out)
	}
}

func notesSample() *scan.Result {
	r := sample()
	r.Checks = []scan.CheckRun{
		{ID: "accounts", Status: scan.StatusOK, Notes: []string{"accounts: /etc/shadow not readable (open /etc/shadow: permission denied); password states unknown"}},
		{ID: "deleted-exe", Status: scan.StatusOK, Notes: []string{"deleted-exe: the program file of 210 processes could not be read (spoor needs root outside a container to see all processes)"}},
		{ID: "pkg-tampered", Status: scan.StatusOK, Notes: []string{"pkg-tampered: compared 4716 program and library files with the dpkg database"}},
		{ID: "proc-location", Status: scan.StatusOK, Notes: []string{"proc-location: the program file of 210 processes could not be read (spoor needs root outside a container to see all processes)"}},
		{ID: "redis-abuse", Status: scan.StatusOK, Notes: []string{"redis-abuse: could not read 2 files or directories (permission denied); run as root to check them: /root/.ssh, /var/spool/cron/crontabs"}},
		{ID: "temp-files", Status: scan.StatusOK, Notes: []string{
			"temp-files: 13 directories in /tmp could not be read and were not checked (spoor is not running as root)",
			"temp-files: 1 file in /dev/shm could not be read and was not checked (spoor is not running as root)",
			"temp-files: 1 directory in /run/lock could not be read and was not checked (spoor is not running as root)",
		}},
		{ID: "webshell", Status: scan.StatusOK, Notes: []string{"webshell: examined 18043 script files in /var/www"}},
		{ID: "writable-exec", Status: scan.StatusOK, Notes: []string{"writable-exec: could not look at 8 paths (permission denied?); run as root to check them: /etc/sudoers"}},
	}
	return r
}

func TestNotesBlock(t *testing.T) {
	out := render(t, notesSample(), TextOptions{Lang: i18n.EN, NotRoot: true})
	want := `Notes: this scan could not look at everything
  accounts: /etc/shadow not readable (open /etc/shadow: permission denied); p...
  deleted-exe, proc-location: the program file of 210 processes could not be...
  redis-abuse: could not read 2 files or directories (permission denied); run...
  temp-files: 13 directories in /tmp could not be read and were not checked (...
  temp-files: 1 file in /dev/shm could not be read and was not checked (spoor...
  2 more with -v

================================================================================
 SUMMARY
`
	if !strings.Contains(out, want) {
		t.Errorf("notes block:\n%s\nwant:\n%s", out, want)
	}
	for _, bad := range []string{"compared 4716", "examined 18043"} {
		if strings.Contains(out, bad) {
			t.Errorf("a note about what was done (%q) is shown as a limit:\n%s", bad, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if width(line) > 80 {
			t.Errorf("line wider than 80: %q", line)
		}
	}
	// -v lists every note in full under its check instead
	v := render(t, notesSample(), TextOptions{Lang: i18n.EN, Verbose: true})
	if strings.Contains(v, "Notes: this scan") || !strings.Contains(v, "run as root to check them: /etc/sudoers") || !strings.Contains(v, "compared 4716") {
		t.Errorf("verbose output:\n%s", v)
	}
	// a scan whose notes only say what was done has no block
	r := notesSample()
	r.Checks = []scan.CheckRun{r.Checks[2], r.Checks[6]}
	if out := render(t, r, TextOptions{Lang: i18n.EN}); strings.Contains(out, "Notes") {
		t.Errorf("notes block without limits:\n%s", out)
	}
	if out := render(t, sample(), TextOptions{Lang: i18n.EN}); strings.Contains(out, "Notes") {
		t.Errorf("notes block without notes:\n%s", out)
	}
	// Korean, and a note with an escape sequence stays off the terminal
	r = notesSample()
	r.Checks[0].Notes[0] = "accounts: could not read /home/\x1b[2Jx"
	ko := render(t, r, TextOptions{Lang: i18n.KO, Unicode: true})
	if !strings.Contains(ko, "참고: 이번 점검에서 보지 못한 부분이 있습니다\n  accounts: could not read /home/?[2Jx\n") || !strings.Contains(ko, "그 밖에 2건 (-v로 모두 표시)") || !strings.Contains(ko, "…\n") {
		t.Errorf("Korean notes block:\n%s", ko)
	}
}

func TestSummaryOnly(t *testing.T) {
	r := relatedSample()
	r.Checks = notesSample().Checks
	full := render(t, r, TextOptions{Lang: i18n.EN, NotRoot: true})
	out := render(t, r, TextOptions{Lang: i18n.EN, NotRoot: true, Summary: true})
	want := `================================================================================
 spoor 0.1.0 - web-1 | Debian 12 | packages dpkg
 8 checks | 3s
================================================================================

================================================================================
 SUMMARY
   Known malicious    1
   Suspicious         5
   Needs review       4
   Info               1
   The 10 findings above Info concern 5 separate objects.

 Known malware found (1) - treat this server as compromised: isolate it and get
 help.
 7 notes say parts of this scan were incomplete (spoor scan -v shows them).

 Next steps
   sudo spoor accept <ID>        hide items you checked and found normal
   sudo spoor scan --all         also show the hidden info items (1)
   sudo spoor scan               run as root for complete results
   sudo spoor scan --root <dir>  scan its disk from a clean machine
================================================================================
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
	// the box is the one of the full report, plus the line about notes
	box := func(s string) string {
		s = s[strings.Index(s, " SUMMARY"):]
		s = strings.Replace(s, " Findings about the\n   same object point at each other in their \"also:\" line.", "", 1)
		return strings.Replace(s, " 7 notes say parts of this scan were incomplete (spoor scan -v shows them).\n", "", 1)
	}
	if box(full) != box(out) {
		t.Errorf("summary box differs:\n%s\n---\n%s", box(full), box(out))
	}
	// -v does not bring the long lists back
	if v := render(t, r, TextOptions{Lang: i18n.EN, NotRoot: true, Summary: true, Verbose: true}); v != out {
		t.Errorf("--summary -v differs from --summary:\n%s", v)
	}
	// failed checks stay visible
	r = sample()
	out = render(t, r, TextOptions{Lang: i18n.EN, Summary: true, ShowAll: true, Verbose: false})
	if !strings.Contains(out, "pam: boom") || strings.Contains(out, "cron-1") || strings.Contains(out, "Login account bob") {
		t.Errorf("summary of a scan with a failed check:\n%s", out)
	}
}

func TestMinGrade(t *testing.T) {
	out := render(t, relatedSample(), TextOptions{Lang: i18n.EN, MinGrade: check.Suspicious})
	if strings.Contains(out, "NEEDS REVIEW (") || strings.Contains(out, "ssh-keys-22222222") {
		t.Errorf("--min-grade suspicious lists review findings:\n%s", out)
	}
	for _, want := range []string{"KNOWN MALICIOUS (1)", "SUSPICIOUS (5)", "4 items below the chosen grade are not listed (--min-grade)", "Needs review       4",
		// the related review finding has no number here
		"[1] known-malware (known malicious), and 1 not listed here"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	mal := render(t, relatedSample(), TextOptions{Lang: i18n.EN, MinGrade: check.Malicious})
	if strings.Contains(mal, "SUSPICIOUS (") || !strings.Contains(mal, "9 items below the chosen grade") {
		t.Errorf("--min-grade malicious:\n%s", mal)
	}
	// the default and "review" are the same report
	if a, b := render(t, relatedSample(), TextOptions{Lang: i18n.EN}), render(t, relatedSample(), TextOptions{Lang: i18n.EN, MinGrade: check.Review}); a != b {
		t.Error("MinGrade review differs from the default")
	}
}

func TestGoldenRelated(t *testing.T) {
	r := relatedSample()
	r.Checks = notesSample().Checks
	for _, tc := range []struct {
		name string
		o    TextOptions
	}{
		{"related-en-ascii-80.txt", TextOptions{Lang: i18n.EN, NotRoot: true}},
		{"related-ko-unicode-80.txt", TextOptions{Lang: i18n.KO, Unicode: true, ShowAll: true}},
	} {
		got := render(t, r, tc.o)
		path := filepath.Join("testdata", tc.name)
		if *update {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err, "(go test ./internal/report -update)")
		}
		if got != string(want) {
			t.Errorf("%s differs (go test ./internal/report -update to accept):\n%s", tc.name, got)
		}
	}
}

func TestRelatedInJSONAndSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, relatedSample()); err != nil {
		t.Fatal(err)
	}
	var back scan.Result
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	for _, f := range back.Findings {
		switch f.ID {
		case "cron-cccccccc":
			if len(f.Related) != 1 || f.Related[0] != "redis-abuse-eeeeeeee" {
				t.Errorf("cron related = %v", f.Related)
			}
		case "accounts-bbbbbbbb":
			if f.Related != nil {
				t.Errorf("accounts related = %v", f.Related)
			}
		}
	}
	if n := strings.Count(b.String(), `"related"`); n != 9 {
		t.Errorf("%d findings have a related field, want 9", n)
	}
	b.Reset()
	if err := SARIF(&b, relatedSample()); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          struct {
					Related []string `json:"related"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, res := range log.Runs[0].Results {
		got[res.PartialFingerprints["spoorFindingId"]] = res.Properties.Related
	}
	if r := got["redis-abuse-eeeeeeee"]; len(r) != 1 || r[0] != "cron-cccccccc" {
		t.Errorf("SARIF related of redis-abuse = %v", r)
	}
	if r, ok := got["accounts-bbbbbbbb"]; !ok || r != nil {
		t.Errorf("SARIF related of accounts = %v", r)
	}
	if strings.Contains(b.String(), "relatedLocations") {
		t.Error("SARIF relatedLocations are not used: a related finding is not a location of this one")
	}
}

// The sentence that points at the "also:" lines is printed only when the
// list above has such a line.
func TestObjectsHintNeedsAlsoLine(t *testing.T) {
	hint := `point at each other in their "also:" line`
	if out := render(t, relatedSample(), TextOptions{Lang: i18n.EN}); !strings.Contains(out, hint) {
		t.Errorf("full report lacks the hint:\n%s", out)
	}
	out := render(t, relatedSample(), TextOptions{Lang: i18n.EN, MinGrade: check.Malicious})
	if strings.Contains(out, "also:") {
		t.Fatalf("an also line although every related finding is hidden:\n%s", out)
	}
	if strings.Contains(out, hint) || !strings.Contains(out, "concern 5 separate objects.") {
		t.Errorf("--min-grade malicious: the hint names lines that are not there:\n%s", out)
	}
}

// Notes that say a check gave up or left something out are limits whatever
// words they use; notes about what was done are not.
func TestLimitNoteWording(t *testing.T) {
	limits := []string{
		"docker-abuse: more than 200 container findings; the least serious were left out",
		"hidden-proc: PID probe stopped at 1000 of 4194304 (time limit)",
		"kernel-modules: more than 20000 entries under /lib/modules; the rest were not examined",
		"known-malware: no malware hashes loaded",
		"redis-abuse: more than 100 findings; the rest were left out",
		"temp-files: 2 directories in /tmp have more than 5000 entries; in each, the first 5000 were checked and, of the rest, only directories and files with a hidden or disguised name",
		"writable-exec: more than 300 findings; the rest were left out",
		"login-records: the text logs are larger than 200 MB; only the newest 200 MB were read (oldest line read: 2026-11-02 04:10 UTC)",
		"login-records: the journal is larger than the read limit; only its newest files were read (oldest entry read: 2026-10-01 00:00 UTC)",
		"login-records: more than 50000 source addresses in the logs; 120 lines of further addresses were not followed",
		"login-records: 31 accounts have logins; the 20 most recent are listed",
		"packet-sniffers: 2 raw or packet socket(s) are held by a process outside this container; run spoor on the host to judge them",
		"packet-sniffers: more than 64 network namespaces; the rest were not read",
	}
	done := []string{
		"file-attrs: read the flags of 5120 files and directories",
		"hidden-proc: probed PIDs 1-4194304 (kill) in 1.2s",
		"pkg-tampered: compared 4716 program and library files with the dpkg database",
		"webshell: examined 18043 script files in /var/www",
		"login-records: read /var/log/auth.log and its rotated files: 5120 failed password attempts from 310 addresses, 44 accepted logins",
	}
	var checks []scan.CheckRun
	for _, n := range append(append([]string{}, limits...), done...) {
		checks = append(checks, scan.CheckRun{ID: strings.SplitN(n, ":", 2)[0], Notes: []string{n}})
	}
	got := limitNotes(checks)
	if len(got) != len(limits) {
		t.Fatalf("limit notes = %d, want %d:\n%s", len(got), len(limits), strings.Join(got, "\n"))
	}
	for i, n := range limits {
		if got[i] != n {
			t.Errorf("limit note %d = %q, want %q", i, got[i], n)
		}
	}
}
