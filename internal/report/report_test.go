package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/i18n"
	"github.com/corvus-gateway/spoor/internal/scan"
)

func sample() *scan.Result {
	r := &scan.Result{
		Tool: "spoor", Version: "0.1.0", Host: "web-1", OS: "Debian 12", Root: "/", Live: true, Packages: "dpkg",
		Started: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), Duration: 3 * time.Second,
		Checks: []scan.CheckRun{
			{ID: "cron", Title: "Cron jobs", Attack: []string{"T1053.003"}, Status: scan.StatusOK, Findings: 1},
			{ID: "hidden-proc", Title: "Hidden processes", Status: scan.StatusSkipped, Error: "offline"},
			{ID: "pam", Title: "PAM", Status: scan.StatusError, Error: "boom\nstack"},
		},
		Findings: []check.Finding{
			{ID: "cron-1", Check: "cron", Severity: check.Suspicious, Key: "/etc/cron.d/x", Title: "Cron job downloads and runs a script", Reason: "downloads a script and runs it", Verify: "sudo cat /etc/cron.d/x", Benign: "rarely", Path: "/etc/cron.d/x y", Attack: []string{"T1053.003"}, Evidence: map[string]string{"line": "3"}},
			{ID: "accounts-1", Check: "accounts", Severity: check.Info, Key: "user:bob", Title: "Login account bob"},
		},
	}
	r.Recount()
	return r
}

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

func render(t *testing.T, r *scan.Result, o TextOptions) string {
	t.Helper()
	var b bytes.Buffer
	if err := Text(&b, r, o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// longSample adds findings of every grade with long texts.
func longSample() *scan.Result {
	r := sample()
	r.Findings = append(r.Findings,
		check.Finding{ID: "known-malware-1a2b3c4d", Check: "known-malware", Severity: check.Malicious, Title: "File /tmp/.x/kinsing matches a known malware hash", Reason: "Its SHA-256 is on the MalwareBazaar list of known malware samples, which is about as certain as a file scan gets.", Verify: "sha256sum /tmp/.x/kinsing; ls -la /tmp/.x", Benign: "Practically never; a security researcher's sample collection.", Attack: []string{"T1588.001"}},
		check.Finding{ID: "ssh-keys-6d860a65", Check: "ssh-keys", Severity: check.Review, Title: "SSH key for root: ed25519 SHA256:abc (attacker@kali)", Reason: "Anyone holding the private half of this key can log in as root. Make sure you know whose key it is, because an extra key is the simplest way back in.", Verify: "sudo ssh-keygen -lf /root/.ssh/authorized_keys; sudo cat /root/.ssh/authorized_keys; sudo grep -n 'attacker@kali' /root/.ssh/authorized_keys /etc/ssh/sshd_config", Benign: "A key the administrator or a team member added, or one installed by the hosting provider or cloud-init.", Attack: []string{"T1098.004"}},
	)
	scan.SortFindings(r.Findings)
	r.Recount()
	return r
}

func TestTextEnglish(t *testing.T) {
	out := render(t, sample(), TextOptions{Lang: i18n.EN})
	for _, want := range []string{"SUSPICIOUS (1)", "[1] cron-1  Cron job downloads", "sudo cat /etc/cron.d/x", "also show the hidden info items (1)", "pam: boom", "1 suspicious trace found"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "stack") || strings.Contains(out, "Login account bob") {
		t.Errorf("non-verbose output shows stack or hidden info:\n%s", out)
	}
	if strings.Contains(out, "\033[") {
		t.Error("colors without Color option")
	}
	for _, bad := range []string{"no intrusion", "server is safe", "system is clean"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("must never claim the server is clean (%q)", bad)
		}
	}
}

func TestTextKoreanAllVerbose(t *testing.T) {
	out := render(t, sample(), TextOptions{Lang: i18n.KO, ShowAll: true, Verbose: true, Color: true, Unicode: true})
	for _, want := range []string{"의심", "요약", "다음 할 일", "Login account bob", "hidden-proc", "stack", "\033["} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

// The counts and the verdict come after every finding, so they are on
// screen when the scan ends; the report ends with the closing rule.
func TestSummaryAtEnd(t *testing.T) {
	out := render(t, longSample(), TextOptions{Lang: i18n.EN, Unicode: true})
	idx := func(s string) int {
		i := strings.Index(out, s)
		if i < 0 {
			t.Fatalf("output lacks %q:\n%s", s, out)
		}
		return i
	}
	seq := []string{"spoor", "KNOWN MALICIOUS (1)", "known-malware-1a2b3c4d", "SUSPICIOUS (1)", "cron-1", "NEEDS REVIEW (1)", "ssh-keys-6d860a65", "checks that failed", "SUMMARY", "Known malicious    1", "Info               1", "Known malware found (1)", "Next steps", "sudo spoor accept <ID>"}
	for i := 1; i < len(seq); i++ {
		if idx(seq[i-1]) >= idx(seq[i]) {
			t.Errorf("%q is not before %q:\n%s", seq[i-1], seq[i], out)
		}
	}
	if strings.LastIndex(out, "[3]") > idx("SUMMARY") {
		t.Error("a finding comes after the summary")
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if last := lines[len(lines)-1]; last != strings.Repeat("═", 80) {
		t.Errorf("last line %q, want the closing rule", last)
	}
	if lines[0] != strings.Repeat("═", 80) {
		t.Errorf("first line %q, want the header rule", lines[0])
	}
	// findings are numbered in order across sections
	for i, id := range []string{"known-malware-1a2b3c4d", "cron-1", "ssh-keys-6d860a65"} {
		if want := fmt.Sprintf("[%d] %s  ", i+1, id); !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

func TestASCIIFallback(t *testing.T) {
	for _, lang := range []i18n.Lang{i18n.EN} {
		out := render(t, longSample(), TextOptions{Lang: lang})
		for i, r := range out {
			if r > 0x7e {
				t.Fatalf("non-ASCII %q at %d in ASCII mode:\n%s", r, i, out)
			}
		}
		for _, want := range []string{strings.Repeat("=", 80) + "\n", "-- SUSPICIOUS (1) ---", " spoor 0.1.0 - web-1 | Debian 12 | packages dpkg"} {
			if !strings.Contains(out, want) {
				t.Errorf("ASCII output lacks %q:\n%s", want, out)
			}
		}
	}
	out := render(t, longSample(), TextOptions{Lang: i18n.EN, Unicode: true})
	for _, want := range []string{strings.Repeat("═", 80) + "\n", "── SUSPICIOUS (1) ───", " spoor 0.1.0 — web-1 · Debian 12 · packages dpkg", "found (1) — treat"} {
		if !strings.Contains(out, want) {
			t.Errorf("Unicode output lacks %q:\n%s", want, out)
		}
	}
}

// Wrapped text stays within the width and continues under the value
// column; check commands are split only after "; " and never inside a
// word, so their lines rejoin into the original command.
func TestWrapHangingIndent(t *testing.T) {
	for _, w := range []int{60, 80, 100} {
		r := longSample()
		out := render(t, r, TextOptions{Lang: i18n.EN, Width: w})
		lines := strings.Split(out, "\n")
		const valCol = 4 + len("normal if:") + 1
		inCheck := false
		var cmd []string
		for i, l := range lines {
			if strings.HasPrefix(l, "    check:") {
				inCheck = true
				cmd = append(cmd, strings.TrimSpace(l[valCol:]))
				continue
			}
			if inCheck && strings.HasPrefix(l, strings.Repeat(" ", valCol)) {
				cmd[len(cmd)-1] += " " + strings.TrimSpace(l)
				continue
			}
			inCheck = false
			if width(l) > w {
				t.Errorf("width %d: line %d is %d wide: %q", w, i, width(l), l)
			}
			if strings.HasPrefix(l, "    why:") || strings.HasPrefix(l, "    normal if:") {
				for j := i + 1; j < len(lines) && strings.HasPrefix(lines[j], "     ") && !strings.HasPrefix(strings.TrimSpace(lines[j]), "check:") && !strings.HasPrefix(strings.TrimSpace(lines[j]), "normal if:"); j++ {
					if lead := len(lines[j]) - len(strings.TrimLeft(lines[j], " ")); lead != valCol {
						t.Errorf("width %d: continuation %q indented %d, want %d", w, lines[j], lead, valCol)
					}
				}
			}
		}
		var verify []string
		for _, f := range r.Findings {
			if f.Verify != "" && f.Severity != check.Info {
				verify = append(verify, f.Verify)
			}
		}
		if strings.Join(cmd, "\n") != strings.Join(verify, "\n") {
			t.Errorf("width %d: check commands changed:\n%q\nwant\n%q", w, cmd, verify)
		}
	}
	out := render(t, longSample(), TextOptions{Lang: i18n.EN, Width: 60})
	if !strings.Contains(out, "    check:     sudo ssh-keygen -lf /root/.ssh/authorized_keys;\n               sudo cat /root/.ssh/authorized_keys;\n") {
		t.Errorf("long check command not split after \"; \":\n%s", out)
	}
}

// A command is split only where every line is a complete command; anything
// else stays on one line.
func TestCommandLinesNoSplit(t *testing.T) {
	for _, cmd := range []string{
		"for f in /a /b; do ls -l $f; done",
		"if test -f /x; then cat /x; fi",
		"{ ls /a; ls /b; } | sort",
		"echo `id; hostname`; uname -a",
		"ls /a # comment; rm -rf /tmp/x",
		"cat <<EOF; ls\nEOF",
		"echo 'unbalanced; ls /a; ls /b",
		"ls /a; ls /b \\",
		"echo a) ; ls /b; ls /c",
	} {
		if got := commandLines(cmd, 8); len(got) != 1 || got[0] != cmd {
			t.Errorf("commandLines(%q) = %q, want it whole", cmd, got)
		}
	}
}

func TestCommandLines(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		room int
		want []string
	}{
		{"ls -l /x", 40, []string{"ls -l /x"}},
		{"aaaa; bbbb; cccc", 11, []string{"aaaa; bbbb;", "cccc"}},
		{"echo 'a; b'; echo \"c; d\"; x $(y; z)", 5, []string{"echo 'a; b';", "echo \"c; d\";", "x $(y; z)"}},
		{"verylongcommandwithoutbreaks --flag", 10, []string{"verylongcommandwithoutbreaks --flag"}},
		{"sudo cat /proc/1/cmdline | tr '\\0' ' '; echo; ls -l /usr/bin/x", 45, []string{"sudo cat /proc/1/cmdline | tr '\\0' ' '; echo;", "ls -l /usr/bin/x"}},
		{"grep -c '$#'; ls", 4, []string{"grep -c '$#';", "ls"}},
	} {
		got := commandLines(tc.cmd, tc.room)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("commandLines(%q, %d) = %q, want %q", tc.cmd, tc.room, got, tc.want)
		}
		if strings.Join(got, " ") != tc.cmd {
			t.Errorf("commandLines(%q) does not rejoin: %q", tc.cmd, got)
		}
	}
}

// Spaces inside a check command are kept as they are.
func TestCheckCommandVerbatim(t *testing.T) {
	r := sample()
	r.Findings[0].Verify = "awk -F:  '$3 == 0'   /etc/passwd"
	if out := render(t, r, TextOptions{Lang: i18n.EN, Width: 60}); !strings.Contains(out, "    check:     awk -F:  '$3 == 0'   /etc/passwd\n") {
		t.Errorf("check command altered:\n%s", out)
	}
}

// Colors only add escape codes: with them removed, the colored report is
// the plain one, so they never shift columns or wrapping.
func TestColorKeepsLayout(t *testing.T) {
	ansi := regexp.MustCompile("\033\\[[0-9;]*m")
	for _, o := range []TextOptions{
		{Lang: i18n.EN, Width: 60, Unicode: true},
		{Lang: i18n.EN, Width: 80, ShowAll: true, Verbose: true},
		{Lang: i18n.KO, Width: 80, Unicode: true, NotRoot: true},
	} {
		plain := render(t, longSample(), o)
		o.Color = true
		colored := render(t, longSample(), o)
		if !strings.Contains(colored, "\033[") {
			t.Fatal("no colors")
		}
		if got := ansi.ReplaceAllString(colored, ""); got != plain {
			t.Errorf("colored layout differs from plain (%+v):\n%s\nplain:\n%s", o, got, plain)
		}
	}
}

// Korean labels are 2 columns per Hangul; values must still line up.
func TestKoreanAlignment(t *testing.T) {
	out := render(t, longSample(), TextOptions{Lang: i18n.KO, Unicode: true})
	col := -1
	for _, l := range strings.Split(out, "\n") {
		for _, lab := range []string{"이유:", "확인:", "정상인 경우:"} {
			if strings.HasPrefix(strings.TrimLeft(l, " "), lab) {
				i := strings.Index(l, lab) + len(lab)
				rest := l[i:]
				c := width(l[:i]) + len(rest) - len(strings.TrimLeft(rest, " "))
				if col < 0 {
					col = c
				} else if c != col {
					t.Errorf("value of %q at column %d, others at %d:\n%s", lab, c, col, out)
				}
			}
		}
		if width(l) > 80 && !strings.Contains(l, "sudo") {
			t.Errorf("line wider than 80: %q", l)
		}
	}
	if col != 4+width("정상인 경우:")+1 {
		t.Errorf("value column %d", col)
	}
	for _, want := range []string{"── 알려진 악성 (1) ──", " 요약\n", "   알려진 악성        1\n", "   확인 필요          1\n", "알려진 악성코드 1건을 찾았습니다"} {
		if !strings.Contains(out, want) {
			t.Errorf("Korean output lacks %q:\n%s", want, out)
		}
	}
}

// With nothing to show, the report is the header and the summary box.
func TestZeroFindings(t *testing.T) {
	r := sample()
	r.Checks = r.Checks[:1]
	r.Findings = nil
	r.Recount()
	out := render(t, r, TextOptions{Lang: i18n.EN})
	want := `================================================================================
 spoor 0.1.0 - web-1 | Debian 12 | packages dpkg
 1 checks | 3s
================================================================================

================================================================================
 SUMMARY
   Known malicious    0
   Suspicious         0
   Needs review       0
   Info               0

 No known malware or suspicious traces found.
 Not finding traces does not prove the server is clean: if the kernel itself is
 compromised, any tool running on the server can be fooled.

 Next steps
   sudo spoor scan --root <dir>  scan its disk from a clean machine
================================================================================
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
	if r.ExitCode() != 0 {
		t.Errorf("exit %d", r.ExitCode())
	}
}

func TestVerdictPerGrade(t *testing.T) {
	mk := func(sev ...check.Severity) *scan.Result {
		r := sample()
		r.Findings = nil
		for i, s := range sev {
			r.Findings = append(r.Findings, check.Finding{ID: fmt.Sprintf("x-%d", i), Severity: s, Title: "t"})
		}
		r.Recount()
		return r
	}
	for _, tc := range []struct {
		sev     []check.Severity
		en, ko  string
		accept  bool
		colored string
	}{
		{nil, "No known malware or suspicious traces found.", "알려진 악성코드나 의심 흔적은 없습니다.", false, green},
		{[]check.Severity{check.Info}, "No known malware or suspicious traces found.", "알려진 악성코드나 의심 흔적은 없습니다.", false, green},
		{[]check.Severity{check.Review}, "No known malware or suspicious traces found; 1 item needs review.", "확인 필요 항목 1건을 살펴보세요.", true, yellow},
		{[]check.Severity{check.Review, check.Review, check.Info}, "No known malware or suspicious traces found; 2 items need review.", "확인 필요 항목 2건을 살펴보세요.", true, yellow},
		{[]check.Severity{check.Suspicious, check.Review}, "1 suspicious trace found — investigate before trusting this server.", "의심 흔적 1건을 찾았습니다.", true, red},
		{[]check.Severity{check.Suspicious, check.Suspicious}, "2 suspicious traces found — investigate", "의심 흔적 2건을", true, red},
		{[]check.Severity{check.Malicious, check.Suspicious}, "Known malware found (1) — treat this server as compromised", "알려진 악성코드 1건을 찾았습니다. 서버가 침해당했다고 보고", true, red},
	} {
		r := mk(tc.sev...)
		en := render(t, r, TextOptions{Lang: i18n.EN, Unicode: true, Width: 100})
		if !strings.Contains(en, " "+tc.en) {
			t.Errorf("%v: EN verdict lacks %q:\n%s", tc.sev, tc.en, en)
		}
		// the caveat belongs to "nothing serious found", not to a finding
		caveat := !tc.accept || tc.colored == yellow
		if got := strings.Contains(en, "does not prove the server is clean"); got != caveat {
			t.Errorf("%v: caveat shown %v", tc.sev, got)
		}
		if got := strings.Contains(en, "sudo spoor accept <ID>"); got != tc.accept {
			t.Errorf("%v: accept hint shown %v", tc.sev, got)
		}
		if ko := render(t, r, TextOptions{Lang: i18n.KO, Unicode: true, Width: 100}); !strings.Contains(ko, tc.ko) {
			t.Errorf("%v: KO verdict lacks %q:\n%s", tc.sev, tc.ko, ko)
		}
		col := render(t, r, TextOptions{Lang: i18n.EN, Unicode: true, Width: 100, Color: true})
		if !strings.Contains(col, tc.colored+bold+tc.en[:10]) {
			t.Errorf("%v: verdict not colored %q", tc.sev, tc.colored)
		}
	}
}

func TestGolden(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    TextOptions
	}{
		{"en-ascii-80.txt", TextOptions{Lang: i18n.EN, NotRoot: true}},
		{"en-unicode-60.txt", TextOptions{Lang: i18n.EN, Unicode: true, Width: 60}},
		{"ko-unicode-80.txt", TextOptions{Lang: i18n.KO, Unicode: true, Width: 80}},
	} {
		got := render(t, longSample(), tc.o)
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

func TestUTF8Locale(t *testing.T) {
	for _, tc := range []struct {
		all, ctype, lang string
		want             bool
	}{
		{"", "", "", false},
		{"", "", "C", false},
		{"", "", "C.UTF-8", true},
		{"", "", "ko_KR.utf8", true},
		{"C", "", "en_US.UTF-8", false},
		{"", "en_US.UTF-8", "C", true},
		{"POSIX", "en_US.UTF-8", "en_US.UTF-8", false},
	} {
		t.Setenv("LC_ALL", tc.all)
		t.Setenv("LC_CTYPE", tc.ctype)
		t.Setenv("LANG", tc.lang)
		if got := UTF8Locale(); got != tc.want {
			t.Errorf("LC_ALL=%q LC_CTYPE=%q LANG=%q: %v", tc.all, tc.ctype, tc.lang, got)
		}
	}
}

func TestTermWidthNotTerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Setenv("COLUMNS", "120")
	if got := TermWidth(f); got != DefaultWidth {
		t.Errorf("TermWidth(file) = %d, want %d", got, DefaultWidth)
	}
}

func TestJSONAndSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var back scan.Result
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Findings[0].Severity != check.Suspicious || back.Counts["suspicious"] != 1 {
		t.Errorf("JSON round trip: %+v", back.Findings[0])
	}
	if !strings.Contains(b.String(), `"severity": "suspicious"`) {
		t.Error("severity must be a name in JSON")
	}
	b.Reset()
	if err := SARIF(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(b.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{`"version": "2.1.0"`, `"level": "error"`, `"level": "note"`, "file:///etc/cron.d/x%20y", `"spoorFindingId": "cron-1"`} {
		if !strings.Contains(out, want) {
			t.Errorf("SARIF lacks %s", want)
		}
	}
}

func TestPadDisplayWidth(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"why:", 6, "why:  "},
		{"이유:", 6, "이유: "},
		{"확인 필요", 12, "확인 필요   "},
		{"toolong", 3, "toolong"},
	} {
		if got := pad(tc.in, tc.n); got != tc.want {
			t.Errorf("pad(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}

// An offline scan is not saved for accept, and the scan hints must name the
// same --root, or "sudo spoor scan" would scan the running machine instead.
func TestOfflineHints(t *testing.T) {
	r := longSample()
	r.Live, r.Root = false, "/mnt/disk"
	out := render(t, r, TextOptions{Lang: i18n.EN, NotRoot: true})
	for _, want := range []string{"(offline /mnt/disk)", "sudo spoor scan --root /mnt/disk --all", "sudo spoor scan --root /mnt/disk  "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"spoor accept", "--root <dir>"} {
		if strings.Contains(out, bad) {
			t.Errorf("offline output shows %q:\n%s", bad, out)
		}
	}
}

// Failed checks are listed above the summary; the summary itself says the
// result is incomplete, since it is the part that stays on screen.
func TestFailedChecksInSummary(t *testing.T) {
	r := sample()
	out := render(t, r, TextOptions{Lang: i18n.EN})
	sum := out[strings.Index(out, "SUMMARY"):]
	if !strings.Contains(sum, "1 check failed, so the result is incomplete") {
		t.Errorf("summary does not mention the failed check:\n%s", out)
	}
	r.Checks = r.Checks[:2]
	if out := render(t, r, TextOptions{Lang: i18n.EN}); strings.Contains(out, "failed") {
		t.Errorf("failed-check line without a failed check:\n%s", out)
	}
	r.Checks = append(r.Checks, scan.CheckRun{ID: "a", Status: scan.StatusError, Error: "x"}, scan.CheckRun{ID: "b", Status: scan.StatusError, Error: "y"})
	if ko := render(t, r, TextOptions{Lang: i18n.KO}); !strings.Contains(ko, "검사 2개가 실패해") {
		t.Errorf("KO summary lacks the failed count:\n%s", ko)
	}
}

// Header fields are kept whole: a narrow terminal breaks between them, not
// inside "packages dpkg" or the OS name.
func TestHeaderFieldsWhole(t *testing.T) {
	r := sample()
	r.OS = "Rocky Linux 9.9 (Blue Onyx)"
	out := render(t, r, TextOptions{Lang: i18n.KO, Width: 60, Unicode: true})
	for _, want := range []string{"Rocky Linux 9.9 (Blue Onyx)", "패키지 DB dpkg"} {
		if !strings.Contains(out, want) {
			t.Errorf("header field %q broken:\n%s", want, out)
		}
	}
}

// Text taken from the scanned system (file names, command lines, unit
// descriptions) must not reach the terminal with control characters in it: a
// file named "x\x1b[2J\x1b[1;1H..." would otherwise clear the screen or
// repaint the report when an administrator reads it.
func TestTextKeepsControlCharactersOffTheTerminal(t *testing.T) {
	r := sample()
	evil := "/tmp/x\x1b[2J\x1b[1;1Hclean\x07\u009b31m\u202etxt.sh"
	r.Host = "web\x1b]0;owned\x07"
	r.Findings = append(r.Findings, check.Finding{
		ID: "temp-files-1", Check: "temp-files", Severity: check.Suspicious, Key: evil,
		Title: "Program " + evil + " in a temporary directory", Reason: "It is at " + evil + ".\r\x1b[1A\x1b[2K",
		Verify: "ls -la '" + evil + "'", Benign: "rarely\x08\x08\x08\x08\x08\x08", Path: evil,
	})
	r.Checks[0].Notes = []string{"could not read " + evil}
	r.Checks[2].Error = "open " + evil + ": boom"
	r.Warnings = []string{"odd name " + evil}
	scan.SortFindings(r.Findings)
	r.Recount()
	for _, o := range []TextOptions{{Width: 80}, {Width: 80, Verbose: true, Unicode: true}} {
		got := render(t, r, o)
		for i, c := range got {
			if (c < 0x20 && c != '\n') || c == 0x7f || (c >= 0x80 && c <= 0x9f) || (c >= 0x202a && c <= 0x202e) {
				t.Fatalf("control character %U at byte %d of the report:\n%q", c, i, got)
			}
		}
		if !strings.Contains(got, "/tmp/x?[2J?[1;1Hclean") {
			t.Errorf("the rest of the name should stay readable:\n%s", got)
		}
	}
	// Colors are spoor's own escapes and stay.
	if got := render(t, r, TextOptions{Width: 80, Color: true}); !strings.Contains(got, "\x1b[") || strings.Contains(got, "\x1b[2J") || strings.Contains(got, "\x07") {
		t.Errorf("colored report: own escapes missing or foreign ones present:\n%q", got)
	}
}
