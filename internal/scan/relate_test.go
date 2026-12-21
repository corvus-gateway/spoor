package scan

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// planted is what several checks report about a small intrusion: a miner in
// /dev/shm seen by four checks, a crontab written through Redis seen by
// two, a service whose script others can change, and unrelated findings.
func planted() []check.Check {
	mk := func(id string, fs ...check.Finding) check.Check {
		return fake{check.Meta{ID: id}, func(*check.Context) ([]check.Finding, error) { return fs, nil }}
	}
	return []check.Check{
		mk("temp-files",
			check.Finding{Severity: check.Suspicious, Path: "/dev/shm/.x/kdevtmpfsi", Title: "program in /dev/shm", Evidence: map[string]string{"path": "/dev/shm/.x/kdevtmpfsi"}},
			check.Finding{Severity: check.Suspicious, Path: "/dev/shm/.x", Title: "hidden directory in /dev/shm"},
			check.Finding{Severity: check.Review, Path: "/dev/shm/.x/notes.txt", Title: "another file in the same directory"}),
		mk("file-attrs", check.Finding{Severity: check.Review, Path: "/dev/shm/.x//kdevtmpfsi/", Title: "immutable file"}),
		mk("known-malware", check.Finding{Severity: check.Malicious, Path: "/dev/shm/.x/kdevtmpfsi", Title: "known malware", Evidence: map[string]string{"pids": "4242, 4243, …"}}),
		mk("proc-location", check.Finding{Severity: check.Suspicious, Key: "exe:/dev/shm/.x/kdevtmpfsi", PID: 4242, Title: "process runs from /dev/shm", Evidence: map[string]string{"pids": "4242"}}),
		mk("outbound-conn", check.Finding{Severity: check.Info, Key: "conn:4243", Title: "connection to a pool", Evidence: map[string]string{"pids": "4243", "program": "/usr/bin/curl"}}),
		mk("redis-abuse", check.Finding{Severity: check.Suspicious, Path: "/var/spool/cron/root", Title: "Redis dump used as crontab"}),
		mk("cron",
			check.Finding{Severity: check.Suspicious, Key: "/var/spool/cron/root#1", Path: "/var/spool/cron/root", Title: "cron job downloads a script"},
			check.Finding{Severity: check.Suspicious, Key: "/var/spool/cron/root#2", Path: "/var/spool/cron/root", Title: "second cron job"},
			check.Finding{Severity: check.Info, Path: "/etc/cron.d/sysstat", Title: "packaged cron job"}),
		mk("systemd-units", check.Finding{Severity: check.Review, Path: "/etc/systemd/system/app.service", Title: "unit runs an unpackaged program", Evidence: map[string]string{"unit": "app.service", "program": "/opt/app/run.sh", "link_target": "../app.service"}}),
		mk("writable-exec", check.Finding{Severity: check.Review, Path: "/opt/app/run.sh", Title: "others can change a program root runs", Evidence: map[string]string{"path": "/opt/app/run.sh", "resolves_to": "/opt/app/releases/7/run.sh"}}),
		mk("accounts",
			check.Finding{Severity: check.Info, Key: "user:alice", Path: "/etc/passwd", Title: "login account alice"},
			check.Finding{Severity: check.Info, Key: "user:bob", Path: "/etc/passwd", Title: "login account bob"}),
		mk("suid", check.Finding{Severity: check.Review, Path: "/opt/app/releases/7/helper", Title: "setuid program", Evidence: map[string]string{"copy_of": "/usr/bin/sudo (sudo)", "executable": "yes"}}),
	}
}

func runPlanted(t *testing.T) *Result {
	t.Helper()
	return Run(context.Background(), env(t), planted(), RunOptions{Now: time.Unix(0, 0)})
}

func find(t *testing.T, r *Result, chk, title string) check.Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Check == chk && strings.Contains(f.Title, title) {
			return f
		}
	}
	t.Fatalf("no finding %s %q", chk, title)
	return check.Finding{}
}

// checksOf returns the checks of f's related findings, sorted.
func checksOf(t *testing.T, r *Result, f check.Finding) string {
	t.Helper()
	by := map[string]check.Finding{}
	for _, g := range r.Findings {
		by[g.ID] = g
	}
	var out []string
	for _, id := range f.Related {
		g, ok := by[id]
		if !ok {
			t.Fatalf("%s is related to %s, which is not in the result", f.ID, id)
		}
		if g.Check == f.Check {
			t.Errorf("%s is related to %s of the same check", f.ID, id)
		}
		out = append(out, g.Check)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestRelateSamePath(t *testing.T) {
	r := runPlanted(t)
	for _, tc := range []struct{ check, title, want string }{
		// one file, three checks; the uncleaned path of file-attrs is the same file
		{"temp-files", "program in /dev/shm", "file-attrs known-malware"},
		{"file-attrs", "immutable", "known-malware temp-files"},
		// the crontab: both cron lines point at the Redis finding and back,
		// but not at each other
		{"redis-abuse", "Redis dump", "cron cron"},
		{"cron", "downloads", "redis-abuse"},
		{"cron", "second", "redis-abuse"},
		// evidence: the program a unit starts is the file writable-exec reports
		{"systemd-units", "unit runs", "writable-exec"},
		{"writable-exec", "others can change", "systemd-units"},
	} {
		if got := checksOf(t, r, find(t, r, tc.check, tc.title)); got != tc.want {
			t.Errorf("%s %q: related to %q, want %q", tc.check, tc.title, got, tc.want)
		}
	}
}

func TestRelateSamePID(t *testing.T) {
	r := runPlanted(t)
	// known-malware lists the PIDs that run the file; "…" in the list is not a PID
	if got := checksOf(t, r, find(t, r, "known-malware", "known malware")); got != "file-attrs outbound-conn proc-location temp-files" {
		t.Errorf("known-malware related to %q", got)
	}
	if got := checksOf(t, r, find(t, r, "proc-location", "runs from")); got != "known-malware" {
		t.Errorf("proc-location (PID 4242) related to %q", got)
	}
	if got := checksOf(t, r, find(t, r, "outbound-conn", "pool")); got != "known-malware" {
		t.Errorf("outbound-conn (PID 4243) related to %q", got)
	}
}

// Being near each other is not being the same thing.
func TestRelateNoFalseRelation(t *testing.T) {
	r := runPlanted(t)
	for _, tc := range []struct{ check, title string }{
		{"temp-files", "hidden directory"}, // the directory of the miner, not the miner
		{"temp-files", "another file"},     // a second file in that directory
		{"cron", "packaged"},               // another crontab
		{"accounts", "alice"},              // two accounts in one file, one check
		{"accounts", "bob"},
		{"suid", "setuid"}, // "copy_of" and "executable" do not name the object
	} {
		if f := find(t, r, tc.check, tc.title); len(f.Related) != 0 {
			t.Errorf("%s %q must have no related findings, got %v", tc.check, tc.title, f.Related)
		}
	}
	// writable-exec resolves to a file in the directory of the setuid helper
	if got := checksOf(t, r, find(t, r, "writable-exec", "others can change")); strings.Contains(got, "suid") {
		t.Errorf("files in one directory were related: %q", got)
	}
}

// An ordinary server: every check lists its own things. Nothing is related,
// and the JSON has no "related" field at all.
func TestRelateOrdinaryServer(t *testing.T) {
	mk := func(id string, fs ...check.Finding) check.Check {
		return fake{check.Meta{ID: id}, func(*check.Context) ([]check.Finding, error) { return fs, nil }}
	}
	r := Run(context.Background(), env(t), []check.Check{
		mk("accounts",
			check.Finding{Severity: check.Info, Key: "user:root", Path: "/etc/passwd", Title: "root"},
			check.Finding{Severity: check.Info, Key: "user:deploy", Path: "/etc/passwd", Title: "deploy"}),
		mk("ssh-keys", check.Finding{Severity: check.Info, Key: "key:1", Path: "/home/deploy/.ssh/authorized_keys", Title: "key", Evidence: map[string]string{"file": "/home/deploy/.ssh/authorized_keys"}}),
		mk("listening-ports",
			check.Finding{Severity: check.Info, Key: "tcp:22", Title: "sshd", Path: "/usr/sbin/sshd", Evidence: map[string]string{"pids": "812"}},
			check.Finding{Severity: check.Info, Key: "tcp:80", Title: "nginx", Path: "/usr/sbin/nginx", Evidence: map[string]string{"pids": "900, 901"}}),
		mk("cron", check.Finding{Severity: check.Info, Path: "/etc/cron.d/sysstat", Title: "sysstat"}),
		mk("sudoers", check.Finding{Severity: check.Review, Key: "rule:1", Path: "/etc/sudoers.d/90-cloud-init-users", Title: "NOPASSWD", Evidence: map[string]string{"file": "/etc/sudoers.d/90-cloud-init-users", "line": "1"}}),
		mk("empty", check.Finding{Severity: check.Info, Key: "no-object", Title: "a finding about no file or process", Path: "/", Evidence: map[string]string{"pid": "0", "pids": "", "path": "relative/x", "unit": " "}}),
	}, RunOptions{Now: time.Unix(0, 0)})
	for _, f := range r.Findings {
		if len(f.Related) != 0 {
			t.Errorf("%s: related %v on an ordinary server", f.ID, f.Related)
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"related"`) {
		t.Error("JSON has a related field although nothing is related")
	}
	if _, n := Objects(r.Findings); n != len(r.Findings) {
		t.Errorf("%d objects for %d unrelated findings", n, len(r.Findings))
	}
}

// Relating adds a field and changes nothing else: `spoor accept`, the
// baseline and the watcher's alert record all go by ID, and the exit code
// by the grades.
func TestRelateKeepsIdentity(t *testing.T) {
	r := runPlanted(t)
	type ident struct {
		ID, Check, Key, Fingerprint string
		Severity                    check.Severity
	}
	var got []ident
	related := 0
	for _, f := range r.Findings {
		got = append(got, ident{f.ID, f.Check, f.Key, f.Fingerprint, f.Severity})
		related += len(f.Related)
	}
	if related == 0 {
		t.Fatal("the fixture must have related findings")
	}
	// what the runner produced before relations existed: every finding
	// normalized by its check, sorted worst first, then check, then key
	var want []ident
	for _, c := range planted() {
		fs, _ := c.Run(nil)
		for _, f := range fs {
			f.Normalize(c.Meta())
			if f.ID != check.MakeID(f.Check, f.Key) {
				t.Errorf("%s: ID is not derived from check and key alone", f.ID)
			}
			want = append(want, ident{f.ID, f.Check, f.Key, f.Fingerprint, f.Severity})
		}
	}
	sort.SliceStable(want, func(i, j int) bool {
		a, b := want[i], want[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		return a.Key < b.Key
	})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("IDs, keys, grades or order changed:\n got %v\nwant %v", got, want)
	}
	wantCounts := map[string]int{"malicious": 1, "suspicious": 6, "review": 5, "info": 4, "accepted": 0}
	if !reflect.DeepEqual(r.Counts, wantCounts) || r.ExitCode() != 2 {
		t.Errorf("counts %v exit %d", r.Counts, r.ExitCode())
	}
	// the IDs this fixture had before relations existed, pinned: a
	// change here would orphan every accepted finding and alert record
	pinned := []string{
		"known-malware-ebb86157",
		"cron-705e01cc",
		"cron-ccba67ee",
		"proc-location-32eae30a",
		"redis-abuse-cee39f32",
		"temp-files-de2d2c2c",
		"temp-files-c9393590",
		"file-attrs-fc471817",
		"suid-9a4c23fe",
		"systemd-units-99fdaa51",
		"temp-files-41fe00d8",
		"writable-exec-485e5c34",
		"accounts-602d6400",
		"accounts-e472ae16",
		"cron-b0731a72",
		"outbound-conn-d11494b7",
	}
	var ids []string
	for _, f := range r.Findings {
		ids = append(ids, f.ID)
	}
	if !reflect.DeepEqual(ids, pinned) {
		t.Errorf("finding IDs changed:\n got %q\nwant %q", ids, pinned)
	}
	// running Relate again, or after a change of the list, gives the same
	before, _ := json.Marshal(r.Findings)
	r.Relate()
	after, _ := json.Marshal(r.Findings)
	if string(before) != string(after) {
		t.Error("Relate is not idempotent")
	}
}

// When the baseline hides a finding, nothing that is shown points at it.
func TestRelateAfterAccept(t *testing.T) {
	r := runPlanted(t)
	saved := append([]check.Finding(nil), r.Findings...)
	redis := find(t, r, "redis-abuse", "Redis dump")
	var active []check.Finding
	for _, f := range r.Findings {
		if f.ID == redis.ID {
			r.Accepted = append(r.Accepted, f)
		} else {
			active = append(active, f)
		}
	}
	r.Findings = active
	r.Relate()
	if f := find(t, r, "cron", "downloads"); len(f.Related) != 0 {
		t.Errorf("cron finding still points at the accepted finding: %v", f.Related)
	}
	if len(r.Accepted[0].Related) != 0 {
		t.Errorf("accepted finding keeps relations: %v", r.Accepted[0].Related)
	}
	// the copy made before (the saved scan) is untouched
	for _, f := range saved {
		if f.ID == redis.ID && len(f.Related) != 2 {
			t.Errorf("saved copy changed: %v", f.Related)
		}
	}
}

func TestObjects(t *testing.T) {
	r := runPlanted(t)
	group, n := Objects(r.Findings)
	// 16 findings: the miner (temp-files, file-attrs, known-malware and the
	// two process findings) is one object, the crontab (3) one, the service
	// script (2) one, and 6 stand alone
	if n != 9 {
		t.Errorf("%d objects, want 9", n)
	}
	at := func(chk, title string) int {
		f := find(t, r, chk, title)
		for i, g := range r.Findings {
			if g.ID == f.ID {
				return group[i]
			}
		}
		return -1
	}
	if at("temp-files", "program in") != at("outbound-conn", "pool") || at("cron", "second") != at("cron", "downloads") {
		t.Error("findings linked over a third one are not in one group")
	}
	if at("temp-files", "program in") == at("temp-files", "hidden directory") || at("accounts", "alice") == at("accounts", "bob") {
		t.Error("unrelated findings share a group")
	}
	// groups are numbered in the order of the list
	if group[0] != 0 {
		t.Errorf("first finding is in group %d", group[0])
	}
	// relatives that are not in the list are ignored
	if _, n := Objects(r.Findings[:1]); n != 1 {
		t.Errorf("one finding gives %d objects", n)
	}
}

func TestUniqueNotes(t *testing.T) {
	c := fake{check.Meta{ID: "n"}, func(c *check.Context) ([]check.Finding, error) {
		c.Note("n: /root/.ssh not readable")
		c.Note("n: compared 3 files")
		c.Note("n: /root/.ssh not readable")
		return nil, nil
	}}
	r := Run(context.Background(), env(t), []check.Check{c}, RunOptions{Now: time.Unix(0, 0)})
	if got := r.Checks[0].Notes; !reflect.DeepEqual(got, []string{"n: /root/.ssh not readable", "n: compared 3 files"}) {
		t.Errorf("notes = %q", got)
	}
}
