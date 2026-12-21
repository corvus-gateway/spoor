package scan

import (
	"fmt"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// many returns n findings of one check about the same file, as a crontab or
// an authorized_keys file with thousands of lines written by an intruder
// gives.
func many(chk string, n int, p string) []check.Finding {
	fs := make([]check.Finding, n)
	for i := range fs {
		key := fmt.Sprintf("%s#%d", p, i)
		fs[i] = check.Finding{Check: chk, Key: key, ID: check.MakeID(chk, key), Severity: check.Suspicious, Path: p}
	}
	return fs
}

// One file with thousands of findings from two checks must not make the
// result quadratic: every finding names at most MaxRelated others, and
// linking stays fast.
func TestRelateBounded(t *testing.T) {
	const n = 20000
	fs := append(many("cron", n, "/var/spool/cron/root"), many("file-attrs", n, "/var/spool/cron/root")...)
	fs = append(fs, many("accounts", n, "/etc/passwd")...)
	fs = append(fs, check.Finding{Check: "redis-abuse", Key: "k", ID: "redis-abuse-1", Severity: check.Suspicious, Path: "/var/spool/cron/root"})
	start := time.Now()
	relate(fs)
	if d := time.Since(start); d > timeLimit(5*time.Second) {
		t.Errorf("relate took %s for %d findings", d, len(fs))
	}
	total := 0
	for _, f := range fs {
		if len(f.Related) > MaxRelated {
			t.Fatalf("%s has %d related findings, want at most %d", f.ID, len(f.Related), MaxRelated)
		}
		total += len(f.Related)
		switch f.Check {
		case "accounts":
			if len(f.Related) != 0 {
				t.Fatalf("%s: findings of one check were linked", f.ID)
			}
		default:
			if len(f.Related) == 0 {
				t.Fatalf("%s lost its relations", f.ID)
			}
		}
	}
	// the single finding of a third check is still named by the first
	// findings of the others, and names them
	last := fs[len(fs)-1]
	if len(last.Related) != MaxRelated {
		t.Errorf("redis-abuse names %d findings, want %d", len(last.Related), MaxRelated)
	}
	// however the lists were cut, all of them are one object
	start = time.Now()
	group, objects := Objects(fs)
	if d := time.Since(start); d > timeLimit(5*time.Second) {
		t.Errorf("Objects took %s", d)
	}
	if want := 1 + n; objects != want {
		t.Errorf("objects = %d, want %d (one crontab and %d separate account findings)", objects, want, n)
	}
	if group[0] != group[len(fs)-1] || group[0] != group[n] {
		t.Errorf("findings about the crontab are in different groups")
	}
}

// Two processes that run the same interpreter are two things to look at: a
// web application listening on a port and another script with a connection
// to a mining pool are not "the same object" because both are python3.
func TestRelateDifferentProcessesSameProgram(t *testing.T) {
	fs := []check.Finding{
		{Check: "listening-ports", ID: "listening-ports-1", Severity: check.Review, Path: "/usr/bin/python3.11", Evidence: map[string]string{"pids": "100"}},
		{Check: "outbound-conn", ID: "outbound-conn-1", Severity: check.Suspicious, PID: 200, Path: "/usr/bin/python3.11", Evidence: map[string]string{"pids": "200", "program": "/usr/bin/python3.11"}},
		{Check: "hidden-proc", ID: "hidden-proc-1", Severity: check.Suspicious, PID: 200, Evidence: map[string]string{"pid": "200", "exe": "/usr/bin/python3.11"}},
		// a list that was cut may hold the other process: keep the link
		{Check: "ld-preload", ID: "ld-preload-1", Severity: check.Review, Path: "/usr/bin/python3.11", Evidence: map[string]string{"pids": "1, 2, 3, …"}},
	}
	relate(fs)
	want := map[string][]string{
		"listening-ports-1": {"ld-preload-1"},
		"outbound-conn-1":   {"hidden-proc-1", "ld-preload-1"},
		"hidden-proc-1":     {"outbound-conn-1", "ld-preload-1"},
		"ld-preload-1":      {"listening-ports-1", "outbound-conn-1", "hidden-proc-1"},
	}
	for _, f := range fs {
		if fmt.Sprint(f.Related) != fmt.Sprint(want[f.ID]) {
			t.Errorf("%s related = %v, want %v", f.ID, f.Related, want[f.ID])
		}
	}
	// a finding about the program file itself ties both processes to it
	fs = append(fs[:3:3], check.Finding{Check: "writable-exec", ID: "writable-exec-1", Severity: check.Review, Path: "/usr/bin/python3.11"})
	relate(fs)
	if got := fmt.Sprint(fs[0].Related); got != "[writable-exec-1]" {
		t.Errorf("listening-ports related = %s, want [writable-exec-1]", got)
	}
	if got := fmt.Sprint(fs[3].Related); got != "[listening-ports-1 outbound-conn-1 hidden-proc-1]" {
		t.Errorf("writable-exec related = %s", got)
	}
}

// Hostile values in the fields relations are read from.
func TestRelateHostileValues(t *testing.T) {
	long := "/" + string(make([]byte, 1<<16))
	fs := []check.Finding{
		{Check: "a", ID: "a-1", Path: "/tmp/x\x1b[2J", PID: -5, Evidence: map[string]string{"pids": "99999999999999999999999, -3, 0, 0x10, 7", "unit": " \n"}},
		{Check: "b", ID: "b-1", Path: "relative/x", PID: 7, Evidence: map[string]string{"path": long, "pid": ",,,"}},
		{Check: "c", ID: "c-1", Path: "/tmp/x\x1b[2J/../x\x1b[2J", Evidence: map[string]string{"path": long}},
		{Check: "d", ID: "d-1", Path: "/", Evidence: map[string]string{"file": "/.."}},
		{Check: "e", ID: "e-1", Path: "/", Evidence: map[string]string{"file": "//"}},
	}
	relate(fs)
	if got := fmt.Sprint(fs[0].Related); got != "[b-1 c-1]" {
		t.Errorf("a related = %s, want [b-1 c-1] (pid 7 and the cleaned path)", got)
	}
	if len(fs[3].Related)+len(fs[4].Related) != 0 {
		t.Errorf("the root directory is not an object: %v %v", fs[3].Related, fs[4].Related)
	}
}

// Thousands of processes of one program, each reported by two checks with
// its own PID: no finding is about another's process, and finding that out
// must not take the square of their number.
func TestRelateManyProcessesOneProgram(t *testing.T) {
	// The race detector makes this loop many times slower (26 s for 40000
	// findings on a busy 3-core machine against 2.4 s without it), so the
	// timed run is smaller there; a quadratic algorithm still fails it.
	n, limit := 20000, timeLimit(10*time.Second)
	if raceDetector {
		n = 5000
	}
	var fs []check.Finding
	for _, chk := range []string{"listening-ports", "outbound-conn"} {
		for i := 0; i < n; i++ {
			key := fmt.Sprint("pid:", i)
			fs = append(fs, check.Finding{Check: chk, Key: key, ID: check.MakeID(chk, key), PID: 1000 + i, Path: "/usr/bin/node"})
		}
	}
	start := time.Now()
	relate(fs)
	if d := time.Since(start); d > limit {
		t.Errorf("relate took %s for %d findings", d, len(fs))
	}
	for i, f := range fs[:n] {
		if got, want := fmt.Sprint(f.Related), fmt.Sprint([]string{fs[n+i].ID}); got != want {
			t.Fatalf("%s related = %s, want %s (the finding about the same PID)", f.ID, got, want)
		}
	}
}
