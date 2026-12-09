package hiddenproc

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// status returns a /proc/PID/status body with Tgid and Pid.
func status(name, tgid, pid string) string {
	return "Name:\t" + name + "\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t" + tgid + "\nNgid:\t0\nPid:\t" + pid + "\nPPid:\t1\nUid:\t0\t0\t0\t0\nThreads:\t1\n"
}

func fakeProc(t *testing.T) *checktest.FS {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd"})
	fs.Process(checktest.FakeProcess{PID: 2, Comm: "kthreadd"})
	fs.Process(checktest.FakeProcess{PID: 300, PPID: 1, Comm: "sshd", Cmdline: []string{"/usr/sbin/sshd", "-D"}, Exe: "/usr/sbin/sshd"})
	for _, pid := range []string{"1", "2", "300"} {
		fs.ProcFile(pid+"/status", status("x", pid, pid))
	}
	// A hidden miner (PID 4242) and one of its threads (4243). Thread
	// directories are reachable by number but never listed.
	fs.Process(checktest.FakeProcess{PID: 4242, PPID: 1, Comm: "kswapd0", Cmdline: []string{"/usr/bin/.cache/kswapd0"}, Exe: "/usr/bin/.cache/kswapd0"})
	fs.ProcFile("4242/status", status("kswapd0", "4242", "4242"))
	fs.ProcFile("4243/status", status("kswapd0", "4242", "4243"))
	// A thread of sshd.
	fs.ProcFile("301/status", status("sshd", "300", "301"))
	return fs
}

// listWithout returns a lister that hides the given PIDs, like a rootkit
// filtering the /proc directory listing.
func listWithout(ctx *check.Context, hide ...int) func() ([]int, error) {
	return func() ([]int, error) {
		all, err := ctx.Proc.PIDs()
		var out []int
	next:
		for _, p := range all {
			for _, h := range hide {
				if p == h {
					continue next
				}
			}
			out = append(out, p)
		}
		return out, err
	}
}

func existsIn(dir string) func(int) bool {
	return func(pid int) bool {
		_, err := os.Stat(dir + "/" + strconv.Itoa(pid))
		return err == nil
	}
}

func TestKernelHidden(t *testing.T) {
	fs := fakeProc(t)
	ctx := fs.Context()
	pr := prober{list: listWithout(ctx, 4242, 4243, 301), exists: existsIn(fs.ProcDir), upper: 5000, kind: "test"}
	pids, err := hiddenPIDs(ctx, pr)
	if err != nil {
		t.Fatal(err)
	}
	if len(pids) != 1 || pids[0] != 4242 {
		t.Fatalf("hidden PIDs = %v, want [4242] (threads must not count)", pids)
	}
	f, ok := kernelHidden(ctx, 4242)
	if !ok || f.Severity != check.Suspicious {
		t.Fatalf("finding: %+v", f)
	}
	if f.Key != "kernel-hidden:/usr/bin/.cache/kswapd0|kswapd0" || strings.Contains(f.Key, "4242") {
		t.Errorf("key %q", f.Key)
	}
	if f.Verify == "" || f.Benign == "" || f.Reason == "" || f.Evidence["pid"] != "4242" {
		t.Errorf("incomplete finding %+v", f)
	}
}

// With an honest listing nothing is reported, including threads.
func TestNothingHidden(t *testing.T) {
	fs := fakeProc(t)
	ctx := fs.Context()
	pr := prober{list: listWithout(ctx, 4243, 301), exists: existsIn(fs.ProcDir), upper: 5000}
	pids, err := hiddenPIDs(ctx, pr)
	if err != nil || len(pids) != 0 {
		t.Fatalf("hidden PIDs = %v, %v; want none", pids, err)
	}
}

// A process that appears between the first listing and the probe (short
// lived or just started) is in the second listing and not reported.
func TestRaceNewProcess(t *testing.T) {
	fs := fakeProc(t)
	ctx := fs.Context()
	calls := 0
	list := func() ([]int, error) {
		calls++
		if calls == 1 {
			return listWithout(ctx, 4242, 4243, 301)()
		}
		return listWithout(ctx, 4243, 301)()
	}
	pids, err := hiddenPIDs(ctx, prober{list: list, exists: existsIn(fs.ProcDir), upper: 5000})
	if err != nil || len(pids) != 0 {
		t.Fatalf("hidden PIDs = %v, %v; want none", pids, err)
	}
}

func TestPSCompare(t *testing.T) {
	fs := fakeProc(t)
	ctx := fs.Context()
	// ps lists everything but 4242 (an LD_PRELOAD process hider).
	got := psCompare(ctx, func(context.Context) ([]int, error) { return []int{1, 2, 300}, nil })
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	f.Normalize(Check{}.Meta())
	if f.Severity != check.Suspicious || f.Key != "ps-hidden:/usr/bin/.cache/kswapd0|kswapd0" || f.PID != 4242 {
		t.Errorf("finding %+v", f)
	}
	if !strings.Contains(f.Reason, "LD_PRELOAD") || !strings.Contains(f.Verify, "ld.so.preload") {
		t.Errorf("reason/verify: %q / %q", f.Reason, f.Verify)
	}

	// ps listing everything: nothing reported.
	if got := psCompare(ctx, func(context.Context) ([]int, error) { return []int{1, 2, 300, 4242}, nil }); len(got) != 0 {
		t.Errorf("unexpected findings: %+v", got)
	}
	// ps missing or broken: skipped with a note, nothing reported.
	if got := psCompare(ctx, func(context.Context) ([]int, error) { return nil, errors.New("no ps command installed") }); len(got) != 0 {
		t.Errorf("unexpected findings: %+v", got)
	}
	if got := psCompare(ctx, func(context.Context) ([]int, error) { return nil, nil }); len(got) != 0 {
		t.Errorf("unexpected findings with empty ps output: %+v", got)
	}
	notes := strings.Join(ctx.Notes(), "\n")
	if !strings.Contains(notes, "no ps command") {
		t.Errorf("notes: %s", notes)
	}
}

func TestParsePS(t *testing.T) {
	got, err := parsePS([]byte("      1\n      2\n  31337\n\n"))
	if err != nil || len(got) != 3 || got[2] != 31337 {
		t.Errorf("parsePS = %v, %v", got, err)
	}
	if _, err := parsePS([]byte("  PID\n 1\n")); err == nil {
		t.Error("header line must be rejected")
	}
}

func TestIsProcess(t *testing.T) {
	fs := fakeProc(t)
	ctx := fs.Context()
	if !isProcess(ctx, 4242) || isProcess(ctx, 4243) || isProcess(ctx, 9999) {
		t.Error("isProcess")
	}
}

// Run on a fake (non-live) process view: the probe runs over procfs, ps is
// not run, and nothing is hidden.
func TestRunFake(t *testing.T) {
	fs := fakeProc(t)
	fs.ProcFile("sys/kernel/pid_max", "5000\n")
	got := checktest.Run(t, Check{}, fs.Context())
	if len(got) != 0 {
		t.Errorf("unexpected findings:\n%s", checktest.Dump(got))
	}
}

// Without a process view (offline disk) the check does nothing.
func TestNoProc(t *testing.T) {
	ctx := checktest.NewFS(t).Context()
	ctx.Proc = nil
	if got, err := (Check{}).Run(ctx); err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

// The real probe on the machine running the tests must find nothing
// hidden; this also measures the getpriority probe.
func TestLiveProbe(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("no /proc")
	}
	fs := checktest.NewFS(t)
	ctx := fs.Context()
	pc, err := sysview.NewProc("/proc", "/sys")
	if err != nil {
		t.Skip(err)
	}
	ctx.Proc = pc
	pr := newProber(ctx)
	start := time.Now()
	pids, err := hiddenPIDs(ctx, pr)
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(pids) != 0 {
		t.Errorf("hidden PIDs on the test machine: %v", pids)
	}
	bin, err := psBinary(ctx)
	if err != nil {
		t.Logf("no ps: %v", err)
		return
	}
	got := psCompare(ctx, func(c context.Context) ([]int, error) { return runPS(c, bin) })
	for _, f := range got {
		t.Errorf("hidden from ps on the test machine: %s", f.Title)
	}
	t.Logf("probe %s 1-%d took %s; notes: %v", pr.kind, pr.upper, took, ctx.Notes())
}

// The probe stops a little above the highest PID in use and never goes
// beyond pid_max, in full scans as well as in the watcher's quick runs.
func TestProbeBounded(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "init", Cmdline: []string{"/sbin/init"}, Exe: "/sbin/init"})
	fs.Process(checktest.FakeProcess{PID: 5000, PPID: 1, Comm: "sshd", Cmdline: []string{"/usr/sbin/sshd"}, Exe: "/usr/sbin/sshd"})
	fs.ProcFile("sys/kernel/pid_max", "4194304\n")
	fs.ProcFile("sys/kernel/ns_last_pid", "7000\n")
	ctx := fs.Context()
	for _, full := range []bool{true, false} {
		ctx.Full = full
		if got := newProber(ctx).upper; got != 7000+probeMargin {
			t.Errorf("full=%v: upper %d, want %d (ns_last_pid + margin)", full, got, 7000+probeMargin)
		}
	}
	// The highest listed PID counts when it is above ns_last_pid.
	fs.ProcFile("sys/kernel/ns_last_pid", "10\n")
	if got := newProber(ctx).upper; got != 5000+probeMargin {
		t.Errorf("upper %d, want %d (highest listed PID + margin)", got, 5000+probeMargin)
	}
	// Never above pid_max.
	fs.ProcFile("sys/kernel/pid_max", "5100\n")
	if got := newProber(ctx).upper; got != 5100 {
		t.Errorf("upper %d, want pid_max 5100", got)
	}
}

// On the machine running the tests the live probe stays near the PIDs in
// use.
func TestLiveProbeBounded(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("no /proc")
	}
	pc, err := sysview.NewProc("/proc", "/sys")
	if err != nil {
		t.Skip(err)
	}
	fs := checktest.NewFS(t)
	ctx := fs.Context()
	ctx.Proc = pc
	ctx.Full = true
	pr := newProber(ctx)
	if pr.upper > highestPID(ctx)+probeMargin+64 {
		t.Errorf("probe upper %d, highest PID %d", pr.upper, highestPID(ctx))
	}
}

// A ps that differs from its package is not run as root.
func TestPSBinaryModified(t *testing.T) {
	if _, err := os.Stat("/bin/ps"); err != nil {
		if _, err := os.Stat("/usr/bin/ps"); err != nil {
			t.Skip("no ps on the test machine")
		}
	}
	fs := checktest.NewFS(t)
	for _, p := range []string{"/bin/ps", "/usr/bin/ps"} {
		// The test root is not the live root, so the recorded digest
		// cannot match whatever Verify reads; that is the point here.
		fs.File(p, "#!/bin/sh\nhide\n", 0o755)
		fs.OwnedEntry(pkgdb.File{Path: p, Pkg: "procps", Algo: "md5", Digest: "00000000000000000000000000000000"})
	}
	if _, err := psBinary(fs.Context()); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Errorf("modified ps accepted: %v", err)
	}
	fs2 := checktest.NewFS(t).NoPackageDB()
	if _, err := psBinary(fs2.Context()); err != nil {
		t.Errorf("ps rejected without a package database: %v", err)
	}
}

func TestRedactEvidence(t *testing.T) {
	p := &sysview.Process{PID: 9, Cmdline: []string{"mysql", "-uroot", "-pS3cret", "--password=hunter2", "https://u:tok@x.example/"}}
	f := base(nil, p)
	c := f.Evidence["command"]
	for _, secret := range []string{"S3cret", "hunter2", "tok@"} {
		if strings.Contains(c, secret) {
			t.Errorf("secret %q in evidence %q", secret, c)
		}
	}
}

func FuzzParsePS(f *testing.F) {
	f.Add([]byte("    1\n    2\n  300\n"))
	f.Add([]byte("PID\n1\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		pids, err := parsePS(b)
		if err != nil {
			return
		}
		for _, p := range pids {
			if p <= 0 {
				t.Fatalf("non-positive PID %d from %q", p, b)
			}
		}
	})
}
