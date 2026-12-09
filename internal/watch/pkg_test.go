package watch

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

func fakeProc(t *testing.T, procs map[string][2]string) string {
	t.Helper()
	d := t.TempDir()
	for pid, pc := range procs {
		os.MkdirAll(filepath.Join(d, pid), 0o755)
		os.WriteFile(filepath.Join(d, pid, "comm"), []byte(pc[0]+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, pid, "cmdline"), []byte(pc[1]), 0o644)
	}
	return d
}

func TestRunningPkgManager(t *testing.T) {
	idle := fakeProc(t, map[string][2]string{
		"1":    {"systemd", "/sbin/init\x00"},
		"1067": {"unattended-upgr", "/usr/bin/python3\x00/usr/share/unattended-upgrades/unattended-upgrade-shutdown\x00--wait-for-signal\x00"},
		"2000": {"packagekitd", "/usr/libexec/packagekitd\x00"},
		"2001": {"sshd", "sshd\x00"},
	})
	if got := runningPkgManager(idle); got != "" {
		t.Errorf("idle system: %q", got)
	}
	busy := fakeProc(t, map[string][2]string{
		"1":    {"systemd", "/sbin/init\x00"},
		"3000": {"unattended-upgr", "/usr/bin/python3\x00/usr/bin/unattended-upgrade\x00"},
	})
	if got := runningPkgManager(busy); got != "unattended-upgr" {
		t.Errorf("unattended-upgrade: %q", got)
	}
	apt := fakeProc(t, map[string][2]string{"42": {"apt-get", "apt-get\x00install\x00x\x00"}})
	if got := runningPkgManager(apt); got != "apt-get" {
		t.Errorf("apt-get: %q", got)
	}
	// A package manager in another mount namespace (a container) does not
	// count.
	ns := fakeProc(t, map[string][2]string{"1": {"systemd", ""}, "42": {"dpkg", "dpkg\x00"}})
	os.MkdirAll(filepath.Join(ns, "1", "ns"), 0o755)
	os.MkdirAll(filepath.Join(ns, "42", "ns"), 0o755)
	os.Symlink("mnt:[4026531841]", filepath.Join(ns, "1", "ns", "mnt"))
	os.Symlink("mnt:[4026532999]", filepath.Join(ns, "42", "ns", "mnt"))
	if got := runningPkgManager(ns); got != "" {
		t.Errorf("container dpkg counted: %q", got)
	}
	os.Remove(filepath.Join(ns, "42", "ns", "mnt"))
	os.Symlink("mnt:[4026531841]", filepath.Join(ns, "42", "ns", "mnt"))
	if got := runningPkgManager(ns); got != "dpkg" {
		t.Errorf("host dpkg not counted: %q", got)
	}
}

func TestHeldPkgLock(t *testing.T) {
	d := t.TempDir()
	lock := filepath.Join(d, "var/lib/dpkg/lock")
	os.MkdirAll(filepath.Dir(lock), 0o755)
	os.WriteFile(lock, nil, 0o640)
	root, _ := sysview.NewRoot(d)
	if got := heldPkgLock(root); got != "" {
		t.Fatalf("unheld lock reported: %s", got)
	}
	// fcntl locks are per process, so the holder must be another process:
	// use a child that holds the lock (flock(1) is not fcntl; use a tiny
	// re-exec of the test binary).
	if os.Getenv("SPOOR_HOLD_LOCK") != "" {
		return
	}
	cmd := holdLock(t, lock)
	defer cmd()
	deadline := time.Now().Add(5 * time.Second)
	for heldPkgLock(root) == "" {
		if time.Now().After(deadline) {
			t.Fatal("held lock not detected")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestReadPkgState(t *testing.T) {
	d := t.TempDir()
	root, _ := sysview.NewRoot(d)
	if st := readPkgState(root); st.sig != "" || !st.newest.IsZero() {
		t.Fatalf("empty root: %+v", st)
	}
	p := filepath.Join(d, "var/lib/dpkg/status")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("Package: a\n"), 0o644)
	a := readPkgState(root)
	os.WriteFile(p, []byte("Package: a\n\nPackage: b\n"), 0o644)
	b := readPkgState(root)
	if a.sig == b.sig || time.Since(b.newest) > time.Minute {
		t.Fatalf("change not seen: %+v %+v", a, b)
	}
}

// holdLock starts a helper process (this test binary) holding an fcntl
// write lock on p.
func holdLock(t *testing.T, p string) func() {
	t.Helper()
	exe, _ := os.Executable()
	r, w, _ := os.Pipe()
	attr := &os.ProcAttr{Env: append(os.Environ(), "SPOOR_HOLD_LOCK="+p), Files: []*os.File{nil, w, os.Stderr}}
	proc, err := os.StartProcess(exe, []string{exe, "-test.run", "^TestLockHelper$"}, attr)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	buf := make([]byte, 1)
	r.Read(buf) // the helper writes one byte once it holds the lock
	return func() { proc.Kill(); proc.Wait(); r.Close() }
}

// TestLockHelper is the helper process of holdLock.
func TestLockHelper(t *testing.T) {
	p := os.Getenv("SPOOR_HOLD_LOCK")
	if p == "" {
		t.Skip("helper process only")
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLKW, &lk); err != nil {
		t.Fatal(err)
	}
	os.Stdout.Write([]byte{1})
	time.Sleep(time.Minute)
}
