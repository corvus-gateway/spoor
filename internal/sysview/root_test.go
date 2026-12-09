package sysview

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func mkroot(t *testing.T) (string, *Root) {
	t.Helper()
	d := t.TempDir()
	r, err := NewRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	return d, r
}

func write(t *testing.T, base, p, content string) {
	t.Helper()
	h := filepath.Join(base, p)
	if err := os.MkdirAll(filepath.Dir(h), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestResolveStaysInsideRoot(t *testing.T) {
	d, r := mkroot(t)
	write(t, d, "usr/bin/ls", "ls")
	write(t, d, "etc/passwd", "guest passwd")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink("usr/bin", filepath.Join(d, "bin")))                  // relative
	must(os.Symlink("/etc/passwd", filepath.Join(d, "abs")))              // absolute -> inside root
	must(os.Symlink("../../../../../etc/passwd", filepath.Join(d, "up"))) // climbs above root
	must(os.MkdirAll(filepath.Join(d, "a"), 0o755))
	must(os.Symlink("/", filepath.Join(d, "a", "rootlink")))

	cases := map[string]string{
		"/bin/ls":                "/usr/bin/ls",
		"/abs":                   "/etc/passwd",
		"/up":                    "/etc/passwd",
		"/a/rootlink/etc/passwd": "/etc/passwd",
		"/usr/bin/../bin/ls":     "/usr/bin/ls",
		"/missing/x":             "/missing/x",
	}
	for in, want := range cases {
		got, err := r.Resolve(in)
		if err != nil || got != want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	b, err := r.ReadFile("/up")
	if err != nil || string(b) != "guest passwd" {
		t.Errorf("ReadFile(/up) = %q, %v; must read the guest file, never the host's", b, err)
	}
}

func TestResolveLoop(t *testing.T) {
	d, r := mkroot(t)
	if err := os.Symlink("b", filepath.Join(d, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(d, "b")); err != nil {
		t.Fatal(err)
	}
	_, err := r.Resolve("/a")
	if !errors.Is(err, syscall.ELOOP) {
		t.Errorf("want ELOOP, got %v", err)
	}
}

func TestReadFileRefusesFIFOAndLarge(t *testing.T) {
	d, r := mkroot(t)
	if err := syscall.Mkfifo(filepath.Join(d, "fifo"), 0o644); err != nil {
		t.Skip("mkfifo:", err)
	}
	if _, err := r.ReadFile("/fifo"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("fifo: want ErrNotRegular, got %v", err)
	}
	write(t, d, "big", string(make([]byte, 2048)))
	if _, err := r.ReadFileLimit("/big", 1024); !errors.Is(err, ErrTooLarge) {
		t.Errorf("big: want ErrTooLarge, got %v", err)
	}
	if b, err := r.ReadFileLimit("/big", 2048); err != nil || len(b) != 2048 {
		t.Errorf("exact limit: %d, %v", len(b), err)
	}
}

func TestLstatDoesNotFollowLast(t *testing.T) {
	d, r := mkroot(t)
	write(t, d, "target", "x")
	if err := os.Symlink("/target", filepath.Join(d, "link")); err != nil {
		t.Fatal(err)
	}
	st, err := r.Lstat("/link")
	if err != nil || st.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("Lstat: %v %v", st, err)
	}
	st, err = r.Stat("/link")
	if err != nil || !st.Mode().IsRegular() {
		t.Errorf("Stat: %v %v", st, err)
	}
	if tg, _ := r.Readlink("/link"); tg != "/target" {
		t.Errorf("Readlink = %q", tg)
	}
}

func TestGlobAndWalk(t *testing.T) {
	d, r := mkroot(t)
	write(t, d, "etc/cron.d/a", "")
	write(t, d, "etc/cron.d/b", "")
	write(t, d, "etc/cron.d/.hidden", "")
	write(t, d, "home/u/.ssh/authorized_keys", "k")
	write(t, d, "proc/1/status", "")
	got, _ := r.Glob("/etc/cron.d/*")
	if len(got) != 2 || got[0] != "/etc/cron.d/a" {
		t.Errorf("Glob = %v", got)
	}
	got, _ = r.Glob("/etc/cron.d/.*")
	if len(got) != 1 {
		t.Errorf("Glob hidden = %v", got)
	}
	var seen []string
	err := r.Walk("/", WalkOptions{Skip: DefaultSkip}, func(p string, de fs.DirEntry, err error) error {
		if !de.IsDir() {
			seen = append(seen, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range seen {
		if p == "/proc/1/status" {
			t.Error("Walk entered a skipped directory")
		}
	}
	if len(seen) != 4 {
		t.Errorf("Walk saw %v", seen)
	}
}

func TestUsersAndHomes(t *testing.T) {
	d, r := mkroot(t)
	write(t, d, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nbad line\n")
	write(t, d, "etc/shadow", "root:$6$salt$hash:19000:0:99999:7:::\nbob::19500::::::\ndaemon:*:19000::::::\n")
	write(t, d, "root/.bashrc", "")
	write(t, d, "home/bob/.profile", "")
	write(t, d, "home/ghost/.ssh/authorized_keys", "")
	us, err := r.Users()
	if err != nil || len(us) != 3 {
		t.Fatalf("Users = %v, %v", us, err)
	}
	if us[0].Password != PasswordSet || us[1].Password != PasswordEmpty || us[2].Password != PasswordLocked {
		t.Errorf("password states: %v %v %v", us[0].Password, us[1].Password, us[2].Password)
	}
	if us[2].CanLogin() || !us[1].CanLogin() {
		t.Error("CanLogin")
	}
	homes := r.Homes()
	var dirs []string
	for _, h := range homes {
		dirs = append(dirs, h.Dir)
	}
	want := []string{"/home/bob", "/home/ghost", "/root"}
	if len(dirs) != 3 || dirs[0] != want[0] || dirs[1] != want[1] || dirs[2] != want[2] {
		t.Errorf("Homes = %v, want %v", dirs, want)
	}
	if got := r.ExpandHome("~/.ssh/authorized_keys"); len(got) != 3 {
		t.Errorf("ExpandHome = %v", got)
	}
}

func TestParseNetFile(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 0201A8C0:D431 01 00000000:00000000 00:00000000 00000000  1000        0 999 1 0000000000000000 20 4 30 10 -1
`
	s, err := ParseNetFile("tcp", []byte(tcp))
	if err != nil || len(s) != 2 {
		t.Fatalf("%v %v", s, err)
	}
	if s[0].State != "LISTEN" || s[0].Local.Port() != 22 || s[0].Inode != 12345 {
		t.Errorf("socket 0: %+v", s[0])
	}
	if s[1].Local.String() != "127.0.0.1:8080" || s[1].Remote.String() != "192.168.1.2:54321" || s[1].UID != 1000 {
		t.Errorf("socket 1: %+v", s[1])
	}
	tcp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 223 1 0000000000000000 100 0 0 10 0
`
	s, err = ParseNetFile("tcp6", []byte(tcp6))
	if err != nil || len(s) != 2 {
		t.Fatalf("%v %v", s, err)
	}
	if s[0].Local.Addr().String() != "::1" || s[1].Local.Addr().String() != "127.0.0.1" {
		t.Errorf("tcp6: %v %v", s[0].Local, s[1].Local)
	}
}

func TestParseModules(t *testing.T) {
	m := ParseModules([]byte("nf_tables 299008 0 - Live 0x0000000000000000\nrootkit 16384 0 - Live 0x0000000000000000 (OE)\nxt_conntrack 12288 2 nf_conntrack,x_tables, Live 0x0\n"))
	if len(m) != 3 || m[1].Taint != "(OE)" || len(m[2].Deps) != 2 {
		t.Errorf("%+v", m)
	}
}

func FuzzParseNetFile(f *testing.F) {
	f.Add("hdr\n   0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 1 1\n")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseNetFile("tcp", []byte(s))
		_, _ = ParseNetFile("tcp6", []byte(s))
		_ = ParseModules([]byte(s))
	})
}
