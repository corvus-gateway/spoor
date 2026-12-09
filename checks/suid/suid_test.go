package suid

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
	"github.com/corvus-gateway/spoor/ioc"
)

const wrongMD5 = "0123456789abcdef0123456789abcdef"

// capBytes builds a revision-2 vfs_cap_data attribute.
func capBytes(effective bool, caps ...int) []byte {
	var perm uint64
	for _, c := range caps {
		perm |= 1 << uint(c)
	}
	b := make([]byte, 20)
	magic := uint32(0x02000000)
	if effective {
		magic |= 1
	}
	binary.LittleEndian.PutUint32(b[0:], magic)
	binary.LittleEndian.PutUint32(b[4:], uint32(perm))
	binary.LittleEndian.PutUint32(b[12:], uint32(perm>>32))
	return b
}

// fakeCaps replaces the xattr reader for one test. Keys are guest paths.
func fakeCaps(t *testing.T, fs *checktest.FS, m map[string][]byte) {
	t.Helper()
	byHost := map[string][]byte{}
	for p, b := range m {
		byHost[fs.Host(p)] = b
	}
	old := readCapXattr
	readCapXattr = func(h string) ([]byte, error) {
		if b, ok := byHost[filepath.Clean(h)]; ok {
			return b, nil
		}
		return nil, errors.New("no attribute")
	}
	t.Cleanup(func() { readCapXattr = old })
}

// noMounts points the mount table at an empty file.
func noMounts(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	old := mountsFile
	mountsFile = p
	t.Cleanup(func() { mountsFile = old })
}

const passwd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
bob:x:1000:1000:Bob:/home/bob:/bin/bash
svc:x:1001:1001::/srv/svc:/bin/bash
`

// debianBase builds a fake root with the SUID/SGID programs of a default
// Debian 12 / Ubuntu 24.04 install, all owned and unchanged.
func debianBase(t *testing.T) *checktest.FS {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", passwd, 0o644)
	fs.Mkdir("/home/bob").Mkdir("/root").Mkdir("/var/www").Mkdir("/srv/svc").Mkdir("/tmp").Mkdir("/dev/shm")
	owned := []struct {
		path, pkg string
		mode      os.FileMode
	}{
		{"/usr/bin/passwd", "passwd", 0o755 | os.ModeSetuid},
		{"/usr/bin/chsh", "passwd", 0o755 | os.ModeSetuid},
		{"/usr/bin/su", "util-linux", 0o755 | os.ModeSetuid},
		{"/usr/bin/mount", "mount", 0o755 | os.ModeSetuid},
		{"/usr/bin/sudo", "sudo", 0o755 | os.ModeSetuid},
		{"/usr/bin/chage", "passwd", 0o755 | os.ModeSetgid},
		{"/usr/bin/crontab", "cron", 0o755 | os.ModeSetgid},
		{"/usr/bin/ssh-agent", "openssh-client", 0o755 | os.ModeSetgid},
		{"/usr/sbin/unix_chkpwd", "libpam-modules-bin", 0o755 | os.ModeSetgid},
		{"/usr/lib/openssh/ssh-keysign", "openssh-client", 0o755 | os.ModeSetuid},
		{"/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "dbus-daemon", 0o754 | os.ModeSetuid},
		{"/usr/bin/ping", "iputils-ping", 0o755},
		{"/usr/bin/newuidmap", "uidmap", 0o755},
		{"/usr/bin/python3.12", "python3.12-minimal", 0o755},
		{"/usr/bin/bash", "bash", 0o755},
	}
	for _, o := range owned {
		fs.File(o.path, "\x7fELF "+o.path, o.mode).Owned(o.path, o.pkg, "")
	}
	fs.Symlink("usr/bin", "/bin")
	return fs
}

func run(t *testing.T, fs *checktest.FS, caps map[string][]byte) ([]check.Finding, *check.Context) {
	t.Helper()
	noMounts(t)
	fakeCaps(t, fs, caps)
	ctx := fs.Context()
	return checktest.Run(t, Check{}, ctx), ctx
}

func TestDistroDefaultsClean(t *testing.T) {
	fs := debianBase(t)
	// Rocky 9 style: setgid directories and capability programs.
	fs.Mkdir("/var/mail")
	if err := os.Chmod(fs.Host("/var/mail"), 0o2775|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	got, _ := run(t, fs, map[string][]byte{
		"/usr/bin/ping":       capBytes(true, 13), // cap_net_raw
		"/usr/bin/newuidmap":  capBytes(true, 7),  // cap_setuid, packaged
		"/usr/bin/bash":       nil,                // no attribute data
		"/opt/app/bin/web":    capBytes(true, 10), // not present: ignored
		"/usr/bin/python3.12": capBytes(false),    // empty set
	})
	checktest.None(t, got, check.Info)
}

func TestMalicious(t *testing.T) {
	fs := debianBase(t)
	fs.File("/tmp/.x", "\x7fELF bash copy", 0o755|os.ModeSetuid)
	fs.File("/dev/shm/s", "\x7fELF shell", 0o755|os.ModeSetuid)
	fs.File("/home/bob/sh", "\x7fELF dash copy", 0o755|os.ModeSetuid|os.ModeSetgid)
	fs.File("/var/lib/.cache/helper", "\x7fELF helper", 0o755|os.ModeSetuid)
	fs.File("/var/www/html/uploads/.r", "\x7fELF", 0o755|os.ModeSetuid)
	fs.File("/usr/bin/find", "\x7fELF find", 0o755|os.ModeSetuid).Owned("/usr/bin/find", "findutils", "")
	fs.File("/usr/local/bin/helper", "\x7fELF helper", 0o755|os.ModeSetuid)
	fs.File("/usr/sbin/sysupdate", "\x7fELF", 0o755|os.ModeSetuid)
	fs.File("/usr/bin/newgrp", "\x7fELF trojan", 0o755|os.ModeSetuid).Owned("/usr/bin/newgrp", "login", wrongMD5)
	fs.File("/opt/x/capx", "\x7fELF capx", 0o755)
	fs.File("/opt/y/web", "\x7fELF web", 0o755)
	fs.File("/srv/svc/run", "\x7fELF svc", 0o755|os.ModeSetuid)
	got, _ := run(t, fs, map[string][]byte{
		"/usr/bin/python3.12": capBytes(true, 7),  // cap_setuid on an interpreter
		"/opt/x/capx":         capBytes(true, 21), // cap_sys_admin, unowned
		"/opt/y/web":          capBytes(true, 10), // cap_net_bind_service, unowned: fine
	})
	for _, p := range []string{"/tmp/.x", "/dev/shm/s", "/home/bob/sh", "/var/lib/.cache/helper", "/var/www/html/uploads/.r",
		"/usr/bin/find", "/usr/local/bin/helper", "/usr/sbin/sysupdate", "/usr/bin/newgrp", "/usr/bin/python3.12", "/opt/x/capx", "/srv/svc/run"} {
		f := checktest.Want(t, got, check.Suspicious, p)
		if f.Verify == "" || f.Benign == "" || f.Fingerprint == "" || f.Evidence["sha256"] == "" {
			t.Errorf("%s: incomplete finding %+v", p, f)
		}
	}
	checktest.NoneAbout(t, got, check.Info, "/opt/y/web")
	checktest.NoneAbout(t, got, check.Info, "/usr/bin/passwd")
	if n := len(got); n != 12 {
		t.Errorf("want 12 findings, got %d:\n%s", n, checktest.Dump(got))
	}

	// Titles say what is wrong in plain words.
	titles := map[string]string{
		"/tmp/.x":             "temporary directory",
		"/home/bob/sh":        "home directory",
		"/usr/bin/find":       "anyone who runs it",
		"/usr/bin/python3.12": "cap_setuid",
		"/usr/sbin/sysupdate": "not installed by any package",
		"/usr/bin/newgrp":     "differs from the copy in package login",
		"/srv/svc/run":        "home directory",
	}
	for p, want := range titles {
		for _, f := range checktest.Find(got, p) {
			if !strings.Contains(f.Title, want) {
				t.Errorf("%s: title %q does not contain %q", p, f.Title, want)
			}
		}
	}
	// /usr/sbin is the "daemon" account's home but not a home directory.
	for _, f := range checktest.Find(got, "/usr/sbin/sysupdate") {
		if strings.Contains(f.Title, "home") {
			t.Errorf("system account home treated as a home: %q", f.Title)
		}
	}
	shell := checktest.Find(got, "/home/bob/sh")[0]
	if shell.Evidence["owner_uid"] == "" || !strings.Contains(shell.Evidence["mode"], "u") {
		t.Errorf("evidence: %v", shell.Evidence)
	}
}

func TestSkippedStores(t *testing.T) {
	fs := debianBase(t)
	for _, p := range []string{
		"/var/lib/docker/overlay2/abc/diff/usr/bin/passwd",
		"/var/lib/containers/storage/overlay/abc/diff/usr/bin/su",
		"/var/lib/lxc/c1/rootfs/usr/bin/sudo",
		"/home/bob/.local/share/containers/storage/overlay/abc/diff/usr/bin/passwd",
		"/snap/core22/1/usr/bin/sudo",
		"/proc/1/root/usr/bin/x",
		"/mnt/nfs/share/tool",
	} {
		fs.File(p, "\x7fELF", 0o755|os.ModeSetuid)
	}
	// /mnt/nfs is an NFS mount in the host mount table.
	mounts := "/dev/sda1 " + fs.Dir + " ext4 rw 0 0\nserver:/x " + fs.Dir + "/mnt/nfs nfs4 rw 0 0\n"
	mp := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mp, []byte(mounts), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeCaps(t, fs, nil)
	old := mountsFile
	mountsFile = mp
	t.Cleanup(func() { mountsFile = old })
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.None(t, got, check.Info)
}

func TestNoPackageDB(t *testing.T) {
	fs := debianBase(t).NoPackageDB()
	fs.File("/opt/vendor/bin/helper", "\x7fELF vendor helper", 0o755|os.ModeSetuid)
	fs.File("/tmp/x", "\x7fELF x", 0o755|os.ModeSetuid)
	fs.File("/usr/bin/vim.basic", "\x7fELF vim", 0o755|os.ModeSetuid)
	got, _ := run(t, fs, nil)
	checktest.Want(t, got, check.Info, "/usr/bin/passwd")
	checktest.Want(t, got, check.Review, "/opt/vendor/bin/helper")
	checktest.Want(t, got, check.Suspicious, "/tmp/x")
	checktest.Want(t, got, check.Suspicious, "/usr/bin/vim.basic")
	for _, f := range got {
		if strings.Contains(f.Title, "not installed by any package") {
			t.Errorf("claims ownership without a package database: %q", f.Title)
		}
	}
	checktest.None(t, checktest.Find(got, "/usr/bin/su"), check.Review)
}

func TestHardLinksMerged(t *testing.T) {
	fs := debianBase(t)
	fs.File("/usr/bin/perl", "\x7fELF perl", 0o755).Owned("/usr/bin/perl", "perl", "")
	if err := os.Link(fs.Host("/usr/bin/perl"), fs.Host("/usr/bin/perl5.36.0")); err != nil {
		t.Fatal(err)
	}
	fs.Owned("/usr/bin/perl5.36.0", "perl", "")
	// A hard link of a packaged SUID program planted in /tmp.
	if err := os.Link(fs.Host("/usr/bin/passwd"), fs.Host("/tmp/pw")); err != nil {
		t.Fatal(err)
	}
	got, _ := run(t, fs, map[string][]byte{
		"/usr/bin/perl":       capBytes(true, 7),
		"/usr/bin/perl5.36.0": capBytes(true, 7),
	})
	perl := checktest.Find(got, "/usr/bin/perl")
	if len(perl) != 1 {
		t.Fatalf("want one finding for perl and its hard link, got:\n%s", checktest.Dump(got))
	}
	if perl[0].Evidence["same_file_at"] != "/usr/bin/perl5.36.0" {
		t.Errorf("evidence %v", perl[0].Evidence)
	}
	pw := checktest.Want(t, got, check.Suspicious, "/tmp/pw")
	if pw.Path != "/tmp/pw" {
		t.Errorf("misplaced link should be the reported path, got %q", pw.Path)
	}
}

func TestKnownMalware(t *testing.T) {
	content := "\x7fELF rootshell"
	sum := sha256.Sum256([]byte(content))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.sha256"), []byte(hex.EncodeToString(sum[:])+"\tRootShell\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := ioc.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs := debianBase(t)
	fs.IOC = db
	fs.File("/usr/local/sbin/x", content, 0o755|os.ModeSetuid)
	got, _ := run(t, fs, nil)
	checktest.Want(t, got, check.Malicious, "/usr/local/sbin/x")
}

func TestFingerprintFollowsMode(t *testing.T) {
	fp := func(mode os.FileMode) (string, string) {
		fs := debianBase(t)
		fs.File("/usr/local/bin/h", "\x7fELF", mode)
		got, _ := run(t, fs, nil)
		f := checktest.Find(got, "/usr/local/bin/h")
		if len(f) != 1 {
			t.Fatalf("got %s", checktest.Dump(got))
		}
		return f[0].ID, f[0].Fingerprint
	}
	id1, f1 := fp(0o755 | os.ModeSetuid)
	id2, f2 := fp(0o755 | os.ModeSetuid | os.ModeSetgid)
	if id1 != id2 || f1 == f2 {
		t.Errorf("ID must be stable (%s, %s) and fingerprint must change (%s, %s)", id1, id2, f1, f2)
	}
}

func TestCancelled(t *testing.T) {
	fs := debianBase(t)
	for i := 0; i < 3000; i++ {
		fs.File("/data/f"+strings.Repeat("x", i%7)+hex.EncodeToString([]byte{byte(i), byte(i >> 8)}), "", 0o644)
	}
	noMounts(t)
	fakeCaps(t, fs, nil)
	ctx := fs.Context()
	c, cancel := context.WithCancel(context.Background())
	cancel()
	ctx.Context = c
	if _, err := (Check{}).Run(ctx); err == nil {
		t.Error("want an error after cancellation")
	}
}

func TestParseCaps(t *testing.T) {
	v3 := append(capBytes(true, 7, 21), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(v3[0:], 0x03000001)
	v1 := make([]byte, 12)
	binary.LittleEndian.PutUint32(v1[0:], 0x01000000)
	binary.LittleEndian.PutUint32(v1[4:], 1<<13)
	high := capBytes(false, 38) // cap_perfmon lives in the high word
	tests := []struct {
		name      string
		b         []byte
		ok        bool
		str       string
		dangerous bool
	}{
		{"v2 setuid", capBytes(true, 7), true, "cap_setuid=ep", true},
		{"v3 setuid+sys_admin", v3, true, "cap_setuid,cap_sys_admin=ep", true},
		{"v1 net_raw", v1, true, "cap_net_raw=p", false},
		{"high word", high, true, "cap_perfmon=p", false},
		{"net_bind", capBytes(true, 10), true, "cap_net_bind_service=ep", false},
		{"dac_read_search", capBytes(true, 2), true, "cap_dac_read_search=ep", true},
		{"short", []byte{1, 2, 3}, false, "", false},
		{"bad magic", make([]byte, 20), false, "", false},
		{"v2 truncated", capBytes(true, 7)[:12], false, "", false},
	}
	for _, tt := range tests {
		c, ok := ParseCaps(tt.b)
		if ok != tt.ok {
			t.Errorf("%s: ok = %v", tt.name, ok)
			continue
		}
		if !ok {
			continue
		}
		if c.String() != tt.str || c.Dangerous() != tt.dangerous {
			t.Errorf("%s: got %q dangerous=%v, want %q %v", tt.name, c.String(), c.Dangerous(), tt.str, tt.dangerous)
		}
	}
}

func TestParseMounts(t *testing.T) {
	content := `overlay / overlay rw 0 0
proc /proc proc rw 0 0
tmpfs /dev/shm tmpfs rw 0 0
tmpfs /tmp tmpfs rw 0 0
server:/export /mnt/my\040share nfs4 rw 0 0
sshfs#me@h: /mnt/remote fuse.sshfs rw 0 0
/dev/loop1 /snap/core/1 squashfs ro 0 0
/dev/sdb1 /home ext4 rw 0 0
`
	got := strings.Join(parseMounts(content, "/"), "|")
	want := "/proc|/mnt/my share|/mnt/remote|/snap/core/1"
	if got != want {
		t.Errorf("live: got %q want %q", got, want)
	}
	off := `/dev/sdc1 /mnt/disk ext4 rw 0 0
proc /mnt/disk/proc proc rw 0 0
nfs:/x /mnt/disk/srv/nfs nfs rw 0 0
nfs:/y /mnt/other nfs rw 0 0
`
	got = strings.Join(parseMounts(off, "/mnt/disk"), "|")
	if got != "/proc|/srv/nfs" {
		t.Errorf("offline: got %q", got)
	}
}

func TestShellLike(t *testing.T) {
	yes := []string{"bash", "sh", "dash", "zsh", "busybox", "python3", "python3.12", "perl", "perl5.36.0", "ruby", "node", "php8.2", "php-cgi", "find", "vim.basic", "vi", "less", "awk", "gawk", "env", "cp", "tar", "nmap", "socat"}
	no := []string{"passwd", "sudo", "su", "mount", "umount", "ping", "pkexec", "ssh-keysign", "chsh", "crontab", "newuidmap", "fusermount3", "unix_chkpwd", "Xorg.wrap", "at", "screen", "ssh-agent", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "gpasswd", "expiry", "write", "wall", "chage", "staprun", "sudoedit", "mount.nfs", "ntfs-3g"}
	for _, n := range yes {
		if !shellLike.MatchString(n) {
			t.Errorf("%q should be shell-like", n)
		}
	}
	for _, n := range no {
		if shellLike.MatchString(n) {
			t.Errorf("%q must not be shell-like", n)
		}
	}
}

func TestLinkedHome(t *testing.T) {
	fs := debianBase(t)
	fs.File("/data/home/alice/rootme", "\x7fELF", 0o755|os.ModeSetuid)
	fs.Symlink("../data/home/alice", "/home/alice")
	got, _ := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/data/home/alice/rootme")
	if !strings.Contains(f.Title, "home directory") {
		t.Errorf("title %q", f.Title)
	}
}

// Regression: paths chosen by an intruder must be shell-quoted in the
// commands the user is told to run.
func TestVerifyQuotesPaths(t *testing.T) {
	fs := debianBase(t)
	p := "/usr/local/bin/x; rm -rf ~"
	fs.File(p, "\x7fELF evil", 0o755|os.ModeSetuid)
	got, _ := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, p)
	if strings.Contains(f.Verify, "x; rm") && !strings.Contains(f.Verify, "'/usr/local/bin/x; rm -rf ~'") {
		t.Errorf("verify not quoted: %q", f.Verify)
	}
	if !strings.Contains(f.Verify, "dpkg -S '/usr/local/bin/x; rm -rf ~'") {
		t.Errorf("owner command not quoted: %q", f.Verify)
	}
}

// Regression: a SUID copy of a shell under an innocent name is a shell.
// With a package database it was already Suspicious (unowned), but without
// one it was only Info because it sits in /usr/sbin.
func TestRenamedShellCopy(t *testing.T) {
	for _, nodb := range []bool{false, true} {
		fs := debianBase(t)
		bash := "\x7fELF the real bash binary"
		fs.File("/usr/bin/bash", bash, 0o755).Owned("/usr/bin/bash", "bash", "")
		fs.File("/usr/sbin/dbus-helper", bash, 0o755|os.ModeSetuid)
		if nodb {
			fs.NoPackageDB()
		}
		got, _ := run(t, fs, nil)
		f := checktest.Want(t, got, check.Suspicious, "/usr/sbin/dbus-helper")
		if !strings.Contains(f.Title, "Copy of /usr/bin/bash") || f.Evidence["copy_of"] != "/usr/bin/bash" {
			t.Errorf("nodb=%v: title %q evidence %v", nodb, f.Title, f.Evidence)
		}
	}
}

// Regression: owned, unchanged files are normal wherever the package put
// them, even in the home of a UID >= 1000 service account or a hidden
// directory; previously the location rule fired first.
func TestOwnedUnchangedAnywhere(t *testing.T) {
	fs := debianBase(t)
	fs.File("/srv/svc/bin/helper", "\x7fELF svc helper", 0o755|os.ModeSetuid).Owned("/srv/svc/bin/helper", "svc-agent", "")
	fs.File("/usr/lib/.vendor/sandbox", "\x7fELF sandbox", 0o755|os.ModeSetuid).Owned("/usr/lib/.vendor/sandbox", "vendor", "")
	got, _ := run(t, fs, nil)
	checktest.None(t, got, check.Info)
}

// Regression: a harmless capability on a program in a home directory is a
// developer convenience, not a root backdoor.
func TestHarmlessCapInHome(t *testing.T) {
	fs := debianBase(t)
	fs.File("/home/bob/app/server", "\x7fELF server", 0o755)
	fs.File("/home/bob/app/rootme", "\x7fELF rootme", 0o755)
	got, _ := run(t, fs, map[string][]byte{
		"/home/bob/app/server": capBytes(true, 10), // cap_net_bind_service
		"/home/bob/app/rootme": capBytes(true, 3),  // cap_fowner
	})
	checktest.Want(t, got, check.Review, "/home/bob/app/server")
	checktest.Want(t, got, check.Suspicious, "/home/bob/app/rootme")
}

// Regression: more GTFOBins tools and root-equivalent capabilities.
func TestMoreBackdoorTools(t *testing.T) {
	fs := debianBase(t)
	fs.File("/usr/bin/timeout", "\x7fELF timeout", 0o755|os.ModeSetuid).Owned("/usr/bin/timeout", "coreutils", "")
	fs.File("/usr/bin/openssl", "\x7fELF openssl", 0o755).Owned("/usr/bin/openssl", "openssl", "")
	fs.File("/usr/bin/tail", "\x7fELF tail", 0o755).Owned("/usr/bin/tail", "coreutils", "")
	got, _ := run(t, fs, map[string][]byte{
		"/usr/bin/openssl": capBytes(true, 2), // cap_dac_read_search
		"/usr/bin/tail":    capBytes(true, 0), // cap_chown
	})
	for _, p := range []string{"/usr/bin/timeout", "/usr/bin/openssl", "/usr/bin/tail"} {
		checktest.Want(t, got, check.Suspicious, p)
	}
}

// Regression: running containers (overlay mounts), relocated container
// stores and chroots must not produce Suspicious findings.
func TestContainerStoresAndChroots(t *testing.T) {
	fs := debianBase(t)
	fs.File("/etc/docker/daemon.json", `{"data-root": "/data/docker", "log-driver": "json-file"}`, 0o644)
	fs.File("/etc/containers/storage.conf", "[storage]\ndriver = \"overlay\"\ngraphroot = \"/srv/containers\"\n", 0o644)
	fs.File("/data/docker/overlay2/abc/diff/usr/bin/passwd", "\x7fELF a", 0o755|os.ModeSetuid)
	fs.File("/srv/containers/overlay/abc/diff/usr/bin/su", "\x7fELF b", 0o755|os.ModeSetuid)
	fs.File("/run/containerd/io.containerd.runtime.v2.task/k8s.io/x/rootfs/bin/su", "\x7fELF c", 0o755|os.ModeSetuid)
	fs.File("/mnt/ctr/usr/bin/mount", "\x7fELF d", 0o755|os.ModeSetuid)
	fs.File("/usr/local/bin/helper", "\x7fELF e", 0o755|os.ModeSetuid) // in an overlay mount kept walked
	// A debootstrap chroot with its own package database.
	fs.File("/srv/chroot/bookworm/var/lib/dpkg/status", "Package: x\n", 0o644)
	fs.File("/srv/chroot/bookworm/usr/bin/passwd", "\x7fELF f", 0o755|os.ModeSetuid)
	mounts := "overlay " + fs.Dir + " ext4 rw 0 0\noverlay " + fs.Dir + "/mnt/ctr overlay rw 0 0\noverlay " + fs.Dir + "/usr overlay rw 0 0\n"
	mp := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mp, []byte(mounts), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeCaps(t, fs, nil)
	old := mountsFile
	mountsFile = mp
	t.Cleanup(func() { mountsFile = old })
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "/srv/chroot/bookworm/usr/bin/passwd")
	if f.Evidence["inside"] != "/srv/chroot/bookworm" {
		t.Errorf("evidence %v", f.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "/usr/local/bin/helper")
	if len(got) != 2 {
		t.Errorf("want 2 findings, got:\n%s", checktest.Dump(got))
	}
}

func TestParseMountsOverlay(t *testing.T) {
	content := "overlay / overlay rw 0 0\noverlay /var/lib/docker/overlay2/x/merged overlay rw 0 0\noverlay /srv/ctr overlay rw 0 0\noverlay /usr overlay rw 0 0\n"
	if got := strings.Join(parseMounts(content, "/"), "|"); got != "/var/lib/docker/overlay2/x/merged|/srv/ctr" {
		t.Errorf("got %q", got)
	}
}

func TestLgetxattrDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	l := filepath.Join(dir, "l")
	if err := os.Symlink(f, l); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := lgetxattr(f, "security.capability", buf); err == nil {
		t.Error("want an error for a file without capabilities")
	}
	if _, err := lgetxattr(l, "user.none", buf); err == nil {
		t.Error("want an error for a link")
	}
	if _, err := lgetxattr(f, "security.capability", nil); err == nil {
		t.Error("want an error for an empty buffer")
	}
}

func FuzzParseCaps(f *testing.F) {
	f.Add(capBytes(true, 7))
	f.Add([]byte{0, 0, 0, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		c, ok := ParseCaps(b)
		if ok {
			_ = c.String()
			_ = c.Dangerous()
		}
	})
}

func FuzzParseMounts(f *testing.F) {
	f.Add("proc /proc proc rw 0 0\nserver:/x /mnt/a\\040b nfs rw 0 0\n", "/")
	f.Add("overlay /mnt/disk/x overlay rw 0 0\n", "/mnt/disk")
	f.Add(`x /a\ fuse.sshfs`, "")
	f.Fuzz(func(t *testing.T, content, root string) {
		for _, g := range parseMounts(content, root) {
			if g == "/" || !strings.HasPrefix(g, "/") || g != filepath.Clean(g) {
				t.Errorf("skip list contains %q", g)
			}
		}
	})
}
