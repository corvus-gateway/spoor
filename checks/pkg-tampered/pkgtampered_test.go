package pkgtampered

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/ioc"
)

const wrongMD5 = "0123456789abcdef0123456789abcdef"

func TestInScope(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/usr/bin/ls", true},
		{"/usr/sbin/sshd", true},
		{"/bin/ps", true},
		{"/sbin/ifconfig", true},
		{"/usr/libexec/openssh/sftp-server", true},
		{"/usr/lib/openssh/sshd-session", true},
		{"/usr/lib/systemd/systemd-logind", true},
		{"/usr/lib/x86_64-linux-gnu/libc.so.6", true},
		{"/usr/lib/aarch64-linux-gnu/security/pam_unix.so", true},
		{"/usr/lib64/security/pam_unix.so", true},
		{"/lib/x86_64-linux-gnu/libpam.so.0.85.1", true},
		{"/usr/lib64/libssl.so.3", true},
		{"/usr/lib/python3/dist-packages/foo.cpython-311-x86_64-linux-gnu.so", true},
		{"/usr/lib/libfoo.so", true},
		// Out of scope.
		{"/usr/share/doc/bash/README", false},
		{"/etc/ssh/sshd_config", false},
		{"/usr/lib/os-release", false},
		{"/usr/lib/python3/dist-packages/foo.py", false},
		{"/usr/lib/modules/6.1.0/kernel/fs/foo.so.ko", false},
		{"/lib/firmware/x.so.bin", false},
		{"/usr/local/bin/tool", false},
		{"/opt/app/lib/libx.so", false},
		{"/usr/libdata/x.so", true},
		{"/usr/library", false},
		{"/usr/bin", false},
	}
	for _, tt := range tests {
		if got := InScope(tt.path); got != tt.want {
			t.Errorf("InScope(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestRun(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Symlink("usr/bin", "/bin")
	fs.Symlink("usr/lib", "/lib")
	// Unchanged files: no finding.
	fs.File("/usr/bin/ls", "\x7fELF ls binary", 0o755).Owned("/usr/bin/ls", "coreutils", "")
	fs.File("/usr/lib/x86_64-linux-gnu/libc.so.6", "\x7fELF libc", 0o644).Owned("/usr/lib/x86_64-linux-gnu/libc.so.6", "libc6", "")
	// Changed program listed under its pre-merged-/usr name.
	fs.File("/usr/bin/ps", "\x7fELF trojaned ps", 0o755).Owned("/bin/ps", "procps", wrongMD5)
	// Changed PAM module.
	fs.File("/usr/lib/x86_64-linux-gnu/security/pam_unix.so", "\x7fELF backdoored pam", 0o644).
		Owned("/lib/x86_64-linux-gnu/security/pam_unix.so", "libpam-modules", wrongMD5)
	// Changed sshd-session.
	fs.File("/usr/lib/openssh/sshd-session", "\x7fELF evil", 0o755).Owned("/usr/lib/openssh/sshd-session", "openssh-server", wrongMD5)
	// Conffile under /usr/bin (edited by the admin): ignored.
	fs.File("/usr/bin/conf-script", "#!/bin/sh\necho edited\n", 0o755).
		OwnedEntry(pkgdb.File{Listed: "/usr/bin/conf-script", Pkg: "x", Algo: "md5", Digest: wrongMD5, Conffile: true})
	// Out of scope even though changed.
	fs.File("/usr/share/doc/coreutils/README", "edited", 0o644).Owned("/usr/share/doc/coreutils/README", "coreutils", wrongMD5)
	fs.File("/etc/default/useradd", "edited", 0o644).Owned("/etc/default/useradd", "passwd", wrongMD5)
	// No digest recorded.
	fs.File("/usr/bin/nodigest", "x", 0o755).Owned("/usr/bin/nodigest", "x", "-")
	// Ghost.
	fs.File("/usr/bin/ghost", "x", 0o755).OwnedEntry(pkgdb.File{Listed: "/usr/bin/ghost", Pkg: "x", Algo: "sha256", Digest: strings.Repeat("a", 64), Ghost: true})
	// Listed but missing.
	fs.Owned("/usr/bin/gone", "x", wrongMD5)

	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	if len(got) != 3 {
		t.Fatalf("want 3 findings, got:\n%s", checktest.Dump(got))
	}
	ps := checktest.Want(t, got, check.Suspicious, "/usr/bin/ps")
	if ps.Path != "/usr/bin/ps" || ps.Key != "/usr/bin/ps" {
		t.Errorf("path/key = %q/%q, want canonical /usr/bin/ps", ps.Path, ps.Key)
	}
	if ps.Evidence["package"] != "procps" || ps.Evidence["expected"] != wrongMD5 || ps.Evidence["algorithm"] != "md5" || ps.Evidence["actual"] == "" {
		t.Errorf("evidence = %v", ps.Evidence)
	}
	if ps.Fingerprint != ps.Evidence["actual"] {
		t.Errorf("fingerprint %q should be the actual digest", ps.Fingerprint)
	}
	if !strings.Contains(ps.Verify, "dpkg -V procps") || ps.Benign == "" {
		t.Errorf("verify/benign: %q / %q", ps.Verify, ps.Benign)
	}
	pam := checktest.Want(t, got, check.Suspicious, "pam_unix.so")
	if !strings.Contains(pam.Title, "PAM module") {
		t.Errorf("pam title: %q", pam.Title)
	}
	checktest.Want(t, got, check.Suspicious, "/usr/lib/openssh/sshd-session")
	notes := strings.Join(ctx.Notes(), "\n")
	if !strings.Contains(notes, "/usr/bin/gone") {
		t.Errorf("missing file not noted: %s", notes)
	}
}

func TestFingerprintChangesWithContent(t *testing.T) {
	fp := func(content string) string {
		fs := checktest.NewFS(t)
		fs.File("/usr/sbin/sshd", content, 0o755).Owned("/usr/sbin/sshd", "openssh-server", wrongMD5)
		got := checktest.Run(t, Check{}, fs.Context())
		if len(got) != 1 {
			t.Fatalf("got %s", checktest.Dump(got))
		}
		return got[0].Fingerprint + "|" + got[0].ID
	}
	a, b := fp("one"), fp("two")
	if a == b {
		t.Fatal("fingerprint did not change")
	}
	if strings.Split(a, "|")[1] != strings.Split(b, "|")[1] {
		t.Fatal("ID must stay stable when content changes")
	}
}

func TestKnownMalwareHash(t *testing.T) {
	content := "\x7fELF evil rootkit"
	sum := sha256.Sum256([]byte(content))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.sha256"), []byte(hex.EncodeToString(sum[:])+"\tTestKit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := ioc.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs := checktest.NewFS(t)
	fs.IOC = db
	fs.File("/usr/bin/netstat", content, 0o755).Owned("/usr/bin/netstat", "net-tools", wrongMD5)
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Malicious, "/usr/bin/netstat")
	if f.Evidence["malware"] != "TestKit" {
		t.Errorf("evidence %v", f.Evidence)
	}
}

func TestRPMVerifyCommand(t *testing.T) {
	if got := verifyCmd("rpm", "openssh-server", "/usr/sbin/sshd"); !strings.Contains(got, "rpm -V openssh-server") {
		t.Errorf("rpm verify: %q", got)
	}
}

func TestNoPackageDB(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/bin/ls", "x", 0o755)
	fs.NoPackageDB()
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	checktest.None(t, got, check.Info)
	if len(ctx.Notes()) == 0 {
		t.Error("want a note when no package database exists")
	}
}

func TestCancelled(t *testing.T) {
	fs := checktest.NewFS(t)
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		fs.File("/usr/bin/"+n, n, 0o755).Owned("/usr/bin/"+n, "x", wrongMD5)
	}
	ctx := fs.Context()
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	ctx.Context = cctx
	if _, err := (Check{}).Run(ctx); err == nil {
		t.Error("want an error from a cancelled context")
	}
}

func TestUnreadableSkipped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	fs := checktest.NewFS(t)
	fs.File("/usr/bin/secret", "x", 0o000).Owned("/usr/bin/secret", "x", wrongMD5)
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	checktest.None(t, got, check.Info)
	if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "could not be read") {
		t.Errorf("notes: %v", ctx.Notes())
	}
}

func TestMaxFindings(t *testing.T) {
	fs := checktest.NewFS(t)
	for i := 0; i < maxFindings+5; i++ {
		p := "/usr/bin/f" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		fs.File(p, p, 0o755).Owned(p, "x", wrongMD5)
	}
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	if len(got) != maxFindings {
		t.Errorf("got %d findings, want %d", len(got), maxFindings)
	}
}

// Regression: packaged executables below the library directories (private
// helpers of privileged daemons) were not verified. Non-executable data
// there stays out of scope.
func TestLibExecutables(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "\x7fELF trojan", 0o4754).
		Owned("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "dbus-daemon", wrongMD5)
	fs.File("/usr/lib/apt/methods/http", "\x7fELF http", 0o755).Owned("/usr/lib/apt/methods/http", "apt", "")
	fs.File("/usr/lib/os-release", "NAME=changed\n", 0o644).Owned("/usr/lib/os-release", "base-files", wrongMD5)
	fs.File("/usr/lib/modules/6.1/x.sh", "#!/bin/sh\n", 0o755).Owned("/usr/lib/modules/6.1/x.sh", "linux", wrongMD5)
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	checktest.Want(t, got, check.Suspicious, "/usr/lib/dbus-1.0/dbus-daemon-launch-helper")
	if len(got) != 1 {
		t.Errorf("want 1 finding, got:\n%s", checktest.Dump(got))
	}
}

// Regression: package and path in the Verify command are shell-quoted.
func TestVerifyQuoted(t *testing.T) {
	if got := verifyCmd("dpkg", "coreutils", "/usr/bin/a b"); got != "sudo dpkg -V coreutils; ls -l '/usr/bin/a b'" {
		t.Errorf("got %q", got)
	}
	if got := verifyCmd("rpm", "x;reboot", "/usr/bin/ls"); !strings.Contains(got, "'x;reboot'") {
		t.Errorf("got %q", got)
	}
}

// Regression: a huge file in place of a packaged program is not hashed (it
// would stall the scan); it is noted instead.
func TestHugeFileNotHashed(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/bin/big", "", 0o755).Owned("/usr/bin/big", "big", wrongMD5)
	if err := os.Truncate(fs.Host("/usr/bin/big"), maxHash+1); err != nil {
		t.Skip("sparse files unsupported:", err)
	}
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	checktest.None(t, got, check.Info)
	if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "larger than 1 GiB") {
		t.Errorf("notes: %v", ctx.Notes())
	}
}
