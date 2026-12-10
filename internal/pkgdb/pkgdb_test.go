package pkgdb

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func put(t *testing.T, base, p, content string) {
	t.Helper()
	h := filepath.Join(base, p)
	if err := os.MkdirAll(filepath.Dir(h), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeDpkg builds a merged-/usr Debian-like root with coreutils, openssh
// (conffile) and a diversion.
func fakeDpkg(t *testing.T) (string, *sysview.Root) {
	t.Helper()
	d := t.TempDir()
	put(t, d, "usr/bin/ls", "ls-binary")
	put(t, d, "usr/bin/ps", "TROJANED")
	put(t, d, "etc/ssh/sshd_config", "edited by admin")
	put(t, d, "usr/bin/mawk.real", "real mawk")
	put(t, d, "usr/bin/mawk", "wrapper from diverting pkg")
	if err := os.Symlink("usr/bin", filepath.Join(d, "bin")); err != nil {
		t.Fatal(err)
	}
	put(t, d, "var/lib/dpkg/status", `Package: coreutils
Status: install ok installed
Architecture: arm64

Package: procps
Status: install ok installed
Architecture: arm64

Package: openssh-server
Status: install ok installed
Architecture: arm64
Conffiles:
 /etc/ssh/sshd_config `+md5hex("original")+`
 /etc/ssh/moduli newconffile

Package: libc6
Status: install ok installed
Architecture: arm64
Multi-Arch: same

Package: mawk
Status: install ok installed

Package: wrapper
Status: install ok installed

Package: removed
Status: deinstall ok config-files
Conffiles:
 /etc/removed.conf `+md5hex("x")+`

Package: gone
Status: purge ok not-installed
`)
	info := "var/lib/dpkg/info/"
	put(t, d, info+"coreutils.list", "/.\n/bin\n/bin/ls\n")
	put(t, d, info+"coreutils.md5sums", md5hex("ls-binary")+"  bin/ls\n")
	put(t, d, info+"procps.list", "/usr/bin/ps\n")
	put(t, d, info+"procps.md5sums", md5hex("ps-binary")+"  usr/bin/ps\n")
	put(t, d, info+"openssh-server.list", "/etc/ssh/sshd_config\n/etc/ssh/moduli\n")
	put(t, d, info+"libc6:arm64.list", "/usr/lib/aarch64-linux-gnu/libc.so.6\n")
	put(t, d, info+"libc6:arm64.md5sums", md5hex("libc")+"  usr/lib/aarch64-linux-gnu/libc.so.6\n")
	put(t, d, info+"mawk.list", "/usr/bin/mawk\n")
	put(t, d, info+"mawk.md5sums", md5hex("real mawk")+"  usr/bin/mawk\n")
	put(t, d, info+"wrapper.list", "/usr/bin/mawk\n")
	put(t, d, info+"wrapper.md5sums", md5hex("wrapper from diverting pkg")+"  usr/bin/mawk\n")
	put(t, d, "var/lib/dpkg/diversions", "/usr/bin/mawk\n/usr/bin/mawk.real\nwrapper\n")
	r, err := sysview.NewRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	return d, r
}

func TestDpkg(t *testing.T) {
	_, r := fakeDpkg(t)
	db, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	if db.Kind() != "dpkg" || !db.Known() {
		t.Fatalf("kind %s", db.Kind())
	}
	if n := db.Packages(); n != 7 {
		t.Errorf("Packages = %d, want 7 (not-installed excluded)", n)
	}
	for name, want := range map[string]bool{"coreutils": true, "libc6": true, "removed": false, "gone": false, "nosuch": false} {
		if got := db.Installed(name); got != want {
			t.Errorf("Installed(%s) = %v, want %v", name, got, want)
		}
	}
	cases := []struct {
		path   string
		status Status
		pkg    string
	}{
		{"/usr/bin/ls", Match, "coreutils"}, // listed as /bin/ls (merged /usr)
		{"/bin/ls", Match, "coreutils"},
		{"/usr/bin/ps", Mismatch, "procps"},
		{"/etc/ssh/sshd_config", Mismatch, "openssh-server"}, // conffile: caller decides
		{"/etc/ssh/moduli", NoDigest, "openssh-server"},      // "newconffile" placeholder
		{"/usr/lib/aarch64-linux-gnu/libc.so.6", Missing, "libc6"},
		{"/usr/bin/mawk", Match, "wrapper"},       // diverting package owns the path
		{"/usr/bin/mawk.real", Match, "mawk"},     // diverted original
		{"/etc/removed.conf", Missing, "removed"}, // config-files state, no .list
		{"/usr/bin/evil", NotOwned, ""},
	}
	for _, c := range cases {
		res := db.Verify(c.path)
		if res.Status != c.status || res.File.Pkg != c.pkg {
			t.Errorf("Verify(%s) = %s/%q, want %s/%q", c.path, res.Status, res.File.Pkg, c.status, c.pkg)
		}
	}
	f, _ := db.Lookup("/etc/ssh/sshd_config")
	if !f.Conffile {
		t.Error("sshd_config should be a conffile")
	}
	n := 0
	db.Files(func(File) bool { n++; return true })
	if n == 0 {
		t.Error("Files yielded nothing")
	}
}

func TestAPK(t *testing.T) {
	d := t.TempDir()
	put(t, d, "bin/busybox", "bb")
	// sha1("bb") base64 = ?
	put(t, d, "lib/apk/db/installed", "P:busybox\nV:1.36\nF:bin\nR:busybox\nZ:Q1"+"mpAPU4llpCaZTh6QYAkgr/C06NI="+"\n\nP:empty\nV:1\n")
	r, _ := sysview.NewRoot(d)
	db, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	if db.Kind() != "apk" || db.Packages() != 2 || !db.Owned("/bin/busybox") || !db.Owned("/bin") {
		t.Errorf("apk: kind=%s pkgs=%d", db.Kind(), db.Packages())
	}
	f, _ := db.Lookup("/bin/busybox")
	if f.Algo != "sha1" || len(f.Digest) != 40 {
		t.Errorf("apk digest %q %q", f.Algo, f.Digest)
	}
}

func TestNone(t *testing.T) {
	r, _ := sysview.NewRoot(t.TempDir())
	db, err := Open(r)
	if err == nil || db == nil || db.Known() || db.Kind() != "none" {
		t.Errorf("Open on empty root: %v %v", db, err)
	}
	if db.Owned("/usr/bin/ls") || db.Verify("/x").Status != NotOwned {
		t.Error("None must own nothing")
	}
}

func FuzzParsers(f *testing.F) {
	f.Add([]byte("Package: a\nStatus: install ok installed\nConffiles:\n /etc/a 0123\n\n"))
	f.Add([]byte("0123456789abcdef0123456789abcdef  usr/bin/x\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = parseDpkgStatus(b)
		_ = parseMD5Sums(b)
		_ = parseDiversions(b)
	})
}
