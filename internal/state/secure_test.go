package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func asRoot(t *testing.T) {
	t.Helper()
	oe, ou := geteuid, trustedUID
	geteuid = func() int { return 0 }
	trustedUID = os.Getuid()
	t.Cleanup(func() { geteuid, trustedUID = oe, ou })
}

func TestCheckDir(t *testing.T) {
	asRoot(t)
	base := t.TempDir()
	os.Chmod(base, 0o755)
	// t.TempDir's parents may be shared /tmp (sticky, accepted).
	priv := filepath.Join(base, "state")
	os.Mkdir(priv, 0o700)
	if err := CheckDir(priv); err != nil {
		t.Fatalf("private dir: %v", err)
	}
	if err := CheckDir(filepath.Join(priv, "not", "yet")); err != nil {
		t.Fatalf("missing dir under a private one: %v", err)
	}
	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o700)
	os.Chmod(open, 0o777)
	if err := CheckDir(open); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("world-writable dir: %v", err)
	}
	if err := CheckDir(filepath.Join(open, "state")); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("dir under a world-writable one: %v", err)
	}
	// A sticky world-writable directory is fine above, not as the dir.
	sticky := filepath.Join(base, "sticky")
	os.Mkdir(sticky, 0o700)
	os.Chmod(sticky, os.ModeSticky|0o777)
	inner := filepath.Join(sticky, "spoor")
	os.Mkdir(inner, 0o700)
	if err := CheckDir(inner); err != nil {
		t.Fatalf("private dir under a sticky one: %v", err)
	}
	if err := CheckDir(sticky); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("sticky dir itself: %v", err)
	}
	// A link to a world-writable directory is judged by its target.
	link := filepath.Join(base, "link")
	os.Symlink(open, link)
	if err := CheckDir(link); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("link to world-writable dir: %v", err)
	}
	// Writing refuses an insecure directory.
	if err := WriteFileAtomic(filepath.Join(open, "alerts.json"), []byte("{}"), 0o600); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("WriteFileAtomic into a world-writable dir: %v", err)
	}
	if _, err := OpenLock(filepath.Join(open, ".lock")); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("OpenLock in a world-writable dir: %v", err)
	}
}

// A link planted where spoor keeps a file is replaced on write and never
// followed on read or when opening a lock.
func TestLinksNotFollowed(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "victim")
	os.WriteFile(target, []byte("secret\n"), 0o600)
	p := filepath.Join(d, "alerts.json")
	os.Symlink(target, p)
	var v any
	if err := LoadJSON(p, &v); err == nil {
		t.Fatal("LoadJSON followed a link")
	}
	lock := filepath.Join(d, ".lock")
	os.Symlink(target, lock)
	if f, err := OpenLock(lock); err == nil {
		f.Close()
		t.Fatal("OpenLock followed a link")
	}
	if err := SaveJSON(p, map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "secret\n" {
		t.Fatalf("link target changed: %q", b)
	}
	if st, _ := os.Lstat(p); st.Mode()&os.ModeSymlink != 0 {
		t.Fatal("link still in place")
	}
}
