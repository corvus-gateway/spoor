package pkgdb

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// TestCompactIndexKeepsFiles checks that the compact storage gives back
// exactly the File values that were added.
func TestCompactIndexKeepsFiles(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "usr/bin"), 0o755)
	os.Symlink("usr/bin", filepath.Join(d, "bin"))
	root, err := sysview.NewRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	x := NewIndex("dpkg", root)
	x.Add(File{Listed: "/bin/ls", Pkg: "coreutils", Algo: "md5", Digest: "0123456789abcdef0123456789abcdef"})
	x.Add(File{Listed: "/usr/bin/sha", Pkg: "x", Algo: "sha256", Digest: strings.Repeat("ab", 32), Conffile: true})
	x.Add(File{Path: "/etc/odd", Pkg: "y", Algo: "md5", Digest: "NOT-HEX"})
	x.Add(File{Listed: "etc/dir/", Pkg: "y", Dir: true})
	x.Add(File{Listed: "/var/lib/ghost", Pkg: "z", Ghost: true})
	x.Add(File{Listed: "/", Pkg: "base"})
	// A later entry without digest does not replace; a conffile flag is
	// merged for the same package.
	x.Add(File{Listed: "/usr/bin/ls", Pkg: "coreutils", Conffile: true})
	// A later entry with digest replaces one without.
	x.Add(File{Listed: "/opt/a", Pkg: "p1"})
	x.Add(File{Listed: "/opt/a", Pkg: "p2", Algo: "sha1", Digest: strings.Repeat("0f", 20)})

	want := map[string]File{
		"/usr/bin/ls":    {Path: "/usr/bin/ls", Listed: "/bin/ls", Pkg: "coreutils", Algo: "md5", Digest: "0123456789abcdef0123456789abcdef", Conffile: true},
		"/usr/bin/sha":   {Path: "/usr/bin/sha", Listed: "/usr/bin/sha", Pkg: "x", Algo: "sha256", Digest: strings.Repeat("ab", 32), Conffile: true},
		"/etc/odd":       {Path: "/etc/odd", Listed: "/etc/odd", Pkg: "y", Algo: "md5", Digest: "NOT-HEX"},
		"/etc/dir":       {Path: "/etc/dir", Listed: "/etc/dir", Pkg: "y", Dir: true},
		"/var/lib/ghost": {Path: "/var/lib/ghost", Listed: "/var/lib/ghost", Pkg: "z", Ghost: true},
		"/":              {Path: "/", Listed: "/", Pkg: "base"},
		"/opt/a":         {Path: "/opt/a", Listed: "/opt/a", Pkg: "p2", Algo: "sha1", Digest: strings.Repeat("0f", 20)},
	}
	if x.Len() != len(want) {
		t.Fatalf("Len %d, want %d", x.Len(), len(want))
	}
	for p, w := range want {
		got, ok := x.Lookup(p)
		if !ok || got != w {
			t.Errorf("Lookup(%s) = %+v %v\nwant %+v", p, got, ok, w)
		}
	}
	if got, ok := x.Lookup("/bin/ls"); !ok || got.Path != "/usr/bin/ls" {
		t.Errorf("lookup through link: %+v", got)
	}
	if x.Owned("/nope/x") || x.Owned("/usr/bin/nope") {
		t.Error("unknown paths owned")
	}
	if x.Packages() != 7 {
		t.Errorf("Packages %d", x.Packages())
	}
	var order []string
	x.Files(func(f File) bool { order = append(order, f.Path); return true })
	if !sort.StringsAreSorted(order) || len(order) != len(want) {
		t.Errorf("Files order %v", order)
	}
}

func TestLessJoinedMatchesStringOrder(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	parts := []string{"a", "b", "a-b", "a.b", "ab", "a/b", "z", "-", ".", "0"}
	pick := func() (string, string) {
		dir := "/"
		for n := r.Intn(3); n > 0; n-- {
			dir = join(dir, parts[r.Intn(len(parts))])
		}
		base := parts[r.Intn(len(parts))]
		if strings.Contains(base, "/") || r.Intn(20) == 0 {
			base = ""
		}
		return dir, base
	}
	for i := 0; i < 20000; i++ {
		d1, b1 := pick()
		d2, b2 := pick()
		want := join(d1, b1) < join(d2, b2)
		if got := lessJoined(d1, []byte(b1), d2, []byte(b2)); got != want {
			t.Fatalf("lessJoined(%q,%q,%q,%q) = %v, want %v", d1, b1, d2, b2, got, want)
		}
	}
}

func TestIndexGrows(t *testing.T) {
	x := NewIndex("dpkg", nil)
	const n = 50000
	for i := 0; i < n; i++ {
		x.Add(File{Listed: fmt.Sprintf("/d%d/f%d", i%97, i), Pkg: fmt.Sprintf("p%d", i%13), Algo: "md5", Digest: fmt.Sprintf("%032x", i)})
	}
	if x.Len() != n {
		t.Fatalf("Len %d", x.Len())
	}
	for i := 0; i < n; i += 997 {
		f, ok := x.Lookup(fmt.Sprintf("/d%d/f%d", i%97, i))
		if !ok || f.Digest != fmt.Sprintf("%032x", i) || f.Pkg != fmt.Sprintf("p%d", i%13) {
			t.Fatalf("lookup %d: %+v %v", i, f, ok)
		}
	}
	if x.Owned("/d1/f2") {
		t.Fatal("phantom file")
	}
}
