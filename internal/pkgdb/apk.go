package pkgdb

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// loadAPK reads Alpine's /lib/apk/db/installed (experimental support).
func loadAPK(root *sysview.Root) (DB, error) {
	b, err := root.ReadFileLimit("/lib/apk/db/installed", 256<<20)
	if err != nil {
		return nil, fmt.Errorf("apk: %w", err)
	}
	x := NewIndex("apk", root)
	var pkg, dir string
	var last *File
	flush := func() {
		if last != nil {
			x.Add(*last)
			last = nil
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			flush()
			pkg, dir = "", ""
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := line[2:]
		switch line[0] {
		case 'P':
			flush()
			pkg = v
			x.AddPackage(pkg)
		case 'F':
			flush()
			dir = v
			if pkg != "" {
				x.Add(File{Listed: "/" + dir, Pkg: pkg, Dir: true})
			}
		case 'R':
			flush()
			if pkg != "" {
				last = &File{Listed: "/" + path.Join(dir, v), Pkg: pkg}
			}
		case 'Z':
			if last != nil && strings.HasPrefix(v, "Q1") {
				if raw, err := base64.StdEncoding.DecodeString(v[2:]); err == nil && len(raw) == 20 {
					last.Algo, last.Digest = "sha1", hex.EncodeToString(raw)
				}
			}
		}
	}
	flush()
	if x.Packages() == 0 {
		return nil, fmt.Errorf("apk: no packages")
	}
	return x, nil
}
