package pkgdb

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	// Pure-Go sqlite driver ("sqlite") used by go-rpmdb for rpmdb.sqlite.
	_ "github.com/glebarez/go-sqlite"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// rpmPaths lists rpm database locations, newest layout first.
var rpmPaths = []string{
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/var/lib/rpm/rpmdb.sqlite",
	"/usr/lib/sysimage/rpm/Packages.db",
	"/var/lib/rpm/Packages.db",
	"/var/lib/rpm/Packages",
}

// rpm digest algorithm numbers (PGPHASHALGO_*).
var rpmAlgo = map[int]string{1: "md5", 2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}

const (
	rpmfileConfig = 1 << 0
	rpmfileGhost  = 1 << 6
)

func loadRPM(root *sysview.Root, dbPath string) (DB, error) {
	// Work on a private copy: the database may be on a read-only offline
	// disk, and sqlite would otherwise try to create journal files next to
	// it. The copy also keeps spoor from ever touching the live database.
	tmp, err := os.MkdirTemp("", "spoor-rpmdb-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	local := filepath.Join(tmp, path.Base(dbPath))
	if err := copyGuestFile(root, dbPath, local); err != nil {
		return nil, fmt.Errorf("rpm: copy %s: %w", dbPath, err)
	}
	for _, sfx := range []string{"-wal", "-shm"} {
		if root.Exists(dbPath + sfx) {
			_ = copyGuestFile(root, dbPath+sfx, local+sfx)
		}
	}
	db, err := rpmdb.Open(local)
	if err != nil {
		return nil, fmt.Errorf("rpm: open %s: %w", dbPath, err)
	}
	defer db.Close()
	pkgs, err := db.ListPackages()
	if err != nil {
		return nil, fmt.Errorf("rpm: list packages: %w", err)
	}
	x := NewIndex("rpm", root)
	for _, p := range pkgs {
		if p.Name == "gpg-pubkey" {
			continue
		}
		x.AddPackage(p.Name)
		files, err := p.InstalledFiles()
		if err != nil {
			x.Warn(fmt.Sprintf("rpm: %s: %v", p.Name, err))
			continue
		}
		algo := rpmAlgo[int(p.DigestAlgorithm)]
		if algo == "" {
			algo = "md5" // rpm's default when the tag is absent
		}
		for _, f := range files {
			e := File{Listed: f.Path, Pkg: p.Name}
			e.Dir = f.Mode&0o170000 == 0o040000
			e.Conffile = int32(f.Flags)&rpmfileConfig != 0
			e.Ghost = int32(f.Flags)&rpmfileGhost != 0
			isReg := f.Mode&0o170000 == 0o100000
			if f.Digest != "" && isReg && !e.Ghost {
				e.Algo, e.Digest = algo, f.Digest
			}
			x.Add(e)
		}
	}
	return x, nil
}

func copyGuestFile(root *sysview.Root, guest, local string) error {
	in, err := root.Open(guest)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(local, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
