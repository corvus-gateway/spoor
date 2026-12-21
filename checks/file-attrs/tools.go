package fileattrs

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
)

// binDirs are where the tools live and where renamed copies are looked for.
var binDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin"}

// lockTools unlock (chattr) and show (lsattr) the flags. otherTools are
// what droppers take away from competitors and from the administrator:
// the downloaders and the programs that would show their processes and
// connections.
var (
	lockTools  = []string{"chattr", "lsattr"}
	otherTools = []string{"curl", "wget", "ps", "top", "ss", "netstat"}
)

// chattrUsage matches the usage line every e2fsprogs chattr carries
// ("Usage: %s [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...\n";
// the letters differ between versions).
var chattrUsage = regexp.MustCompile(`Usage: %s \[-[A-Za-z]{1,12}\] \[-\+=[A-Za-z]{4,40}\]`)

const (
	// A chattr binary is 10 to 20 KiB; a static build stays far below this.
	maxCopySize = 4 << 20
	// Files read while looking for renamed copies.
	maxCopyFiles = 3000
)

// packaged finds the package record of a tool by its name.
func packaged(ctx *check.Context, name string) (pkgdb.File, bool) {
	for _, d := range binDirs[:4] {
		if f, ok := ctx.Pkg.Lookup(d + "/" + name); ok && !f.Dir {
			return f, true
		}
	}
	return pkgdb.File{}, false
}

func verifyCmd(kind, pkg, p string) string {
	switch kind {
	case "dpkg":
		return "ls -l " + check.Quote(p) + "; dpkg --verify " + check.Quote(pkg)
	case "rpm":
		return "ls -l " + check.Quote(p) + "; rpm -V " + check.Quote(pkg)
	}
	return "ls -l " + check.Quote(p)
}

func reinstallHint(kind, pkg string) string {
	switch kind {
	case "dpkg":
		return "Reinstalling restores it: apt-get install --reinstall " + pkg + "."
	case "rpm":
		return "Reinstalling restores it: dnf reinstall " + pkg + "."
	}
	return "Reinstalling the package restores it."
}

// toolFindings looks at chattr, lsattr and the other tools through the
// package database, and for copies of chattr under another name.
func toolFindings(ctx *check.Context) []check.Finding {
	var out []check.Finding
	if ctx.Pkg.Known() {
		for _, name := range lockTools {
			if f, ok := toolFinding(ctx, name, true); ok {
				out = append(out, f)
			}
		}
		for _, name := range otherTools {
			if f, ok := toolFinding(ctx, name, false); ok {
				out = append(out, f)
			}
		}
	} else {
		ctx.Note("file-attrs: no supported package database; chattr and lsattr were not compared with their package")
	}
	return append(out, renamedCopies(ctx)...)
}

// toolFinding judges one packaged tool. lock is true for chattr and
// lsattr, where every deviation counts; for the other tools only a missing
// file or a stand-in that is not a program does.
func toolFinding(ctx *check.Context, name string, lock bool) (check.Finding, bool) {
	rec, ok := packaged(ctx, name)
	if !ok || !ctx.Pkg.Installed(rec.Pkg) {
		// Not packaged here, or the package is removed or half installed:
		// nothing to compare with.
		return check.Finding{}, false
	}
	kind := ctx.Pkg.Kind()
	why := "Droppers delete, rename or replace download and diagnostic tools (curl, wget, ps, top, ss, netstat) to lock out competing malware and to make the server harder to inspect."
	if lock {
		why = "chattr takes the immutable flag off a file and lsattr shows it. Cron-miner droppers delete, rename or replace them so that the files they locked cannot be unlocked or even seen as locked."
	}
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      "tool:" + rec.Path,
		Path:     rec.Path,
		Verify:   verifyCmd(kind, rec.Pkg, rec.Path),
		Evidence: map[string]string{"package": rec.Pkg},
	}
	r := ctx.Pkg.Verify(rec.Path)
	st, serr := ctx.Root.Stat(rec.Path)
	if serr == nil {
		f.Evidence["size"] = fmt.Sprint(st.Size())
		f.Evidence["mode"] = st.Mode().String()
		f.Evidence["modified"] = st.ModTime().UTC().Format("2006-01-02 15:04:05Z")
	}
	switch r.Status {
	case pkgdb.Missing:
		f.Title = fmt.Sprintf("%s is missing although package %s is installed (%s)", name, rec.Pkg, rec.Path)
		f.Reason = "The package database lists this program but the file is gone. " + why
		f.Benign = "Someone removed the file by hand, or an image builder stripped it. " + reinstallHint(kind, rec.Pkg)
		f.Fingerprint = "missing"
		if !lock {
			// Trimmed images and cautious administrators remove curl or
			// wget by hand; worth one look, not an alarm.
			f.Severity = check.Review
		}
		return f, true
	case pkgdb.Mismatch, pkgdb.NoDigest, pkgdb.Match:
		if serr != nil || !st.Mode().IsRegular() {
			return check.Finding{}, false
		}
		hd := head(ctx, rec.Path, 4)
		elf := bytes.HasPrefix(hd, []byte("\x7fELF"))
		readable := hd != nil || st.Size() == 0
		if r.Status == pkgdb.Mismatch && r.Actual != "" {
			readable = true
		}
		switch {
		case readable && !elf && r.Status != pkgdb.Match:
			f.Title = fmt.Sprintf("%s was replaced by a file that is not a program (%s, %d bytes)", name, rec.Path, st.Size())
			if st.Size() == 0 {
				f.Title = fmt.Sprintf("%s was replaced by an empty file (%s)", name, rec.Path)
			}
			f.Reason = "Package " + rec.Pkg + " installed a program here; now there is a file that only pretends to be it. " + why
			f.Benign = "None common: an administrator's wrapper script would normally be put in /usr/local/bin. " + reinstallHint(kind, rec.Pkg)
			f.Fingerprint = "stub:" + r.Actual
			f.Evidence["type"] = "not an ELF program"
			return f, true
		case lock && r.Status == pkgdb.Mismatch:
			f.Title = fmt.Sprintf("%s differs from the copy package %s installed (%s)", name, rec.Pkg, rec.Path)
			f.Reason = "The program's content no longer matches the hash the package manager recorded. " + why
			if lst, err := ctx.Root.Lstat(rec.Path); err == nil && lst.Mode()&fs.ModeSymlink != 0 {
				to, _ := ctx.Root.Readlink(rec.Path)
				f.Title = fmt.Sprintf("%s was replaced by a link to another program (%s)", name, rec.Path)
				f.Reason = "Package " + rec.Pkg + " installed a program here; now it is a symbolic link to a different program. " + why
				f.Evidence["link"] = to
			}
			f.Benign = "A half-finished package upgrade or a locally rebuilt e2fsprogs. " + reinstallHint(kind, rec.Pkg)
			f.Fingerprint = "changed:" + r.Actual
			f.Evidence["expected"], f.Evidence["actual"] = rec.Digest, r.Actual
			return f, true
		case lock && st.Mode().Perm()&0o111 == 0:
			f.Title = fmt.Sprintf("%s can no longer be run: its execute permission was removed (%s)", name, rec.Path)
			f.Reason = "The package installs this program runnable by everyone; now nobody may run it. " + why
			f.Benign = "None common. To restore: chmod 755 " + check.Quote(rec.Path) + " (spoor itself never changes anything)."
			f.Fingerprint = "noexec"
			return f, true
		}
	case pkgdb.Unreadable:
		ctx.Note("file-attrs: could not read %s to compare it with package %s: %v", rec.Path, rec.Pkg, r.Err)
	}
	return check.Finding{}, false
}

// renamedCopies looks in the program directories for chattr under another
// name: a file no package installed that is byte for byte the packaged
// chattr, or that carries chattr's usage text.
func renamedCopies(ctx *check.Context) []check.Finding {
	known := ctx.Pkg.Known()
	rec, haveRec := pkgdb.File{}, false
	if known {
		rec, haveRec = packaged(ctx, "chattr")
		haveRec = haveRec && rec.Algo != "" && rec.Digest != ""
	}
	var out []check.Finding
	seenDir := map[string]bool{}
	read := 0
	for _, d := range binDirs {
		g, err := ctx.Root.Resolve(d)
		if err != nil || seenDir[g] {
			continue
		}
		seenDir[g] = true
		ents, err := ctx.Root.ReadDir(g)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if ctx.Err() != nil {
				return out
			}
			if !e.Type().IsRegular() || e.Name() == "chattr" {
				continue
			}
			p := path.Join(g, e.Name())
			st, err := e.Info()
			if err != nil || st.Size() < 1024 || st.Size() > maxCopySize {
				continue
			}
			if known && ctx.Pkg.Owned(p) {
				continue
			}
			if read++; read > maxCopyFiles {
				ctx.Note("file-attrs: more than %d files no package installed in the program directories; the rest were not compared with chattr", maxCopyFiles)
				return out
			}
			how, sum := chattrCopy(ctx, p, rec, haveRec)
			if how == "" {
				continue
			}
			f := check.Finding{
				Severity: check.Suspicious,
				Key:      "chattr-copy:" + p,
				Path:     p,
				Title:    fmt.Sprintf("Copy of chattr under another name: %s", p),
				Reason: "This program is the chattr tool (" + how + ") but is not called chattr, and no package installed it. " +
					"Droppers move or copy chattr to a name only they know: they can keep locking their files while the administrator finds chattr missing or broken.",
				Verify:      "ls -l " + check.Quote(p) + "; grep -c 'Usage: %s' " + check.Quote(p),
				Benign:      "An administrator kept a spare copy (for example before an upgrade), or a rescue tool set carries its own.",
				Evidence:    map[string]string{"match": how, "size": fmt.Sprint(st.Size()), "modified": st.ModTime().UTC().Format("2006-01-02 15:04:05Z"), "sha256": sum},
				Fingerprint: sum,
			}
			if !known {
				// Without a package database "no package installed it"
				// cannot be said.
				f.Severity = check.Review
				f.Reason = "This program is the chattr tool (" + how + ") but is not called chattr. " +
					"Droppers move or copy chattr to a name only they know: they can keep locking their files while the administrator finds chattr missing or broken. " +
					"The package database of this system could not be read, so it is not known whether a package installed it."
			}
			out = append(out, f)
		}
	}
	return out
}

// chattrCopy reports how the file at p was recognised as chattr ("" when
// it is not), and its SHA-256.
func chattrCopy(ctx *check.Context, p string, rec pkgdb.File, haveRec bool) (how, sha string) {
	fh, err := ctx.Root.Open(p)
	if err != nil {
		return "", ""
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxCopySize+1))
	if err != nil || len(b) > maxCopySize || !bytes.HasPrefix(b, []byte("\x7fELF")) {
		return "", ""
	}
	if haveRec {
		if sum, err := digest.Reader(rec.Algo, bytes.NewReader(b)); err == nil && strings.EqualFold(sum, rec.Digest) {
			how = "byte for byte the chattr of package " + rec.Pkg
		}
	}
	if how == "" && chattrUsage.Match(b) {
		how = "it contains chattr's usage text"
	}
	if how == "" {
		return "", ""
	}
	sha, _ = digest.Reader("sha256", bytes.NewReader(b))
	return how, sha
}
