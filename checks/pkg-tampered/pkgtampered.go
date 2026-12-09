// Package pkgtampered implements the "pkg-tampered" check: package files
// changed from their recorded hash.
//
// Intruders replace programs such as ls, ps, netstat or sshd, or shared
// libraries and PAM modules, with trojaned copies that hide them or record
// passwords. The package manager recorded a hash of every file it installed;
// a program or library whose content no longer matches that hash was changed
// after installation.
package pkgtampered

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
)

func init() { check.Register(Check{}) }

// Check is the "pkg-tampered" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "pkg-tampered",
		Title:     "Package files changed from their recorded hash",
		Attack:    []string{"T1554"},
		Tier:      check.TierDaily,
		Watch:     nil,
		NeedsProc: false,
	}
}

// maxFindings caps per-file findings. A half-finished upgrade can leave
// hundreds of mismatching files; past this point one summary note is more
// useful than more findings.
const maxFindings = 100

// maxHash is the largest file verified. Packaged programs and libraries are
// far smaller; a huge file in their place would only stall the scan.
const maxHash = 1 << 30

// programDirs hold executables: every packaged file below them is checked.
var programDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/libexec"}

// extraPrefixes are private program directories of security-relevant
// daemons outside programDirs (sshd-session, systemd itself).
var extraPrefixes = []string{"/usr/lib/openssh/", "/usr/lib/systemd/systemd", "/lib/systemd/systemd"}

// InScope reports whether a canonical guest path is a security-relevant
// file: a program in a system program directory, or a shared library
// (including PAM modules) below /usr/lib*, /lib*.
func InScope(p string) bool {
	for _, d := range programDirs {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	for _, pre := range extraPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	if !underLibDir(p) {
		return false
	}
	return IsSharedObject(path.Base(p))
}

// underLibDir reports whether p is below /lib*, /usr/lib* (lib, lib64,
// lib32, libx32, ...), excluding kernel modules and firmware, which are
// large and covered by other checks.
func underLibDir(p string) bool {
	rest := p
	if strings.HasPrefix(rest, "/usr/") {
		rest = rest[len("/usr"):]
	}
	if !strings.HasPrefix(rest, "/lib") {
		return false
	}
	top, _, ok := strings.Cut(rest[1:], "/")
	if !ok || !strings.HasPrefix(top, "lib") {
		return false
	}
	sub := rest[1+len(top):]
	return !strings.HasPrefix(sub, "/modules/") && !strings.HasPrefix(sub, "/firmware/")
}

// IsSharedObject reports whether a file name looks like a shared library
// ("libc.so.6", "pam_unix.so", "libfoo.so").
func IsSharedObject(name string) bool {
	return strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.")
}

// candidates returns the database entries this check verifies: in scope,
// with a digest, not configuration files, not %ghost, deduplicated by
// canonical path. Besides InScope paths, packaged executables anywhere below
// the library directories count too: private helpers of privileged
// daemons live there (dbus-daemon-launch-helper, polkitd, apt's download
// methods, ssh-keysign on Red Hat systems).
func candidates(ctx *check.Context) []pkgdb.File {
	seen := map[string]bool{}
	var out []pkgdb.File
	ctx.Pkg.Files(func(f pkgdb.File) bool {
		if f.Dir || f.Ghost || f.Conffile || f.Algo == "" || f.Digest == "" {
			return true
		}
		if seen[f.Path] {
			return true
		}
		if !InScope(f.Path) && !(underLibDir(f.Path) && executable(ctx, f.Path)) {
			return true
		}
		seen[f.Path] = true
		out = append(out, f)
		return true
	})
	return out
}

// executable reports whether the guest file p is a regular file with an
// execute bit.
func executable(ctx *check.Context, p string) bool {
	st, err := ctx.Root.Lstat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

// Run verifies every in-scope package file against its recorded hash.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if !ctx.Pkg.Known() {
		ctx.Note("pkg-tampered: no supported package database found; package file hashes were not verified")
		return nil, nil
	}
	files := candidates(ctx)
	workers := ctx.Workers
	if workers < 1 {
		workers = 1
	}

	var (
		mu         sync.Mutex
		mismatches []pkgdb.Result
		missing    []string
		unreadable []string
		tooLarge   []string
	)
	jobs := make(chan pkgdb.File)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				if ctx.Err() != nil {
					continue // drain quickly after cancellation
				}
				if st, err := ctx.Root.Stat(f.Path); err == nil && st.Size() > maxHash {
					mu.Lock()
					tooLarge = append(tooLarge, f.Path)
					mu.Unlock()
					continue
				}
				r := ctx.Pkg.Verify(f.Path)
				switch r.Status {
				case pkgdb.Mismatch:
					mu.Lock()
					mismatches = append(mismatches, r)
					mu.Unlock()
				case pkgdb.Missing:
					mu.Lock()
					missing = append(missing, f.Path)
					mu.Unlock()
				case pkgdb.Unreadable:
					mu.Lock()
					unreadable = append(unreadable, f.Path)
					mu.Unlock()
				}
			}
		}()
	}
feed:
	for _, f := range files {
		select {
		case jobs <- f:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ctx.Note("pkg-tampered: compared %d program and library files with the %s database", len(files), ctx.Pkg.Kind())
	noteList(ctx, "package files listed but missing (removed by hand or a broken package)", missing)
	noteList(ctx, "package files that could not be read (not verified)", unreadable)
	noteList(ctx, "package files larger than 1 GiB (not verified)", tooLarge)

	sort.Slice(mismatches, func(i, j int) bool { return mismatches[i].File.Path < mismatches[j].File.Path })
	if len(mismatches) > maxFindings {
		ctx.Note("pkg-tampered: %d changed package files; only the first %d are reported", len(mismatches), maxFindings)
		mismatches = mismatches[:maxFindings]
	}
	out := make([]check.Finding, 0, len(mismatches))
	for _, r := range mismatches {
		out = append(out, c.finding(ctx, r))
	}
	return out, nil
}

// finding builds the finding for one changed file.
func (Check) finding(ctx *check.Context, r pkgdb.Result) check.Finding {
	f := r.File
	kind := "program"
	if IsSharedObject(path.Base(f.Path)) {
		kind = "library"
		if strings.Contains(f.Path, "/security/") {
			kind = "PAM module"
		}
	}
	ev := map[string]string{
		"package":   f.Pkg,
		"algorithm": f.Algo,
		"expected":  f.Digest,
		"actual":    r.Actual,
	}
	if st, err := ctx.Root.Lstat(f.Path); err == nil {
		ev["size"] = fmt.Sprint(st.Size())
		ev["modified"] = st.ModTime().UTC().Format("2006-01-02 15:04:05Z")
	}
	fd := check.Finding{
		Severity: check.Suspicious,
		Key:      f.Path,
		Path:     f.Path,
		Title:    fmt.Sprintf("System %s %s differs from the copy installed by package %s", kind, f.Path, f.Pkg),
		Reason: "The file's content no longer matches the hash the package manager recorded when it installed it. " +
			"Intruders replace system programs and libraries with trojaned copies that hide them or steal passwords.",
		Verify:      verifyCmd(ctx.Pkg.Kind(), f.Pkg, f.Path),
		Benign:      "A half-finished package upgrade, a manual hot-fix or locally rebuilt binary, or prelink (old Red Hat systems) rewriting libraries. Reinstalling the package restores the original.",
		Evidence:    ev,
		Fingerprint: r.Actual,
	}
	if sum := sha256File(ctx, f.Path); sum != "" {
		ev["sha256"] = sum
		if h, ok := ctx.IOC.LookupHash(sum); ok {
			fd.Severity = check.Malicious
			fd.Title = fmt.Sprintf("System %s %s was replaced by known malware (%s)", kind, f.Path, h.Family)
			fd.Reason = "The file differs from the packaged copy and its hash is on a list of known malicious files (" + h.Source + ")."
			fd.Benign = "None known: a match on a malware hash list is not a normal state."
			ev["malware"] = h.Family
		}
	}
	return fd
}

// sha256File returns the SHA-256 of a guest file, "" on error.
func sha256File(ctx *check.Context, p string) string {
	fh, err := ctx.Root.Open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(fh, maxHash+1)); err != nil || n > maxHash {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// verifyCmd returns a command that lets the user compare the file with the
// package record themselves.
func verifyCmd(kind, pkg, p string) string {
	pkg, p = check.Quote(pkg), check.Quote(p)
	switch kind {
	case "dpkg":
		return fmt.Sprintf("sudo dpkg -V %s; ls -l %s", pkg, p)
	case "rpm":
		return fmt.Sprintf("sudo rpm -V %s; ls -l %s", pkg, p)
	case "apk":
		return fmt.Sprintf("sudo apk audit --system; ls -l %s", p)
	}
	return "ls -l " + p
}

// noteList records a short note with a few example paths.
func noteList(ctx *check.Context, what string, paths []string) {
	if len(paths) == 0 {
		return
	}
	sort.Strings(paths)
	ex := paths
	if len(ex) > 5 {
		ex = ex[:5]
	}
	more := ""
	if len(paths) > len(ex) {
		more = fmt.Sprintf(" and %d more", len(paths)-len(ex))
	}
	ctx.Note("pkg-tampered: %d %s: %s%s", len(paths), what, strings.Join(ex, ", "), more)
}
