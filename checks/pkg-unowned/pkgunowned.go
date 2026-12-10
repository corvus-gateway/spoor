// Package pkgunowned implements the "pkg-unowned" check: executables in
// system paths that no package installed.
//
// On a distribution-managed server nearly every program in /usr/bin,
// /usr/sbin and /usr/libexec and every shared library in /usr/lib* comes
// from a package. Intruders drop their tools there under harmless-looking
// names so they blend in. A program no package owns is not proof of
// anything (people copy binaries there by hand), so it is graded Review;
// hidden names and known-bad hashes are graded higher.
package pkgunowned

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
)

func init() { check.Register(Check{}) }

// Check is the "pkg-unowned" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "pkg-unowned",
		Title:     "Executables in system paths that no package installed",
		Attack:    []string{"T1036"},
		Tier:      check.TierDaily,
		Watch:     nil,
		NeedsProc: false,
	}
}

const (
	// maxEntries caps how many directory entries are examined in total.
	maxEntries = 200000
	// maxFindings caps findings; a server where someone unpacked a whole
	// software tree into /usr needs one look, not thousands of lines.
	maxFindings = 200
	// maxHash is the largest file hashed for the fingerprint and malware
	// lookup.
	maxHash = 256 << 20
	// maxScript is how much of a script is scanned for known-bad commands.
	maxScript = 64 << 10
	// maxStub is the largest script accepted as a generated stub
	// (policy-rc.d, a diverted command replaced by a message).
	maxStub = 4096
	// libexecDepth limits recursion below /usr/libexec.
	libexecDepth = 4
)

// programDirs hold programs: any executable or ELF file there counts.
var programDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}

// libDirs hold shared libraries directly (not recursively).
var libDirs = []string{"/usr/lib", "/usr/lib64", "/usr/lib32", "/usr/libx32", "/lib", "/lib64", "/lib32", "/libx32"}

// archDir matches multiarch library directory names
// ("x86_64-linux-gnu", "aarch64-linux-gnu", "arm-linux-gnueabihf").
var archDir = regexp.MustCompile(`^[a-z0-9_]+-linux-(gnu|musl)[a-z0-9_]*$`)

// expectedUnowned lists files that maintainer scripts or image builders
// create in program directories on purpose, so no package lists them. They
// are still examined for known-bad commands (see knownGenerated).
var expectedUnowned = map[string]string{
	// Debian/Ubuntu: admin-provided hook that tells invoke-rc.d whether
	// services may start; container images ship one that says "no".
	"/usr/sbin/policy-rc.d": "policy-rc.d hook created by the image builder or the administrator",
}

// expectedReason says why an unowned file is expected ("" when it is not):
// a known generated file, or the replacement an administrator put in place
// of a packaged file with a local dpkg diversion (Ubuntu's minimized images
// replace /usr/bin/man and /sbin/initctl this way). Only small scripts
// without known-bad commands are then skipped; an ELF binary at a diverted
// path is still reported, since diverting a program away is also a way to
// hide a trojan from "dpkg -V".
func expectedReason(cd candidate, localDiv map[string]string) string {
	if why, ok := expectedUnowned[cd.path]; ok {
		return why
	}
	if to, ok := localDiv[cd.path]; ok {
		return "the packaged file was moved to " + to + " with a local dpkg diversion and replaced by this one"
	}
	return ""
}

// vendorRuntimeDir is where vendor packages put their private runtimes.
// Only interpreters there count for vendorInterpreter: a script run by a
// system interpreter (sh, python3, /usr/libexec/platform-python, ...) says
// nothing about who wrote it, and an intruder can name any of those.
const vendorRuntimeDir = "/opt/"

// vendorInterpreter recognizes launcher scripts that a vendor package's
// install script generates: a small script whose "#!" interpreter is a
// vendor runtime under /opt installed by a package (for example
// "#!/opt/unified-monitoring-agent/embedded/bin/ruby"). It returns the
// interpreter and its package, or "" when the rule does not apply.
func vendorInterpreter(ctx *check.Context, cd candidate) (string, string) {
	if cd.script == "" || cd.info.Size() > 4*maxStub {
		return "", ""
	}
	fields := strings.Fields(strings.TrimPrefix(cd.script, "#!"))
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return "", ""
	}
	interp := path.Clean(fields[0])
	if !strings.HasPrefix(interp, vendorRuntimeDir) {
		return "", ""
	}
	canon, err := ctx.Root.Resolve(interp)
	if err != nil || !strings.HasPrefix(canon, vendorRuntimeDir) {
		return "", ""
	}
	if st, err := ctx.Root.Stat(canon); err != nil || !st.Mode().IsRegular() {
		return "", ""
	}
	pf, ok := ctx.Pkg.Lookup(canon)
	if !ok {
		return "", ""
	}
	return interp, pf.Pkg
}

// localDiversions returns dpkg's local diversions (made by an administrator,
// not by a package) as canonical diverted path -> new location.
func localDiversions(ctx *check.Context) map[string]string {
	out := map[string]string{}
	if ctx.Pkg.Kind() != "dpkg" {
		return out
	}
	b, err := ctx.Root.ReadFileLimit("/var/lib/dpkg/diversions", 4<<20)
	if err != nil {
		return out
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	for i := 0; i+2 < len(lines); i += 3 {
		if lines[i+2] != ":" {
			continue
		}
		if g, err := ctx.Root.ResolveDir(lines[i]); err == nil {
			out[g] = lines[i+1]
		}
	}
	return out
}

// dirKind says what to look for in a directory.
type dirKind int

const (
	programs dirKind = iota
	libraries
)

// target is one directory to list.
type target struct {
	dir   string // canonical guest path
	kind  dirKind
	depth int // recursion depth (0 = this directory only)
}

// targets returns the canonical directories to examine, deduplicated (on a
// merged-/usr system /bin and /usr/bin are the same directory).
func targets(ctx *check.Context) []target {
	seen := map[string]bool{}
	var out []target
	add := func(p string, k dirKind, depth int) {
		g, err := ctx.Root.Resolve(p)
		if err != nil || seen[g] {
			return
		}
		st, err := ctx.Root.Stat(g)
		if err != nil || !st.IsDir() {
			return
		}
		seen[g] = true
		out = append(out, target{dir: g, kind: k, depth: depth})
	}
	for _, d := range programDirs {
		add(d, programs, 0)
	}
	add("/usr/libexec", programs, libexecDepth)
	for _, d := range libDirs {
		add(d, libraries, 0)
		add(path.Join(d, "security"), libraries, 0)
		ents, err := ctx.Root.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !archDir.MatchString(e.Name()) {
				continue
			}
			add(path.Join(d, e.Name()), libraries, 0)
			add(path.Join(d, e.Name(), "security"), libraries, 0)
		}
	}
	return out
}

// candidate is an unowned file (or hidden directory) worth reporting.
type candidate struct {
	path   string
	kind   dirKind
	info   fs.FileInfo
	elf    bool
	script string // interpreter line for scripts ("#!/bin/sh")
	dir    bool   // a hidden directory
	link   string // for a symbolic link: its resolved target
}

// Run lists unowned programs and libraries.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if !ctx.Pkg.Known() {
		ctx.Note("pkg-unowned: no supported package database found; cannot tell which programs were installed by packages")
		return nil, nil
	}
	var cands []candidate
	budget := maxEntries
	for _, t := range targets(ctx) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cands = append(cands, scanDir(ctx, t, &budget)...)
		if budget <= 0 {
			ctx.Note("pkg-unowned: stopped after %d directory entries", maxEntries)
			break
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].path < cands[j].path })
	localDiv := localDiversions(ctx)
	copies := &packagedCopies{}
	var out []check.Finding
	for _, cd := range cands {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, ok := c.finding(ctx, cd, localDiv)
		if !ok {
			continue
		}
		if cd.elf && f.Severity < check.Malicious {
			if orig := copies.find(ctx, cd.path); orig.Path != "" {
				f.Evidence["copy_of"] = orig.Path + " (" + orig.Pkg + ")"
				f.Reason += " It is an exact copy of " + orig.Path + " from package " + orig.Pkg +
					"; a copy kept next to a replaced program is a sign that the program was swapped for a wrapper."
				f.Benign = "A backup copy an administrator made before changing or replacing " + orig.Path + "."
			}
		}
		out = append(out, f)
	}
	if len(out) > maxFindings {
		sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
		ctx.Note("pkg-unowned: %d unowned files; only %d are reported", len(out), maxFindings)
		out = out[:maxFindings]
	}
	return out, nil
}

// scanDir returns the unowned candidates in one directory (recursing up to
// t.depth for program trees).
func scanDir(ctx *check.Context, t target, budget *int) []candidate {
	ents, err := ctx.Root.ReadDir(t.dir)
	if err != nil {
		ctx.Note("pkg-unowned: cannot list %s: %v", t.dir, err)
		return nil
	}
	var out []candidate
	for _, e := range ents {
		if *budget <= 0 || ctx.Err() != nil {
			return out
		}
		*budget--
		p := path.Join(t.dir, e.Name())
		typ := e.Type()
		if typ&fs.ModeSymlink != 0 {
			// Alternatives and compatibility links are normal; a link
			// into a temporary, hidden or home directory is not.
			if target, ok := oddLink(ctx, p); ok {
				if info, err := e.Info(); err == nil {
					out = append(out, candidate{path: p, kind: t.kind, info: info, link: target})
				}
			}
			continue
		}
		if typ.IsDir() {
			// Packages do not create hidden directories among programs
			// and libraries (rpm's /usr/lib/.build-id is owned); intruders
			// use them to stash their files.
			if strings.HasPrefix(e.Name(), ".") && !ctx.Pkg.Owned(p) {
				if info, err := e.Info(); err == nil {
					out = append(out, candidate{path: p, kind: t.kind, info: info, dir: true})
				}
				continue
			}
			if t.depth > 0 {
				out = append(out, scanDir(ctx, target{dir: p, kind: t.kind, depth: t.depth - 1}, budget)...)
			}
			continue
		}
		if !typ.IsRegular() {
			continue
		}
		if ctx.Pkg.Owned(p) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		cd := candidate{path: p, kind: t.kind, info: info}
		head := readHead(ctx, p)
		cd.elf = bytes.HasPrefix(head, []byte("\x7fELF"))
		if bytes.HasPrefix(head, []byte("#!")) {
			line, _, _ := strings.Cut(string(head[2:]), "\n")
			cd.script = "#!" + strings.TrimSpace(line)
		}
		if !relevant(cd, e.Name()) {
			continue
		}
		out = append(out, cd)
	}
	return out
}

// oddLink reports whether the symbolic link p (not owned by a package)
// points into a temporary, hidden or home directory, and returns the
// resolved target. A command name in /usr/bin that runs a file from /tmp or
// a dot-directory is how intruders hook a command without changing a
// packaged file.
func oddLink(ctx *check.Context, p string) (string, bool) {
	target, err := ctx.Root.Resolve(p)
	if err != nil || ctx.Pkg.Owned(p) {
		return "", false
	}
	if heur.IsTempPath(target) || hiddenComponent(target) || inHome(target) {
		return target, true
	}
	return "", false
}

// hiddenComponent reports whether a component of p starts with a dot.
func hiddenComponent(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return true
		}
	}
	return false
}

// inHome reports whether p is below /root or /home.
func inHome(p string) bool {
	return strings.HasPrefix(p, "/root/") || strings.HasPrefix(p, "/home/")
}

// relevant applies the generic rules that drop data files: in program
// directories only executable or ELF files count; in library directories
// only ELF files that are shared objects, executable, or hidden.
func relevant(cd candidate, name string) bool {
	hidden := strings.HasPrefix(name, ".")
	switch cd.kind {
	case programs:
		if hidden && cd.info.Size() > 0 {
			return true
		}
		return cd.elf || cd.info.Mode().Perm()&0o111 != 0
	default:
		if !cd.elf {
			return false
		}
		return hidden || isSharedObject(name) || cd.info.Mode().Perm()&0o111 != 0
	}
}

// isSharedObject reports whether a file name looks like a shared library.
func isSharedObject(name string) bool {
	return strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.")
}

// readHead returns the first bytes of a file (nil on error).
func readHead(ctx *check.Context, p string) []byte {
	fh, err := ctx.Root.Open(p)
	if err != nil {
		return nil
	}
	defer fh.Close()
	buf := make([]byte, 256)
	n, _ := io.ReadFull(fh, buf)
	return buf[:n]
}

// finding grades one candidate. ok is false when the file is expected.
func (Check) finding(ctx *check.Context, cd candidate, localDiv map[string]string) (check.Finding, bool) {
	if cd.dir {
		return hiddenDirFinding(ctx, cd), true
	}
	if cd.link != "" {
		return linkFinding(ctx, cd), true
	}
	name := path.Base(cd.path)
	hidden := strings.HasPrefix(name, ".")
	sum := sha256File(ctx, cd.path)
	what := "program"
	if cd.kind == libraries && isSharedObject(name) {
		what = "shared library"
		if strings.HasSuffix(path.Dir(cd.path), "/security") {
			what = "PAM module"
		}
	}
	ev := map[string]string{
		"size":     fmt.Sprint(cd.info.Size()),
		"modified": cd.info.ModTime().UTC().Format("2006-01-02 15:04:05Z"),
		"mode":     cd.info.Mode().String(),
	}
	switch {
	case cd.elf:
		ev["type"] = "ELF binary"
	case cd.script != "":
		ev["type"] = "script " + truncate(cd.script, 80)
	default:
		ev["type"] = "other"
	}
	if sum != "" {
		ev["sha256"] = sum
	}
	var hits []heur.Hit
	if cd.script != "" {
		hits = scanScript(ctx, cd.path)
		if len(hits) > 0 {
			ev["matched"] = heur.Describe(hits)
		}
	}

	f := check.Finding{
		Severity: check.Review,
		Key:      cd.path,
		Path:     cd.path,
		Title:    fmt.Sprintf("System %s %s was not installed by any package", what, cd.path),
		Reason: "No installed package lists this file. Intruders hide their tools among system programs " +
			"under ordinary-looking names; check where this one came from.",
		Verify:      verifyCmd(ctx.Pkg.Kind(), cd.path),
		Benign:      "Software installed by hand or by a vendor installer directly into /usr (instead of /usr/local or /opt), or a binary copied there by an administrator.",
		Evidence:    ev,
		Fingerprint: sum,
	}
	if why := expectedReason(cd, localDiv); why != "" {
		if len(hits) == 0 && cd.script != "" && cd.info.Size() <= maxStub && trivialStub(ctx, cd.path) {
			return f, false
		}
		ev["note"] = why
		if cd.script != "" {
			f.Reason = "This file is expected here (" + why + "), but such files normally only print a message and exit; " +
				"this one does more. It runs with root rights, so check what it starts."
			f.Benign = "An administrator's own hook script, for example one that allows only some services to start."
		}
	}
	if interp, pkg := vendorInterpreter(ctx, cd); interp != "" && !hidden && len(hits) == 0 {
		f.Severity = check.Info
		f.Title = fmt.Sprintf("Wrapper script %s for packaged software (%s) is not listed in any package", cd.path, pkg)
		f.Reason = "The script was most likely generated by the install script of package " + pkg +
			", whose own interpreter " + interp + " it runs; it is listed so that changes to it are noticed."
		f.Benign = "Vendor packages that create launcher scripts in /usr/bin or /usr/sbin during installation."
		ev["interpreter_package"] = pkg
	}
	if v, ok := pkgdb.VendorCopy(ctx.Pkg, ctx.Root, cd.path); ok && !hidden && !cd.elf {
		// A known vendor script that its package's install script copies
		// from the package's own unchanged files. Strong heuristic hits
		// and known-malware hashes below still override this.
		f.Severity = check.Info
		f.Title = fmt.Sprintf("Script %s of the %s (copied by package %s)", cd.path, v.Vendor, v.Package)
		f.Reason = "No package lists this path, but it is an exact copy of " + v.Template + ", an unchanged file of the installed package " +
			v.Package + ", whose install script copies it here. Listed so that changes are noticed."
		f.Benign = "Installed by the " + v.Vendor + "."
		ev["vendor"], ev["package"], ev["copy_of"] = v.Vendor, v.Package, v.Template
	}
	if hidden {
		f.Severity = check.Suspicious
		dirWhat := "program"
		if cd.kind == libraries {
			dirWhat = "library"
		}
		f.Title = fmt.Sprintf("Hidden file %s in a system %s directory, not installed by any package", cd.path, dirWhat)
		f.Reason = "Its name starts with a dot, so a normal \"ls\" does not show it, and no package installed it. " +
			"Packages do not put hidden programs here; intruders do, to keep their tools out of sight."
		f.Benign = "Rare: a leftover from a vendor installer or an editor's backup file."
		if cd.kind == programs && !cd.elf && cd.info.Mode().Perm()&0o111 == 0 {
			f.Severity = check.Review
		}
	}
	if heur.Strongest(hits) == heur.Strong {
		f.Severity = check.Suspicious
		f.Reason = "No installed package lists this script, and it " + lowerFirst(heur.Describe(hits)) + "."
	}
	if sum != "" {
		if h, ok := ctx.IOC.LookupHash(sum); ok {
			f.Severity = check.Malicious
			f.Title = fmt.Sprintf("Known malware %s found at %s", h.Family, cd.path)
			f.Reason = "The file's hash is on a list of known malicious files (" + h.Source + ")."
			f.Benign = "None known: a match on a malware hash list is not a normal state."
			ev["malware"] = h.Family
		}
	}
	return f, true
}

// stubRedirect matches the "print to stderr" redirections stubs use.
var stubRedirect = regexp.MustCompile(`\s[12]?>&2\s*$`)

// trivialStub reports whether the script at p only prints messages and
// exits, like the stubs image builders put in place of real commands
// (policy-rc.d's "exit 101", Ubuntu's minimized "man" and "initctl").
// Any other command, substitution, pipe or chained command disqualifies it:
// policy-rc.d and diverted commands run as root, so a stub that does more
// than this is reported.
func trivialStub(ctx *check.Context, p string) bool {
	b, err := ctx.Root.ReadFileLimit(p, maxStub)
	if err != nil {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	for i, line := range lines {
		t := strings.TrimSpace(line)
		switch {
		case i == 0 && strings.HasPrefix(t, "#!"):
			if !stubShell[strings.TrimSpace(t[2:])] {
				return false
			}
			continue
		case t == "" || strings.HasPrefix(t, "#"):
			continue
		case t == "true" || t == ":" || t == "exit" || stubExit.MatchString(t):
			continue
		}
		cmd, _, _ := strings.Cut(t, " ")
		if cmd != "echo" && cmd != "printf" {
			return false
		}
		t = stubRedirect.ReplaceAllString(t, "")
		if strings.ContainsAny(t, "`;|&<>\\") || strings.Contains(t, "$(") || strings.Contains(t, "${") {
			return false
		}
	}
	return true
}

var (
	stubExit  = regexp.MustCompile(`^exit\s+[0-9]{1,3}$`)
	stubShell = map[string]bool{"/bin/sh": true, "/bin/bash": true, "/usr/bin/sh": true, "/usr/bin/bash": true, "/bin/dash": true, "/usr/bin/dash": true}
)

// linkFinding reports a command link into a temporary, hidden or home
// directory.
func linkFinding(ctx *check.Context, cd candidate) check.Finding {
	written, _ := ctx.Root.Readlink(cd.path)
	ev := map[string]string{
		"target":   truncate(cd.link, 200),
		"modified": cd.info.ModTime().UTC().Format("2006-01-02 15:04:05Z"),
	}
	if written != "" && written != cd.link {
		ev["link_text"] = truncate(written, 200)
	}
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      cd.path,
		Path:     cd.path,
		Title:    fmt.Sprintf("Link %s among system files points to %s", cd.path, truncate(cd.link, 120)),
		Reason: "This link among the system programs was not installed by any package and runs a file from a temporary or hidden directory. " +
			"Intruders use such links to run their own program under a familiar name.",
		Verify:      fmt.Sprintf("ls -la %s; ls -la %s", check.Quote(cd.path), check.Quote(cd.link)),
		Benign:      "Rare: an administrator linking a test build into the system path.",
		Evidence:    ev,
		Fingerprint: check.HashString(cd.link),
	}
	if inHome(cd.link) && !heur.IsHiddenPath(cd.link) {
		f.Severity = check.Review
		f.Reason = "This link among the system programs was not installed by any package and runs a file from a home directory, which its owner can change at any time."
		f.Benign = "An administrator making a tool they built or downloaded in their home directory available to everyone."
	}
	return f
}

// maxDirList caps how many entries of a hidden directory are summarized.
const maxDirList = 1000

// hiddenDirFinding reports a hidden directory no package created inside a
// program or library directory.
func hiddenDirFinding(ctx *check.Context, cd candidate) check.Finding {
	q := check.Quote(cd.path)
	ev := map[string]string{
		"modified": cd.info.ModTime().UTC().Format("2006-01-02 15:04:05Z"),
		"mode":     cd.info.Mode().String(),
	}
	// Summarize the content: the names (not the data) change when files
	// are added, so the fingerprint follows them.
	var names []string
	if ents, err := ctx.Root.ReadDir(cd.path); err == nil {
		for i, e := range ents {
			if i >= maxDirList {
				break
			}
			names = append(names, e.Name())
		}
		ev["entries"] = fmt.Sprint(len(ents))
		if len(names) > 0 {
			ev["first_entries"] = truncate(strings.Join(names, ", "), 160)
		}
	}
	where := "program"
	if cd.kind == libraries {
		where = "library"
	}
	return check.Finding{
		Severity: check.Suspicious,
		Key:      cd.path,
		Path:     cd.path,
		Title:    fmt.Sprintf("Hidden directory %s in a system %s directory, not created by any package", cd.path, where),
		Reason: "Its name starts with a dot, so a normal \"ls\" does not show it, and no package created it. " +
			"Packages do not put hidden directories among system programs and libraries; intruders do, to stash their tools.",
		Verify:      fmt.Sprintf("sudo ls -laR %s | head -50", q),
		Benign:      "Rare: a leftover from a vendor installer or a tool that keeps a cache next to its program.",
		Evidence:    ev,
		Fingerprint: check.HashString(names...),
	}
}

// packagedCopies finds packaged programs and libraries with the same
// content as an unowned file ("/usr/bin/cat.original" left behind by an
// intruder who replaced /usr/bin/cat with a wrapper script, or a renamed
// copy of a shell). The digest index is built on first use.
type packagedCopies struct {
	built  bool
	algos  []string
	byDig  map[string]pkgdb.File
	hashed int
}

// maxCopyChecks caps how many unowned files are hashed for this.
const maxCopyChecks = 200

func (pc *packagedCopies) build(ctx *check.Context) {
	pc.built = true
	pc.byDig = map[string]pkgdb.File{}
	seenAlgo := map[string]bool{}
	ctx.Pkg.Files(func(f pkgdb.File) bool {
		if f.Dir || f.Digest == "" || f.Conffile || !copySource(f.Path) {
			return true
		}
		if _, dup := pc.byDig[f.Digest]; !dup {
			pc.byDig[f.Digest] = f
		}
		if !seenAlgo[f.Algo] {
			seenAlgo[f.Algo] = true
			if _, err := digest.New(f.Algo); err == nil {
				pc.algos = append(pc.algos, f.Algo)
			}
		}
		return true
	})
}

// copySource reports whether a packaged path is a program or library worth
// matching against.
func copySource(p string) bool {
	for _, d := range programDirs {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return strings.HasPrefix(p, "/usr/libexec/") || isSharedObject(path.Base(p))
}

// find returns the packaged file whose recorded digest equals the content of
// the guest file p (zero File when none).
func (pc *packagedCopies) find(ctx *check.Context, p string) pkgdb.File {
	if !pc.built {
		pc.build(ctx)
	}
	if len(pc.algos) == 0 || pc.hashed >= maxCopyChecks {
		return pkgdb.File{}
	}
	pc.hashed++
	fh, err := ctx.Root.Open(p)
	if err != nil {
		return pkgdb.File{}
	}
	defer fh.Close()
	sums, err := digest.Multi(io.LimitReader(fh, maxHash), pc.algos...)
	if err != nil {
		return pkgdb.File{}
	}
	for _, a := range pc.algos {
		if f, ok := pc.byDig[sums[a]]; ok && f.Algo == a && f.Path != p {
			return f
		}
	}
	return pkgdb.File{}
}

// scanScript runs the shared command-line heuristics over a script.
func scanScript(ctx *check.Context, p string) []heur.Hit {
	fh, err := ctx.Root.Open(p)
	if err != nil {
		return nil
	}
	defer fh.Close()
	var hits []heur.Hit
	sc := bufio.NewScanner(io.LimitReader(fh, maxScript))
	sc.Buffer(make([]byte, 64<<10), maxScript)
	for sc.Scan() {
		hits = append(hits, heur.Scan(sc.Text())...)
	}
	return hits
}

// sha256File hashes a guest file up to maxHash bytes ("" on error or when
// larger).
func sha256File(ctx *check.Context, p string) string {
	fh, err := ctx.Root.Open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(fh, maxHash+1))
	if err != nil || n > maxHash {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// verifyCmd returns commands that show the file and ask the package
// manager about it.
func verifyCmd(kind, p string) string {
	p = check.Quote(p)
	switch kind {
	case "dpkg":
		return fmt.Sprintf("ls -la %s; file %s; dpkg -S %s", p, p, p)
	case "rpm":
		return fmt.Sprintf("ls -la %s; file %s; rpm -qf %s", p, p, p)
	case "apk":
		return fmt.Sprintf("ls -la %s; file %s; apk info --who-owns %s", p, p, p)
	}
	return fmt.Sprintf("ls -la %s; file %s", p, p)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
