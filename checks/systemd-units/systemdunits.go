// Package systemdunits implements the "systemd-units" check: system-wide
// systemd services, timers, sockets and path units, and drop-in overrides,
// that no package installed or that run something suspicious.
//
// Packaged unit files that are unchanged are skipped. Every other unit is
// at least listed (Info) so the background watcher reports new ones.
//
// The unit file parser and command analysis in unitfile.go are also used by
// the user-autostart check.
package systemdunits

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "systemd-units" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "systemd-units",
		Title:     "System-wide systemd services and timers",
		Attack:    []string{"T1543.002", "T1053.006"},
		Tier:      check.TierFile,
		Watch:     []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/etc/systemd/system/*.wants", "/etc/systemd/system/*.d", "/etc/systemd/system.control", "/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators", "/usr/lib/systemd/system-generators", "/lib/systemd/system-generators", "/etc/systemd/user-generators", "/usr/lib/systemd/user-generators"},
		NeedsProc: false,
	}
}

// UnitDirs are the system unit directories, highest priority first.
// Generator output (/run/systemd/generator*) and transient units are not
// included: systemd itself writes them at every boot.
// The ".control" directories are where "systemctl set-property" writes; they
// are in systemd's search path with the highest priority.
var UnitDirs = []string{"/etc/systemd/system.control", "/run/systemd/system.control", "/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// UnitTypes are the unit types that run commands or start other units on
// their own. Mount, target, slice and scope units are not looked at.
var UnitTypes = []string{".service", ".timer", ".socket", ".path"}

// maxEntries caps how many directory entries are looked at per directory.
// Real unit directories hold a few hundred.
const maxEntries = 50000

// TrustedPrefixes hold software installed outside the package manager on
// purpose (snaps, locally built software, vendor bundles). A unit running a
// program from there is listed, not flagged.
var TrustedPrefixes = []string{"/snap/", "/usr/local/", "/opt/", "/var/lib/snapd/"}

// HasUnitType reports whether name ends in one of UnitTypes.
func HasUnitType(name string) bool {
	for _, t := range UnitTypes {
		if strings.HasSuffix(name, t) {
			return true
		}
	}
	return false
}

// DropinUnit returns the unit a drop-in directory ("foo.service.d")
// applies to, and whether it is of a type this check looks at. Top-level
// drop-ins ("service.d", applying to every service) and prefix drop-ins
// ("foo-.service.d") count too.
func DropinUnit(dir string) (string, bool) {
	if !strings.HasSuffix(dir, ".d") {
		return "", false
	}
	u := strings.TrimSuffix(dir, ".d")
	for _, t := range UnitTypes {
		if u == t[1:] || strings.HasSuffix(u, t) {
			return u, true
		}
	}
	return "", false
}

// IsLinkDir reports whether a directory holds dependency links
// ("multi-user.target.wants").
func IsLinkDir(name string) bool {
	return strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") || strings.HasSuffix(name, ".upholds")
}

// Run looks at every system unit directory.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	s := newScanner(ctx)
	if !ctx.Pkg.Known() {
		ctx.Note("systemd-units: no package database found; units in /usr/lib are only reported when something looks wrong")
	}
	s.collect()
	var out []check.Finding
	for _, it := range s.items {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if f, ok := s.judge(it); ok {
			out = append(out, f)
		}
	}
	out = append(out, s.generators()...)
	return out, ctx.Err()
}

// item is a unit file or drop-in to judge.
type item struct {
	path   string // guest path of the unit file, drop-in or link
	target string // where path links to, when it is a link outside the unit dirs
	unit   string // unit name ("foo.service")
	dropin bool
	dir    string // canonical unit directory it was found in
}

// scanner collects unit files and dependency links.
type scanner struct {
	ctx     *check.Context
	dirs    []string // canonical, deduplicated unit directories
	items   []item
	seen    map[string]bool
	enabled map[string][]string // unit name -> link dirs ("multi-user.target.wants")
	// masked maps a unit name to the priority (index in dirs) of its
	// highest-priority mask. A mask only hides files of the same or lower
	// priority: a real unit file in /etc wins over a mask in /usr/lib.
	masked map[string]int
}

func newScanner(ctx *check.Context) *scanner {
	s := &scanner{ctx: ctx, seen: map[string]bool{}, enabled: map[string][]string{}, masked: map[string]int{}}
	dup := map[string]bool{}
	for _, d := range UnitDirs {
		c, err := ctx.Root.Resolve(d)
		if err != nil || dup[c] {
			continue
		}
		if st, err := ctx.Root.Stat(c); err != nil || !st.IsDir() {
			continue
		}
		dup[c] = true
		s.dirs = append(s.dirs, c)
	}
	return s
}

// inUnitDir reports whether the canonical guest path p is inside one of
// the unit directories.
func (s *scanner) inUnitDir(p string) bool {
	for _, d := range s.dirs {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// collect walks the unit directories. Masks are collected first so masked
// units in lower-priority directories are skipped.
func (s *scanner) collect() {
	type ent struct {
		dir  string
		prio int
		name string
		mode fs.FileMode
	}
	var all []ent
	real := map[string]int{} // unit name -> priority of its best real file
	for prio, d := range s.dirs {
		ents, err := s.ctx.Root.ReadDir(d)
		if err != nil {
			s.ctx.Note("systemd-units: cannot list %s: %v", d, err)
			continue
		}
		if len(ents) > maxEntries {
			s.ctx.Note("systemd-units: %s has %d entries; only the first %d were looked at", d, len(ents), maxEntries)
			ents = ents[:maxEntries]
		}
		for _, e := range ents {
			all = append(all, ent{d, prio, e.Name(), e.Type()})
			if e.Type()&fs.ModeSymlink != 0 && s.isMaskLink(path.Join(d, e.Name())) {
				if _, ok := s.masked[e.Name()]; !ok {
					s.masked[e.Name()] = prio
				}
			} else if _, ok := real[e.Name()]; !ok && HasUnitType(e.Name()) {
				real[e.Name()] = prio
			}
		}
	}
	for _, e := range all {
		p := path.Join(e.dir, e.name)
		switch {
		case e.mode.IsDir() && IsLinkDir(e.name):
			s.links(p)
		case e.mode.IsDir():
			// Drop-ins do not apply when the unit systemd loads is a mask.
			best, ok := real[strings.TrimSuffix(e.name, ".d")]
			if !ok {
				best = len(s.dirs)
			}
			if u, ok := DropinUnit(e.name); ok && !s.isMasked(u, best) {
				s.dropins(e.dir, p, u)
			}
		case !HasUnitType(e.name) || s.isMasked(e.name, e.prio):
		case e.mode&fs.ModeSymlink != 0:
			s.unitLink(e.dir, p)
		case e.mode.IsRegular():
			s.add(item{path: p, unit: e.name, dir: e.dir})
		}
	}
}

// isMasked reports whether unit name is masked by a link of the same or
// higher priority than prio (an index in s.dirs, 0 being the highest).
func (s *scanner) isMasked(name string, prio int) bool {
	m, ok := s.masked[name]
	return ok && m <= prio
}

func (s *scanner) add(it item) {
	k := it.path + "\x00" + it.target
	if s.seen[k] {
		return
	}
	s.seen[k] = true
	s.items = append(s.items, it)
}

// isMaskLink reports whether p links to /dev/null.
func (s *scanner) isMaskLink(p string) bool {
	t, err := s.ctx.Root.Readlink(p)
	return err == nil && path.Clean(t) == "/dev/null"
}

// unitLink handles a unit file that is a symbolic link. Links to another
// unit directory are aliases (the target is looked at on its own); links
// elsewhere ("systemctl link /opt/app/app.service") are judged by target.
func (s *scanner) unitLink(dir, p string) {
	t, err := s.ctx.Root.Resolve(p)
	if err != nil {
		return
	}
	if t == "/dev/null" || s.inUnitDir(t) {
		return
	}
	if st, err := s.ctx.Root.Stat(t); err != nil || !st.Mode().IsRegular() {
		return // dangling link: systemd ignores it
	}
	s.add(item{path: p, target: t, unit: path.Base(p), dir: dir})
}

// links records dependency links in a .wants/.requires directory. A link
// to a unit file outside the unit directories is judged too.
func (s *scanner) links(dir string) {
	ents, err := s.ctx.Root.ReadDir(dir)
	if err != nil {
		return
	}
	via := path.Base(dir)
	for i, e := range ents {
		if i >= maxEntries {
			break
		}
		name := e.Name()
		p := path.Join(dir, name)
		s.enabled[name] = append(s.enabled[name], via)
		if at := strings.Index(name, "@"); at > 0 {
			if dot := strings.LastIndex(name, "."); dot > at {
				tmpl := name[:at+1] + name[dot:]
				s.enabled[tmpl] = append(s.enabled[tmpl], via)
			}
		}
		if e.Type()&fs.ModeSymlink == 0 || !HasUnitType(name) {
			continue
		}
		t, err := s.ctx.Root.Resolve(p)
		if err != nil || t == "/dev/null" || s.inUnitDir(t) {
			continue
		}
		if st, err := s.ctx.Root.Stat(t); err == nil && st.Mode().IsRegular() {
			s.add(item{path: p, target: t, unit: name, dir: path.Dir(dir)})
		}
	}
}

// dropins records the *.conf files of a drop-in directory.
func (s *scanner) dropins(unitDir, dir, unit string) {
	ents, err := s.ctx.Root.ReadDir(dir)
	if err != nil {
		return
	}
	for i, e := range ents {
		if i >= maxEntries {
			break
		}
		if !strings.HasSuffix(e.Name(), ".conf") || e.IsDir() {
			continue
		}
		p := path.Join(dir, e.Name())
		if e.Type()&fs.ModeSymlink != 0 && s.isMaskLink(p) {
			continue
		}
		s.add(item{path: p, unit: unit, dropin: true, dir: unitDir})
	}
}

// file returns the path whose contents count: the link target, or path.
func (it item) file() string {
	if it.target != "" {
		return it.target
	}
	return it.path
}

// Ownership is the package state of a file.
type Ownership int

const (
	// OwnUnknown: no package database, ownership cannot be told.
	OwnUnknown Ownership = iota
	// OwnNone: not installed by a package.
	OwnNone
	// OwnSame: installed by a package and unchanged (or no digest recorded).
	OwnSame
	// OwnConfEdit: a package configuration file the administrator changed.
	OwnConfEdit
	// OwnChanged: a packaged non-configuration file that changed.
	OwnChanged
)

// Own reports the package state of the file at p, and the owning package.
// Links are followed first: a packaged link (RHEL's /etc/rc.local ->
// rc.d/rc.local) has no digest of its own, and what matters is the file it
// points to.
func Own(ctx *check.Context, p string) (Ownership, string) {
	if !ctx.Pkg.Known() {
		return OwnUnknown, ""
	}
	if c, err := ctx.Root.Resolve(p); err == nil {
		p = c
	}
	r := ctx.Pkg.Verify(p)
	switch r.Status {
	case pkgdb.NotOwned:
		return OwnNone, ""
	case pkgdb.Mismatch:
		if r.File.Conffile {
			return OwnConfEdit, r.File.Pkg
		}
		return OwnChanged, r.File.Pkg
	}
	return OwnSame, r.File.Pkg
}

// ProgramTrusted reports whether a unit's program is installed by a
// package or lives where admins and snapd install software on purpose. The
// second result names the owning package, if any. Bare names are looked up
// in the directories systemd searches.
func ProgramTrusted(ctx *check.Context, prog string) (bool, string) {
	if prog == "" {
		return true, ""
	}
	cands := []string{path.Clean(prog)} // "/opt/../srv/x" is not under /opt
	if !strings.HasPrefix(prog, "/") {
		if strings.Contains(prog, "/") || strings.ContainsAny(prog, "$%") {
			return true, "" // relative or variable: cannot tell, do not judge
		}
		cands = nil
		for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
			cands = append(cands, path.Join(d, prog))
		}
	}
	for _, c := range cands {
		if strings.ContainsAny(c, "$%") {
			return true, "" // specifiers and variables: cannot resolve
		}
		for _, t := range TrustedPrefixes {
			if strings.HasPrefix(c, t) {
				return true, ""
			}
		}
		if f, ok := ctx.Pkg.Lookup(c); ok {
			return true, f.Pkg
		}
		// The program may be a link into a trusted place.
		if r, err := ctx.Root.Resolve(c); err == nil && r != c {
			for _, t := range TrustedPrefixes {
				if strings.HasPrefix(r, t) {
					return true, ""
				}
			}
			if f, ok := ctx.Pkg.Lookup(r); ok {
				return true, f.Pkg
			}
		}
	}
	return false, ""
}

// judge grades one unit file or drop-in.
func (s *scanner) judge(it item) (check.Finding, bool) {
	ctx := s.ctx
	file := it.file()
	b, err := ctx.Root.ReadFileLimit(file, MaxUnitSize)
	if errors.Is(err, sysview.ErrTooLarge) {
		return TooLarge(it.path, file, "systemd unit file", "systemctl cat "+ShellQuote(it.unit)), true
	}
	if err != nil {
		ctx.Note("systemd-units: cannot read %s: %v", file, err)
		return check.Finding{}, false
	}
	own, pkg := Own(ctx, file)
	if own == OwnSame {
		return check.Finding{}, false
	}
	a := Analyze(ctx.Root, ExpandHome(Parse(b), "/root"))
	if it.target != "" && BadLocation(it.target) && a.BadProgram == "" {
		// "systemctl link /dev/shm/.x.service": the unit file itself
		// lives where no installed software keeps files.
		a.BadFile = it.target
	}
	level := a.Level()
	if a.Incomplete && level < heur.Strong {
		return TooLarge(it.path, file, "systemd unit file", "systemctl cat "+ShellQuote(it.unit)), true
	}
	lowDir := it.dir == "/usr/lib/systemd/system" || it.dir == "/lib/systemd/system"
	if own == OwnUnknown && lowDir && level == 0 {
		return check.Finding{}, false
	}

	f := check.Finding{
		Key:         it.path,
		Path:        it.path,
		Fingerprint: check.HashString(string(b), it.target),
		Evidence:    map[string]string{},
		Benign:      "Software installed by hand or by a deployment tool (Docker, a monitoring agent, your own application) often adds its own service.",
	}
	kind := unitKind(it.unit)
	name := it.unit
	what := kind + " " + name
	if it.dropin {
		what = "override " + it.path + " for " + name
		f.Evidence["unit"] = name
		f.Verify = fmt.Sprintf("sudo cat %s; systemctl cat %s", ShellQuote(it.path), ShellQuote(name))
	} else {
		f.Verify = fmt.Sprintf("sudo cat %s; systemctl status %s", ShellQuote(file), ShellQuote(name))
	}
	if it.target != "" {
		f.Evidence["link_target"] = it.target
	}
	if pkg != "" {
		f.Evidence["package"] = pkg
	}
	if !it.dropin {
		f.Evidence["enabled"] = s.enabledState(name)
	}
	if x := a.FirstExec(); x != nil {
		f.Evidence["command"] = Evidence(x.Key + "=" + x.Cmd)
	}
	if a.Trigger != "" {
		f.Evidence["starts"] = a.Trigger
	} else if kind == "timer" || kind == "path unit" || kind == "socket" {
		f.Evidence["starts"] = strings.TrimSuffix(name, path.Ext(name)) + ".service"
	}
	if a.Description != "" {
		f.Evidence["description"] = heur.Truncate(a.Description, 100)
	}

	// Program ownership: the first program that is neither packaged nor in a
	// trusted location.
	untrusted := ""
	if own != OwnUnknown {
		for _, x := range a.Execs {
			ok, ppkg := ProgramTrusted(ctx, x.Program)
			if !ok {
				untrusted = x.Program
				break
			}
			if ppkg != "" && f.Evidence["program_package"] == "" {
				f.Evidence["program_package"] = ppkg
			}
		}
	}
	if untrusted != "" {
		f.Evidence["program"] = untrusted
		f.Evidence["program_package"] = "none"
	}

	switch {
	case level == heur.Strong:
		f.Severity = check.Suspicious
		f.Title = "Suspicious command in systemd " + what
		if a.BadFile != "" && a.BadProgram == "" && a.Preload == "" && heur.Strongest(a.Hits) < heur.Strong {
			f.Title = "systemd " + what + " is a link to a file in a temporary or hidden directory"
		}
		f.Reason = a.Explain() + " Intruders add services like this so their program starts again after every reboot."
		f.Benign = "Rarely legitimate. Check the command; a few hand-written services keep their program in an odd place."
		if a.HitLine != "" {
			f.Evidence["line"] = Evidence(a.HitLine)
		}
	case level == heur.Weak:
		f.Severity = check.Review
		f.Title = "Unusual command in systemd " + what
		f.Reason = a.Explain() + " This is unusual for a service; check that you know what it is."
		if a.HitLine != "" {
			f.Evidence["line"] = Evidence(a.HitLine)
		}
	case own == OwnChanged:
		f.Severity = check.Review
		f.Title = "Packaged systemd " + what + " was changed after installation"
		f.Reason = "The file differs from what package " + pkg + " installed. Packages do not expect this file to be edited, so a change may hide an intruder's command."
		f.Benign = "A manual edit by an administrator, or a damaged package; reinstalling the package restores it."
		f.Verify = VerifyPkgCmd(ctx, file, pkg) + "; " + f.Verify
	case untrusted != "" && it.dropin:
		f.Severity = check.Review
		f.Title = "Override for " + name + " runs a program no package installed"
		f.Reason = "The override " + it.path + " makes " + name + " run " + untrusted + ", which no package installed. Intruders change the command of an existing service to hide among normal ones."
		f.Benign = "An administrator changed how a service starts (custom options or a wrapper script)."
	case untrusted != "":
		f.Severity = check.Review
		f.Title = "systemd " + what + " runs a program no package installed"
		f.Reason = "The " + kind + " starts " + untrusted + ", and neither the " + kind + " nor the program came from a package. Intruders install services like this to survive reboots."
	default:
		f.Severity = check.Info
		switch {
		case own == OwnConfEdit:
			f.Title = "systemd " + what + " was edited (configuration file of " + pkg + ")"
		case it.dropin:
			f.Title = "systemd override " + it.path + " for " + name
		case own == OwnUnknown:
			f.Title = "systemd " + what
		default:
			f.Title = "systemd " + what + " (not from a package)"
		}
		f.Reason = "Listed so that new or changed units are noticed."
	}
	return f, true
}

// enabledState describes whether a unit is pulled in by a dependency link.
func (s *scanner) enabledState(name string) string {
	via := s.enabled[name]
	if len(via) == 0 {
		return "no (no .wants link found)"
	}
	v := append([]string(nil), via...)
	sort.Strings(v)
	return "yes (" + strings.Join(dedupe(v), ", ") + ")"
}

func dedupe(v []string) []string {
	var out []string
	for i, s := range v {
		if i == 0 || s != v[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// unitKind names the unit type in plain words.
func unitKind(name string) string {
	switch path.Ext(name) {
	case ".timer":
		return "timer"
	case ".socket":
		return "socket"
	case ".path":
		return "path unit"
	}
	return "service"
}

// ShellQuote quotes a word for a shell command when it holds anything but
// plain path characters.
func ShellQuote(w string) string { return check.Quote(w) }

// VerifyPkgCmd is the command that compares a packaged file with the package.
func VerifyPkgCmd(ctx *check.Context, p, pkg string) string {
	switch ctx.Pkg.Kind() {
	case "dpkg":
		return "dpkg --verify " + ShellQuote(pkg)
	case "rpm":
		return "rpm -Vf " + ShellQuote(p)
	}
	return "ls -l " + ShellQuote(p)
}

// TooLarge is the finding for a persistence file too large to check: real
// unit files, crontabs and boot scripts are small, and padding a file is a
// way to slip past a size limit. key and p are the reported path, file the
// path that was read (a link target, or p).
func TooLarge(p, file, what, verify string) check.Finding {
	v := "ls -l " + ShellQuote(file)
	if verify != "" {
		v += "; " + verify
	}
	return check.Finding{
		Severity:    check.Review,
		Key:         p,
		Path:        p,
		Title:       "Unusually large " + what + " " + p,
		Reason:      "The file is too large to be checked fully. Files like this are normally a few kilobytes; padding a file is a way to hide a command from scanners.",
		Verify:      v,
		Benign:      "A generated file that grew by mistake (for example a script that appends a line on every run).",
		Evidence:    map[string]string{"file": file},
		Fingerprint: "too-large",
	}
}
