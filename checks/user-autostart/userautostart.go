// Package userautostart implements the "user-autostart" check: per-user
// systemd units and desktop autostart entries.
//
// A user unit starts a program whenever the user logs in, or at boot when
// lingering is enabled for the user, without any root rights. That makes it
// a favourite of intruders who only got into one account. On servers such
// entries are rare, so each one is reported for review.
package userautostart

import (
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "user-autostart" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "user-autostart",
		Title:     "Per-user systemd units and desktop autostart entries",
		Attack:    []string{"T1543.002", "T1547.013"},
		Tier:      check.TierFile,
		Watch:     []string{"~/.config/systemd/user", "~/.config/systemd/user/*.wants", "~/.config/systemd/user.control", "~/.local/share/systemd/user", "~/.config/autostart", "/etc/xdg/autostart", "/etc/systemd/user", "/etc/xdg/systemd/user", "/usr/local/share/systemd/user", "/usr/local/lib/systemd/user", "/var/lib/systemd/linger"},
		NeedsProc: false,
	}
}

const (
	// maxFiles caps the entries looked at per directory tree.
	maxFiles = 2000
	// maxDepth: unit dir / foo.service.d / x.conf; deeper directories are
	// not read by systemd.
	maxDepth = 1
)

// homeUnitDirs are the per-user unit directories inside a home.
// ".control" is where "systemctl --user set-property" writes; it is in the
// search path too.
var homeUnitDirs = []string{".config/systemd/user", ".config/systemd/user.control", ".local/share/systemd/user"}

// systemUserDirs hold user units installed for every user. Packaged files
// are skipped; the rest is reported.
// /etc/xdg/systemd/user is a link to /etc/systemd/user on Debian; it is
// read once.
var systemUserDirs = []string{"/etc/systemd/user", "/etc/xdg/systemd/user", "/run/systemd/user", "/usr/local/share/systemd/user", "/usr/local/lib/systemd/user"}

// packagedUserDirs hold packaged user units; links into them only enable a
// packaged unit.
var packagedUserDirs = []string{"/usr/lib/systemd/user", "/lib/systemd/user", "/usr/share/systemd/user"}

// Run looks at every home directory and the system-wide user directories.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, seen: map[string]bool{}, dirs: map[string]bool{}, linger: lingering(ctx)}
	for _, h := range ctx.Root.Homes() {
		if ctx.Err() != nil {
			return r.out, ctx.Err()
		}
		var names []string
		for _, u := range h.Users {
			names = append(names, u.Name)
		}
		if len(names) == 0 {
			names = []string{path.Base(h.Dir)}
		}
		o := owner{home: h.Dir, users: names}
		for _, d := range homeUnitDirs {
			r.unitTree(path.Join(h.Dir, d), &o)
		}
		r.autostart(path.Join(h.Dir, ".config/autostart"), &o)
	}
	if !ctx.Pkg.Known() {
		ctx.Note("user-autostart: no package database found; entries in /etc are listed without judging who installed them")
	}
	for _, d := range systemUserDirs {
		r.unitTree(d, nil)
	}
	r.autostart("/etc/xdg/autostart", nil)
	return r.out, ctx.Err()
}

// owner is the account a home directory belongs to; nil means the entry
// applies to every user (/etc).
type owner struct {
	home  string
	users []string
}

func (o *owner) String() string {
	if o == nil {
		return "every user"
	}
	return "user " + strings.Join(o.users, ", ")
}

type run struct {
	ctx    *check.Context
	out    []check.Finding
	seen   map[string]bool
	dirs   map[string]bool // canonical directories already read
	linger map[string]bool
}

// lingering returns the users whose units start at boot without a login.
func lingering(ctx *check.Context) map[string]bool {
	out := map[string]bool{}
	ents, err := ctx.Root.ReadDir("/var/lib/systemd/linger")
	if err != nil {
		return out
	}
	for _, e := range ents {
		out[e.Name()] = true
	}
	return out
}

func (r *run) lingerState(o *owner) string {
	if o == nil {
		return ""
	}
	for _, u := range o.users {
		if r.linger[u] {
			return "yes (" + u + "'s units start at boot, without a login)"
		}
	}
	return "no (starts when the user logs in)"
}

// item is a unit file, drop-in or autostart entry to judge.
type item struct {
	path    string
	target  string // link target, when path is a link to a file elsewhere
	unit    string
	dropin  bool
	desktop bool
	enabled []string
}

// unitTree collects units, drop-ins and dependency links under a user unit
// directory and judges them.
func (r *run) unitTree(dir string, o *owner) {
	st, err := r.ctx.Root.Stat(dir)
	if err != nil || !st.IsDir() {
		return
	}
	canonDir, err := r.ctx.Root.Resolve(dir)
	if err != nil || r.dirs[canonDir] {
		return
	}
	r.dirs[canonDir] = true
	enabled := map[string][]string{}
	var items []item
	n := 0
	_ = r.ctx.Root.Walk(dir, sysview.WalkOptions{MaxDepth: maxDepth}, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == canonDir {
			return nil
		}
		if n++; n > maxFiles {
			r.ctx.Note("user-autostart: more than %d entries under %s; the rest were skipped", maxFiles, dir)
			return fs.SkipAll
		}
		if r.ctx.Err() != nil {
			return fs.SkipAll
		}
		// Report guest paths under the directory as named (not resolved).
		p = path.Join(dir, strings.TrimPrefix(p, canonDir+"/"))
		rel := strings.TrimPrefix(p, dir+"/")
		parent, name := path.Split(rel)
		parent = strings.TrimSuffix(parent, "/")
		switch {
		case d.IsDir():
			return nil
		case parent == "" && systemdunits.HasUnitType(name):
			if it, ok := r.linkOrFile(p, name, canonDir); ok {
				items = append(items, it)
			}
		case parent != "" && systemdunits.IsLinkDir(parent) && !strings.Contains(parent, "/"):
			enabled[name] = append(enabled[name], parent)
			if d.Type()&fs.ModeSymlink == 0 || !systemdunits.HasUnitType(name) {
				return nil
			}
			if it, ok := r.linkOrFile(p, name, canonDir); ok && it.target != "" {
				items = append(items, it)
			}
		case parent != "" && !strings.Contains(parent, "/") && strings.HasSuffix(name, ".conf"):
			if u, ok := systemdunits.DropinUnit(parent); ok {
				if d.Type()&fs.ModeSymlink != 0 && r.isMask(p) {
					return nil
				}
				items = append(items, item{path: p, unit: u, dropin: true})
			}
		}
		return nil
	})
	for _, it := range items {
		if !it.dropin {
			it.enabled = enabled[it.unit]
		}
		if f, ok := r.judge(it, o); ok {
			r.out = append(r.out, f)
		}
	}
}

func (r *run) isMask(p string) bool {
	t, err := r.ctx.Root.Readlink(p)
	return err == nil && path.Clean(t) == "/dev/null"
}

// linkOrFile turns a unit path into an item. Masks, dangling links and
// links into unit directories (aliases, enabling a packaged unit) are
// skipped; links elsewhere are judged by their target.
func (r *run) linkOrFile(p, name, canonDir string) (item, bool) {
	st, err := r.ctx.Root.Lstat(p)
	if err != nil {
		return item{}, false
	}
	if st.Mode()&fs.ModeSymlink == 0 {
		return item{path: p, unit: name}, st.Mode().IsRegular()
	}
	if r.isMask(p) {
		return item{}, false
	}
	t, err := r.ctx.Root.Resolve(p)
	if err != nil {
		return item{}, false
	}
	if strings.HasPrefix(t, canonDir+"/") {
		return item{}, false
	}
	for _, d := range append(append([]string(nil), packagedUserDirs...), systemUserDirs...) {
		if c, err := r.ctx.Root.Resolve(d); err == nil && strings.HasPrefix(t, c+"/") {
			return item{}, false
		}
	}
	if ts, err := r.ctx.Root.Stat(t); err != nil || !ts.Mode().IsRegular() {
		return item{}, false
	}
	return item{path: p, target: t, unit: name}, true
}

// autostart judges the *.desktop files of an autostart directory.
func (r *run) autostart(dir string, o *owner) {
	canonDir, err := r.ctx.Root.Resolve(dir)
	if err != nil || r.dirs[canonDir] {
		return
	}
	r.dirs[canonDir] = true
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		return
	}
	for i, e := range ents {
		if i >= maxFiles {
			break
		}
		if !strings.HasSuffix(e.Name(), ".desktop") || e.IsDir() {
			continue
		}
		p := path.Join(dir, e.Name())
		if st, err := r.ctx.Root.Stat(p); err != nil || !st.Mode().IsRegular() {
			continue
		}
		if f, ok := r.judge(item{path: p, unit: e.Name(), desktop: true}, o); ok {
			r.out = append(r.out, f)
		}
	}
}

// judge grades one entry. o is nil for system-wide entries.
func (r *run) judge(it item, o *owner) (check.Finding, bool) {
	ctx := r.ctx
	file := it.path
	if it.target != "" {
		file = it.target
	}
	if r.seen[it.path] {
		return check.Finding{}, false
	}
	r.seen[it.path] = true
	b, err := ctx.Root.ReadFileLimit(file, systemdunits.MaxUnitSize)
	if errors.Is(err, sysview.ErrTooLarge) {
		return systemdunits.TooLarge(it.path, file, "autostart file", ""), true
	}
	if err != nil {
		ctx.Note("user-autostart: cannot read %s: %v", file, err)
		return check.Finding{}, false
	}
	own, pkg := systemdunits.OwnUnknown, ""
	if o == nil {
		own, pkg = systemdunits.Own(ctx, file)
		if own == systemdunits.OwnSame {
			return check.Finding{}, false
		}
	}
	entries := systemdunits.Parse(b)
	home := "/home/user" // any user's home, for entries in /etc
	if o != nil {
		home = o.home
	}
	a := systemdunits.Analyze(ctx.Root, systemdunits.ExpandHome(entries, home))
	if it.target != "" && systemdunits.BadLocation(it.target) && a.BadProgram == "" {
		a.BadFile = it.target
	}
	if a.Incomplete && a.Level() < heur.Strong {
		return systemdunits.TooLarge(it.path, file, "autostart file", ""), true
	}
	disabled := it.desktop && desktopDisabled(entries)

	f := check.Finding{
		Key:         it.path,
		Path:        it.path,
		Fingerprint: check.HashString(string(b), it.target),
		Evidence:    map[string]string{},
		Benign:      "Desktop applications, rootless Podman containers, Syncthing, or a user's own background program.",
	}
	what := "user systemd " + kindName(it.unit) + " " + it.unit
	switch {
	case it.desktop:
		what = "desktop autostart entry " + it.unit
	case it.dropin:
		what = "user systemd override " + path.Base(it.path) + " for " + it.unit
	}
	if o != nil {
		f.Evidence["user"] = strings.Join(o.users, ", ")
	}
	f.Evidence["applies_to"] = o.String()
	if it.target != "" {
		f.Evidence["link_target"] = it.target
	}
	if pkg != "" {
		f.Evidence["package"] = pkg
	}
	if x := a.FirstExec(); x != nil {
		f.Evidence["command"] = systemdunits.Evidence(x.Key + "=" + x.Cmd)
	}
	if a.Trigger != "" {
		f.Evidence["starts"] = a.Trigger
	}
	if !it.desktop {
		if l := r.lingerState(o); l != "" {
			f.Evidence["linger"] = l
		}
		if !it.dropin {
			if len(it.enabled) > 0 {
				v := append([]string(nil), it.enabled...)
				sort.Strings(v)
				f.Evidence["enabled"] = "yes (" + strings.Join(v, ", ") + ")"
			} else {
				f.Evidence["enabled"] = "no (no .wants link found)"
			}
		}
	}
	if disabled {
		f.Evidence["disabled"] = "yes (Hidden=true or X-GNOME-Autostart-enabled=false)"
	}
	f.Verify = verifyCmd(it, o, file)
	subject := "for " + o.String()

	level := a.Level()
	switch {
	case level == heur.Strong:
		f.Severity = check.Suspicious
		f.Title = "Suspicious command in " + what + " " + subject
		f.Reason = a.Explain() + " Intruders who get into an account use per-user autostart to restart their program without root rights."
		f.Benign = "Rarely legitimate."
		if a.HitLine != "" {
			f.Evidence["line"] = systemdunits.Evidence(a.HitLine)
		}
	case disabled:
		f.Severity = check.Info
		f.Title = "Disabled " + what + " " + subject
		f.Reason = "The entry is switched off; listed so that a change is noticed."
	case o == nil && own == systemdunits.OwnUnknown && level == 0:
		f.Severity = check.Info
		f.Title = strings.ToUpper(what[:1]) + what[1:] + " " + subject
		f.Reason = "Listed so that new or changed entries are noticed."
	case o == nil && own == systemdunits.OwnConfEdit && level == 0:
		f.Severity = check.Info
		f.Title = strings.ToUpper(what[:1]) + what[1:] + " was edited (configuration file of " + pkg + ")"
		f.Reason = "Listed so that further changes are noticed."
	default:
		f.Severity = check.Review
		f.Reason = "It starts a program automatically " + whenText(it, o, r) + ". This is rare on servers; intruders who get into an account use it to come back without root rights."
		switch {
		case o == nil && own == systemdunits.OwnChanged:
			f.Title = "Packaged " + what + " was changed after installation"
			f.Reason = "The file differs from what package " + pkg + " installed; it starts a program for every user."
		case o == nil && own == systemdunits.OwnNone:
			f.Title = strings.ToUpper(what[:1]) + what[1:] + " for every user was not installed by a package"
		default:
			f.Title = strings.ToUpper(what[:1]) + what[1:] + " " + subject
		}
		if level == heur.Weak {
			f.Reason = a.Explain() + " " + f.Reason
			if a.HitLine != "" {
				f.Evidence["line"] = systemdunits.Evidence(a.HitLine)
			}
		}
	}
	return f, true
}

// whenText says when an entry starts its program.
func whenText(it item, o *owner, r *run) string {
	if it.desktop {
		return "when a user logs in to a desktop session"
	}
	if o != nil && strings.HasPrefix(r.lingerState(o), "yes") {
		return "at boot (lingering is on for this user)"
	}
	return "when the user logs in"
}

// desktopDisabled reports whether a .desktop entry is switched off.
func desktopDisabled(es []systemdunits.Entry) bool {
	for _, e := range es {
		if e.Section != "Desktop Entry" {
			continue
		}
		v := strings.ToLower(e.Value)
		if (e.Key == "Hidden" && v == "true") || (e.Key == "X-GNOME-Autostart-enabled" && v == "false") {
			return true
		}
	}
	return false
}

func kindName(unit string) string {
	switch path.Ext(unit) {
	case ".timer":
		return "timer"
	case ".socket":
		return "socket"
	case ".path":
		return "path unit"
	}
	return "service"
}

// verifyCmd shows the entry and, for user units, which users linger.
func verifyCmd(it item, o *owner, file string) string {
	c := "sudo cat " + systemdunits.ShellQuote(file)
	if it.target != "" {
		c = "ls -l " + systemdunits.ShellQuote(it.path) + "; " + c
	}
	if o != nil && !it.desktop {
		c += "; ls -la " + systemdunits.ShellQuote(path.Dir(it.path)) + "; ls /var/lib/systemd/linger/"
	}
	return c
}
