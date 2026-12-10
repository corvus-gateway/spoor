// Package initscripts implements the "init-scripts" check: commands in
// rc.local, and SysV init scripts that no package installed or that were
// changed after installation.
//
// systemd still runs /etc/rc.local (when executable) and SysV scripts in
// /etc/init.d through its compatibility generators, so both remain a simple
// way to start a program at every boot.
package initscripts

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "init-scripts" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "init-scripts",
		Title:     "rc.local and SysV init scripts",
		Attack:    []string{"T1037.004"},
		Tier:      check.TierFile,
		Watch:     []string{"/etc/rc.local", "/etc/rc.d/rc.local", "/etc/init.d", "/etc/rc.d/init.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc5.d", "/etc/rc.d/rc3.d"},
		NeedsProc: false,
	}
}

const (
	// maxScript caps the size of a script that is scanned. The shell has
	// no limit, so the cap is high: padding a script with comments must not
	// hide a command. Larger files are reported as such.
	maxScript = sysview.DefaultMaxRead
	// maxFiles caps the files looked at per directory.
	maxFiles = 2000
)

var (
	rcLocals = []string{"/etc/rc.local", "/etc/rc.d/rc.local"}
	initDirs = []string{"/etc/init.d", "/etc/rc.d/init.d"}
	// runlevelDirs hold S/K links into the init directories.
	runlevelDirs = []string{
		"/etc/rcS.d", "/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d", "/etc/rc6.d",
		"/etc/rc.d/rc0.d", "/etc/rc.d/rc1.d", "/etc/rc.d/rc2.d", "/etc/rc.d/rc3.d", "/etc/rc.d/rc4.d", "/etc/rc.d/rc5.d", "/etc/rc.d/rc6.d",
	}
	// skipNames are helper files in init directories, not services.
	skipNames = map[string]bool{"README": true, "skeleton": true, "functions": true, ".legacy-bootordering": true}
)

// Run looks at rc.local, the init script directories and runlevel links.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if !ctx.Pkg.Known() {
		ctx.Note("init-scripts: no package database found; init scripts are listed without judging who installed them")
	}
	done := map[string]bool{}
	var out []check.Finding
	for _, p := range rcLocals {
		c, err := ctx.Root.Resolve(p)
		if err != nil || done[c] {
			continue
		}
		done[c] = true
		if f, ok := rcLocal(ctx, p); ok {
			out = append(out, f)
		}
	}
	var dirs []string
	for _, d := range initDirs {
		c, err := ctx.Root.Resolve(d)
		if err != nil || done[c] {
			continue
		}
		done[c] = true
		dirs = append(dirs, c)
		ents, err := ctx.Root.ReadDir(d)
		if err != nil {
			continue
		}
		for i, e := range ents {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			if i >= maxFiles {
				ctx.Note("init-scripts: %s has more than %d entries; the rest were skipped", d, maxFiles)
				break
			}
			n := e.Name()
			if strings.HasPrefix(n, ".") || skipNames[n] || e.IsDir() || backupName(n) {
				continue
			}
			p := path.Join(d, n)
			c, err := ctx.Root.Resolve(p)
			if err != nil || done[c] {
				continue
			}
			done[c] = true
			if f, ok := initScript(ctx, p); ok {
				out = append(out, f)
			}
		}
	}
	out = append(out, runlevelLinks(ctx, dirs, done)...)
	return out, nil
}

// backupName reports whether n is a package manager or editor leftover
// that init never runs.
func backupName(n string) bool {
	for _, s := range []string{".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-bak", ".rpmsave", ".rpmnew", ".rpmorig", "~", ".bak", ".orig", ".swp"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// script is a read init script with its heuristic hits.
type script struct {
	data    []byte
	binary  bool // a compiled (ELF) program
	hits    []heur.Hit
	hitLine string
	cmds    []string // effective command lines (rc.local only)
	exec    bool     // has an execute bit
	// incomplete is true when the script held more command text than
	// systemdunits.MaxScanText and the rest was not scanned.
	incomplete bool
}

// readScript reads a script and computes its heuristic hits. Compiled
// programs are marked binary and not scanned.
func readScript(ctx *check.Context, p string) (*script, error) {
	st, err := ctx.Root.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	b, err := ctx.Root.ReadFileLimit(p, maxScript)
	if err != nil {
		return nil, err
	}
	s := &script{data: b, exec: st.Mode()&0o111 != 0, binary: bytes.HasPrefix(b, []byte("\x7fELF"))}
	if s.binary {
		return s, nil
	}
	best := heur.Level(0)
	n := 0
	for _, t := range systemdunits.ScriptLines(b) {
		if n += len(t); n > systemdunits.MaxScanText {
			s.incomplete = true
			break
		}
		if !boilerplate(t) {
			s.cmds = append(s.cmds, t)
		}
		hits := heur.Scan(t)
		if len(hits) == 0 {
			continue
		}
		s.hits = append(s.hits, hits...)
		if lv := heur.Strongest(hits); lv > best {
			best, s.hitLine = lv, t
		}
	}
	return s, nil
}

// boilerplate reports whether an rc.local line does nothing worth noting
// ("exit 0", and the subsystem lock RHEL's default rc.local touches).
func boilerplate(t string) bool {
	switch normalize(t) {
	case "exit", "exit 0", "touch /var/lock/subsys/local", ":", "true":
		return true
	}
	return false
}

func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }

// rcLocal grades /etc/rc.local or /etc/rc.d/rc.local.
func rcLocal(ctx *check.Context, p string) (check.Finding, bool) {
	s, err := readScript(ctx, p)
	if errors.Is(err, sysview.ErrTooLarge) {
		return systemdunits.TooLarge(p, p, "boot script", ""), true
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			ctx.Note("init-scripts: cannot read %s: %v", p, err)
		}
		return check.Finding{}, false
	}
	own, pkg := systemdunits.Own(ctx, p)
	if own == systemdunits.OwnSame {
		return check.Finding{}, false
	}
	level := heur.Strongest(s.hits)
	if s.incomplete && level < heur.Strong {
		return systemdunits.TooLarge(p, p, "boot script", ""), true
	}
	if len(s.cmds) == 0 && !s.binary {
		return check.Finding{}, false // only comments, a shebang and "exit 0"
	}
	f := check.Finding{
		Key:         p,
		Path:        p,
		Verify:      "sudo cat " + systemdunits.ShellQuote(p) + "; ls -l " + systemdunits.ShellQuote(p),
		Benign:      "Older setup guides put firewall rules, mounts or tuning commands in rc.local.",
		Fingerprint: check.HashString(string(s.data)),
		Evidence:    map[string]string{"commands": fmt.Sprint(len(s.cmds))},
	}
	if s.exec {
		f.Evidence["executable"] = "yes (runs at boot)"
	} else {
		f.Evidence["executable"] = "no (does not run at boot until made executable)"
	}
	if len(s.cmds) > 0 {
		f.Evidence["first_command"] = systemdunits.Evidence(s.cmds[0])
	}
	if pkg != "" {
		f.Evidence["package"] = pkg
	}
	switch {
	case level == heur.Strong:
		f.Severity = check.Suspicious
		f.Title = "Suspicious command in " + p
		f.Reason = heur.Describe(s.hits) + ". " + p + " runs as root at every boot, which makes it a classic place for intruders to restart their program."
		f.Benign = "Rarely legitimate."
		f.Evidence["line"] = systemdunits.Evidence(s.hitLine)
	case s.binary:
		f.Severity = check.Review
		f.Title = p + " is a compiled program, not a script"
		f.Reason = p + " is normally a short shell script. A compiled program here runs as root at boot and cannot be read."
	case !s.exec:
		f.Severity = check.Info
		f.Title = p + " has commands but is not executable"
		f.Reason = "It does not run at boot while it is not executable; listed so that a change is noticed."
		if level == heur.Weak {
			f.Evidence["line"] = systemdunits.Evidence(s.hitLine)
		}
	case level == heur.Weak:
		f.Severity = check.Review
		f.Title = "Unusual command in " + p
		f.Reason = heur.Describe(s.hits) + ". " + p + " runs as root at every boot; check that you know what it does."
		f.Evidence["line"] = systemdunits.Evidence(s.hitLine)
	default:
		f.Severity = check.Review
		f.Title = p + " runs " + plural(len(s.cmds), "command") + " at boot"
		f.Reason = "Commands in " + p + " run as root at every boot. Modern systems rarely use it, so intruders use it to restart their program; check that you know every line."
	}
	return f, true
}

func plural(n int, w string) string {
	if n == 1 {
		return "1 " + w
	}
	return fmt.Sprintf("%d %ss", n, w)
}

// initScript grades one file in an init script directory.
func initScript(ctx *check.Context, p string) (check.Finding, bool) {
	own, pkg := systemdunits.Own(ctx, p)
	if own == systemdunits.OwnSame {
		return check.Finding{}, false
	}
	s, err := readScript(ctx, p)
	if errors.Is(err, sysview.ErrTooLarge) {
		return systemdunits.TooLarge(p, p, "init script", ""), true
	}
	if err != nil {
		ctx.Note("init-scripts: cannot read %s: %v", p, err)
		return check.Finding{}, false
	}
	name := path.Base(p)
	level := heur.Strongest(s.hits)
	if s.incomplete && level < heur.Strong {
		return systemdunits.TooLarge(p, p, "init script", ""), true
	}
	f := check.Finding{
		Key:         p,
		Path:        p,
		Verify:      "sudo cat " + systemdunits.ShellQuote(p) + "; ls -l /etc/rc*.d/*" + systemdunits.ShellQuote(name) + " /etc/rc.d/rc*.d/*" + systemdunits.ShellQuote(name) + " 2>/dev/null",
		Benign:      "Old or hand-installed software (control panels, vendor agents) that still ships a SysV init script.",
		Fingerprint: check.HashString(string(s.data)),
		Evidence:    map[string]string{},
	}
	if pkg != "" {
		f.Evidence["package"] = pkg
	}
	if s.hitLine != "" {
		f.Evidence["line"] = systemdunits.Evidence(s.hitLine)
	}
	// A known vendor init script that its package's install script copied
	// from the package's own unchanged files (never a compiled program).
	var v pkgdb.VendorFile
	vendorOK := false
	if own == systemdunits.OwnNone && !s.binary {
		v, vendorOK = pkgdb.VendorCopy(ctx.Pkg, ctx.Root, p)
	}
	switch {
	case level == heur.Strong:
		f.Severity = check.Suspicious
		f.Title = "Suspicious command in init script " + p
		f.Reason = "The script " + lowerFirst(heur.Describe(s.hits)) + ". Init scripts run as root at boot, so intruders hide their program in them."
		f.Benign = "Rarely legitimate."
	case own == systemdunits.OwnChanged:
		f.Severity = check.Review
		f.Title = "Init script " + p + " was changed after installation"
		f.Reason = "The script differs from what package " + pkg + " installed. A changed init script can start an intruder's program as root at boot."
		f.Benign = "A manual edit by an administrator, or a damaged package; reinstalling the package restores it."
		f.Verify = systemdunits.VerifyPkgCmd(ctx, p, pkg) + "; " + f.Verify
	case own == systemdunits.OwnNone && vendorOK:
		f.Evidence["vendor"], f.Evidence["package"], f.Evidence["copy_of"] = v.Vendor, v.Package, v.Template
		f.Severity = check.Info
		f.Title = "Init script " + p + " of the " + v.Vendor + " (copied by package " + v.Package + ")"
		f.Reason = "No package lists this path, but it is an exact copy of " + v.Template + ", an unchanged file of the installed package " + v.Package + ", whose install script copies it here. Listed so that changes are noticed."
		f.Benign = "Installed by the " + v.Vendor + "."
	case own == systemdunits.OwnNone:
		f.Severity = check.Review
		f.Title = "Init script " + p + " was not installed by a package"
		f.Reason = "Scripts in this directory can run as root at boot. Most software now uses systemd units, so an init script nobody installed through the package manager deserves a look."
		if s.binary {
			f.Reason = "This is a compiled program, not a script, and no package installed it. Programs here can run as root at boot."
		}
		if level == heur.Weak {
			f.Reason += " It also " + lowerFirst(heur.Describe(s.hits)) + "."
		}
	case level == heur.Weak:
		f.Severity = check.Review
		f.Title = "Unusual command in init script " + p
		f.Reason = "The script " + lowerFirst(heur.Describe(s.hits)) + ". Init scripts run as root at boot; check that you know what it does."
	default:
		f.Severity = check.Info
		if own == systemdunits.OwnConfEdit {
			f.Title = "Init script " + p + " was edited (configuration file of " + pkg + ")"
			f.Reason = "Debian treats init scripts as configuration files, so edits are allowed; listed so that further changes are noticed."
		} else {
			f.Title = "Init script " + p
			f.Reason = "Listed so that new or changed init scripts are noticed."
		}
	}
	return f, true
}

// runlevelLinks reports S/K links in runlevel directories that point
// outside the init script directories (or are regular files): init runs
// them like any init script. Links into the init directories are covered by
// the scripts themselves.
func runlevelLinks(ctx *check.Context, initDirs []string, done map[string]bool) []check.Finding {
	var out []check.Finding
	seenDir := map[string]bool{}
	for _, d := range runlevelDirs {
		c, err := ctx.Root.Resolve(d)
		if err != nil || seenDir[c] {
			continue
		}
		seenDir[c] = true
		ents, err := ctx.Root.ReadDir(d)
		if err != nil {
			continue
		}
		for i, e := range ents {
			if i >= maxFiles {
				break
			}
			n := e.Name()
			if !(strings.HasPrefix(n, "S") || strings.HasPrefix(n, "K")) {
				continue
			}
			p := path.Join(d, n)
			t, err := ctx.Root.Resolve(p)
			if err != nil {
				continue
			}
			inside := false
			for _, id := range initDirs {
				if strings.HasPrefix(t, id+"/") {
					inside = true
				}
			}
			if inside || done[t] {
				continue
			}
			st, err := ctx.Root.Stat(t)
			if err != nil || !st.Mode().IsRegular() {
				continue // dangling links do nothing
			}
			done[t] = true
			sev := check.Review
			reason := "Init runs this as root when entering the runlevel, but it is not one of the scripts in the init directory."
			if systemdunits.BadLocation(t) {
				sev = check.Suspicious
				reason = "Init runs " + t + " as root at boot, and it lives in a temporary or hidden directory where real software is not installed."
			}
			if s, err := readScript(ctx, t); err == nil && heur.Strongest(s.hits) == heur.Strong {
				sev = check.Suspicious
				reason = "Init runs this as root at boot, and it " + lowerFirst(heur.Describe(s.hits)) + "."
			}
			out = append(out, check.Finding{
				Severity:    sev,
				Key:         "rclink:" + p,
				Path:        p,
				Title:       "Boot link " + p + " starts " + t,
				Reason:      reason,
				Verify:      "ls -l " + systemdunits.ShellQuote(p) + "; sudo cat " + systemdunits.ShellQuote(t),
				Benign:      "A hand-made boot link to a local script, from older setup guides.",
				Evidence:    map[string]string{"target": t},
				Fingerprint: t,
			})
		}
	}
	return out
}

// lowerFirst lower-cases the first letter of s.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
