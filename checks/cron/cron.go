// Package cron implements the "cron" check: cron jobs that download and run
// code, decode hidden payloads, run programs from temporary or hidden
// directories, or that are simply new.
//
// Files that a package installed and that are unchanged are skipped. Jobs
// in user crontabs and in files no package installed are listed as Info, so
// the background watcher reports every new job.
package cron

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
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "cron" check.
type Check struct {
	// uid overrides the owner of at job files by path (tests only: a test
	// cannot create files owned by other accounts).
	uid map[string]int
}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "cron",
		Title:     "Cron and at jobs (download-and-run, base64, temp paths)",
		Attack:    []string{"T1053.003", "T1053.002"},
		Tier:      check.TierFile,
		Watch:     []string{"/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/etc/anacrontab", "/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs"},
		NeedsProc: false,
	}
}

const (
	// maxCrontab caps the size of a crontab that is parsed. Cron has no
	// limit of its own, so the cap is high: padding a file with comments
	// must not hide a job. Larger files are reported as such.
	maxCrontab = sysview.DefaultMaxRead
	// maxScript caps the size of a cron.* script that is scanned.
	maxScript = sysview.DefaultMaxRead
	// maxFiles caps the files looked at per directory.
	maxFiles = 2000
)

// scriptDirs are run by run-parts (or anacron) on a schedule.
var scriptDirs = []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"}

// userDirs hold per-user crontabs: Debian, RHEL, SUSE.
var userDirs = []string{"/var/spool/cron/crontabs", "/var/spool/cron", "/var/spool/cron/tabs"}

// Run reads every crontab and cron script directory.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if !ctx.Pkg.Known() {
		ctx.Note("cron: no package database found; every system cron job is listed")
	}
	r := &run{ctx: ctx, seen: map[string]int{}, files: map[string]bool{}, uidHook: c.uid}
	r.crontab("/etc/crontab", fmtSystem, "")
	r.crontab("/etc/anacrontab", fmtAnacron, "")
	for _, p := range r.list("/etc/cron.d") {
		r.crontab(p, fmtSystem, "")
	}
	for _, d := range userDirs {
		for _, p := range r.list(d) {
			r.crontab(p, fmtUser, path.Base(p))
		}
	}
	for _, d := range scriptDirs {
		for _, p := range r.list(d) {
			if ctx.Err() != nil {
				return r.out, ctx.Err()
			}
			r.script(p)
		}
	}
	r.atJobs()
	return r.out, ctx.Err()
}

// run collects findings of one Run.
type run struct {
	ctx   *check.Context
	out   []check.Finding
	seen  map[string]int  // finding key -> index in out
	files map[string]bool // canonical paths already read

	// For at jobs (at.go).
	uidHook  map[string]int
	users    map[int]sysview.User // by uid; nil until loadUsers
	usersErr bool                 // /etc/passwd could not be read
	uidMin   int
}

// list returns the regular files (or links to them) directly in dir,
// skipping hidden names, which cron and run-parts ignore.
func (r *run) list(dir string) []string {
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for i, e := range ents {
		if i >= maxFiles {
			r.ctx.Note("cron: %s has more than %d entries; the rest were skipped", dir, maxFiles)
			break
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") || e.IsDir() {
			continue
		}
		p := path.Join(dir, n)
		st, err := r.ctx.Root.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// claim reports whether p has not been read yet (by canonical path), so a
// file reached twice ("/var/spool/cron" on Debian holds "crontabs") is read
// once.
func (r *run) claim(p string) bool {
	c, err := r.ctx.Root.Resolve(p)
	if err != nil {
		c = p
	}
	if r.files[c] {
		return false
	}
	r.files[c] = true
	return true
}

// add records a finding, keeping the most severe one per key.
func (r *run) add(f check.Finding) {
	// A crontab can hold any byte (a Redis database dump saved as root's
	// crontab is mostly binary, and cron still runs the lines in it): keep
	// control characters out of what is printed and sent. The key is left
	// as it is, so IDs stay stable.
	f.Title, f.Reason, f.Verify, f.Benign = cleanText(f.Title), cleanText(f.Reason), cleanText(f.Verify), cleanText(f.Benign)
	for k, v := range f.Evidence {
		f.Evidence[k] = cleanText(v)
	}
	if i, ok := r.seen[f.Key]; ok {
		if f.Severity > r.out[i].Severity {
			r.out[i] = f
		}
		return
	}
	r.seen[f.Key] = len(r.out)
	r.out = append(r.out, f)
}

// crontab grades the lines of one crontab. owner is the crontab's user for
// per-user crontabs ("" for system crontabs).
func (r *run) crontab(p string, f format, owner string) {
	if !r.claim(p) {
		return
	}
	b, err := r.ctx.Root.ReadFileLimit(p, maxCrontab)
	if errors.Is(err, sysview.ErrTooLarge) {
		r.add(systemdunits.TooLarge(p, p, "crontab", ""))
		return
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.ctx.Note("cron: cannot read %s: %v", p, err)
		}
		return
	}
	own, pkg := systemdunits.Own(r.ctx, p)
	if own == systemdunits.OwnSame {
		return // exactly what the package installed
	}
	listAll := f == fmtUser || own != systemdunits.OwnChanged
	scanned := 0
	for _, e := range parse(b, f) {
		if r.ctx.Err() != nil {
			return
		}
		if scanned += len(e.Raw); scanned > systemdunits.MaxScanText {
			// Real crontabs hold a few lines; do not let a padded one
			// stall the scan.
			r.add(systemdunits.TooLarge(p, p, "crontab", ""))
			break
		}
		if fd, ok := judgeEntry(p, f, owner, pkg, own, e, listAll); ok {
			r.add(fd)
		}
	}
	if own == systemdunits.OwnChanged {
		r.add(changedFile(r.ctx, p, pkg, "crontab", b))
	}
}

// sensitiveEnv are environment variables that change what every job runs.
var sensitiveEnv = map[string]check.Severity{
	"LD_PRELOAD":      check.Suspicious,
	"LD_AUDIT":        check.Suspicious,
	"LD_LIBRARY_PATH": check.Review,
	"BASH_ENV":        check.Review,
	"ENV":             check.Review,
}

// judgeEntry grades one crontab line. listAll makes jobs without any
// warning sign Info listings instead of being skipped.
func judgeEntry(p string, f format, owner, pkg string, own systemdunits.Ownership, e entry, listAll bool) (check.Finding, bool) {
	fd := check.Finding{
		Key:      "line:" + p + ":" + check.HashString(normalize(e.Raw)),
		Path:     p,
		Evidence: map[string]string{"line_number": fmt.Sprint(e.Line), "line": systemdunits.Evidence(e.Raw)},
		Verify:   verifyCmd(p, f, owner),
	}
	if pkg != "" {
		fd.Evidence["package"] = pkg
	}
	where := "cron file " + p
	if f == fmtUser {
		where = "crontab of user " + owner
		fd.Evidence["user"] = owner
	}

	if e.Env {
		if sev, ok := sensitiveEnv[strings.ToUpper(e.Name)]; ok && e.Value != "" {
			fd.Severity = sev
			fd.Title = e.Name + " is set for every job in " + where
			fd.Reason = e.Name + " changes which code every job in this file loads or runs. Intruders use it to inject their own library or script into normal jobs."
			fd.Benign = "Rare; some old software needs LD_LIBRARY_PATH for its own libraries."
			return fd, true
		}
		hits := heur.Scan(e.Raw)
		if len(hits) == 0 {
			return fd, false
		}
		fd.Severity = levelSeverity(heur.Strongest(hits))
		fd.Title = "Unusual setting " + e.Name + " in " + where
		fd.Reason = heur.Describe(hits) + "."
		fd.Benign = "An administrator's custom PATH or setting."
		return fd, true
	}

	fd.Evidence["schedule"] = e.Schedule
	if e.User != "" {
		fd.Evidence["runs_as"] = e.User
	}
	hits := heur.Scan(e.Cmd)
	level := heur.Strongest(hits)
	switch {
	case level != heur.Strong && strongLocation(e.Cmd) != "":
		loc := strongLocation(e.Cmd)
		fd.Severity = check.Suspicious
		fd.Title = "Cron job runs a program from " + loc + " in " + where
		fd.Reason = "The job starts a program kept in " + loc + ". Installed software and administrators' scripts are not kept there; intruders put their programs there because the place is writable by anyone and easy to overlook."
		fd.Benign = "Very rare; a test job someone forgot to remove."
	case level == heur.Strong:
		fd.Severity = check.Suspicious
		fd.Title = "Suspicious cron job in " + where
		fd.Reason = heur.Describe(hits) + ". Intruders add jobs like this so their program comes back on a schedule or after a reboot."
		fd.Benign = "Rarely legitimate; a few install scripts are run this way by hand-written jobs."
	case level == heur.Weak:
		fd.Severity = check.Review
		fd.Title = "Unusual cron job in " + where
		fd.Reason = heur.Describe(hits) + ". This is unusual for a scheduled job; check that you know what it is."
		fd.Benign = "An administrator's own job that keeps its files in a temporary or hidden directory."
	case f == fmtUser && e.Schedule == "@reboot" && personalLocation(e.Cmd) != "":
		fd.Severity = check.Review
		fd.Title = "Cron job starts a program from " + personalLocation(e.Cmd) + " at every boot (user " + owner + ")"
		fd.Reason = "A @reboot job in a user's crontab starts a program from a home, hidden or temporary directory each time the server boots. Intruders who got into an account often persist this way, without needing root."
		fd.Benign = "A user starting their own tool (a bot, a game server, a tunnel) at boot."
	case !listAll:
		return fd, false
	default:
		fd.Severity = check.Info
		if f == fmtUser {
			fd.Title = "Cron job of user " + owner + ": " + heur.Truncate(e.Cmd, 80)
		} else {
			fd.Title = "Cron job in " + p + ": " + heur.Truncate(e.Cmd, 80)
		}
		fd.Title = systemdunits.Redact(fd.Title)
		fd.Reason = "Listed so that new or changed cron jobs are noticed."
		fd.Benign = "Backups, certificate renewal, cleanup and monitoring jobs."
		if own == systemdunits.OwnConfEdit {
			fd.Reason = "Listed because this cron file of package " + pkg + " was edited; new or changed jobs are noticed."
		}
	}
	return fd, true
}

// personalLocation returns a description of where a command's program
// lives when that is a home, hidden or temporary directory, else "".
func personalLocation(cmd string) string {
	argv := systemdunits.SplitCommand(cmd)
	prog := systemdunits.MainProgram(argv)
	for _, c := range []string{prog, firstWord(argv)} {
		switch {
		case c == "":
		case heur.IsTempPath(c):
			return "a temporary directory"
		case systemdunits.BadLocation(c) || heur.IsHiddenPath(c):
			return "a hidden directory"
		case strings.HasPrefix(c, "/home/"), strings.HasPrefix(c, "/root/"), strings.HasPrefix(c, "~"), strings.HasPrefix(c, "$HOME"), strings.HasPrefix(c, "${HOME}"):
			return "a home directory"
		case !strings.HasPrefix(c, "/") && strings.Contains(c, "/"):
			return "a home directory" // relative paths run from the user's home
		}
	}
	return ""
}

// strongLocation describes where a command's program lives when that place
// is almost never used by legitimate jobs: shared memory (/dev/shm, erased
// at every boot) or a hidden folder inside a temporary directory. Plain
// /tmp/script.sh stays a Review (personalLocation, heur temp-exec).
func strongLocation(cmd string) string {
	argv := systemdunits.SplitCommand(cmd)
	prog := systemdunits.MainProgram(argv)
	for _, c := range []string{prog, firstWord(argv)} {
		if !strings.HasPrefix(c, "/") {
			continue
		}
		c = path.Clean(c)
		switch {
		case strings.HasPrefix(c, "/dev/shm/"), strings.HasPrefix(c, "/run/shm/"):
			return "shared memory (" + path.Dir(c) + ")"
		case heur.IsTempPath(c) && strings.Contains(c, "/."):
			return "a hidden folder in a temporary directory"
		}
	}
	return ""
}

func firstWord(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	return argv[0]
}

func levelSeverity(l heur.Level) check.Severity {
	if l == heur.Strong {
		return check.Suspicious
	}
	return check.Review
}

// verifyCmd is the shell command that shows a crontab.
func verifyCmd(p string, f format, owner string) string {
	if f == fmtUser {
		return "sudo crontab -l -u " + systemdunits.ShellQuote(owner)
	}
	return "sudo cat " + systemdunits.ShellQuote(p)
}

// changedFile reports a packaged non-configuration file that differs from
// the package.
func changedFile(ctx *check.Context, p, pkg, what string, b []byte) check.Finding {
	return check.Finding{
		Severity:    check.Review,
		Key:         "changed:" + p,
		Path:        p,
		Title:       "Packaged " + what + " " + p + " was changed after installation",
		Reason:      "The file differs from what package " + pkg + " installed, and packages do not expect it to be edited. A change may hide an intruder's command.",
		Verify:      systemdunits.VerifyPkgCmd(ctx, p, pkg) + "; sudo cat " + systemdunits.ShellQuote(p),
		Benign:      "A manual edit by an administrator, or a damaged package; reinstalling the package restores it.",
		Evidence:    map[string]string{"package": pkg},
		Fingerprint: check.HashString(string(b)),
	}
}

// script grades a file in /etc/cron.{hourly,daily,weekly,monthly}.
func (r *run) script(p string) {
	if !r.claim(p) {
		return
	}
	own, pkg := systemdunits.Own(r.ctx, p)
	if own == systemdunits.OwnSame {
		return
	}
	dir := path.Dir(p)
	fd := check.Finding{
		Key:      p,
		Path:     p,
		Verify:   "sudo cat " + systemdunits.ShellQuote(p),
		Evidence: map[string]string{},
		Benign:   "Backup, cleanup or monitoring scripts an administrator or a hand-installed tool added.",
	}
	if pkg != "" {
		fd.Evidence["package"] = pkg
	}
	b, err := r.ctx.Root.ReadFileLimit(p, maxScript)
	if errors.Is(err, sysview.ErrTooLarge) {
		r.add(systemdunits.TooLarge(p, p, "cron script", ""))
		return
	}
	if err != nil {
		r.ctx.Note("cron: cannot read %s: %v", p, err)
		return
	}
	fd.Fingerprint = check.HashString(string(b))
	if st, err := r.ctx.Root.Stat(p); err == nil && st.Mode()&0o111 == 0 {
		fd.Evidence["executable"] = "no (run-parts skips it)"
	}
	if strings.Contains(path.Base(p), ".") && r.ctx.Pkg.Kind() == "dpkg" {
		fd.Evidence["note"] = "Debian's run-parts skips names containing a dot"
	}

	binary := bytes.HasPrefix(b, []byte("\x7fELF"))
	var hits []heur.Hit
	hitLine := ""
	complete := true
	if !binary {
		hits, hitLine, complete = systemdunits.ScanScript(b)
	}
	level := heur.Strongest(hits)
	if !complete && level < heur.Strong {
		r.add(systemdunits.TooLarge(p, p, "cron script", ""))
		return
	}
	if hitLine != "" {
		fd.Evidence["line"] = systemdunits.Evidence(hitLine)
	}
	switch {
	case level == heur.Strong:
		fd.Severity = check.Suspicious
		fd.Title = "Suspicious script in " + dir + ": " + path.Base(p)
		fd.Reason = "The script " + lowerFirst(heur.Describe(hits)) + ". Scripts here run automatically as root on a schedule, so intruders hide their program in them."
		fd.Benign = "Rarely legitimate."
	case own == systemdunits.OwnChanged:
		fd = mergeChanged(fd, changedFile(r.ctx, p, pkg, "cron script", b))
	case level == heur.Weak:
		fd.Severity = check.Review
		fd.Title = "Unusual command in cron script " + p
		fd.Reason = heur.Describe(hits) + ". Scripts here run as root on a schedule; check that you know what it is."
	case binary && own == systemdunits.OwnNone:
		fd.Severity = check.Review
		fd.Title = "Compiled program in " + dir + ": " + path.Base(p)
		fd.Reason = "Files here are normally short shell scripts. A compiled program that no package installed runs as root on a schedule and cannot be read; check where it came from."
		fd.Benign = "A vendor tool that installs a binary directly into the cron directory (rare)."
	default:
		fd.Severity = check.Info
		switch own {
		case systemdunits.OwnConfEdit:
			fd.Title = "Cron script " + p + " was edited (configuration file of " + pkg + ")"
		case systemdunits.OwnNone:
			fd.Title = "Cron script " + p + " (not from a package)"
		default:
			fd.Title = "Cron script " + p
		}
		fd.Reason = "Listed so that new or changed scheduled scripts are noticed."
	}
	r.add(fd)
}

// mergeChanged turns a script finding into the "changed after
// installation" finding, keeping its evidence.
func mergeChanged(fd, ch check.Finding) check.Finding {
	for k, v := range fd.Evidence {
		ch.Evidence[k] = v
	}
	ch.Key = fd.Key
	ch.Fingerprint = fd.Fingerprint
	return ch
}

// lowerFirst lower-cases the first letter of s.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// cleanText replaces control characters, bytes that are not text and
// Unicode direction overrides (which could rewrite a terminal line or
// disguise text) with "?".
func cleanText(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '\t':
			return ' '
		case c < 0x20, c == 0x7f, c >= 0x80 && c < 0xa0, c == 0xfffd:
			return '?'
		case c >= 0x202a && c <= 0x202e, c >= 0x2066 && c <= 0x2069, c == 0x200e, c == 0x200f, c == 0x061c:
			return '?'
		}
		return c
	}, s)
}
