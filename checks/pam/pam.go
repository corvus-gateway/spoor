// Package pam implements the "pam" check: PAM modules and configuration.
//
// PAM modules run inside login, sshd, su and sudo and see every password
// typed there. Intruders drop a module of their own (or replace
// pam_unix.so) to log passwords or accept a secret master password, or add
// "auth sufficient pam_permit.so" so that any password works. This check
// parses /etc/pam.d, /usr/lib/pam.d and /etc/pam.conf, resolves every module
// to its file and asks the package database whether each file in the PAM
// module directories is the one a package installed.
package pam

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
)

func init() { check.Register(Check{}) }

// Check is the "pam" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "pam",
		Title:  "PAM modules and configuration",
		Attack: []string{"T1556.003"},
		Tier:   check.TierFile,
		Watch: []string{"/etc/pam.d", "/etc/pam.conf", "/usr/lib/pam.d",
			"/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
			"/lib/*/security", "/usr/lib/*/security"},
		NeedsProc: false,
	}
}

const (
	// maxConf caps how much of a PAM configuration file is read. Real files
	// are a few KiB; a larger one is reported instead of being skipped, so
	// padding cannot hide a rule.
	maxConf = 1 << 20
	// maxFiles caps the files read from one directory. Login services are
	// always read, whatever their place in the listing.
	maxFiles = 5000
	// maxExternal caps the included files read from outside the PAM
	// directories.
	maxExternal = 100
	// maxHash caps the size of a module that is hashed.
	maxHash = 64 << 20
	// maxScript caps the size of a pam_exec script that is read.
	maxScript = 256 << 10
	// maxRefs caps the references listed in evidence.
	maxRefs = 5
)

// confDirs hold per-service PAM files; the first directory wins for a
// service present in both.
var confDirs = []string{"/etc/pam.d", "/usr/lib/pam.d"}

// modulePatterns are the directories PAM loads modules from by name.
var modulePatterns = []string{
	"/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
	"/lib/*/security", "/usr/lib/*/security",
}

// loginServices are stacks used to log in or to become another user.
// "auth sufficient pam_permit.so" in them (or in a file they include)
// means any password works.
var loginServices = map[string]bool{
	"common-auth": true, "system-auth": true, "password-auth": true,
	"sshd": true, "login": true, "su": true, "su-l": true, "sudo": true, "sudo-i": true,
	"remote": true, "other": true, "cockpit": true, "polkit-1": true,
	"gdm-password": true, "lightdm": true, "sddm": true, "xrdp-sesman": true, "vsftpd": true,
}

// Run reads the PAM configuration and the module directories.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if !ctx.Pkg.Known() {
		ctx.Note("pam: no package database found; module files cannot be checked against packages")
	}
	r := &run{ctx: ctx, modules: map[string]*module{}, files: map[string][]entry{}}
	r.stdDirs()
	r.readConfig()
	if ctx.Err() != nil {
		return r.out, ctx.Err()
	}
	login := r.reachable(loginServices)
	daemon := r.reachable(rootDaemonServices)
	for _, f := range r.order {
		for _, e := range r.files[f] {
			r.entry(e, login[f] || (e.service != "" && loginServices[e.service]),
				daemon[f] || (e.service != "" && rootDaemonServices[e.service]))
		}
	}
	r.listModuleDirs()
	r.judgeModules()
	return r.out, ctx.Err()
}

// run collects the findings of one Run.
type run struct {
	ctx     *check.Context
	out     []check.Finding
	dirs    []string        // existing module directories, canonical, deduplicated
	dirSet  map[string]bool // same as a set
	files   map[string][]entry
	order   []string // files in reading order
	modules map[string]*module
	missing map[string][]string // module name -> references
}

// module is one PAM module file.
type module struct {
	path    string   // guest path as found
	refs    []string // "file:line" references
	listed  bool     // found by listing a module directory
	outside bool     // referenced by a path outside the module directories
	res     pkgdb.Result
	sha     string
	linkOK  bool // an unpackaged link to a packaged, unchanged module
}

// stdDirs finds the module directories that exist.
func (r *run) stdDirs() {
	r.dirSet = map[string]bool{}
	for _, pat := range modulePatterns {
		var cands []string
		if strings.Contains(pat, "*") {
			cands, _ = r.ctx.Root.Glob(pat)
		} else {
			cands = []string{pat}
		}
		for _, c := range cands {
			st, err := r.ctx.Root.Stat(c)
			if err != nil || !st.IsDir() {
				continue
			}
			canon, err := r.ctx.Root.Resolve(c)
			if err != nil || r.dirSet[canon] {
				continue
			}
			r.dirSet[canon] = true
			r.dirs = append(r.dirs, canon)
		}
	}
}

// readConfig parses /etc/pam.conf, the per-service files and the files
// they include from elsewhere.
func (r *run) readConfig() {
	r.readFile("/etc/pam.conf", true)
	seen := map[string]bool{}
	for _, d := range confDirs {
		ents, err := r.ctx.Root.ReadDir(d)
		if err != nil {
			continue
		}
		skipped := 0
		for i, e := range ents {
			if e.IsDir() || seen[e.Name()] {
				continue
			}
			if i >= maxFiles && !loginServices[e.Name()] && !rootDaemonServices[e.Name()] {
				skipped++
				continue
			}
			seen[e.Name()] = true
			r.readFile(path.Join(d, e.Name()), false)
		}
		if skipped > 0 {
			r.ctx.Note("pam: %s has more than %d entries; %d were skipped", d, maxFiles, skipped)
		}
	}
	r.readIncluded()
}

// readIncluded reads files that rules include from outside /etc/pam.d and
// /usr/lib/pam.d ("auth include /opt/x/pam", "@include ../../tmp/x"). PAM
// follows such paths, so their rules are judged like the others and the
// include itself is reported.
func (r *run) readIncluded() {
	done := map[string]bool{}
	for n := 0; n < maxExternal; {
		var todo []entry
		for _, f := range r.order {
			for _, e := range r.files[f] {
				if e.include == "" {
					continue
				}
				p, outside := r.includeTarget(e.include)
				if !outside || done[p] {
					continue
				}
				done[p] = true
				todo = append(todo, e)
			}
		}
		if len(todo) == 0 {
			return
		}
		for _, e := range todo {
			if n >= maxExternal || r.ctx.Err() != nil {
				return
			}
			n++
			p, _ := r.includeTarget(e.include)
			if _, ok := r.files[p]; !ok {
				r.readFile(p, false)
			}
			r.outsideInclude(e, p)
		}
	}
}

// includeTarget resolves an included name to a guest path, the way libpam
// does: an absolute path is used as given, a relative one is looked up in
// /etc/pam.d, then /usr/lib/pam.d. outside is true when the file is not in
// one of those directories.
func (r *run) includeTarget(name string) (p string, outside bool) {
	if strings.HasPrefix(name, "/") {
		p = path.Clean(name)
	} else {
		p = path.Join(confDirs[0], name)
		for _, d := range confDirs {
			c := path.Join(d, name)
			if _, ok := r.files[c]; ok {
				p = c
				break
			}
		}
	}
	d := path.Dir(p)
	return p, d != confDirs[0] && d != confDirs[1]
}

// outsideInclude reports a rule that includes a file from outside the PAM
// configuration directories.
func (r *run) outsideInclude(e entry, p string) {
	f := check.Finding{
		Severity: check.Review,
		Key:      "include:" + e.file + ":" + p,
		Path:     e.file,
		Title:    "PAM configuration " + e.file + " includes " + p + ", which is outside /etc/pam.d",
		Verify:   fmt.Sprintf("sudo sed -n '%dp' %s; sudo cat %s", e.line, check.Quote(e.file), check.Quote(p)),
		Benign:   "Third-party software that keeps its PAM rules in its own directory.",
		Evidence: map[string]string{"line": heur.Truncate(redact(e.raw), 200), "line_number": fmt.Sprint(e.line), "included": p},
	}
	why := "PAM rules normally live in /etc/pam.d; rules pulled in from another place are easy to overlook."
	var bad []string
	if b, err := r.ctx.Root.ReadFileLimit(p, maxConf); err == nil {
		f.Fingerprint = check.HashString(string(b))
	} else {
		bad = append(bad, "the included file does not exist or cannot be read")
	}
	switch {
	case heur.IsTempPath(p):
		bad = append(bad, "it is in a temporary directory")
	case hasHidden(p):
		bad = append(bad, "it is in a hidden location")
	}
	if r.ctx.Pkg.Known() && f.Fingerprint != "" && !r.ctx.Pkg.Owned(p) {
		bad = append(bad, "no package installed it")
	}
	if len(bad) > 0 {
		f.Severity = check.Suspicious
		why += " This one is suspicious because " + strings.Join(bad, ", ") + "."
	}
	f.Reason = why
	r.out = append(r.out, f)
}

// readFile parses one PAM file and lists it when no package installed it
// or it was edited.
func (r *run) readFile(p string, pamConf bool) {
	st, err := r.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.ctx.Note("pam: cannot read %s: %v", p, err)
		}
		return
	}
	b, truncated, err := readHead(r.ctx, p, maxConf)
	if err != nil {
		r.ctx.Note("pam: cannot read %s: %v", p, err)
		return
	}
	r.files[p] = parse(p, b, pamConf)
	r.order = append(r.order, p)
	if truncated {
		r.out = append(r.out, check.Finding{
			Severity: check.Suspicious,
			Key:      "large:" + p,
			Path:     p,
			Title:    "PAM configuration file " + p + " is unusually large",
			Reason:   fmt.Sprintf("PAM files are normally a few kilobytes; this one is %d bytes, so only its first part was checked. Padding a file is a way to hide a rule from tools that read only the start.", st.Size()),
			Verify:   "ls -la " + check.Quote(p) + "; sudo grep -v '^[[:space:]]*#' " + check.Quote(p) + " | grep -v '^[[:space:]]*$' | head -50",
			Benign:   "Very rare; a configuration file that was accidentally filled with data.",
			Evidence: map[string]string{"size": fmt.Sprint(st.Size())},
		})
	}
	if !r.ctx.Pkg.Known() {
		return
	}
	res := r.ctx.Pkg.Verify(p)
	if res.Status == pkgdb.NotOwned {
		// A link to a packaged file holds what the package installed.
		if st, err := r.ctx.Root.Lstat(p); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			if target, err := r.ctx.Root.Resolve(p); err == nil && target != p {
				if tr := r.ctx.Pkg.Verify(target); tr.Status != pkgdb.NotOwned {
					res = tr
				}
			}
		}
	}
	switch {
	case res.Status == pkgdb.NotOwned && !r.generated(p, b):
		r.out = append(r.out, check.Finding{
			Severity:    check.Info,
			Key:         "file:" + p,
			Path:        p,
			Title:       "PAM configuration file " + p + " was not installed by a package",
			Reason:      "Listed so that new or changed PAM configuration is noticed.",
			Verify:      "cat " + check.Quote(p),
			Benign:      "Software installed outside the package manager, or a file an administrator wrote.",
			Fingerprint: check.HashString(string(b)),
		})
	case res.Status == pkgdb.Mismatch && !r.generated(p, b):
		r.out = append(r.out, check.Finding{
			Severity:    check.Info,
			Key:         "file:" + p,
			Path:        p,
			Title:       "PAM configuration file " + p + " was changed from the package's version",
			Reason:      "Listed so that further changes to PAM configuration are noticed.",
			Verify:      "cat " + check.Quote(p),
			Benign:      "An administrator enabled two-factor login, LDAP or account lockout.",
			Evidence:    map[string]string{"package": res.File.Pkg},
			Fingerprint: check.HashString(string(b)),
		})
	}
}

// readHead reads at most max bytes of a regular file; truncated is true
// when the file is longer.
func readHead(ctx *check.Context, p string, max int64) (b []byte, truncated bool, err error) {
	f, err := ctx.Root.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > max {
		return b[:max], true, nil
	}
	return b, false, nil
}

// generatedNames are the files that the distribution's configuration tools
// write and no package owns: Debian's pam-auth-update (common-*) and RHEL's
// authselect (system-auth, password-auth, ..., links into /etc/authselect).
var generatedNames = map[string]bool{
	"common-auth": true, "common-account": true, "common-password": true,
	"common-session": true, "common-session-noninteractive": true,
	"system-auth": true, "password-auth": true, "fingerprint-auth": true,
	"smartcard-auth": true, "postlogin": true, "switchable-auth": true,
}

// generated reports whether a PAM file was written by the distribution's
// own configuration tool (Debian pam-auth-update, RHEL authselect). Only
// the files these tools write count (the names above, or a link into
// /etc/authselect), so a new file cannot avoid being listed just by
// carrying the tool's header. Such files are still parsed and judged rule
// by rule.
func (r *run) generated(p string, b []byte) bool {
	s := string(b)
	if canon, err := r.ctx.Root.Resolve(p); err == nil && path.Dir(canon) == "/etc/authselect" {
		return strings.Contains(s, "Generated by authselect")
	}
	if !generatedNames[strings.TrimSuffix(path.Base(p), "-ac")] {
		return false
	}
	return strings.Contains(s, "pam-auth-update") || strings.Contains(s, "Generated by authselect")
}

// reachable returns the files used by the given services, directly or
// through includes and substacks.
func (r *run) reachable(services map[string]bool) map[string]bool {
	out := map[string]bool{}
	var queue []string
	for _, f := range r.order {
		if (path.Dir(f) == "/etc/pam.d" || path.Dir(f) == "/usr/lib/pam.d") && services[path.Base(f)] {
			out[f] = true
			queue = append(queue, f)
		}
	}
	for _, e := range r.files["/etc/pam.conf"] {
		if e.include != "" && services[e.service] {
			if p, _ := r.includeTarget(e.include); !out[p] {
				out[p] = true
				queue = append(queue, p)
			}
		}
	}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		for _, e := range r.files[f] {
			if e.include == "" {
				continue
			}
			if p, _ := r.includeTarget(e.include); !out[p] {
				out[p] = true
				queue = append(queue, p)
			}
		}
	}
	return out
}

// entry judges one PAM rule. login is true for stacks used to log in or
// change user; daemon for stacks of services that run as root while they
// authenticate someone else (sshd, login).
func (r *run) entry(e entry, login, daemon bool) {
	if e.include != "" {
		return
	}
	file := r.resolveModule(e)
	// Judge the module the rule really loads: a link named pam_x.so that
	// points to pam_permit.so behaves like pam_permit.so.
	base := path.Base(e.module)
	if file != "" {
		if canon, err := r.ctx.Root.Resolve(file); err == nil {
			base = path.Base(canon)
		}
	}
	if e.typ == "auth" {
		switch {
		case base == "pam_permit.so" && successEnds(e.control):
			r.permit(e, login, "pam_permit.so always succeeds, and with \""+e.control+"\" its success ends or skips the password check")
		case base == "pam_succeed_if.so" && successEnds(e.control) && alwaysTrue(e.args):
			r.permit(e, login, "pam_succeed_if.so is given a condition that is true for every user ("+strings.Join(e.args, " ")+"), and with \""+e.control+"\" its success ends or skips the password check")
		case base == "pam_rootok.so" && successEnds(e.control) && daemon:
			r.permit(e, true, "pam_rootok.so succeeds whenever the program asking runs as root, and SSH and console login always do, so with \""+e.control+"\" the password check is skipped")
		case credentialModules[base] && failureAccepted(e.control):
			r.permit(e, login, "the control \""+e.control+"\" treats a failed password check by "+base+" like a successful one")
		}
	}
	if base == "pam_exec.so" {
		r.exec(e)
	}
}

// ref formats a reference to a rule.
func ref(e entry) string { return fmt.Sprintf("%s:%d", e.file, e.line) }

// permit reports a rule that lets any password through; why says how.
func (r *run) permit(e entry, login bool, why string) {
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      "permit:" + e.file + ":" + check.HashString(e.raw),
		Path:     e.file,
		Title:    "Any password is accepted: a rule in " + e.file + " skips the password check",
		Reason:   strings.ToUpper(why[:1]) + why[1:] + ", so this login stack accepts any password. This is a classic backdoor.",
		Verify:   fmt.Sprintf("sudo sed -n '%dp' %s", e.line, check.Quote(e.file)),
		Benign:   "Practically never legitimate for logins; sometimes left from a test setup.",
		Evidence: map[string]string{"line": heur.Truncate(redact(e.raw), 200), "line_number": fmt.Sprint(e.line)},
	}
	if e.service != "" {
		f.Evidence["service"] = e.service
	}
	if !login {
		f.Severity = check.Review
		f.Title = "A rule in PAM file " + e.file + " skips the password check"
		f.Reason = strings.ToUpper(why[:1]) + why[1:] + ", so any password works for this service. It is not used for SSH or console login, but check that this is intended."
		f.Benign = "A service that is meant to need no password (some kiosk or local tools)."
	}
	r.out = append(r.out, f)
}

// execOptions are pam_exec options that come before the program.
var execOptions = map[string]bool{"debug": true, "expose_authtok": true, "seteuid": true, "quiet": true, "quiet_log": true, "stdout": true}

// interpreters run the script named after them; pam_exec rules like
// "pam_exec.so /bin/sh /tmp/x.sh" are judged by the script.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "busybox": true,
	"perl": true, "php": true, "ruby": true, "python": true, "python2": true, "python3": true, "env": true,
}

// dataDirs hold logs, mail and caches, never programs; a pam_exec program
// there was put in place by hand (PANIX writes /var/log/spy.sh).
var dataDirs = []string{"/var/log/", "/var/spool/", "/var/mail/", "/var/cache/", "/var/backups/", "/run/", "/var/run/", "/var/www/", "/srv/"}

// systemBinDirs are filled by packages only; an unpackaged program there
// was copied in by hand (PANIX writes /bin/pam_exec_backdoor.sh).
var systemBinDirs = map[string]bool{"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true, "/lib": true, "/lib64": true, "/usr/lib": true, "/usr/lib64": true, "/usr/libexec": true}

// execProgram returns the program a pam_exec rule runs, and the script
// when the program is an interpreter.
func execProgram(args []string) (prog, script string, expose bool) {
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		if a == "expose_authtok" {
			expose = true
		}
		if execOptions[a] || strings.HasPrefix(a, "log=") || strings.HasPrefix(a, "type=") {
			continue
		}
		break
	}
	if i >= len(args) {
		return "", "", expose
	}
	prog = args[i]
	if interpreters[strings.TrimRightFunc(path.Base(prog), func(c rune) bool { return c >= '0' && c <= '9' || c == '.' })] {
		for _, a := range args[i+1:] {
			if strings.HasPrefix(a, "-") || (path.Base(prog) == "env" && (strings.Contains(a, "=") || !strings.HasPrefix(a, "/"))) {
				if strings.HasPrefix(a, "-c") {
					break // inline code: judged through the line's heuristics
				}
				continue
			}
			script = a
			break
		}
	}
	return prog, script, expose
}

// exec reports pam_exec.so rules, which run a program at login.
func (r *run) exec(e entry) {
	prog, script, expose := execProgram(e.args)
	f := check.Finding{
		Severity: check.Review,
		Key:      "exec:" + e.file + ":" + check.HashString(e.raw),
		Path:     e.file,
		Title:    "PAM runs a program at login: " + heur.Truncate(prog, 80),
		Verify:   fmt.Sprintf("sudo sed -n '%dp' %s; ls -la %s", e.line, check.Quote(e.file), check.Quote(prog)),
		Benign:   "A login notification or auditing script set up by an administrator.",
		Evidence: map[string]string{"line": heur.Truncate(redact(e.raw), 200), "line_number": fmt.Sprint(e.line), "program": prog},
	}
	target := prog
	if script != "" {
		target = script
		f.Evidence["script"] = script
		f.Title = "PAM runs a script at login: " + heur.Truncate(script, 80)
		f.Verify += "; sudo cat " + check.Quote(script)
	}
	why := "pam_exec.so runs " + target + " during " + e.typ + " for this service."
	if expose {
		why += " With expose_authtok the program receives the password that was typed."
		f.Evidence["expose_authtok"] = "yes"
	}
	var bad []string
	if prog == "" {
		bad = append(bad, "no program is named")
	}
	for _, a := range e.args {
		if heur.IsTempPath(a) {
			bad = append(bad, a+" is in a temporary directory")
			break
		}
		if strings.HasPrefix(a, "/") && hasHidden(a) {
			bad = append(bad, a+" is in a hidden location")
			break
		}
	}
	if hits := heur.Scan(strings.Join(e.args, " ")); heur.Strongest(hits) == heur.Strong {
		bad = append(bad, "the command "+strings.ToLower(heur.Describe(hits)[:1])+heur.Describe(hits)[1:])
	}
	for _, p := range []string{prog, script} {
		if p == "" || !strings.HasPrefix(p, "/") {
			continue
		}
		bad = append(bad, r.judgeProgram(p, expose, &f)...)
	}
	if len(bad) > 0 {
		f.Severity = check.Suspicious
		why += " This is suspicious because " + strings.Join(bad, ", ") + "; intruders use pam_exec to steal passwords or run a backdoor at every login."
	} else {
		why += " Check that you know this program."
	}
	f.Reason = why
	r.out = append(r.out, f)
}

// judgeProgram returns what is wrong with a program or script run by
// pam_exec, and adds evidence about it.
func (r *run) judgeProgram(p string, expose bool, f *check.Finding) []string {
	var bad []string
	st, err := r.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return []string{p + " does not exist"}
	}
	for _, d := range dataDirs {
		if strings.HasPrefix(p, d) {
			bad = append(bad, p+" is in "+strings.TrimSuffix(d, "/")+", a directory for data, not programs")
			break
		}
	}
	unowned := false
	if r.ctx.Pkg.Known() {
		res := r.ctx.Pkg.Verify(p)
		switch res.Status {
		case pkgdb.NotOwned:
			unowned = true
			f.Evidence["package_"+path.Base(p)] = "none"
			if f.Fingerprint == "" {
				f.Fingerprint = r.fileHash(p)
			}
			canonDir := path.Dir(p)
			if c, err := r.ctx.Root.Resolve(path.Dir(p)); err == nil {
				canonDir = c
			}
			switch {
			case expose:
				bad = append(bad, "no package installed "+p+" and it is given the password")
			case systemBinDirs[path.Dir(p)] || systemBinDirs[canonDir]:
				bad = append(bad, "no package installed "+p+" although it is in a system directory that only packages fill")
			}
		case pkgdb.Mismatch:
			bad = append(bad, p+" differs from what package "+res.File.Pkg+" installed")
			f.Fingerprint = r.fileHash(p)
		default:
			f.Evidence["package_"+path.Base(p)] = res.File.Pkg
		}
	}
	if unowned || !r.ctx.Pkg.Known() {
		if hit := r.scriptHits(p); hit != "" {
			bad = append(bad, p+" "+hit)
		}
	}
	return bad
}

// scriptHits reads a script run by pam_exec and returns the strong
// heuristics it matches ("" for none or for a binary program).
func (r *run) scriptHits(p string) string {
	b, _, err := readHead(r.ctx, p, maxScript)
	if err != nil || !strings.HasPrefix(string(b), "#!") {
		return ""
	}
	var hits []heur.Hit
	for _, ln := range strings.Split(string(b), "\n") {
		for _, h := range heur.Scan(ln) {
			if h.Level == heur.Strong {
				hits = append(hits, h)
			}
		}
	}
	if len(hits) == 0 {
		return ""
	}
	d := heur.Describe(hits)
	return strings.ToLower(d[:1]) + d[1:]
}

// resolveModule finds the file of a rule's module and records the rule as
// a user of it. It returns the module's guest path ("" when missing).
// Names are looked up in the module directories; a name that leaves them
// ("../../../tmp/x.so") or an absolute path elsewhere marks the module as
// loaded from outside.
func (r *run) resolveModule(e entry) string {
	name := strings.ReplaceAll(e.module, "$ISA", "")
	var cands []string
	if strings.HasPrefix(name, "/") {
		cands = []string{path.Clean(name)}
	} else {
		for _, d := range r.dirs {
			cands = append(cands, path.Join(d, name))
		}
	}
	for _, p := range cands {
		st, err := r.ctx.Root.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		m := r.module(p)
		m.refs = append(m.refs, ref(e))
		dir, err := r.ctx.Root.Resolve(path.Dir(p))
		if err != nil || !r.dirSet[dir] {
			m.outside = true
		}
		return p
	}
	r.missingModule(e, name)
	return ""
}

// module returns the record for module file p (by canonical path).
func (r *run) module(p string) *module {
	key := p
	if c, err := r.ctx.Root.ResolveDir(p); err == nil {
		key = c
	}
	m := r.modules[key]
	if m == nil {
		m = &module{path: key}
		r.modules[key] = m
	}
	return m
}

// missingModule records a rule whose module file does not exist. Rules
// whose type starts with "-" are meant to be skipped silently in that case,
// and a missing optional or sufficient module changes nothing (distribution
// files name pam_fprintd, pam_pkcs11 or pam_lastlog that are often not
// installed), so only required and requisite rules are recorded.
func (r *run) missingModule(e entry, name string) {
	if e.silent || !mandatory(e.control) {
		return
	}
	if r.missing == nil {
		r.missing = map[string][]string{}
	}
	r.missing[name] = append(r.missing[name], ref(e))
}

// listModuleDirs adds every module file in the module directories, so a
// dropped module is found even when no configuration uses it yet.
func (r *run) listModuleDirs() {
	if !r.ctx.Pkg.Known() {
		return
	}
	for _, d := range r.dirs {
		ents, err := r.ctx.Root.ReadDir(d)
		if err != nil {
			continue
		}
		for i, e := range ents {
			if i >= maxFiles {
				r.ctx.Note("pam: %s has more than %d entries; the rest were skipped", d, maxFiles)
				break
			}
			if e.IsDir() || !strings.Contains(e.Name(), ".so") {
				continue
			}
			p := path.Join(d, e.Name())
			st, err := r.ctx.Root.Stat(p)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			r.module(p).listed = true
		}
	}
}

// judgeModules checks every module against the package database (in
// parallel) and reports the bad ones, then the missing ones.
func (r *run) judgeModules() {
	mods := make([]*module, 0, len(r.modules))
	for _, m := range r.modules {
		mods = append(mods, m)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].path < mods[j].path })
	if r.ctx.Pkg.Known() {
		workers := r.ctx.Workers
		if workers < 1 {
			workers = 1
		}
		ch := make(chan *module)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for m := range ch {
					r.verify(m)
				}
			}()
		}
		for _, m := range mods {
			if r.ctx.Err() != nil {
				break
			}
			ch <- m
		}
		close(ch)
		wg.Wait()
	}
	for _, m := range mods {
		if f, ok := r.moduleFinding(m); ok {
			r.out = append(r.out, f)
		}
	}
	names := make([]string, 0, len(r.missing))
	for n := range r.missing {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		refs := r.missing[n]
		r.out = append(r.out, check.Finding{
			Severity: check.Review,
			Key:      "missing:" + n,
			Path:     strings.SplitN(refs[0], ":", 2)[0],
			Title:    "PAM configuration uses module " + n + ", which does not exist",
			Reason:   "A rule refers to a module file that is not on this system, so that rule fails. A removed module can weaken or break logins, and a missing file can also be a sign that someone cleaned up an implant.",
			Verify:   "sudo grep -rn " + check.Quote(path.Base(n)) + " /etc/pam.d /etc/pam.conf",
			Benign:   "The package that provided the module was removed but its configuration line stayed.",
			Evidence: map[string]string{"used_in": joinRefs(refs)},
		})
	}
}

// verify fills in the package state of a module.
func (r *run) verify(m *module) {
	m.res = r.ctx.Pkg.Verify(m.path)
	switch m.res.Status {
	case pkgdb.NotOwned:
		// An unpackaged link to a packaged, unchanged module is harmless.
		if st, err := r.ctx.Root.Lstat(m.path); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			if target, err := r.ctx.Root.Resolve(m.path); err == nil && target != m.path {
				if tr := r.ctx.Pkg.Verify(target); tr.Status == pkgdb.Match || tr.Status == pkgdb.NoDigest {
					m.linkOK = true
				}
			}
		}
		m.sha = r.fileHash(m.path)
	case pkgdb.Mismatch:
		m.sha = r.fileHash(m.path)
	}
}

// fileHash returns the sha256 of a file ("" when unreadable or huge).
func (r *run) fileHash(p string) string {
	f, err := r.ctx.Root.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > maxHash {
		return ""
	}
	s, _ := digest.Reader("sha256", f)
	return s
}

// moduleFinding reports a module that no package installed, that was
// changed, or that is loaded from outside the module directories.
func (r *run) moduleFinding(m *module) (check.Finding, bool) {
	known := r.ctx.Pkg.Known()
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      "module:" + m.path,
		Path:     m.path,
		Verify:   "ls -la " + check.Quote(m.path) + "; " + ownerCmd(r.ctx, m.path) + "; sudo grep -rn " + check.Quote(path.Base(m.path)) + " /etc/pam.d /etc/pam.conf",
		Evidence: map[string]string{},
	}
	if len(m.refs) > 0 {
		f.Evidence["used_in"] = joinRefs(m.refs)
	} else {
		f.Evidence["used_in"] = "none"
	}
	if m.sha != "" {
		f.Evidence["sha256"] = m.sha
		f.Fingerprint = m.sha
	}
	use := "It is not used by any PAM configuration right now; intruders sometimes drop a module first and enable it later."
	if len(m.refs) > 0 {
		use = "It is used by " + joinRefs(m.refs) + "."
	}
	const sees = "PAM modules run inside SSH, login, su and sudo and see every password typed there; intruders install their own module to record passwords or accept a secret master password."
	switch {
	case known && m.res.Status == pkgdb.NotOwned && m.linkOK:
		f.Severity = check.Review
		f.Title = "PAM module link " + m.path + " was not installed by a package"
		f.Reason = "This link points to a packaged module, so it is probably harmless, but no package created it. " + use
		f.Benign = "An administrator or an installer script created the link for compatibility."
	case known && m.res.Status == pkgdb.NotOwned:
		f.Title = "PAM module " + m.path + " was not installed by any package"
		f.Reason = sees + " " + use
		f.Benign = "A module built from source or copied in by a vendor installer (two-factor login, LDAP, a security agent)."
		f.Evidence["package"] = "none"
	case known && m.res.Status == pkgdb.Mismatch:
		f.Title = "PAM module " + m.path + " differs from what package " + m.res.File.Pkg + " installed"
		f.Reason = sees + " A modified pam_unix.so is a well-known backdoor. " + use
		f.Benign = "A damaged package or a failed update; reinstalling the package restores the file."
		f.Evidence["package"] = m.res.File.Pkg
		if m.res.Actual != "" {
			f.Evidence["actual_"+m.res.File.Algo] = m.res.Actual
			f.Evidence["expected_"+m.res.File.Algo] = m.res.File.Digest
		}
	case m.outside:
		f.Title = "PAM loads module " + m.path + " from outside the usual module directories"
		f.Reason = "Modules are normally loaded by name from the system's security directory; a full path somewhere else is a way to slip in a module that is easy to overlook. " + use
		f.Benign = "Third-party software (a VPN or two-factor product) installed into /opt that refers to its module by full path."
		if known && m.res.File.Pkg != "" {
			f.Severity = check.Review
			f.Evidence["package"] = m.res.File.Pkg
		}
	default:
		return f, false
	}
	if m.outside {
		f.Evidence["outside_module_dirs"] = "yes"
	}
	return f, true
}

// joinRefs lists references for evidence.
func joinRefs(refs []string) string {
	if len(refs) > maxRefs {
		return strings.Join(refs[:maxRefs], ", ") + fmt.Sprintf(" and %d more", len(refs)-maxRefs)
	}
	return strings.Join(refs, ", ")
}

// ownerCmd is the package manager command that names a file's owner.
func ownerCmd(ctx *check.Context, p string) string {
	switch ctx.Pkg.Kind() {
	case "rpm":
		return "rpm -qf " + check.Quote(p)
	case "apk":
		return "apk info --who-owns " + check.Quote(p)
	}
	return "dpkg -S " + check.Quote(p)
}

// hasHidden reports whether any component of p starts with ".".
func hasHidden(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return true
		}
	}
	return false
}
