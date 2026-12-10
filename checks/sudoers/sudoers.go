// Package sudoers implements the "sudoers" check: sudo rules that give root
// rights without a password, to accounts that should not have them, or that
// let a library be injected into root programs.
//
// Every other rule is listed as Info so the background watcher notices new
// rules.
package sudoers

import (
	"fmt"
	"io/fs"
	"path"
	"strings"
	"syscall"

	"github.com/corvus-gateway/spoor/checks/accounts"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "sudoers" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "sudoers",
		Title:     "sudo rules",
		Attack:    []string{"T1548.003"},
		Tier:      check.TierFile,
		Watch:     []string{"/etc/sudoers", "/etc/sudoers.d", "/etc/sudo.conf"},
		NeedsProc: false,
	}
}

// Run parses the sudo policy and grades it.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	conf := readSudoConf(ctx.Root)
	out := conf.findings(ctx)
	main := MainFile
	if conf.SudoersFile != "" {
		main = conf.SudoersFile
	}
	s := LoadMain(ctx.Root, main)
	if s == nil {
		ctx.Note("sudoers: %s not found (sudo not installed?)", main)
		return sanitize(out), nil
	}
	for _, p := range s.Problems {
		ctx.Note("sudoers: %s", p)
	}
	out = append(out, limitFindings(s)...)
	env := newEnv(ctx)
	flagged := map[string]bool{} // files with a Review+ finding
	for _, d := range s.Defaults {
		if f, ok := judgeDefault(d); ok {
			out = append(out, f)
			flagged[d.File] = true
		}
	}
	for _, r := range s.Rules {
		if ctx.Err() != nil {
			return sanitize(out), ctx.Err()
		}
		f := env.judgeRule(s, r)
		if f.Severity >= check.Review {
			flagged[r.File] = true
		}
		out = append(out, f)
	}
	out = append(out, permissions(ctx, s)...)
	if ctx.Pkg.Known() {
		for _, f := range s.Files {
			if f == MainFile || flagged[f] || ctx.Pkg.Owned(f) {
				continue
			}
			out = append(out, unownedFile(ctx.Root, f))
		}
	}
	return sanitize(out), nil
}

// env holds the account facts needed to judge rules.
type env struct {
	users   map[string]sysview.User
	haveUsr bool
	rng     accounts.UIDRange
	// remote is true when accounts may also come from a directory
	// (LDAP, SSSD, NIS, winbind), so a name missing from /etc/passwd may
	// still exist.
	remote bool
}

func newEnv(ctx *check.Context) *env {
	e := &env{users: map[string]sysview.User{}, rng: accounts.LoadUIDRange(ctx.Root)}
	us, err := ctx.Root.Users()
	if err != nil {
		ctx.Note("sudoers: cannot read /etc/passwd (%v); account checks skipped", err)
		return e
	}
	e.haveUsr = true
	e.remote = remoteAccounts(ctx.Root)
	for _, u := range us {
		if _, ok := e.users[u.Name]; !ok {
			e.users[u.Name] = u
		}
	}
	return e
}

// remoteAccounts reports whether nsswitch.conf takes accounts from a
// directory service that is actually configured.
func remoteAccounts(root *sysview.Root) bool {
	b, err := root.ReadFileLimit("/etc/nsswitch.conf", 1<<20)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "passwd:" {
			continue
		}
		for _, src := range f[1:] {
			switch src {
			case "ldap", "nis", "nisplus", "winbind", "compat":
				return true
			case "sss":
				// RHEL's authselect lists sss even when SSSD is not set up.
				if root.Exists("/etc/sssd/sssd.conf") {
					return true
				}
				if m, _ := root.Glob("/etc/sssd/conf.d/*.conf"); len(m) > 0 {
					return true
				}
			}
		}
	}
	return false
}

// dangerous lists programs that give a full root shell when allowed through
// sudo (shells, editors with shell escapes, interpreters).
var dangerous = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "tcsh": true,
	"fish": true, "ash": true, "busybox": true, "su": true, "sudo": true, "env": true,
	"vi": true, "vim": true, "nvim": true, "view": true, "nano": true, "emacs": true, "ed": true,
	"pico": true, "joe": true, "mcedit": true,
	"python": true, "perl": true, "ruby": true, "php": true, "node": true, "nodejs": true, "lua": true,
	"tclsh": true, "awk": true, "gawk": true, "mawk": true, "find": true, "less": true, "more": true,
}

// escapes lists programs that give a root shell or write any file as root
// when they may be run with any arguments (see GTFOBins). With fixed
// arguments ("systemctl restart nginx") they are ordinary rules.
var escapes = map[string]bool{
	"tar": true, "zip": true, "git": true, "docker": true, "podman": true, "kubectl": true, "ctr": true,
	"cp": true, "mv": true, "dd": true, "tee": true, "chmod": true, "chown": true, "install": true, "ln": true,
	"systemctl": true, "journalctl": true, "service": true, "apt": true, "apt-get": true, "aptitude": true,
	"dpkg": true, "rpm": true, "yum": true, "dnf": true, "pip": true, "pip3": true, "npm": true, "gem": true,
	"make": true, "man": true, "nmap": true, "rsync": true, "scp": true, "ssh": true, "socat": true, "nc": true,
	"ncat": true, "openssl": true, "xargs": true, "nice": true, "timeout": true, "strace": true, "gdb": true,
	"script": true, "screen": true, "tmux": true, "taskset": true, "ionice": true, "stdbuf": true,
	"watch": true, "flock": true, "setsid": true, "chroot": true, "unshare": true, "nsenter": true,
	"crontab": true, "mount": true, "sed": true, "wget": true, "curl": true, "expect": true, "rlwrap": true,
	"mysql": true, "psql": true, "sqlite3": true, "run-parts": true, "start-stop-daemon": true, "pkexec": true,
	"docker-compose": true, "runc": true, "ltrace": true, "valgrind": true, "logsave": true,
}

// isDangerous reports whether a command gives everything: ALL, a wildcard
// program, every program in a directory, a shell/editor/interpreter, or a
// GTFOBins program with any arguments.
func isDangerous(cmd string) (bool, string) {
	if cmd == "ALL" {
		return true, "any command"
	}
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return false, ""
	}
	prog := f[0]
	if strings.HasSuffix(prog, "/") {
		return true, "any program in " + prog
	}
	base := path.Base(prog)
	if strings.ContainsAny(base, "*?[") {
		return true, "any program matching " + prog
	}
	trimmed := strings.TrimRight(base, "0123456789.")
	if dangerous[base] || dangerous[trimmed] {
		return true, base + " (gives a root shell)"
	}
	anyArgs := len(f) == 1 || strings.Contains(strings.Join(f[1:], " "), "*")
	if anyArgs && (escapes[base] || escapes[trimmed]) {
		return true, base + " with any arguments (can give a root shell)"
	}
	return false, ""
}

// runasTarget says whether a rule's Runas spec ("(ALL : ALL)", "(www-data)",
// "(:adm)", or "" for the default) lets commands run as root, and names the
// target for titles.
func runasTarget(s *Sudoers, runas string) (bool, string) {
	spec := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(runas, "("), ")"))
	users, group, _ := strings.Cut(spec, ":")
	users, group = strings.TrimSpace(users), strings.TrimSpace(group)
	if users == "" {
		if group == "" || runas == "" {
			return true, "root"
		}
		return false, "group " + group
	}
	var names []string
	root := false
	var walk func(it string, depth int)
	walk = func(it string, depth int) {
		it = strings.TrimSpace(it)
		if it == "" || strings.HasPrefix(it, "!") {
			return
		}
		if members, ok := s.Aliases["Runas:"+it]; ok && depth < 8 {
			for _, m := range members {
				walk(m, depth+1)
			}
			return
		}
		switch unquote(it) {
		case "ALL", "root", "#0", "%root", "%#0":
			root = true
		}
		names = appendUnique(names, it)
	}
	for _, it := range strings.Split(users, ",") {
		walk(it, 0)
	}
	if root {
		return true, "root"
	}
	return false, strings.Join(names, ", ")
}

// expandCmnds resolves Cmnd_Alias names.
func expandCmnds(s *Sudoers, cs []Cmnd) []Cmnd {
	var out []Cmnd
	var walk func(c Cmnd, depth int)
	walk = func(c Cmnd, depth int) {
		members, ok := s.Aliases["Cmnd:"+c.Command]
		if !ok || depth > 8 {
			out = append(out, c)
			return
		}
		for _, m := range members {
			n := c
			m = strings.TrimSpace(m)
			for strings.HasPrefix(m, "!") {
				n.Negated = !n.Negated
				m = strings.TrimSpace(m[1:])
			}
			n.Command = m
			walk(n, depth+1)
		}
	}
	for _, c := range cs {
		walk(c, 0)
	}
	return out
}

// principal is one resolved user item of a rule.
type principal struct {
	Name  string // as displayed
	User  string // plain user name, "" for groups and ALL
	All   bool
	Group bool
}

// expandUsers resolves User_Alias names and drops negations.
func expandUsers(s *Sudoers, items []string) []principal {
	var out []principal
	var walk func(it string, depth int)
	walk = func(it string, depth int) {
		it = strings.TrimSpace(it)
		if it == "" || strings.HasPrefix(it, "!") {
			return
		}
		if members, ok := s.Aliases["User:"+it]; ok && depth < 8 {
			for _, m := range members {
				walk(m, depth+1)
			}
			return
		}
		p := principal{Name: it}
		switch {
		case it == "ALL":
			p.All, p.Name = true, "every user"
		case strings.HasPrefix(it, "%"), strings.HasPrefix(it, "+"):
			p.Group = true
			p.Name = "group " + strings.TrimPrefix(strings.TrimPrefix(it, "%"), ":")
		case strings.HasPrefix(it, "#"):
			p.Name = "UID " + it[1:]
		default:
			p.User = unquote(it)
		}
		out = append(out, p)
	}
	for _, it := range items {
		walk(it, 0)
	}
	return out
}

// judgeRule grades one user specification.
func (e *env) judgeRule(s *Sudoers, r Rule) check.Finding {
	cmnds := expandCmnds(s, r.Cmnds)
	users := expandUsers(s, r.Users)
	var broad, nopwBroad bool
	var what, targets []string
	allNoPw := true
	for _, c := range cmnds {
		if c.Negated {
			continue
		}
		if !c.NoPasswd {
			allNoPw = false
		}
		isRoot, target := runasTarget(s, c.Runas)
		targets = appendUnique(targets, target)
		if ok, desc := isDangerous(c.Command); ok && isRoot {
			broad = true
			what = appendUnique(what, desc)
			if c.NoPasswd {
				nopwBroad = true
			}
		}
	}
	// root may do anything anyway: its own rules are only listed.
	rootOnly := len(users) > 0
	for _, p := range users {
		if p.User != "root" && p.Name != "UID 0" {
			rootOnly = false
		}
	}
	if rootOnly {
		nopwBroad = false
	}
	var names []string
	for _, p := range users {
		names = append(names, p.Name)
	}
	who := heur.Truncate(strings.Join(names, ", "), 60)
	if who == "" {
		who = "nobody"
	}
	ev := map[string]string{"file": r.File, "line": fmt.Sprint(r.Line), "rule": heur.Truncate(r.Text, 160)}

	sev := check.Info
	var reasons []string
	benign := "Rules for administrators set up when the server was installed."
	if nopwBroad {
		sev = check.Review
		reasons = append(reasons, fmt.Sprintf("This rule lets %s become root without typing a password, so anyone who gets into such an account (for example through a stolen SSH key) gets root at once.", who))
		benign = "Cloud images give the default user password-less sudo (/etc/sudoers.d/90-cloud-init-users), and automation accounts (Ansible) often have it."
	}
	for _, p := range users {
		if p.All && broad {
			if nopwBroad {
				sev = check.Suspicious
			} else if sev < check.Review {
				sev = check.Review
			}
			reasons = append(reasons, "The rule applies to every user on the system.")
		}
		if p.User == "" || p.User == "root" || !e.haveUsr {
			continue
		}
		u, ok := e.users[p.User]
		if !ok && e.remote {
			if sev < check.Review {
				sev = check.Review
			}
			reasons = append(reasons, fmt.Sprintf("The account %q is not in /etc/passwd. This system also takes accounts from a directory service (see /etc/nsswitch.conf), so it may exist there.", p.User))
			ev["missing_user"] = p.User
			benign = "An account managed in LDAP, FreeIPA or Active Directory."
			continue
		}
		if !ok {
			sev = check.Suspicious
			reasons = append(reasons, fmt.Sprintf("The account %q does not exist. A rule for a missing account is often left by an intruder who removed the account, or prepared for one that will be created later.", p.User))
			benign = "An account that was deleted while its sudo rule was left behind, or a typing error in the user name."
			ev["missing_user"] = p.User
			continue
		}
		if e.rng.IsSystem(u) || !u.CanLogin() {
			ev["service_user"] = p.User
			if vendor := vendorAgent(r.File, p.User); vendor != "" && broad {
				if sev < check.Review {
					sev = check.Review
				}
				reasons = append(reasons, fmt.Sprintf("%q is a service account with root rights. This file and account are the ones the %s installs, so this is expected on that platform; it still means a compromise of that agent gives root.", p.User, vendor))
				benign = "Installed by the " + vendor + "."
				ev["vendor"] = vendor
			} else if broad {
				sev = check.Suspicious
				reasons = append(reasons, fmt.Sprintf("%q is a service account (UID %d, shell %s). A web server or daemon account with root rights is a common way intruders turn a hacked service into root.", p.User, u.UID, u.Shell))
				benign = "Rare: a deployment or CI account created as a system account and given full sudo by an administrator."
			} else if sev < check.Review {
				sev = check.Review
				reasons = append(reasons, fmt.Sprintf("%q is a service account (UID %d, shell %s) allowed to run specific commands as another user.", p.User, u.UID, u.Shell))
				benign = "Monitoring agents (Nagios, Zabbix) and backup tools that may run one fixed command as root."
			}
		}
	}

	title := fmt.Sprintf("sudo rule for %s", who)
	switch {
	case broad && allNoPw:
		title += ": " + strings.Join(what, ", ") + " as root without a password"
	case broad:
		title += ": " + strings.Join(what, ", ") + " as root"
		if nopwBroad {
			title += " (some without a password)"
		}
	default:
		title += ": " + heur.Truncate(cmdList(cmnds), 60)
		if t := strings.Join(targets, ", "); t != "root" && t != "" {
			title += " as " + heur.Truncate(t, 30)
		}
		if allNoPw {
			title += " without a password"
		}
	}
	if sev == check.Info {
		reasons = []string{"Listed so that new or changed sudo rules are noticed."}
	}
	verify := "sudo cat -n " + shellQuote(r.File)
	for _, p := range users {
		if p.User != "" {
			verify += "; sudo -l -U " + shellQuote(p.User)
			break
		}
	}
	return check.Finding{
		Severity:    sev,
		Key:         "rule:" + r.File + ":" + r.Text,
		Title:       title,
		Reason:      strings.Join(reasons, " "),
		Verify:      verify,
		Benign:      benign,
		Path:        r.File,
		Evidence:    ev,
		Fingerprint: check.HashString(r.Text),
	}
}

func cmdList(cs []Cmnd) string {
	var parts []string
	for _, c := range cs {
		s := c.Command
		if c.Negated {
			s = "!" + s
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// envDangerous are variables that inject code into programs run as root.
var envDangerous = []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "GCONV_PATH"}

// envRisky are variables that make an interpreter or shell load the
// caller's code; keeping them matters when a rule allows that interpreter.
var envRisky = []string{"PYTHONPATH", "PYTHONSTARTUP", "PERL5LIB", "PERL5OPT", "PERLLIB", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "BASH_ENV", "ENV"}

// envMatch reports which of names an env_keep entry keeps. Entries may end
// in "*" (a prefix) and may carry "=value".
func envMatch(entry string, names []string) []string {
	entry, _, _ = strings.Cut(entry, "=")
	var out []string
	for _, n := range names {
		if entry == n || (strings.HasSuffix(entry, "*") && strings.HasPrefix(n, strings.TrimSuffix(entry, "*"))) {
			out = append(out, entry)
			break
		}
	}
	return out
}

// judgeDefault grades one Defaults parameter.
func judgeDefault(d Defaults) (check.Finding, bool) {
	f := check.Finding{
		Key:         "defaults:" + d.File + ":" + d.String(),
		Path:        d.File,
		Verify:      fmt.Sprintf("sudo grep -n Defaults %s", shellQuote(d.File)),
		Evidence:    map[string]string{"file": d.File, "line": fmt.Sprint(d.Line), "setting": heur.Truncate(d.String(), 160)},
		Fingerprint: check.HashString(d.String()),
	}
	scope := ""
	if d.Scope != "" {
		scope = " (only for " + d.Scope[1:] + ")"
	}
	switch {
	case (d.Name == "env_keep" || d.Name == "env_check") && d.Op != "-=" && !d.Negated:
		var bad, risky []string
		for _, v := range strings.Fields(d.Value) {
			bad = append(bad, envMatch(v, envDangerous)...)
			risky = append(risky, envMatch(v, envRisky)...)
		}
		switch {
		case len(bad) > 0:
			f.Severity = check.Suspicious
			f.Title = fmt.Sprintf("sudo keeps %s for commands run as root%s", strings.Join(bad, ", "), scope)
			f.Reason = fmt.Sprintf("%s in %s lets the calling user pass %s into programs run with sudo, so any allowed command can load the user's own code as root.", d.Name, d.File, strings.Join(bad, ", "))
			f.Benign = "Very rare; sometimes added to make a developer tool work under sudo."
		case len(risky) > 0:
			f.Severity = check.Review
			f.Title = fmt.Sprintf("sudo keeps %s for commands run as root%s", strings.Join(risky, ", "), scope)
			f.Reason = fmt.Sprintf("%s in %s lets the calling user pass %s to programs run with sudo, which makes scripts in that language load the user's own code as root.", d.Name, d.File, strings.Join(risky, ", "))
			f.Benign = "Developer machines where Python or Perl tools are run with sudo."
		default:
			return f, false
		}
	case d.Name == "env_reset" && d.Negated:
		f.Severity = check.Suspicious
		f.Title = "sudo does not reset the environment (Defaults !env_reset)" + scope
		f.Reason = fmt.Sprintf("!env_reset in %s passes the caller's whole environment (including library paths) to commands run as root, which makes most sudo rules a way to full root.", d.File)
		f.Benign = "Very old setups copied from guides from before env_reset was the default."
	case d.Name == "authenticate" && d.Negated:
		f.Severity = check.Review
		f.Title = "sudo never asks for a password (Defaults !authenticate)" + scope
		f.Reason = fmt.Sprintf("!authenticate in %s turns off the password prompt for the affected sudo rules, the same as NOPASSWD on each of them.", d.File)
		f.Benign = "Automation hosts where sudo is used by scripts only."
	default:
		return f, false
	}
	return f, true
}

// permissions reports sudoers files and include directories that a non-root
// user can change.
func permissions(ctx *check.Context, s *Sudoers) []check.Finding {
	rootOwner := fsRootOwner(ctx.Root)
	var out []check.Finding
	paths := append(append([]string(nil), s.Files...), s.Dirs...)
	for _, p := range paths {
		st, err := ctx.Root.Stat(p)
		if err != nil {
			continue
		}
		why := unsafePerm(st, rootOwner)
		if why == "" {
			continue
		}
		kind := "file"
		if st.IsDir() {
			kind = "directory"
		}
		out = append(out, check.Finding{
			Severity:    check.Suspicious,
			Key:         "perm:" + p,
			Title:       fmt.Sprintf("sudo %s can be changed by non-root users: %s", kind, p),
			Reason:      fmt.Sprintf("The %s %s. Whoever can write it can give themselves root rights.", kind, why),
			Verify:      "ls -ld " + shellQuote(p),
			Benign:      "A wrong chmod or chown by an administrator (sudo itself refuses world-writable sudoers files).",
			Path:        p,
			Evidence:    map[string]string{"mode": st.Mode().Perm().String(), "owner_uid": fmt.Sprint(uidOf(st))},
			Fingerprint: check.HashString(st.Mode().String(), fmt.Sprint(uidOf(st))),
		})
	}
	return out
}

// unownedFile lists a sudoers file no package installed.
func unownedFile(root *sysview.Root, p string) check.Finding {
	h := ""
	if b, err := root.ReadFileLimit(p, maxFileBytes); err == nil {
		h = check.HashString(string(b))
	}
	return check.Finding{
		Severity:    check.Info,
		Key:         "file:" + p,
		Title:       "sudo rules file not installed by a package: " + p,
		Reason:      "Listed so that new or changed sudo rule files are noticed.",
		Verify:      "sudo cat " + shellQuote(p),
		Benign:      "Files written by cloud-init, configuration management or an administrator.",
		Path:        p,
		Fingerprint: h,
	}
}

func fsRootOwner(root *sysview.Root) uint32 {
	st, err := root.Stat("/")
	if err != nil {
		return 0
	}
	return uidOf(st)
}

func uidOf(st fs.FileInfo) uint32 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Uid
	}
	return 0
}

// unsafePerm says why a file can be changed by others, or "". rootOwner is
// the owner of "/" (0 on real systems; the test user in unit tests).
func unsafePerm(st fs.FileInfo, rootOwner uint32) string {
	if uid := uidOf(st); uid != 0 && uid != rootOwner {
		return fmt.Sprintf("is owned by UID %d instead of root", uid)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "is writable by group or others (mode " + st.Mode().Perm().String() + ")"
	}
	return ""
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// vendorAgents lists sudo rule files that cloud vendors' guest agents
// install on their default images, with the service accounts they grant.
// A broad rule there is graded Review (not Suspicious) because it is part
// of the platform's default install. Both the file name and the account
// must match, so an intruder cannot reuse the name with another account.
var vendorAgents = map[string]struct {
	vendor string
	users  []string
}{
	"100-oracle-cloud-agent-users": {"Oracle Cloud Agent", []string{"snap_daemon", "oracle-cloud-agent", "ocarun"}},
}

// vendorAgent returns the vendor name when file is a known vendor agent's
// sudo rule file in /etc/sudoers.d and user is one of its accounts.
func vendorAgent(file, user string) string {
	if path.Dir(file) != "/etc/sudoers.d" {
		return ""
	}
	v, ok := vendorAgents[path.Base(file)]
	if !ok {
		return ""
	}
	for _, u := range v.users {
		if u == user {
			return v.vendor
		}
	}
	return ""
}
