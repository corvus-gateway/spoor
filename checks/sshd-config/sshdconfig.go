// Package sshdconfig implements the "sshd-config" check: OpenSSH server
// settings an intruder changes to keep or widen access (empty passwords,
// extra authorized_keys locations, key lookup commands, root login).
//
// The parser in config.go is also used by the ssh-keys check to find the
// configured AuthorizedKeysFile locations.
package sshdconfig

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"syscall"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "sshd-config" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "sshd-config",
		Title:     "SSH server settings",
		Attack:    []string{"T1098.004"},
		Tier:      check.TierFile,
		Watch:     []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/etc/ssh/sshrc"},
		NeedsProc: false,
	}
}

// knownIncludes are files outside /etc/ssh that distributions include from
// sshd_config by default.
var knownIncludes = map[string]bool{
	"/etc/crypto-policies/back-ends/opensshserver.config": true,
}

// Run parses the server configuration and reports risky settings.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	cfg := Load(ctx.Root)
	if cfg == nil {
		ctx.Note("sshd-config: %s not found (no OpenSSH server installed?)", MainConfig)
		return sanitize(sshrc(ctx)), nil
	}
	for _, p := range cfg.Problems {
		ctx.Note("sshd-config: %s", p)
	}
	var out []check.Finding
	out = append(out, limits(cfg)...)
	out = append(out, emptyPasswords(cfg)...)
	out = append(out, authorizedKeysFile(ctx, cfg)...)
	out = append(out, commands(ctx, cfg)...)
	out = append(out, trustedCAs(ctx, cfg)...)
	out = append(out, forcedPrograms(cfg)...)
	out = append(out, userEnvironment(cfg)...)
	out = append(out, rootLogin(ctx, cfg)...)
	out = append(out, includes(ctx, cfg)...)
	out = append(out, fileChecks(ctx, cfg)...)
	out = append(out, sshrc(ctx)...)
	if f, ok := ports(cfg); ok {
		out = append(out, f)
	}
	return sanitize(out), nil
}

// where describes the context of a directive for titles and reasons.
func where(d Directive) string {
	s := fmt.Sprintf("%s line %d", d.File, d.Line)
	if d.Match != "" {
		s += fmt.Sprintf(" (inside \"Match %s\": applies only to matching connections)", d.Match)
	}
	return s
}

// key builds a stable finding key from a keyword and its Match context.
func key(kw string, d Directive) string {
	k := kw
	if d.Match != "" {
		k += "@match:" + d.Match
	}
	return k
}

func evidence(d Directive) map[string]string {
	ev := map[string]string{"file": d.File, "line": fmt.Sprint(d.Line), "setting": heur.Truncate(d.Name+" "+d.Value(), 160)}
	if d.Match != "" {
		ev["match"] = d.Match
	}
	return ev
}

func verify(d Directive) string {
	return fmt.Sprintf("sudo grep -n -i %s %s; sudo sshd -T | grep -i %s", shellQuote(d.Name), shellQuote(d.File), shellQuote(strings.ToLower(d.Name)))
}

func isYes(d Directive) bool {
	return len(d.Args) > 0 && strings.EqualFold(d.Args[0], "yes")
}

func emptyPasswords(cfg *Config) []check.Finding {
	var out []check.Finding
	for _, d := range cfg.Effective("permitemptypasswords") {
		if !isYes(d) {
			continue
		}
		out = append(out, check.Finding{
			Severity:    check.Suspicious,
			Key:         key("permitemptypasswords", d),
			Title:       "SSH server allows login to accounts with an empty password",
			Reason:      fmt.Sprintf("PermitEmptyPasswords yes is set in %s. Together with an account that has no password, anyone can log in over the network.", where(d)),
			Verify:      verify(d),
			Benign:      "Almost never legitimate on a reachable server; sometimes left over from a lab setup.",
			Path:        d.File,
			Evidence:    evidence(d),
			Fingerprint: check.HashString(d.File, d.Value()),
		})
	}
	return out
}

// defaultAKF are the AuthorizedKeysFile values that mean "the usual place".
var defaultAKF = map[string]bool{
	".ssh/authorized_keys": true, ".ssh/authorized_keys2": true,
	"%h/.ssh/authorized_keys": true, "%h/.ssh/authorized_keys2": true,
	"none": true,
}

func authorizedKeysFile(ctx *check.Context, cfg *Config) []check.Finding {
	var out []check.Finding
	for _, d := range cfg.Effective("authorizedkeysfile") {
		var odd, bad []string
		for _, a := range d.Args {
			if defaultAKF[a] {
				continue
			}
			odd = append(odd, a)
			if why := badKeyLocation(ctx.Root, a); why != "" {
				bad = append(bad, a+" ("+why+")")
			}
		}
		if len(odd) == 0 {
			continue
		}
		f := check.Finding{
			Severity:    check.Review,
			Key:         key("authorizedkeysfile", d),
			Title:       "SSH server reads login keys from a non-standard place: " + heur.Truncate(strings.Join(odd, " "), 80),
			Reason:      fmt.Sprintf("AuthorizedKeysFile in %s adds key files besides ~/.ssh/authorized_keys. Keys there grant logins but are easy to overlook.", where(d)),
			Verify:      verify(d),
			Benign:      "Central key management, for example AuthorizedKeysFile /etc/ssh/authorized_keys/%u.",
			Path:        d.File,
			Evidence:    evidence(d),
			Fingerprint: check.HashString(d.Value()),
		}
		if len(bad) > 0 {
			f.Severity = check.Suspicious
			f.Reason = fmt.Sprintf("AuthorizedKeysFile in %s points to a location anyone or a hidden program could write: %s. Keys there grant logins and are easy to overlook.", where(d), strings.Join(bad, ", "))
			f.Benign = "Rare; a misconfiguration copied from a tutorial."
		}
		out = append(out, f)
	}
	return out
}

// badKeyLocation says why an AuthorizedKeysFile pattern is a dangerous
// place, or "".
func badKeyLocation(root *sysview.Root, pattern string) string {
	p := pattern
	// Only the fixed prefix before the first token can be judged.
	if i := strings.Index(p, "%"); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(pattern, "/") {
		// Relative to the home directory.
		if hiddenOtherThanSSH(pattern) {
			return "hidden directory"
		}
		return ""
	}
	if heur.IsTempPath(p) || heur.IsTempPath(path.Clean(p)) {
		return "temporary directory"
	}
	if hiddenOtherThanSSH(pattern) {
		return "hidden directory"
	}
	dir := path.Clean(p)
	if !strings.HasSuffix(p, "/") {
		dir = path.Dir(dir)
	}
	for d := dir; d != "/" && d != "."; d = path.Dir(d) {
		st, err := root.Stat(d)
		if err != nil {
			continue
		}
		if st.IsDir() && st.Mode().Perm()&0o002 != 0 {
			return "world-writable directory " + d
		}
	}
	return ""
}

// hiddenOtherThanSSH reports whether a path has a hidden component other
// than ".ssh".
func hiddenOtherThanSSH(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." && c != ".ssh" {
			return true
		}
	}
	return false
}

// commands reports AuthorizedKeysCommand and AuthorizedPrincipalsCommand.
func commands(ctx *check.Context, cfg *Config) []check.Finding {
	var out []check.Finding
	for _, kw := range []string{"authorizedkeyscommand", "authorizedprincipalscommand"} {
		for _, d := range cfg.Effective(kw) {
			if len(d.Args) == 0 || strings.EqualFold(d.Args[0], "none") {
				continue
			}
			prog := d.Args[0]
			ev := evidence(d)
			ev["program"] = prog
			sev := check.Review
			reason := fmt.Sprintf("%s in %s runs %s to decide which keys may log in. Whoever controls that program controls SSH logins.", d.Name, where(d), prog)
			benign := "Cloud or directory login integration (sssd, Google guest agent, EC2 Instance Connect, LDAP/Vault key lookup)."
			var why []string
			if heur.IsTempPath(prog) {
				why = append(why, "the program is in a temporary directory")
			} else if heur.IsHiddenPath(prog) {
				why = append(why, "the program is in a hidden location")
			}
			if hits := heur.Scan(d.Value()); heur.Strongest(hits) == heur.Strong {
				why = append(why, strings.ToLower(heur.Describe(hits)))
			}
			if ctx.Pkg.Known() {
				if f, ok := ctx.Pkg.Lookup(prog); ok {
					ev["package"] = f.Pkg
				} else if ctx.Root.Exists(prog) {
					ev["package"] = "none"
					if !strings.HasPrefix(prog, "/usr/local/") && !strings.HasPrefix(prog, "/opt/") {
						why = append(why, "the program does not belong to any installed package")
					} else {
						reason += " The program is not from a package (normal for software installed by hand in /usr/local or /opt)."
					}
				}
			}
			if len(why) > 0 {
				sev = check.Suspicious
				reason += " " + upperFirst(strings.Join(why, "; ")) + "."
			}
			out = append(out, check.Finding{
				Severity:    sev,
				Key:         key(kw, d),
				Title:       fmt.Sprintf("SSH server asks the program %s which keys may log in", heur.Truncate(prog, 60)),
				Reason:      reason,
				Verify:      verify(d) + "; ls -l " + shellQuote(prog),
				Benign:      benign,
				Path:        d.File,
				Evidence:    ev,
				Fingerprint: check.HashString(d.Value()),
			})
		}
	}
	return out
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// userEnvironment reports PermitUserEnvironment, which lets
// authorized_keys environment= options and ~/.ssh/environment set
// variables such as LD_PRELOAD for the login.
func userEnvironment(cfg *Config) []check.Finding {
	var out []check.Finding
	for _, d := range cfg.Effective("permituserenvironment") {
		if len(d.Args) == 0 || strings.EqualFold(d.Args[0], "no") {
			continue
		}
		out = append(out, check.Finding{
			Severity:    check.Review,
			Key:         key("permituserenvironment", d),
			Title:       "SSH server lets users set environment variables at login (PermitUserEnvironment)",
			Reason:      fmt.Sprintf("PermitUserEnvironment %s in %s lets ~/.ssh/environment and environment= in authorized_keys set variables such as LD_PRELOAD, a known way to run hidden code at each login.", d.Value(), where(d)),
			Verify:      verify(d) + "; sudo ls -la /root/.ssh/environment /home/*/.ssh/environment",
			Benign:      "Some hosting setups use it to pass a PATH or locale to users.",
			Path:        d.File,
			Evidence:    evidence(d),
			Fingerprint: check.HashString(d.Value()),
		})
	}
	return out
}

// rootLogin grades PermitRootLogin yes: Review when root can also log in
// with a password, Info when only keys can work.
func rootLogin(ctx *check.Context, cfg *Config) []check.Finding {
	pwAuth := passwordLogin(cfg)
	rootPw := sysview.PasswordUnknown
	if users, err := ctx.Root.Users(); err == nil {
		for _, u := range users {
			if u.Name == "root" {
				rootPw = u.Password
				if u.PasswdEmpty {
					rootPw = sysview.PasswordEmpty
				}
				break
			}
		}
	}
	var out []check.Finding
	for _, d := range cfg.Effective("permitrootlogin") {
		if !isYes(d) {
			continue
		}
		ev := evidence(d)
		ev["password_authentication"] = map[bool]string{true: "yes", false: "no"}[pwAuth]
		ev["root_password"] = string(rootPw)
		f := check.Finding{
			Key:         key("permitrootlogin", d),
			Path:        d.File,
			Evidence:    ev,
			Verify:      verify(d) + "; sudo sshd -T | grep -E -i '^(passwordauthentication|kbdinteractiveauthentication|usepam|authenticationmethods) '; sudo passwd -S root",
			Fingerprint: check.HashString(d.Value(), ev["password_authentication"], string(rootPw)),
		}
		if pwAuth && rootPw != sysview.PasswordLocked {
			f.Severity = check.Review
			f.Title = "SSH server allows root to log in with a password"
			f.Reason = fmt.Sprintf("PermitRootLogin yes in %s and password logins are enabled, so root's password can be guessed over the network. Intruders often enable this to keep a way in.", where(d))
			f.Benign = "Set on purpose by an administrator or a hosting provider's image; safer is PermitRootLogin prohibit-password."
		} else {
			f.Severity = check.Info
			f.Title = "SSH server allows root to log in (with keys only in practice)"
			f.Reason = fmt.Sprintf("PermitRootLogin yes in %s, but password login is off or root has no usable password, so only SSH keys work.", where(d))
			f.Benign = "Default on some images (AlmaLinux ships sshd_config.d/25-permitrootlogin.conf)."
		}
		out = append(out, f)
	}
	return out
}

// includes reports included files outside /etc/ssh that no package owns.
func includes(ctx *check.Context, cfg *Config) []check.Finding {
	var out []check.Finding
	for _, inc := range cfg.Includes {
		for _, f := range inc.Files {
			if (strings.HasPrefix(f, "/etc/ssh/") && !heur.IsHiddenPath(f)) || knownIncludes[f] {
				continue
			}
			if ctx.Pkg.Known() && ctx.Pkg.Owned(f) {
				continue
			}
			ev := map[string]string{"included_from": fmt.Sprintf("%s line %d", inc.From, inc.Line), "pattern": inc.Pattern}
			if inc.Match != "" {
				ev["match"] = inc.Match
			}
			sev := check.Review
			reason := fmt.Sprintf("%s line %d includes %s. Settings kept outside /etc/ssh, or in hidden files, are easy to miss when checking the SSH configuration.", inc.From, inc.Line, f)
			benign := "Configuration management tools that keep shared settings in another directory."
			if heur.IsTempPath(f) || heur.IsHiddenPath(f) {
				sev = check.Suspicious
				reason += " The file is in a temporary or hidden location, where SSH settings never belong."
				benign = "Practically never legitimate."
			}
			out = append(out, check.Finding{
				Severity:    sev,
				Key:         "include:" + f,
				Title:       "SSH server settings are loaded from an unusual place: " + f,
				Reason:      reason,
				Verify:      "sudo cat " + shellQuote(f) + "; sudo grep -n -i include " + shellQuote(inc.From),
				Benign:      benign,
				Path:        f,
				Evidence:    ev,
				Fingerprint: fileHash(ctx.Root, f),
			})
		}
	}
	return out
}

// fileChecks reports configuration files writable by non-root users, and
// lists files in sshd_config.d that no package installed.
func fileChecks(ctx *check.Context, cfg *Config) []check.Finding {
	var out []check.Finding
	rootOwner := fsRootOwner(ctx.Root)
	for _, f := range cfg.Files {
		st, err := ctx.Root.Stat(f)
		if err != nil {
			continue
		}
		if why := unsafePerm(st, rootOwner); why != "" {
			out = append(out, check.Finding{
				Severity:    check.Suspicious,
				Key:         "perm:" + f,
				Title:       "SSH server configuration file can be changed by non-root users: " + f,
				Reason:      "The file " + why + ". Whoever can edit it controls who may log in over SSH.",
				Verify:      "ls -l " + shellQuote(f),
				Benign:      "A wrong chmod or chown by an administrator.",
				Path:        f,
				Evidence:    map[string]string{"mode": st.Mode().Perm().String(), "owner_uid": fmt.Sprint(uidOf(st))},
				Fingerprint: check.HashString(st.Mode().String(), fmt.Sprint(uidOf(st))),
			})
		}
		if f == MainConfig || !strings.HasPrefix(f, "/etc/ssh/") || !ctx.Pkg.Known() || ctx.Pkg.Owned(f) {
			continue
		}
		out = append(out, check.Finding{
			Severity:    check.Info,
			Key:         "file:" + f,
			Title:       "SSH server settings file not installed by a package: " + f,
			Reason:      "Listed so that changes to SSH settings files are noticed.",
			Verify:      "sudo cat " + shellQuote(f),
			Benign:      "Files written by cloud-init (50-cloud-init.conf), the OS installer or an administrator.",
			Path:        f,
			Evidence:    map[string]string{"settings": summary(cfg, f)},
			Fingerprint: fileHash(ctx.Root, f),
		})
	}
	return out
}

// summary lists the keywords set in one file, for evidence.
func summary(cfg *Config, file string) string {
	var parts []string
	for _, d := range cfg.Directives {
		if d.File == file {
			parts = append(parts, d.Name+" "+d.Value())
		}
	}
	return heur.Truncate(strings.Join(parts, "; "), 160)
}

// ports lists the ports sshd listens on.
func ports(cfg *Config) (check.Finding, bool) {
	var ps []string
	seen := map[string]bool{}
	for _, d := range cfg.All("port") {
		if d.Match != "" {
			continue
		}
		for _, a := range d.Args {
			if !seen[a] {
				seen[a] = true
				ps = append(ps, a)
			}
		}
	}
	for _, d := range cfg.All("listenaddress") {
		if d.Match != "" || len(d.Args) == 0 {
			continue
		}
		if p := listenPort(d.Args[0]); p != "" && !seen[p] {
			seen[p] = true
			ps = append(ps, p)
		}
	}
	if len(ps) == 0 {
		ps = []string{"22"}
	}
	sort.Strings(ps)
	list := strings.Join(ps, ", ")
	return check.Finding{
		Severity:    check.Info,
		Key:         "ports",
		Title:       "SSH server is configured to listen on port " + list,
		Reason:      "Listed so that a change of SSH ports (for example a second, hidden port) is noticed.",
		Verify:      "sudo sshd -T | grep -E '^(port|listenaddress) '; sudo ss -ltnp | grep sshd",
		Benign:      "Port 22, or a port the administrator chose.",
		Path:        MainConfig,
		Evidence:    map[string]string{"ports": list},
		Fingerprint: list,
	}, true
}

// listenPort returns the port of a ListenAddress value ("1.2.3.4:2222",
// "[::1]:2222"), or "" when it has none.
func listenPort(a string) string {
	if strings.HasPrefix(a, "[") {
		if i := strings.Index(a, "]:"); i >= 0 {
			return a[i+2:]
		}
		return ""
	}
	if strings.Count(a, ":") == 1 {
		return a[strings.Index(a, ":")+1:]
	}
	return ""
}

func fileHash(root *sysview.Root, p string) string {
	b, err := root.ReadFileLimit(p, maxFileBytes)
	if err != nil {
		return ""
	}
	return check.HashString(string(b))
}

// fsRootOwner is the owner of "/" of the scanned system. On real systems it
// is 0; in unit tests it is the test user, which then stands for root.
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

// unsafePerm says why a root configuration file can be changed by others,
// or "".
func unsafePerm(st fs.FileInfo, rootOwner uint32) string {
	if uid := uidOf(st); uid != 0 && uid != rootOwner {
		return fmt.Sprintf("is owned by UID %d instead of root", uid)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "is writable by group or others (mode " + st.Mode().Perm().String() + ")"
	}
	return ""
}
