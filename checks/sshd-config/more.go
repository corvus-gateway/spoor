package sshdconfig

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// limits reports configuration files spoor could not read completely.
// sshd reads files of any size, so padding a file with junk must not hide
// a setting.
func limits(cfg *Config) []check.Finding {
	var out []check.Finding
	for _, f := range cfg.TooLarge {
		out = append(out, check.Finding{
			Severity:    check.Suspicious,
			Key:         "too-large:" + f,
			Title:       "SSH server settings file is too large to check: " + f,
			Reason:      fmt.Sprintf("%s is larger than %d MB. Real SSH settings files are a few kilobytes; a huge file can hide a setting among junk lines, and sshd still reads all of it.", f, maxFileBytes>>20),
			Verify:      "ls -l " + shellQuote(f) + "; sudo grep -v -E '^[[:space:]]*(#|$)' " + shellQuote(f) + " | sort | uniq -c | sort -rn | head",
			Benign:      "Practically never legitimate.",
			Path:        f,
			Fingerprint: f,
		})
	}
	if cfg.Truncated {
		out = append(out, check.Finding{
			Severity: check.Review,
			Key:      "too-many-includes",
			Title:    fmt.Sprintf("SSH server settings include more than %d files; not all were checked", maxFiles),
			Reason:   "sshd_config pulls in an unusually large number of files through Include. Settings in the files beyond the limit were not checked.",
			Verify:   "sudo sshd -T | less; sudo grep -rn -i '^[[:space:]]*include' /etc/ssh",
			Benign:   "Configuration management that writes one file per setting.",
			Path:     MainConfig,
		})
	}
	return out
}

// passwordLogin reports whether sshd may accept a password somewhere:
// PasswordAuthentication (default yes), or keyboard-interactive
// authentication through PAM (which asks for the password too), unless
// AuthenticationMethods requires a public key on every path.
func passwordLogin(cfg *Config) bool {
	no := func(kw string, def bool) bool {
		d, ok := cfg.Global(kw)
		if !ok || len(d.Args) == 0 {
			return !def
		}
		return strings.EqualFold(d.Args[0], "no")
	}
	if d, ok := cfg.Global("authenticationmethods"); ok && len(d.Args) > 0 && !strings.EqualFold(d.Args[0], "any") {
		needsKey := true
		for _, list := range d.Args {
			if !strings.Contains(list, "publickey") {
				needsKey = false
			}
		}
		if needsKey && !matchEnables(cfg) {
			return false
		}
	}
	pw := !no("passwordauthentication", true)
	kbd := !no("kbdinteractiveauthentication", true) && !no("usepam", false)
	return pw || kbd || matchEnables(cfg)
}

// matchEnables reports whether a Match block turns password or
// keyboard-interactive logins on for some connections.
func matchEnables(cfg *Config) bool {
	for _, kw := range []string{"passwordauthentication", "kbdinteractiveauthentication"} {
		for _, d := range cfg.All(kw) {
			if d.Match != "" && isYes(d) {
				return true
			}
		}
	}
	return false
}

// trustedCAs reports TrustedUserCAKeys: every user certificate signed by
// one of these keys can log in, so an added CA key is a master key for
// every account.
func trustedCAs(ctx *check.Context, cfg *Config) []check.Finding {
	var out []check.Finding
	for _, d := range cfg.Effective("trustedusercakeys") {
		if len(d.Args) == 0 || strings.EqualFold(d.Args[0], "none") {
			continue
		}
		file := d.Args[0]
		ev := evidence(d)
		ev["ca_file"] = file
		f := check.Finding{
			Severity:    check.Review,
			Key:         key("trustedusercakeys", d),
			Title:       "SSH server trusts a certificate authority for logins: " + heur.Truncate(file, 80),
			Reason:      fmt.Sprintf("TrustedUserCAKeys in %s: whoever holds the private key of a CA listed in %s can create certificates that log in as users on this server. Make sure you know whose CA it is.", where(d), file),
			Verify:      verify(d) + "; sudo ssh-keygen -lf " + shellQuote(file),
			Benign:      "An organisation's SSH certificate authority (HashiCorp Vault, Teleport, smallstep, a company CA).",
			Path:        d.File,
			Evidence:    ev,
			Fingerprint: check.HashString(d.Value(), fileHash(ctx.Root, file)),
		}
		if why := badKeyLocation(ctx.Root, file); why != "" {
			f.Severity = check.Suspicious
			f.Reason += " The CA file is in a " + why + "."
			f.Benign = "Practically never legitimate."
		}
		out = append(out, f)
	}
	return out
}

// forcedPrograms reports ForceCommand and Subsystem programs in temporary
// or hidden places, or command lines that match a strong heuristic. Normal
// values (internal-sftp, sftp-server, a site script) are not reported.
func forcedPrograms(cfg *Config) []check.Finding {
	var out []check.Finding
	for _, kw := range []string{"forcecommand", "subsystem"} {
		for _, d := range cfg.All(kw) {
			args := d.Args
			if kw == "subsystem" && len(args) > 0 {
				args = args[1:] // the subsystem name
			}
			if len(args) == 0 {
				continue
			}
			cmd := strings.Join(args, " ")
			var why []string
			if prog := args[0]; heur.IsTempPath(prog) || heur.IsHiddenPath(prog) {
				why = append(why, "the program is in a temporary or hidden location")
			}
			if hits := heur.Scan(cmd); heur.Strongest(hits) == heur.Strong {
				why = append(why, strings.ToLower(heur.Describe(hits)))
			}
			if len(why) == 0 {
				continue
			}
			ev := evidence(d)
			ev["command"] = heur.Truncate(cmd, 160)
			out = append(out, check.Finding{
				Severity:    check.Suspicious,
				Key:         key(kw, d) + ":" + check.HashString(cmd),
				Title:       fmt.Sprintf("SSH server runs a suspicious program for logins (%s): %s", d.Name, heur.Truncate(cmd, 60)),
				Reason:      fmt.Sprintf("%s in %s makes sshd run this command for logged-in users: %s.", d.Name, where(d), strings.Join(why, "; ")),
				Verify:      verify(d) + "; ls -l " + shellQuote(args[0]),
				Benign:      "Practically never legitimate.",
				Path:        d.File,
				Evidence:    ev,
				Fingerprint: check.HashString(cmd),
			})
		}
	}
	return out
}

// sshrcPath is the system-wide script sshd runs at every SSH login.
const sshrcPath = "/etc/ssh/sshrc"

// sshrc reports /etc/ssh/sshrc, which sshd runs for every SSH login (before
// the user's shell) and which no distribution installs by default.
func sshrc(ctx *check.Context) []check.Finding {
	st, err := ctx.Root.Stat(sshrcPath)
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	b, err := ctx.Root.ReadFileLimit(sshrcPath, maxFileBytes)
	f := check.Finding{
		Severity:    check.Review,
		Key:         "sshrc",
		Attack:      []string{"T1546", "T1098.004"},
		Title:       "A script runs at every SSH login: " + sshrcPath,
		Reason:      "sshd runs /etc/ssh/sshrc for each SSH login of every user. It is rarely used, which makes it a quiet place to run code each time someone logs in.",
		Verify:      "sudo cat " + check.Quote(sshrcPath),
		Benign:      "X11 or agent-forwarding fixes copied from the sshd manual.",
		Path:        sshrcPath,
		Evidence:    map[string]string{"size": strconv.FormatInt(st.Size(), 10)},
		Fingerprint: strconv.FormatInt(st.Size(), 10),
	}
	if err != nil {
		f.Severity = check.Suspicious
		f.Reason += " It could not be read completely (" + err.Error() + ")."
		return []check.Finding{f}
	}
	f.Fingerprint = check.HashString(string(b))
	if ctx.Pkg.Known() {
		if e, ok := ctx.Pkg.Lookup(sshrcPath); ok {
			f.Evidence["package"] = e.Pkg
		}
	}
	for i, line := range strings.Split(string(b), "\n") {
		hits := heur.Scan(line)
		strong := heur.Strongest(hits) == heur.Strong
		for _, h := range hits {
			if h.Rule == "temp-exec" || h.Rule == "hidden-path" {
				strong = true
			}
		}
		if strong {
			f.Severity = check.Suspicious
			f.Benign = "Practically never legitimate."
			f.Reason += " Line " + strconv.Itoa(i+1) + ": " + strings.ToLower(heur.Describe(hits)) + "."
			f.Evidence["line"] = strconv.Itoa(i + 1)
			f.Evidence["command"] = heur.Truncate(line, 160)
			break
		}
	}
	return []check.Finding{f}
}
