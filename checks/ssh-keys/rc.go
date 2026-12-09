package sshkeys

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	sshdconfig "github.com/corvus-gateway/spoor/checks/sshd-config"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// maxScriptBytes is the most read from ~/.ssh/rc or ~/.ssh/environment.
const maxScriptBytes = 1 << 20

// loginScripts reports ~/.ssh/rc (a script sshd runs at every SSH login of
// that user) and ~/.ssh/environment (variables sshd sets at login when
// PermitUserEnvironment is on) in every home directory.
func loginScripts(ctx *check.Context, users []sysview.User, cfg *sshdconfig.Config) []check.Finding {
	dirs := map[string]string{} // home -> account name ("" for orphan homes)
	var order []string
	add := func(dir, who string) {
		if dir == "" {
			return
		}
		dir = path.Clean("/" + dir)
		if _, ok := dirs[dir]; ok {
			if dirs[dir] == "" || who == "root" {
				dirs[dir] = who
			}
			return
		}
		dirs[dir] = who
		order = append(order, dir)
	}
	for _, u := range users {
		add(u.Home, u.Name)
	}
	for _, h := range ctx.Root.Homes() {
		add(h.Dir, "")
	}
	pue := userEnvironmentOn(cfg)
	var out []check.Finding
	for _, dir := range order {
		if ctx.Err() != nil {
			break
		}
		who := dirs[dir]
		if who == "" {
			who = "deleted account (" + dir + ")"
		}
		if f, ok := rcFinding(ctx.Root, path.Join(dir, ".ssh/rc"), who); ok {
			out = append(out, f)
		}
		if f, ok := envFinding(ctx.Root, path.Join(dir, ".ssh/environment"), who, pue); ok {
			out = append(out, f)
		}
	}
	return out
}

// userEnvironmentOn reports whether sshd reads ~/.ssh/environment for some
// connections.
func userEnvironmentOn(cfg *sshdconfig.Config) bool {
	if cfg == nil {
		return false
	}
	for _, d := range cfg.Effective("permituserenvironment") {
		if len(d.Args) > 0 && !strings.EqualFold(d.Args[0], "no") {
			return true
		}
	}
	return false
}

// readSmall reads a regular file of at most maxScriptBytes; ok is false
// when the file does not exist or is not a regular file.
func readSmall(root *sysview.Root, p string) (string, bool) {
	st, err := root.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	b, _, err := readPrefix(root, p, maxScriptBytes)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// rcFinding grades ~/.ssh/rc: Review (it runs at every login and is rarely
// used), Suspicious when a line matches a strong heuristic or runs a
// program from a temporary or hidden place.
func rcFinding(root *sysview.Root, p, who string) (check.Finding, bool) {
	text, ok := readSmall(root, p)
	if !ok {
		return check.Finding{}, false
	}
	f := check.Finding{
		Severity:    check.Review,
		Key:         "rc:" + p,
		Title:       "A script runs at every SSH login of " + who + ": " + p,
		Reason:      "sshd runs ~/.ssh/rc each time this account logs in over SSH, before the shell starts. It is rarely used, which makes it a quiet place to run code at each login.",
		Verify:      "sudo cat " + shellQuote(p),
		Benign:      "X11 or SSH agent socket fixes copied from the sshd manual.",
		Attack:      []string{"T1546", "T1098.004"},
		Path:        p,
		Evidence:    map[string]string{"file": p, "account": who},
		Fingerprint: check.HashString(text),
	}
	for i, line := range strings.Split(text, "\n") {
		hits := heur.Scan(line)
		bad := heur.Strongest(hits) == heur.Strong
		for _, h := range hits {
			if h.Rule == "temp-exec" || h.Rule == "hidden-path" {
				bad = true
			}
		}
		if bad {
			f.Severity = check.Suspicious
			f.Reason += fmt.Sprintf(" Line %d: %s.", i+1, strings.ToLower(heur.Describe(hits)))
			f.Benign = "Practically never legitimate."
			f.Evidence["line"] = strconv.Itoa(i + 1)
			f.Evidence["command"] = heur.Truncate(line, 160)
			break
		}
	}
	return f, true
}

// envFinding grades ~/.ssh/environment: Suspicious when it sets a variable
// that loads code (LD_*, or one matching a strong heuristic); otherwise
// Review when sshd reads the file (PermitUserEnvironment) and nothing when
// it does not.
func envFinding(root *sysview.Root, p, who string, pue bool) (check.Finding, bool) {
	text, ok := readSmall(root, p)
	if !ok {
		return check.Finding{}, false
	}
	f := check.Finding{
		Severity:    check.Review,
		Key:         "environment:" + p,
		Title:       "SSH login environment file for " + who + ": " + p,
		Reason:      "PermitUserEnvironment is on, so sshd sets the variables in this file at each SSH login of the account.",
		Verify:      "sudo cat " + shellQuote(p) + "; sudo sshd -T | grep -i permituserenvironment",
		Benign:      "A PATH or locale setting for SSH sessions.",
		Attack:      []string{"T1546", "T1098.004"},
		Path:        p,
		Evidence:    map[string]string{"file": p, "account": who, "permit_user_environment": strconv.FormatBool(pue)},
		Fingerprint: check.HashString(text),
	}
	for i, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "LD_") || heur.Strongest(heur.Scan(t)) == heur.Strong {
			f.Severity = check.Suspicious
			f.Title = "SSH login environment of " + who + " loads foreign code: " + heur.Truncate(t, 60)
			f.Reason = fmt.Sprintf("Line %d of %s sets %s, which makes programs started at SSH login load other code.", i+1, p, heur.Truncate(t, 60))
			if !pue {
				f.Reason += " sshd only reads this file when PermitUserEnvironment is on (it is off now), but someone prepared it."
			}
			f.Benign = "Practically never legitimate."
			f.Evidence["line"] = strconv.Itoa(i + 1)
			f.Evidence["setting"] = heur.Truncate(t, 160)
			return f, true
		}
	}
	return f, pue
}
