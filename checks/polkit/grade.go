package polkit

import (
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/checks/accounts"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// whoClass says whose requests a rule lets through, from the worst case
// down.
type whoClass int

const (
	whoRoot     whoClass = iota // root only: nothing gained
	whoAdmin                    // members of sudo/wheel/admin, or such a person
	whoGroup                    // some other named group
	whoUnknown                  // restricted in a way that was not followed
	whoLow                      // a service account, a missing account, a person who is no administrator, a group everyone is in
	whoEveryone                 // no restriction on the caller
)

// scopeClass says what a rule lets through.
type scopeClass int

const (
	scopeExact   scopeClass = iota // named actions
	scopeOther                     // restricted in a way that was not followed
	scopePattern                   // a family of actions (prefix, pattern)
	scopeRoot                      // an action, or a pattern covering one, that gives root outright
	scopeAll                       // every action
)

// rootActions give whoever is allowed them root at once: pkexec for any
// program, starting any unit, installing unit files, editing accounts.
var rootActions = []string{
	"org.freedesktop.policykit.exec",
	"org.freedesktop.systemd1.manage-units",
	"org.freedesktop.systemd1.manage-unit-files",
	"org.freedesktop.accounts.user-administration",
}

// adminGroups are the groups distributions make administrators by
// default (they may use sudo and answer polkit's administrator prompt).
var adminGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true}

// broadGroups hold every ordinary account, or stand for "nobody in
// particular".
var broadGroups = map[string]bool{"users": true, "nogroup": true, "nobody": true}

// grant is one thing a rule allows.
type grant struct {
	who      whoClass
	whoText  string // "every user", "user www-data (a service account)", "members of group sudo"
	whoKey   string
	scope    scopeClass
	what     string // "everything", "org.x.y, org.x.z", "actions matching org.x."
	whatKey  string
	answer   string // "yes", "auth_self", "auth_self_keep", "computed"
	note     []string
	accounts []string // account names, for the verify command
}

// people is what the check knows about accounts.
type people struct {
	ok     bool
	users  map[string]sysview.User
	rng    accounts.UIDRange
	admins map[string]bool // members of an administrator group
	remote bool            // accounts also come from a directory service
}

func loadPeople(ctx *check.Context) *people {
	p := &people{users: map[string]sysview.User{}, admins: map[string]bool{}}
	us, err := ctx.Root.Users()
	if err != nil {
		return p
	}
	p.ok = true
	p.rng = accounts.LoadUIDRange(ctx.Root)
	gids := map[int]bool{}
	if gs, err := ctx.Root.Groups(); err == nil {
		for _, g := range gs {
			if adminGroups[g.Name] && g.Name != "root" {
				gids[g.GID] = true
				for _, m := range g.Members {
					p.admins[m] = true
				}
			}
		}
	}
	for _, u := range us {
		if _, dup := p.users[u.Name]; !dup {
			p.users[u.Name] = u
		}
		if gids[u.GID] {
			p.admins[u.Name] = true
		}
	}
	if b, err := ctx.Root.ReadFileLimit("/etc/nsswitch.conf", 1<<20); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(strings.SplitN(line, "#", 2)[0])
			if len(f) > 1 && (f[0] == "passwd:" || f[0] == "group:") {
				for _, src := range f[1:] {
					switch src {
					case "sss", "ldap", "nis", "nisplus", "winbind", "systemd-homed":
						p.remote = true
					}
				}
			}
		}
	}
	return p
}

// user classifies one account name.
func (p *people) user(name string) (whoClass, string) {
	if name == "root" || name == "0" {
		return whoRoot, "root"
	}
	if name == "*" || name == "" {
		return whoEveryone, "every user"
	}
	if !p.ok {
		return whoUnknown, "user " + name
	}
	u, ok := p.users[name]
	switch {
	case !ok && p.remote:
		return whoUnknown, "user " + name + " (not in /etc/passwd; accounts also come from a directory service)"
	case !ok:
		return whoLow, "user " + name + " (no such account in /etc/passwd)"
	case u.UID == 0:
		return whoRoot, "user " + name + " (UID 0)"
	case p.rng.IsSystem(u) || !u.CanLogin():
		return whoLow, "user " + name + " (a service account)"
	case p.admins[name]:
		return whoAdmin, "user " + name + " (an administrator)"
	}
	return whoLow, "user " + name + " (not an administrator)"
}

func (p *people) group(name string) (whoClass, string) {
	switch {
	case name == "*" || name == "":
		return whoEveryone, "every user"
	case strings.HasPrefix(name, "netgroup "):
		return whoGroup, "members of " + name
	case adminGroups[name]:
		return whoAdmin, "members of group " + name + " (administrators)"
	case broadGroups[name]:
		return whoLow, "members of group " + name + " (every ordinary account)"
	}
	return whoGroup, "members of group " + name
}

// whoOf works out whose requests a term lets through. In a term all tests
// hold at once, so a named user decides, and of several groups the
// narrowest.
func (p *people) whoOf(t term) (whoClass, string, string, []string) {
	var except string
	if len(t.whoExcept) > 0 {
		except = " except " + list(t.whoExcept, 4)
	}
	switch {
	case len(t.users) > 0:
		us := uniq(t.users)
		if len(us) > 1 {
			// user == "a" && user == "b": never true, but do not hide it.
			c, text := p.user(us[0])
			return c, text, "user:" + strings.Join(us, ","), us
		}
		c, text := p.user(us[0])
		return c, text, "user:" + us[0], us
	case len(t.groups) > 0:
		best, text := whoEveryone, ""
		for _, g := range uniq(t.groups) {
			if c, s := p.group(g); c <= best {
				best, text = c, s
			}
		}
		return best, text, "group:" + strings.Join(uniq(t.groups), ","), nil
	case t.whoOther:
		return whoUnknown, "callers chosen by a test spoor could not follow", "who:?", nil
	}
	return whoEveryone, "every user" + except, "everyone", nil
}

// literalPrefix returns the fixed text an action pattern starts with:
// the pattern itself for a prefix or substring, and for a regular
// expression what stands before the first special character.
func literalPrefix(pat string) string {
	if !(len(pat) >= 2 && strings.HasPrefix(pat, "/") && strings.HasSuffix(pat, "/")) {
		return strings.TrimRight(pat, "*")
	}
	re := strings.TrimPrefix(pat[1:len(pat)-1], "^")
	var b strings.Builder
	for i := 0; i < len(re); i++ {
		c := re[i]
		if c == '\\' && i+1 < len(re) {
			i++
			if strings.IndexByte(`.-/_`, re[i]) >= 0 {
				b.WriteByte(re[i])
				continue
			}
			break
		}
		if strings.IndexByte(`.*+?[](){}|$^`, c) >= 0 {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

// broadPattern reports whether a pattern on action names takes in whole
// vendors ("org.freedesktop.") or everything, and whether it covers an
// action that gives root.
func broadPattern(pat string) (broad bool, root string) {
	lit := literalPrefix(pat)
	n := 0
	for _, part := range strings.Split(lit, ".") {
		if part != "" {
			n++
		}
	}
	if n < 3 {
		broad = true
	}
	for _, a := range rootActions {
		if strings.HasPrefix(a, lit) {
			root = a
			break
		}
	}
	return broad, root
}

// scopeOf works out what a term lets through.
func scopeOf(t term) (scopeClass, string, string) {
	except := ""
	if len(t.actExcept) > 0 {
		except = " except " + list(t.actExcept, 3)
	}
	switch {
	case len(t.actExact) > 0:
		ex := uniq(t.actExact)
		for _, a := range ex {
			for _, r := range rootActions {
				if a == r {
					return scopeRoot, a, a
				}
			}
		}
		return scopeExact, list(ex, 6), strings.Join(ex, ",")
	case len(t.actPattern) > 0:
		// All patterns hold at once: the narrowest decides.
		best, text := scopeAll, ""
		for _, p := range uniq(t.actPattern) {
			c := scopePattern
			broad, root := broadPattern(p)
			s := "every action matching " + p
			switch {
			case broad && literalPrefix(p) == "":
				c, s = scopeAll, "every action (pattern "+p+")"
			case broad:
				c, s = scopeRoot, "every action matching "+p
			case root != "":
				c, s = scopeRoot, "every action matching "+p+" (which includes "+root+")"
			}
			if c <= best {
				best, text = c, s
			}
		}
		return best, text, "match:" + strings.Join(uniq(t.actPattern), ",")
	case t.actOther:
		return scopeOther, "actions chosen by a test spoor could not follow", "what:?"
	}
	return scopeAll, "every action" + except, "all"
}

// severity grades a grant. The rows follow the sudoers check: "everyone,
// everything, no password" and "a service account, everything" are
// Suspicious, an administrator freed from typing a password is Review,
// and a named action for a named group is a listing.
func (g grant) severity() check.Severity {
	wide := g.scope == scopeAll || g.scope == scopeRoot
	switch g.answer {
	case "yes":
		switch {
		case g.who == whoRoot:
			return check.Info
		case wide && (g.who == whoEveryone || g.who == whoLow):
			return check.Suspicious
		case wide:
			return check.Review
		case g.scope == scopePattern || g.scope == scopeOther:
			if g.who == whoAdmin {
				return check.Info
			}
			return check.Review
		case g.who == whoEveryone:
			return check.Review
		}
		return check.Info
	case "auth_self", "auth_self_keep", "computed":
		if wide && (g.who == whoEveryone || g.who == whoLow) {
			return check.Review
		}
	}
	return check.Info
}

func (g grant) key() string {
	k := g.whatKey
	if len(k) > 160 {
		k = "h:" + check.HashString(k)
	}
	return g.whoKey + ":" + g.answer + ":" + k
}

// how says in plain words what the answer means.
func (g grant) how() string {
	switch g.answer {
	case "yes":
		return "without a password"
	case "auth_self", "auth_self_keep":
		return "with only their own password"
	}
	return "whenever the rule's own code says so"
}

func (g grant) title(file string) string {
	what := g.what
	if g.scope == scopeAll {
		what = "everything as root"
	}
	return "polkit rule lets " + g.whoText + " do " + what + " " + g.how() + " (" + path.Base(file) + ")"
}

func (g grant) reason(file string) (reason, benign string) {
	var b strings.Builder
	wide := g.scope == scopeAll || g.scope == scopeRoot
	b.WriteString("A rule in " + file + " answers ")
	switch g.answer {
	case "yes":
		b.WriteString("\"yes\"")
	case "computed":
		b.WriteString("with a value it works out while running")
	default:
		b.WriteString("\"the caller's own password is enough\"")
	}
	b.WriteString(" for " + g.what + " when asked by " + g.whoText + ". ")
	switch {
	case g.scope == scopeAll:
		b.WriteString("polkit decides who may act as root through pkexec, systemd, package and disk management; with this rule " + g.whoText + " can run any program as root (pkexec) " + g.how() + ". It is the polkit form of a NOPASSWD: ALL sudo rule, and intruders leave one because few people look here.")
	case g.scope == scopeRoot:
		b.WriteString("That is enough to become root: " + rootWhy(g.what) + ".")
	case g.answer == "yes":
		b.WriteString("These actions are done with root rights by the service that asks polkit.")
	}
	if g.answer == "computed" {
		b.WriteString(" spoor reads the rule's text and does not run it, so it cannot tell what the answer will be.")
	}
	switch g.who {
	case whoLow:
		if strings.Contains(g.whoText, "service account") {
			b.WriteString(" A service account with such rights turns a hacked service into root.")
		} else if strings.Contains(g.whoText, "no such account") {
			b.WriteString(" A rule for an account that does not exist is often prepared for one that will be created later.")
		}
	case whoAdmin:
		if wide {
			b.WriteString(" Administrators could do this already, but had to type a password; now whoever gets into such an account (a stolen SSH key is enough) is root at once.")
		}
	}
	for _, n := range g.note {
		b.WriteString(" " + n)
	}
	switch {
	case wide && g.who == whoAdmin:
		benign = "An administrator who did not want to be asked for a password on a desktop machine."
	case wide:
		benign = "Rarely legitimate: a single-user desktop or kiosk set up this way on purpose."
	case g.who == whoEveryone:
		benign = "A desktop convenience set up by an administrator (letting everyone mount disks, change the network or restart a service)."
	default:
		benign = "A rule an administrator or an installer wrote for one group or service."
	}
	return b.String(), benign
}

func rootWhy(what string) string {
	switch {
	case strings.Contains(what, "policykit.exec"):
		return "org.freedesktop.policykit.exec is pkexec, which runs any program as root"
	case strings.Contains(what, "manage-unit-files"), strings.Contains(what, "manage-units"):
		return "whoever may manage systemd units can start a unit of their own as root (systemd-run)"
	case strings.Contains(what, "user-administration"):
		return "whoever may administer accounts can make their own an administrator"
	}
	return "the pattern takes in actions such as pkexec (run any program as root) and systemd unit management"
}
