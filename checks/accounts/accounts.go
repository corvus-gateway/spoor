// Package accounts implements the "accounts" check: user accounts that give
// an intruder a way back in (a second UID 0 account, an account without a
// password, a service account that suddenly has a password and a shell).
//
// It also lists every account that can log in as Info, so the background
// watcher reports any new login account.
package accounts

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "accounts" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "accounts",
		Title:     "User accounts (UID 0, empty passwords, new login accounts)",
		Attack:    []string{"T1136"},
		Tier:      check.TierFile,
		Watch:     []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/login.defs"},
		NeedsProc: false,
	}
}

// UIDRange is the range of UIDs given to regular (human) accounts, read from
// /etc/login.defs. Accounts outside it (except root) are system accounts.
type UIDRange struct {
	Min, Max int
}

// Default values of shadow-utils when login.defs does not set them.
const (
	defaultUIDMin = 1000
	defaultUIDMax = 60000
)

// LoadUIDRange reads UID_MIN and UID_MAX from /etc/login.defs, falling back
// to the shadow-utils defaults (1000, 60000).
func LoadUIDRange(root *sysview.Root) UIDRange {
	r := UIDRange{Min: defaultUIDMin, Max: defaultUIDMax}
	b, err := root.ReadFileLimit("/etc/login.defs", 1<<20)
	if err != nil {
		return r
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil || n <= 0 {
			continue
		}
		switch f[0] {
		case "UID_MIN":
			r.Min = n
		case "UID_MAX":
			r.Max = n
		}
	}
	if r.Max < r.Min {
		r.Max = defaultUIDMax
	}
	return r
}

// IsSystem reports whether u is a system (service) account: not root and
// outside the regular UID range ("nobody" at 65534 counts as system).
func (r UIDRange) IsSystem(u sysview.User) bool {
	if u.UID == 0 {
		return false
	}
	return u.UID < r.Min || u.UID > r.Max
}

// adminGroupNames are groups whose members get root rights through sudo or
// polkit on common distributions.
var adminGroupNames = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true}

// Run looks at /etc/passwd, /etc/shadow and /etc/group.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	users, err := ctx.Root.Users()
	if err != nil {
		return nil, fmt.Errorf("read /etc/passwd: %w", err)
	}
	_, shadowErr := ctx.Root.ReadFileLimit("/etc/shadow", 8<<20)
	shadowOK := shadowErr == nil
	if !shadowOK {
		ctx.Note("accounts: /etc/shadow not readable (%v); password states unknown", shadowErr)
	}
	groups, gerr := ctx.Root.Groups()
	if gerr != nil {
		ctx.Note("accounts: /etc/group not readable: %v", gerr)
	}
	rng := LoadUIDRange(ctx.Root)
	adminOf := adminGroups(users, groups)

	known := shells(ctx.Root)

	var out []check.Finding
	out = append(out, duplicates(users)...)
	out = append(out, rawFindings(readRawPasswd(ctx.Root), users)...)
	for _, u := range users {
		if ctx.Err() != nil {
			return sanitize(out), ctx.Err()
		}
		out = append(out, judge(u, rng, shadowOK)...)
		if f, ok := shellFinding(ctx.Root, u, known); ok {
			out = append(out, f)
		}
		if f, ok := serviceAdmin(u, rng, groups); ok {
			out = append(out, f)
		}
		if u.CanLogin() {
			out = append(out, listing(u, adminOf[u.Name]))
		}
	}
	return sanitize(dropCovered(out)), nil
}

// dropCovered removes "missing from /etc/shadow" findings for accounts
// whose password is kept in /etc/passwd: that finding already explains it.
func dropCovered(fs []check.Finding) []check.Finding {
	hashed := map[string]bool{}
	for _, f := range fs {
		if n, ok := strings.CutPrefix(f.Key, "passwd-hash:"); ok {
			hashed[n] = true
		}
	}
	out := fs[:0]
	for _, f := range fs {
		if n, ok := strings.CutPrefix(f.Key, "no-shadow:"); ok && hashed[n] {
			continue
		}
		out = append(out, f)
	}
	return out
}

// judge returns the findings about one account other than its listing.
func judge(u sysview.User, rng UIDRange, shadowOK bool) []check.Finding {
	var out []check.Finding
	ev := baseEvidence(u)
	if u.UID == 0 && u.Name != "root" {
		out = append(out, check.Finding{
			Severity:    check.Suspicious,
			Key:         "uid0:" + u.Name,
			Title:       fmt.Sprintf("Account %q has UID 0 (full root rights) but is not named root", u.Name),
			Reason:      "Any account with UID 0 is root. A second root account under another name is a classic backdoor that survives a change of the root password.",
			Verify:      "awk -F: '$3 == 0 {print $1, $3, $6, $7}' /etc/passwd",
			Benign:      "Very rare: some old appliances add a second root login (for example \"toor\") on purpose.",
			Path:        "/etc/passwd",
			Evidence:    ev,
			Fingerprint: check.HashString(u.Name, strconv.Itoa(u.UID), u.Shell, u.Home),
		})
	}
	if u.CanLogin() && (u.PasswdEmpty || u.Password == sysview.PasswordEmpty) {
		where := "/etc/shadow"
		if u.PasswdEmpty {
			where = "/etc/passwd"
		}
		out = append(out, check.Finding{
			Severity:    check.Suspicious,
			Key:         "empty-password:" + u.Name,
			Title:       fmt.Sprintf("Account %q can log in without any password", u.Name),
			Reason:      fmt.Sprintf("The password field in %s is empty and the account has a login shell (%s), so anyone who reaches a login prompt (console, su, or SSH when empty passwords are allowed) gets in.", where, shellName(u.Shell)),
			Verify:      fmt.Sprintf("sudo passwd -S %s; sudo awk -F: '$2 == \"\" {print $1}' /etc/shadow /etc/passwd", shellQuote(u.Name)),
			Benign:      "A test or kiosk machine set up for password-less console login; never normal on a server.",
			Path:        where,
			Evidence:    ev,
			Fingerprint: check.HashString(u.Name, string(u.Password), strconv.FormatBool(u.PasswdEmpty), u.Shell),
		})
	}
	if rng.IsSystem(u) && u.CanLogin() && u.Password == sysview.PasswordSet {
		out = append(out, check.Finding{
			Severity:    check.Review,
			Key:         "system-password:" + u.Name,
			Title:       fmt.Sprintf("Service account %q (UID %d) has a password and a login shell", u.Name, u.UID),
			Reason:      fmt.Sprintf("Accounts below UID %d are meant for services, which never log in with a password. A password plus a shell (%s) turns it into a quiet login account.", rng.Min, shellName(u.Shell)),
			Verify:      fmt.Sprintf("sudo passwd -S %s; grep %s /etc/passwd", shellQuote(u.Name), shellQuote("^"+u.Name+":")),
			Benign:      "An administrator gave a service account (for example postgres or git) a password to log in as it directly.",
			Path:        "/etc/shadow",
			Evidence:    ev,
			Fingerprint: check.HashString(u.Name, string(u.Password), u.Shell),
		})
	}
	if shadowOK && u.Password == sysview.PasswordUnknown && u.CanLogin() && !u.PasswdEmpty {
		out = append(out, check.Finding{
			Severity:    check.Review,
			Key:         "no-shadow:" + u.Name,
			Title:       fmt.Sprintf("Login account %q is in /etc/passwd but missing from /etc/shadow", u.Name),
			Reason:      "Tools like useradd always write both files. An entry added to /etc/passwd by hand (or by a script) skips that and is worth a look.",
			Verify:      fmt.Sprintf("grep %s /etc/passwd; sudo grep -c %s /etc/shadow; sudo pwck -r", shellQuote("^"+u.Name+":"), shellQuote("^"+u.Name+":")),
			Benign:      "An account edited by hand with vipw without running pwconv, or a system that keeps hashes in /etc/passwd.",
			Path:        "/etc/passwd",
			Evidence:    ev,
			Fingerprint: check.HashString(u.Name, strconv.Itoa(u.UID), u.Shell),
		})
	}
	return out
}

// listing is the Info finding for a login-capable account.
func listing(u sysview.User, admin []string) check.Finding {
	ev := baseEvidence(u)
	if len(admin) > 0 {
		ev["admin_groups"] = strings.Join(admin, ",")
	}
	if u.Gecos != "" {
		ev["name"] = truncate(u.Gecos, 60)
	}
	return check.Finding{
		Severity:    check.Info,
		Key:         "user:" + u.Name,
		Title:       fmt.Sprintf("Login account %s (UID %d, shell %s, password %s)", u.Name, u.UID, shellName(u.Shell), pwState(u)),
		Reason:      "This account has a login shell. Listed so that new login accounts are noticed.",
		Verify:      fmt.Sprintf("getent passwd %s; sudo passwd -S %s; id %s", shellQuote(u.Name), shellQuote(u.Name), shellQuote(u.Name)),
		Benign:      "Normal administrator and user accounts.",
		Path:        "/etc/passwd",
		Evidence:    ev,
		Fingerprint: check.HashString(strconv.Itoa(u.UID), u.Shell, u.Home, pwState(u), strings.Join(admin, ",")),
	}
}

// baseEvidence holds the facts shared by all findings about one account.
// The password hash is never included, only its state.
func baseEvidence(u sysview.User) map[string]string {
	ev := map[string]string{
		"user":     u.Name,
		"uid":      strconv.Itoa(u.UID),
		"gid":      strconv.Itoa(u.GID),
		"shell":    shellName(u.Shell),
		"home":     u.Home,
		"password": pwState(u),
	}
	if !u.LastChange.IsZero() {
		ev["password_changed"] = u.LastChange.Format("2006-01-02")
	}
	return ev
}

// pwState is the effective password state, taking an empty /etc/passwd
// field into account.
func pwState(u sysview.User) string {
	if u.PasswdEmpty {
		return string(sysview.PasswordEmpty)
	}
	return string(u.Password)
}

func shellName(s string) string {
	if s == "" {
		return "(empty: /bin/sh)"
	}
	return s
}

// adminGroups maps a user name to the admin groups it belongs to (as a
// listed member or through its primary group).
func adminGroups(users []sysview.User, groups []sysview.Group) map[string][]string {
	out := map[string][]string{}
	byGID := map[int]string{}
	for _, g := range groups {
		if !adminGroupNames[g.Name] && g.GID != 0 {
			continue
		}
		if _, ok := byGID[g.GID]; !ok {
			byGID[g.GID] = g.Name
		}
		for _, m := range g.Members {
			out[m] = appendUnique(out[m], g.Name)
		}
	}
	for _, u := range users {
		if name, ok := byGID[u.GID]; ok {
			out[u.Name] = appendUnique(out[u.Name], name)
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// duplicates reports UIDs shared by several names and names listed twice.
// Duplicate UID 0 is left to the uid0 finding.
func duplicates(users []sysview.User) []check.Finding {
	var out []check.Finding
	byUID := map[int][]string{}
	byName := map[string]int{}
	for _, u := range users {
		byUID[u.UID] = append(byUID[u.UID], u.Name)
		byName[u.Name]++
	}
	uids := make([]int, 0, len(byUID))
	for uid := range byUID {
		uids = append(uids, uid)
	}
	sort.Ints(uids)
	for _, uid := range uids {
		names := byUID[uid]
		if uid == 0 || len(uniq(names)) < 2 {
			continue
		}
		list := strings.Join(uniq(names), ", ")
		out = append(out, check.Finding{
			Severity:    check.Review,
			Key:         fmt.Sprintf("dup-uid:%d", uid),
			Title:       fmt.Sprintf("UID %d is shared by several accounts: %s", uid, list),
			Reason:      "Accounts sharing a UID share all files and rights. An extra name on an existing UID is a way to hide a second login for that user.",
			Verify:      fmt.Sprintf("awk -F: '$3 == %d' /etc/passwd", uid),
			Benign:      "Old setups that give two login names to the same person on purpose.",
			Path:        "/etc/passwd",
			Evidence:    map[string]string{"uid": strconv.Itoa(uid), "accounts": list},
			Fingerprint: check.HashString(list),
		})
	}
	names := make([]string, 0, len(byName))
	for n, c := range byName {
		if c > 1 {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, check.Finding{
			Severity:    check.Review,
			Key:         "dup-name:" + n,
			Title:       fmt.Sprintf("Account name %q appears %d times in /etc/passwd", n, byName[n]),
			Reason:      "Only the first entry is normally used for a name; a second entry with other values is a sign the file was edited by hand.",
			Verify:      fmt.Sprintf("grep -n %s /etc/passwd | cut -d: -f1,3-", shellQuote("^"+n+":")),
			Benign:      "A careless manual edit of /etc/passwd.",
			Path:        "/etc/passwd",
			Evidence:    map[string]string{"user": n, "count": strconv.Itoa(byName[n])},
			Fingerprint: strconv.Itoa(byName[n]),
		})
	}
	return out
}

func uniq(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n-1]) + "…"
}
