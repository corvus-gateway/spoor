// Package writableexec implements the "writable-exec" check: programs,
// scripts, libraries and configuration that root runs or reads on its own
// (systemd services, cron and at jobs, boot scripts, shell start files,
// the dynamic linker, PAM, sudo rules, udev rules, D-Bus services, event
// hooks, the programs the kernel starts) which a non-root user can change.
//
// Other checks look at what such files contain and where they live; this
// one looks at who can change them. A root service whose script sits in a
// directory someone ran "chmod -R 777" on turns any foothold (a web shell
// running as www-data) into a lasting root backdoor.
package writableexec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

func init() { check.Register(Check{}) }

// Check is the "writable-exec" check.
type Check struct {
	// owners overrides the owner of guest paths; tests use it to pretend
	// a file belongs to another user.
	owners map[string]owner
}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "writable-exec",
		Title:  "Programs root runs automatically that other users can change",
		Attack: []string{"T1574.010", "T1574.005"},
		Tier:   check.TierFile,
		Watch: []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system",
			"/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
			"/var/spool/cron", "/var/spool/cron/crontabs", "/etc/init.d", "/etc/rc.local", "/etc/profile", "/etc/profile.d",
			"/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/pam.d", "/etc/sudoers", "/etc/sudoers.d", "/root",
			"/etc/environment", "/etc/login.defs", "/etc/update-motd.d", "/etc/logrotate.d", "/etc/apt/apt.conf.d", "/etc/systemd/system-generators",
			"/etc/systemd/system.conf", "/etc/systemd/system.conf.d", "/usr/local/sbin", "/usr/local/bin",
			"/etc/udev/rules.d", "/etc/dbus-1/system-services", "/etc/dbus-1/system.d", "/etc/sysctl.conf", "/etc/sysctl.d", "/etc/binfmt.d",
			"/etc/default/grub", "/etc/default/grub.d", "/etc/grub.d", "/etc/modprobe.d", "/etc/xinetd.d", "/etc/inetd.conf", "/etc/dpkg/dpkg.cfg.d",
			"/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs", "/etc/NetworkManager/dispatcher.d", "/etc/networkd-dispatcher/*.d",
			"/etc/systemd/system-sleep", "/etc/dhcp"},
		NeedsProc: false,
	}
}

// Run collects what root runs automatically and checks who can change it.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	col := newCollector(ctx)
	col.fake = c.owners
	col.collect()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if col.capped {
		ctx.Note("writable-exec: more than %d paths; the rest were not checked", maxTargets)
	}
	nm := loadNames(ctx.Root)
	w := newWalker(ctx.Root, c.owners, nm)

	byFinal := map[string]*hit{}
	var order []string
	var unknown []string
	for _, p := range col.order {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		t := col.byPath[p]
		res := w.check(p)
		if res.unknown != "" {
			unknown = append(unknown, p)
		}
		res.grants = usable(res.grants, nm)
		if len(res.grants) == 0 {
			continue
		}
		key := res.final
		if h, ok := byFinal[key]; ok {
			for _, s := range t.srcs {
				h.t.srcs = appendSource(h.t.srcs, s)
			}
			continue
		}
		cp := *t
		cp.srcs = append([]source(nil), t.srcs...)
		byFinal[key] = &hit{t: &cp, res: res}
		order = append(order, key)
	}
	order = fold(order, byFinal)
	unknown = append(unknown, col.unread...)
	if len(unknown) > 0 {
		sort.Strings(unknown)
		ex := unknown
		if len(ex) > 5 {
			ex = ex[:5]
		}
		ctx.Note("writable-exec: could not look at %d paths (permission denied?); run as root to check them: %s", len(unknown), strings.Join(ex, ", "))
	}
	var out []check.Finding
	for i, k := range order {
		if i >= maxFindings {
			ctx.Note("writable-exec: more than %d findings; the rest were left out", maxFindings)
			break
		}
		h := byFinal[k]
		out = append(out, finding(ctx, nm, h.t, h.res))
	}
	return out, nil
}

// hit is a target someone besides root can change.
type hit struct {
	t   *target
	res result
}

// fold merges the findings of files in a directory root uses as a whole
// (/etc/cron.daily, /etc/ld.so.conf.d) into the directory's finding when
// the directory is the whole cause: one "chmod 777 /etc/cron.daily" is one
// thing to fix, not one finding per script in it.
func fold(order []string, hits map[string]*hit) []string {
	var dirs []*hit
	for _, k := range order {
		h := hits[k]
		if h.res.node != nil && h.res.node.isDir() {
			for _, s := range h.t.srcs {
				if s.dir {
					dirs = append(dirs, h)
					break
				}
			}
		}
	}
	if len(dirs) == 0 {
		return order
	}
	kept := order[:0]
	for _, k := range order {
		h := hits[k]
		var into *hit
		for _, d := range dirs {
			if d != h && strings.HasPrefix(k, d.res.final+"/") && grantsWithin(h.res.grants, d.res.grants) {
				into = d
				break
			}
		}
		if into == nil {
			kept = append(kept, k)
			continue
		}
		into.res.inside = appendUnique(into.res.inside, h.t.path)
	}
	return kept
}

// grantsWithin reports whether every grant in gs is also in of (same
// beneficiary, through the same path component).
func grantsWithin(gs, of []grant) bool {
	for _, g := range gs {
		found := false
		for _, o := range of {
			if o.kind == g.kind && o.id == g.id && o.via == g.via {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// usable reduces grants to what a reader needs: groups without members
// give nobody anything and are dropped, as are groups whose members are
// all named already; for each user, group or "everyone" only the topmost
// path component is kept (it is the one to fix first).
func usable(gs []grant, nm *names) []grant {
	var out []grant
	seen := map[string]bool{}
	users := map[string]bool{}
	for _, g := range gs {
		if g.kind == kindGroup && len(nm.members[g.id]) == 0 {
			continue
		}
		k := fmt.Sprint(g.kind, ":", g.id)
		if seen[k] {
			continue
		}
		seen[k] = true
		if g.kind == kindUser {
			users[nm.user(g.id)] = true
		}
		out = append(out, g)
	}
	kept := out[:0]
	for _, g := range out {
		if g.kind == kindGroup {
			covered := true
			for _, m := range nm.members[g.id] {
				if !users[m] {
					covered = false
				}
			}
			if covered {
				continue
			}
		}
		kept = append(kept, g)
	}
	return kept
}

func appendSource(ss []source, s source) []source {
	for _, x := range ss {
		if x.desc == s.desc {
			return ss
		}
	}
	return append(ss, s)
}

// finding builds the finding for one changeable path.
func finding(ctx *check.Context, nm *names, t *target, r result) check.Finding {
	everyone := false
	// ghost: every grant is an owner uid no account has (an archive
	// unpacked as root keeps the uid of whoever built it).
	ghost := true
	var ghosts []string
	var who, whoKeys, hows []string
	for _, g := range r.grants {
		if g.kind == kindEveryone {
			everyone = true
		}
		if g.kind == kindUser && !nm.hasAccount(g.id) {
			ghosts = appendUnique(ghosts, strconv.Itoa(g.id))
		} else {
			ghost = false
		}
		who = appendUnique(who, nm.who(g))
		hows = appendUnique(hows, g.how)
		k := "everyone"
		switch g.kind {
		case kindUser:
			k = "user:" + nm.user(g.id)
			if !nm.hasAccount(g.id) {
				k = "uid:" + strconv.Itoa(g.id)
			}
		case kindGroup:
			k = "group:" + nm.group(g.id)
		}
		whoKeys = appendUnique(whoKeys, k)
	}
	sort.SliceStable(who, func(i, j int) bool { return who[i] == "everyone" && who[j] != "everyone" })
	sort.Strings(whoKeys)

	src := t.srcs[0]
	p := t.path
	verb := "change"
	if r.missing != "" {
		verb = "create"
	}
	f := check.Finding{
		Severity:    check.Review,
		Key:         r.final + "|" + strings.Join(whoKeys, ","),
		Path:        p,
		Title:       subject(r.grants, nm) + " can " + verb + " " + p + src.role,
		Evidence:    map[string]string{"path": p, "who_can_write": strings.Join(who, "; ")},
		Fingerprint: check.HashString(strings.Join(whoKeys, ","), strings.Join(hows, ";")),
	}
	switch {
	case everyone:
		f.Severity = check.Suspicious
	case ghost:
		f.Severity = check.Info
	}
	f.Evidence["via"] = trunc(strings.Join(hows, "; "), 400)
	var runBy []string
	for i, s := range t.srcs {
		if i == 6 {
			runBy = append(runBy, fmt.Sprintf("and %d more", len(t.srcs)-6))
			break
		}
		runBy = append(runBy, s.desc)
	}
	f.Evidence["run_by"] = strings.Join(runBy, "; ")
	if r.final != "" && r.final != p {
		f.Evidence["resolves_to"] = r.final
	}
	attack := []string{"T1574.010"}
	for _, s := range t.srcs {
		if !s.dir && s.attack != "T1574.006" && s.attack != "T1556.003" {
			attack = appendUnique(attack, "T1574.005")
		}
		attack = appendUnique(attack, s.attack)
	}
	f.Attack = attack

	// Reason: who, how, what it means.
	var b strings.Builder
	whoText := strings.Join(who, ", ")
	if everyone {
		whoText = "Every user on this server (and any program they run, such as a web shell)"
	} else {
		whoText = upperFirst(whoText)
	}
	if r.missing != "" {
		fmt.Fprintf(&b, "%s can create %s: %s. ", whoText, p, strings.Join(hows, "; "))
	} else {
		fmt.Fprintf(&b, "%s can change %s: %s. ", whoText, p, strings.Join(hows, "; "))
	}
	if len(ghosts) > 0 {
		fmt.Fprintf(&b, "No account on this server has uid %s: unpacking an archive as root keeps the uid of whoever built it. Nobody can use this today, but an account created later with that uid, or any process running as it (a container, for example), could. ", strings.Join(ghosts, " or "))
	}
	b.WriteString(consequence(t.srcs, r.missing != ""))
	if r.node != nil && r.node.err == nil && !r.node.isDir() {
		mt := r.node.mtime.UTC()
		f.Evidence["modified"] = mt.Format(time.RFC3339)
		for _, s := range t.srcs {
			if s.file == "" || s.file == p {
				continue
			}
			if st, err := ctx.Root.Stat(s.file); err == nil && mt.After(st.ModTime().Add(time.Minute)) {
				fmt.Fprintf(&b, " The file was last changed on %s, after %s that runs it (changed %s): check what changed.", mt.Format("2006-01-02 15:04"), s.file, st.ModTime().UTC().Format("2006-01-02 15:04"))
				f.Evidence["modified_after"] = s.file
				break
			}
		}
	}
	if r.missing != "" {
		f.Evidence["missing"] = r.missing
	}
	if len(r.inside) > 0 {
		ex := r.inside
		more := ""
		if len(ex) > 10 {
			more = fmt.Sprintf(" and %d more", len(ex)-10)
			ex = ex[:10]
		}
		f.Evidence["files_inside"] = strings.Join(ex, ", ") + more
		fmt.Fprintf(&b, " Root also uses %d file(s) in it, which can be replaced the same way: %s%s.", len(r.inside), strings.Join(ex, ", "), more)
	}
	if r.final != "" && ctx.Pkg.Known() {
		if pf, ok := ctx.Pkg.Lookup(r.final); ok {
			f.Evidence["package"] = pf.Pkg
			if selfGranted(r) && !r.node.isDir() {
				fmt.Fprintf(&b, " %s belongs to package %s; if the package installs it with these permissions, report it to the package's maintainers, but fix it here either way.", r.final, pf.Pkg)
			}
		}
	}
	f.Reason = b.String()

	q := check.Quote(p)
	f.Verify = "namei -l " + q
	if r.missing == "" {
		f.Verify += "; ls -ld " + q
	}
	var aclPaths []string
	for _, g := range r.grants {
		if g.acl {
			aclPaths = appendUnique(aclPaths, g.via)
		}
	}
	for _, a := range aclPaths {
		f.Verify += "; getfacl " + check.Quote(a)
	}
	for _, s := range t.srcs {
		if s.verify != "" {
			f.Verify += "; " + s.verify
			break
		}
	}
	switch {
	case ghost:
		f.Benign = "Common after unpacking an archive (a Node.js or vendor tarball) as root, which keeps the uid of whoever built it. Harmless while no account or process has that uid; make the files root-owned (chown -R root:root) so an account created later cannot change them."
	case everyone:
		f.Benign = "Nothing legitimate needs this: usually a careless \"chmod -R 777\" by an install script, a hosting panel or an administrator. Make the file and the directories above it writable only by root (chmod o-w), then check the file's content, because anyone may already have changed it."
	default:
		f.Benign = "Deployment setups where a service account or deploy user owns the program root runs. Still, anyone who gets into that account gets root: run the service as that user (User=) or make the files root-owned and not writable by others."
	}
	return f
}

// selfGranted reports whether the file's own owner or mode lets someone
// change it (not only a directory above it).
func selfGranted(r result) bool {
	if r.node == nil {
		return false
	}
	for _, g := range r.grants {
		if g.via == r.final {
			return true
		}
	}
	return false
}

// subject names who can change a path for a title: "Anyone", "User
// deploy", "Group web", "User deploy and group web".
func subject(gs []grant, nm *names) string {
	var parts []string
	for _, g := range gs {
		if g.kind == kindEveryone {
			return "Anyone"
		}
	}
	for _, g := range gs {
		s := "user " + nm.user(g.id)
		if g.kind == kindUser && !nm.hasAccount(g.id) {
			s = nm.user(g.id)
		}
		if g.kind == kindGroup {
			s = "group " + nm.group(g.id)
		}
		parts = appendUnique(parts, s)
	}
	s := parts[0]
	switch {
	case len(parts) == 2:
		s += " and " + parts[1]
	case len(parts) > 2:
		s += " and " + strconv.Itoa(len(parts)-1) + " others"
	}
	return upperFirst(s)
}

// consequence says in plain words why changing (or, for a missing file,
// creating) the path gives root.
func consequence(srcs []source, missing bool) string {
	dir := true
	for _, s := range srcs {
		if !s.dir {
			dir = false
		}
	}
	if dir {
		return "Root uses what is in this directory automatically" + parens(srcs) + ", so whoever can put a file there can run commands as root; this is how a foothold in a web application or service account becomes a lasting root backdoor."
	}
	if missing {
		return "Root would use this file automatically if it existed" + parens(srcs) + ", so whoever can create it can run commands as root; this is how a foothold in a web application or service account becomes a lasting root backdoor."
	}
	return "Root uses this file automatically" + parens(srcs) + ", so whoever can change it can run commands as root; this is how a foothold in a web application or service account becomes a lasting root backdoor."
}

func parens(srcs []source) string {
	var d []string
	for i, s := range srcs {
		if i == 3 {
			d = append(d, "...")
			break
		}
		d = append(d, s.desc)
	}
	return " (" + strings.Join(d, "; ") + ")"
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func itoa(i int) string { return strconv.Itoa(i) }
