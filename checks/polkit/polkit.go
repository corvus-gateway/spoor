// Package polkit implements the "polkit" check: polkit authorization
// rules that let an account act as root.
//
// polkit is what pkexec, systemd, PackageKit, udisks and NetworkManager
// ask before they do something as root for an unprivileged caller. Its
// rules are small JavaScript files (and, on older systems, .pkla files).
// One line there - "return polkit.Result.YES" - gives every account root
// without a password, and unlike /etc/sudoers almost nobody reads these
// directories (PANIX --polkit).
package polkit

import (
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "polkit" check.
type Check struct{}

// ruleDirs are where polkitd reads *.rules, in its order of precedence
// for files of the same name.
var ruleDirs = []string{"/etc/polkit-1/rules.d", "/run/polkit-1/rules.d", "/usr/local/share/polkit-1/rules.d", "/usr/share/polkit-1/rules.d"}

// pklaDirs hold the local authority of polkit 0.105 and older, which
// polkit-pkla-compat still reads on newer systems.
var pklaDirs = []string{"/etc/polkit-1/localauthority", "/var/lib/polkit-1/localauthority"}

const (
	confDir   = "/etc/polkit-1/localauthority.conf.d"
	policyDir = "/usr/share/polkit-1/actions"
	// maxRead is far above any real rule or policy file (the largest
	// packaged policy files are around 100 kB).
	maxRead = 4 << 20
	// maxFiles bounds one directory.
	maxFiles = 4096
)

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "polkit",
		Title:  "polkit rules (who may act as root without a password)",
		Attack: []string{"T1548", "T1098"},
		Tier:   check.TierFile,
		Watch: []string{"/etc/polkit-1/rules.d", "/run/polkit-1/rules.d", "/usr/local/share/polkit-1/rules.d", "/usr/share/polkit-1/rules.d",
			"/etc/polkit-1/localauthority", "/etc/polkit-1/localauthority/*", "/var/lib/polkit-1/localauthority", "/var/lib/polkit-1/localauthority/*",
			confDir, policyDir},
		NeedsProc: false,
	}
}

type run struct {
	ctx    *check.Context
	people *people
	out    []check.Finding
	seen   map[string]int
	denied []string
}

// Run reads polkit's rule, local authority and action files.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, people: loadPeople(ctx), seen: map[string]int{}}
	r.rules()
	if ctx.Err() == nil {
		r.legacy()
	}
	if ctx.Err() == nil {
		r.policies()
	}
	if len(r.denied) > 0 {
		ctx.Note("polkit: could not read %s, so the rules there were not checked (run as root)", list(r.denied, 4))
	}
	sort.SliceStable(r.out, func(i, j int) bool { return r.out[i].Severity > r.out[j].Severity })
	return r.out, ctx.Err()
}

func (r *run) add(f check.Finding) {
	if i, ok := r.seen[f.Key]; ok {
		if f.Severity > r.out[i].Severity {
			r.out[i] = f
		}
		return
	}
	r.seen[f.Key] = len(r.out)
	r.out = append(r.out, f)
}

// files lists the regular files of dir whose name ends in suffix, sorted.
func (r *run) files(dir, suffix string) []string {
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			r.denied = append(r.denied, dir)
		}
		return nil
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, suffix) {
			continue
		}
		p := path.Join(dir, n)
		st, err := r.ctx.Root.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if len(out) >= maxFiles {
			r.ctx.Note("polkit: %s has more than %d files; the rest were not checked", dir, maxFiles)
			break
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// read returns a file's text, or false after reporting why not.
func (r *run) read(p, what string) (string, bool) {
	b, err := r.ctx.Root.ReadFileLimit(p, maxRead)
	if errors.Is(err, sysview.ErrTooLarge) {
		f := systemdunits.TooLarge(p, p, what, "")
		f.Key = "file:" + p
		r.add(f)
		return "", false
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			r.denied = append(r.denied, p)
		}
		return "", false
	}
	return string(b), true
}

// ownText says where a file comes from, for reasons.
func ownText(own systemdunits.Ownership, pkg string) string {
	switch own {
	case systemdunits.OwnChanged, systemdunits.OwnConfEdit:
		return "The file belongs to package " + pkg + " but was changed after it was installed."
	case systemdunits.OwnNone:
		return "No package installed this file."
	}
	return ""
}

// ruleFile is what was learned from one *.rules file.
type ruleFile struct {
	path string
	own  systemdunits.Ownership
	pkg  string
	// first: the file answers every request of every caller with a fixed
	// value, so no rule after it is ever asked.
	first string
}

// rules reads the JavaScript rule files.
func (r *run) rules() {
	var all []ruleFile
	taken := map[string]string{} // file name -> the directory that wins
	for _, d := range ruleDirs {
		for _, p := range r.files(d, ".rules") {
			if r.ctx.Err() != nil {
				return
			}
			rf := ruleFile{path: p}
			rf.own, rf.pkg = systemdunits.Own(r.ctx, p)
			if _, ok := taken[path.Base(p)]; !ok {
				taken[path.Base(p)] = p
			}
			all = append(all, rf)
		}
	}
	// polkitd sorts by file name; for equal names the earlier directory
	// comes first.
	prio := map[string]int{}
	for i, d := range ruleDirs {
		prio[d] = i
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := path.Base(all[i].path), path.Base(all[j].path)
		if a != b {
			return a < b
		}
		return prio[path.Dir(all[i].path)] < prio[path.Dir(all[j].path)]
	})
	before := "" // the first file that answers everything
	for i := range all {
		rf := &all[i]
		src, ok := r.read(rf.path, "polkit rules file")
		if !ok {
			continue
		}
		n0 := len(r.out)
		r.ruleFile(rf, src)
		for k := n0; k < len(r.out); k++ {
			if before != "" {
				r.out[k].Evidence["asked_after"] = before
				r.out[k].Reason += " Note: " + before + " is read first and answers every request, so this rule may never be asked while that file is in place."
			}
			if w := taken[path.Base(rf.path)]; w != rf.path {
				r.out[k].Evidence["same_name_as"] = w
			}
		}
		if before == "" && rf.first != "" {
			before = rf.path
		}
	}
}

// obfWords are calls no honest rule file needs: they build code or text
// at run time.
var obfWords = map[string]bool{"eval": true, "Function": true, "fromCharCode": true, "fromCodePoint": true, "atob": true, "unescape": true,
	"decodeURIComponent": true, "decodeURI": true, "charCodeAt": true, "reverse": true}

func (r *run) ruleFile(rf *ruleFile, src string) {
	p := rf.path
	toks, obf, complete := lex(src)
	toks = fold(toks)
	funcs, odd := rules(toks)

	// What the file grants, also for packaged files (to know which file
	// answers first).
	var grants []grant
	var admins []string
	adminOdd := false
	nested := false
	for _, f := range funcs {
		bodies := [][]token{f.body}
		if f.loose {
			bodies = allFuncs(f.body)
		}
		for _, body := range bodies {
			rets, n := returns(body)
			nested = nested || n
			for _, rt := range rets {
				v := classify(rt.expr)
				if f.admin && !f.loose || v.isList {
					switch {
					case v.isList:
						admins = append(admins, v.list...)
						adminOdd = adminOdd || v.partial
					case !v.fixed:
						adminOdd = true
					}
					continue
				}
				answer := v.answer
				if !v.fixed {
					answer = "computed"
				}
				terms, ok := guardTerms(rt.guard)
				if !ok {
					terms = []term{{actOther: true, whoOther: true}}
				}
				for _, t := range terms {
					g := grant{answer: answer}
					g.who, g.whoText, g.whoKey, g.accounts = r.people.whoOf(t)
					g.scope, g.what, g.whatKey = scopeOf(t)
					if t.opaque {
						g.note = append(g.note, "The rule also depends on a test that involves neither the caller nor the action (a variable, the time, a program's output); spoor assumes it can hold.")
					}
					if g.scope == scopeAll && g.who == whoEveryone && v.fixed && v.answer != "" && !t.opaque && rf.first == "" && !f.admin {
						rf.first = "yes"
					}
					if answer == "yes" || answer == "auth_self" || answer == "auth_self_keep" || answer == "computed" {
						grants = append(grants, g)
					}
				}
			}
		}
	}
	if rf.own == systemdunits.OwnSame {
		return // installed by a package and unchanged
	}

	verify := "sudo cat -n " + check.Quote(p) + "; pkaction --verbose --action-id org.freedesktop.policykit.exec"
	if rf.pkg != "" {
		verify += "; " + systemdunits.VerifyPkgCmd(r.ctx, p, rf.pkg)
	}
	base := func(key string) check.Finding {
		ev := map[string]string{"file": p}
		if rf.pkg != "" {
			ev["package"] = rf.pkg + " (file changed)"
		}
		return check.Finding{Key: key, Path: p, Verify: verify, Evidence: ev, Fingerprint: check.HashString(src)}
	}
	origin := ownText(rf.own, rf.pkg)
	worst := check.Info
	emit := func(f check.Finding) {
		if origin != "" && f.Severity > check.Info {
			f.Reason += " " + origin
		}
		if f.Severity > worst {
			worst = f.Severity
		}
		r.add(f)
	}

	// 1. Text that hides what it says.
	hidden := obf
	for _, t := range toks {
		if t.kind == tIdent && obfWords[t.s] {
			hidden = true
		}
	}
	if hidden {
		f := base("hidden:" + p)
		f.Severity = check.Suspicious
		f.Title = "polkit rules file hides what it does: " + p
		f.Reason = "The file builds names or code while it runs (escaped letters, eval, text put together from character codes). Rule files are a few plain lines; one written so that it cannot be read is hiding the answer it gives."
		f.Benign = "None known."
		emit(f)
	}
	if !complete {
		f := systemdunits.TooLarge(p, p, "polkit rules file", "")
		f.Key = "file:" + p
		emit(f)
	}

	// 2. Grants. Same caller, same kind of scope and same answer are one
	// finding.
	merged := map[string]int{}
	var gs []grant
	for _, g := range grants {
		k := g.whoKey + "|" + g.answer + "|" + string(rune('0'+g.scope))
		if g.scope != scopeExact {
			k += "|" + g.whatKey
		}
		if i, ok := merged[k]; ok {
			if g.scope == scopeExact && !strings.Contains(","+gs[i].whatKey+",", ","+g.whatKey+",") {
				gs[i].whatKey += "," + g.whatKey
				gs[i].what = list(strings.Split(gs[i].whatKey, ","), 6)
			}
			continue
		}
		merged[k] = len(gs)
		gs = append(gs, g)
	}
	var listed []string
	for _, g := range gs {
		sev := g.severity()
		if g.answer == "computed" && hidden && (g.scope == scopeAll || g.scope == scopeRoot) {
			sev = check.Suspicious
		}
		if sev == check.Info {
			listed = append(listed, g.whoText+": "+g.what+" ("+g.answer+")")
			continue
		}
		f := base("rule:" + p + ":" + g.key())
		f.Severity = sev
		f.Title = g.title(p)
		f.Reason, f.Benign = g.reason(p)
		f.Evidence["who"] = g.whoText
		f.Evidence["what"] = heur.Truncate(g.what, 200)
		f.Evidence["answer"] = g.answer
		for _, a := range g.accounts {
			if a != "*" && a != "" {
				f.Verify += "; id " + check.Quote(a)
				break
			}
		}
		emit(f)
	}

	// 3. Who counts as an administrator.
	for _, id := range uniq(admins) {
		if f, ok := r.adminIdentity(p, id, "polkit.addAdminRule"); ok {
			f.Verify, f.Fingerprint = verify, check.HashString(src)
			emit(f)
		} else {
			listed = append(listed, "administrator: "+id)
		}
	}
	if adminOdd {
		listed = append(listed, "administrators: worked out while running")
	}

	// 4. Programs the rules start (as the polkitd account, at every
	// request).
	for _, s := range spawns(toks) {
		if f, ok := r.spawned(p, s); ok {
			f.Verify, f.Fingerprint = verify, check.HashString(src)
			emit(f)
		} else if len(s.argv) > 0 {
			listed = append(listed, "runs "+s.argv[0])
		}
	}

	// 5. A file that registers rules in a way that was not followed.
	if (odd || nested && len(gs) == 0) && worst < check.Review && len(toks) > 0 {
		f := base("unread:" + p)
		f.Severity = check.Review
		f.Title = "polkit rules file spoor could not follow: " + p
		f.Reason = "The file does not hand polkit a plain function (polkit.addRule(function(action, subject) { ... })), so spoor could not tell which requests it allows. Rule files written by distributions and administrators have that plain form."
		f.Benign = "A rule written in an unusual style."
		emit(f)
	}

	// 6. Everything else: a listing, so that a new file is noticed.
	if worst == check.Info && rf.own != systemdunits.OwnUnknown {
		f := base("file:" + p)
		f.Severity = check.Info
		f.Title = "polkit rules file not installed by a package: " + p
		if rf.pkg != "" {
			f.Title = "polkit rules file changed after installation: " + p
		}
		f.Reason = "Listed so that new or changed polkit rule files are noticed."
		f.Benign = "Rules written by an administrator, configuration management or an installer."
		if len(listed) > 0 {
			f.Evidence["allows"] = heur.Truncate(strings.Join(listed, "; "), 300)
		}
		r.add(f)
	}
}

// allFuncs returns the body of every function in toks (for files whose
// rule function was not found where it should be).
func allFuncs(toks []token) [][]token {
	var out [][]token
	for i := range toks {
		switch {
		case toks[i].ident("function"):
			if b, ok := funcBody(toks[i:]); ok {
				out = append(out, b)
			}
		case toks[i].punct("=>") && i > 0:
			start := i - 1
			if toks[start].punct(")") {
				depth := 0
				for ; start >= 0; start-- {
					if toks[start].punct(")") {
						depth++
					} else if toks[start].punct("(") {
						if depth--; depth == 0 {
							break
						}
					}
				}
			}
			if start >= 0 {
				if b, ok := funcBody(toks[start:]); ok {
					out = append(out, b)
				}
			}
		}
		if len(out) >= 256 {
			break
		}
	}
	if len(out) == 0 {
		out = append(out, toks)
	}
	return out
}

// adminIdentity grades one "unix-user:x" / "unix-group:x" entry of the
// list of administrators: the accounts whose password polkit accepts for
// actions that need an administrator.
func (r *run) adminIdentity(file, id, setting string) (check.Finding, bool) {
	kind, name, _ := strings.Cut(strings.TrimSpace(id), ":")
	var c whoClass
	var text string
	switch kind {
	case "unix-user":
		c, text = r.people.user(name)
	case "unix-group":
		c, text = r.people.group(name)
	case "unix-netgroup":
		c, text = whoGroup, "members of netgroup "+name
	default:
		return check.Finding{}, false
	}
	if c == whoRoot || c == whoAdmin {
		return check.Finding{}, false
	}
	f := check.Finding{
		Key:      "admin:" + file + ":" + id,
		Path:     file,
		Severity: check.Review,
		Title:    "polkit counts " + text + " as administrator (" + path.Base(file) + ")",
		Evidence: map[string]string{"file": file, "identity": id, "setting": setting},
		Benign:   "A group an administrator chose for the people who manage the machine.",
	}
	f.Reason = setting + " in " + file + " names " + id + ". For everything polkit guards with \"administrator password\" (pkexec, managing services, installing packages), the password of " + text + " is then accepted in place of root's or a sudo user's."
	if c == whoEveryone || c == whoLow {
		f.Severity = check.Suspicious
		f.Reason += " That makes an account that is no administrator one: with its own password it can run any program as root."
		f.Benign = "Rarely legitimate; a single-user machine whose owner is not in the sudo or wheel group."
	}
	return f, true
}

// spawned grades a program a rule starts with polkit.spawn.
func (r *run) spawned(file string, s spawn) (check.Finding, bool) {
	f := check.Finding{
		Path:     file,
		Evidence: map[string]string{"file": file},
		Benign:   "polkit-pkla-compat asks its helper programs this way; a site may ask a script of its own.",
	}
	if len(s.argv) == 0 || !s.literal {
		f.Key = "spawn:" + file + ":?"
		f.Severity = check.Review
		f.Title = "polkit rule starts a program spoor could not name (" + path.Base(file) + ")"
		f.Reason = "A rule in " + file + " calls polkit.spawn with a command that is put together while the rule runs. polkit runs it at every request it is asked about, and the rule can take its answer from it."
		return f, true
	}
	prog := s.argv[0]
	line := strings.Join(s.argv, " ")
	f.Key = "spawn:" + file + ":" + prog
	f.Evidence["command"] = systemdunits.Evidence(line)
	f.Title = "polkit rule starts " + heur.Truncate(systemdunits.Redact(line), 80) + " (" + path.Base(file) + ")"
	when := "polkit starts it, as the polkitd account, every time a program asks whether something is allowed, and the rule can take its answer from what the program prints."
	sus := func(why string) (check.Finding, bool) {
		f.Severity = check.Suspicious
		f.Reason = "A rule in " + file + " " + why + ". " + when + " No packaged rule does this; it is a way to run a command again and again and to decide who becomes root."
		f.Benign = "Rarely legitimate."
		return f, true
	}
	if hits := heur.Scan(line); heur.Strongest(hits) == heur.Strong {
		return sus("runs a command with the marks of an intruder's (" + heur.Describe(hits) + ")")
	}
	if systemdunits.BadLocation(prog) {
		return sus("runs " + prog + ", a program in a temporary or hidden place")
	}
	if script, code, _, ok := systemdunits.Interpreted(s.argv); ok {
		switch {
		case code != "":
			return sus("starts a shell or script interpreter with the code written in the rule itself")
		case script != "" && systemdunits.BadLocation(script):
			return sus("runs the script " + script + ", kept in a temporary or hidden place")
		case script != "" && strings.HasPrefix(script, "/"):
			prog = script
		}
	}
	if !strings.HasPrefix(prog, "/") {
		f.Severity = check.Review
		f.Reason = "A rule in " + file + " runs " + prog + ", named without its directory. " + when
		return f, true
	}
	switch own, pkg := systemdunits.Own(r.ctx, prog); own {
	case systemdunits.OwnSame:
		return check.Finding{}, false
	case systemdunits.OwnUnknown:
		return check.Finding{}, false
	case systemdunits.OwnNone:
		f.Severity = check.Review
		f.Reason = "A rule in " + file + " runs " + prog + ", a program no package installed. " + when
		if !r.ctx.Root.Exists(prog) {
			f.Reason = "A rule in " + file + " runs " + prog + ", which does not exist. " + when
		}
	default:
		f.Severity = check.Review
		f.Evidence["package"] = pkg
		f.Reason = "A rule in " + file + " runs " + prog + ", which differs from what package " + pkg + " installed. " + when
	}
	return f, true
}
