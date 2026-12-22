package polkit

import (
	"path"
	"sort"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// The local authority of polkit 0.105 and older: key files instead of
// JavaScript. Debian 11 and Ubuntu up to 22.04 use it, and
// polkit-pkla-compat makes newer polkit read the same files.

// section is one [group] of a key file.
type section struct {
	name string
	keys map[string]string
}

// keyFile parses the GKeyFile format the local authority uses.
func keyFile(src string) []section {
	var out []section
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		switch {
		case line == "" || line[0] == '#':
		case line[0] == '[' && strings.HasSuffix(line, "]"):
			out = append(out, section{name: line[1 : len(line)-1], keys: map[string]string{}})
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok || len(out) == 0 {
				continue
			}
			out[len(out)-1].keys[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func semis(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ";") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// legacy reads *.pkla files and the list of administrators.
func (r *run) legacy() {
	for _, top := range pklaDirs {
		ents, err := r.ctx.Root.ReadDir(top)
		if err != nil {
			continue
		}
		var dirs []string
		for _, e := range ents {
			dirs = append(dirs, path.Join(top, e.Name()))
		}
		sort.Strings(dirs)
		for _, d := range dirs {
			for _, p := range r.files(d, ".pkla") {
				if r.ctx.Err() != nil {
					return
				}
				r.pkla(p)
			}
		}
	}
	for _, p := range r.files(confDir, ".conf") {
		r.adminConf(p)
	}
}

// answerRank orders the answers of a .pkla entry: the most permissive of
// ResultAny, ResultInactive and ResultActive is what counts.
var answerRank = map[string]int{"yes": 3, "auth_self_keep": 2, "auth_self": 2}

func (r *run) pkla(p string) {
	own, pkg := systemdunits.Own(r.ctx, p)
	if own == systemdunits.OwnSame {
		return
	}
	src, ok := r.read(p, "polkit local authority file")
	if !ok {
		return
	}
	verify := "sudo cat -n " + check.Quote(p)
	if pkg != "" {
		verify += "; " + systemdunits.VerifyPkgCmd(r.ctx, p, pkg)
	}
	origin := ownText(own, pkg)
	worst := check.Info
	var listed []string
	for _, s := range keyFile(src) {
		ids, acts := semis(s.keys["Identity"]), semis(s.keys["Action"])
		if len(ids) == 0 || len(acts) == 0 {
			continue
		}
		answer, from := "", []string{}
		for _, k := range []string{"ResultAny", "ResultInactive", "ResultActive"} {
			v := strings.ToLower(s.keys[k])
			if answerRank[v] > answerRank[answer] {
				answer, from = v, []string{k}
			} else if v == answer && v != "" {
				from = append(from, k)
			}
		}
		if answerRank[answer] == 0 {
			continue
		}
		g := grant{answer: answer}
		// Any of the identities gets it: the worst of them decides.
		g.who = whoRoot
		var texts []string
		for _, id := range ids {
			kind, name, _ := strings.Cut(id, ":")
			c, text := whoUnknown, id
			switch kind {
			case "unix-user":
				c, text = r.people.user(name)
				if strings.ContainsAny(name, "*?[") && name != "*" {
					c, text = whoLow, "users matching "+name
				}
				g.accounts = append(g.accounts, name)
			case "unix-group":
				c, text = r.people.group(name)
				if strings.ContainsAny(name, "*?[") && name != "*" {
					c, text = whoLow, "groups matching "+name
				}
			case "unix-netgroup":
				c, text = whoGroup, "members of netgroup "+name
			}
			if c > g.who {
				g.who = c
			}
			texts = append(texts, text)
		}
		g.whoText, g.whoKey = list(texts, 4), strings.Join(ids, ";")
		// Any of the actions: the widest decides.
		g.scope = scopeExact
		for _, a := range acts {
			c := scopeExact
			if strings.ContainsAny(a, "*?[") {
				c = scopePattern
				lit := a[:strings.IndexAny(a, "*?[")]
				broad, root := broadPattern(lit)
				switch {
				case lit == "":
					c = scopeAll
				case broad || root != "":
					c = scopeRoot
				}
			} else {
				for _, ra := range rootActions {
					if a == ra {
						c = scopeRoot
					}
				}
			}
			if c > g.scope {
				g.scope = c
			}
		}
		g.what, g.whatKey = list(acts, 6), strings.Join(acts, ";")
		if g.scope == scopeAll {
			g.what = "every action"
		}
		if len(from) == 1 && from[0] == "ResultActive" {
			g.note = append(g.note, "Only ResultActive says so: the answer is for people sitting at the machine's own screen, not for SSH sessions or services.")
		}
		sev := g.severity()
		if sev == check.Info {
			listed = append(listed, g.whoText+": "+g.what+" ("+answer+")")
			continue
		}
		f := check.Finding{
			Key: "rule:" + p + ":" + g.key(), Path: p, Severity: sev, Verify: verify, Fingerprint: check.HashString(src),
			Title:    g.title(p),
			Evidence: map[string]string{"file": p, "entry": heur.Truncate(s.name, 80), "who": g.whoText, "what": heur.Truncate(g.what, 200), "answer": answer + " (" + strings.Join(from, ", ") + ")"},
		}
		f.Reason, f.Benign = g.reason(p)
		f.Reason += " Files of this kind are read by polkit 0.105 and older and by polkit-pkla-compat; a newer polkit without that package ignores them."
		if origin != "" {
			f.Reason += " " + origin
		}
		if sev > worst {
			worst = sev
		}
		r.add(f)
	}
	if worst == check.Info && own != systemdunits.OwnUnknown {
		f := check.Finding{
			Key: "file:" + p, Path: p, Severity: check.Info, Verify: verify, Fingerprint: check.HashString(src),
			Title:    "polkit local authority file not installed by a package: " + p,
			Reason:   "Listed so that new or changed polkit rule files are noticed.",
			Benign:   "Rules written by an administrator, configuration management or an installer.",
			Evidence: map[string]string{"file": p},
		}
		if pkg != "" {
			f.Title = "polkit local authority file changed after installation: " + p
			f.Evidence["package"] = pkg + " (file changed)"
		}
		if len(listed) > 0 {
			f.Evidence["allows"] = heur.Truncate(strings.Join(listed, "; "), 300)
		}
		r.add(f)
	}
}

// adminConf reads AdminIdentities= of a localauthority.conf.d file.
func (r *run) adminConf(p string) {
	own, pkg := systemdunits.Own(r.ctx, p)
	if own == systemdunits.OwnSame {
		return
	}
	src, ok := r.read(p, "polkit settings file")
	if !ok {
		return
	}
	verify := "sudo cat -n " + check.Quote(p) + "; ls -l " + confDir
	n := 0
	for _, s := range keyFile(src) {
		for _, id := range semis(s.keys["AdminIdentities"]) {
			if f, ok := r.adminIdentity(p, id, "AdminIdentities"); ok {
				f.Verify, f.Fingerprint = verify, check.HashString(src)
				if o := ownText(own, pkg); o != "" {
					f.Reason += " " + o
				}
				r.add(f)
				n++
			}
		}
	}
	if n == 0 && own != systemdunits.OwnUnknown {
		r.add(check.Finding{
			Key: "file:" + p, Path: p, Severity: check.Info, Verify: verify, Fingerprint: check.HashString(src),
			Title:    "polkit settings file not installed by a package (or changed): " + p,
			Reason:   "Listed so that new or changed polkit settings are noticed.",
			Benign:   "Settings written by an administrator or an installer.",
			Evidence: map[string]string{"file": p},
		})
	}
}
