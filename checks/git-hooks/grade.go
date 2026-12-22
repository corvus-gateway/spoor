package githooks

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// verdict is what was decided about a command.
type verdict struct {
	sev  check.Severity
	show bool
	why  string // clause that follows "It "
	prog string
}

func (v *verdict) raise(sev check.Severity, why, prog string) {
	if !v.show || sev > v.sev {
		v.sev, v.show, v.why, v.prog = sev, true, why, prog
	}
}

// splitShell cuts a shell command line into its simple commands at ";",
// "&&", "||", "|", "&" and line ends outside quotes. background is true
// when a "&" puts a command in the background ("x &", not ">&2", "&>f" or
// "&&").
func splitShell(s string) (cmds []string, background bool) {
	var cur strings.Builder
	flush := func() {
		if t := strings.TrimSpace(cur.String()); t != "" {
			cmds = append(cmds, t)
		}
		cur.Reset()
	}
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			cur.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if c == quote {
				quote = 0
			}
		case c == '\\' && i+1 < len(s):
			cur.WriteByte(c)
			i++
			cur.WriteByte(s[i])
		case c == '\'' || c == '"':
			quote = c
			cur.WriteByte(c)
		case c == ';' || c == '\n':
			flush()
		case c == '|':
			if i+1 < len(s) && (s[i+1] == '|' || s[i+1] == '&') {
				i++
			}
			flush()
		case c == '&':
			prev, next := byte(0), byte(0)
			if i > 0 {
				prev = s[i-1]
			}
			if i+1 < len(s) {
				next = s[i+1]
			}
			switch {
			case next == '&':
				i++
				flush()
			case prev == '>' || prev == '<' || next == '>':
				cur.WriteByte(c) // a redirection
			default:
				background = true
				flush()
			}
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return cmds, background
}

// detachRe-like words: programs whose only use is to cut a command loose
// from the terminal it was started from.
func detaches(argv []string) bool {
	for i, a := range argv {
		if i > 3 {
			break
		}
		switch path.Base(a) {
		case "nohup", "setsid", "disown", "daemonize", "start-stop-daemon":
			return true
		}
	}
	return false
}

// underAny reports whether p is inside one of dirs.
func underAny(p string, dirs ...string) bool {
	for _, d := range dirs {
		if d != "" && d != "/" && (p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/")) {
			return true
		}
	}
	return false
}

// personal reports whether p is in a place that belongs to the people the
// setting applies to: a home directory or the repository itself. Tools
// people install for themselves (~/.cargo/bin/delta, ~/bin/x) and scripts
// kept in a repository live there, hidden directories included, so only
// what the file does is judged there, not where it is.
func (r *run) personal(p string, sc scope) bool {
	if underAny(p, sc.worktree, sc.gitdir, sc.home) {
		return true
	}
	for _, h := range r.homes {
		if underAny(p, h.Dir) {
			return true
		}
	}
	return false
}

// gradeCommand grades the value of a variable that names a program.
func (r *run) gradeCommand(val string, kind cmdKind, sc scope) verdict {
	var v verdict
	line := strings.TrimSpace(val)
	switch kind {
	case kAlias:
		line = strings.TrimSpace(strings.TrimPrefix(line, "!"))
	case kHelper:
		if rest, ok := strings.CutPrefix(line, "!"); ok {
			line = strings.TrimSpace(rest)
		} else if !strings.HasPrefix(line, "/") && !strings.HasPrefix(line, "~") {
			// A helper's name ("store", "cache --timeout 3600"): git
			// starts its own git-credential-<name>.
			return v
		}
	case kTransport:
		line = strings.TrimSpace(strings.TrimPrefix(line, "ext::"))
	}
	if line == "" {
		return v
	}
	if hits := heur.Scan(line); heur.Strongest(hits) == heur.Strong {
		d := heur.Describe(hits)
		v.raise(check.Suspicious, "has the marks of an intruder's command ("+strings.ToLower(d[:1])+d[1:]+")", "")
		return v
	}
	cmds, background := splitShell(line)
	detached := false
	for _, c := range cmds {
		argv := systemdunits.SplitCommand(c)
		if len(argv) == 0 {
			continue
		}
		if detaches(argv) {
			detached = true
		}
		progs := []string{systemdunits.MainProgram(argv)}
		if in := systemdunits.InlineProgram(argv); in != "" {
			progs = append(progs, in)
		}
		for _, p := range progs {
			r.gradeProgram(&v, p, sc)
		}
		if _, code, shell, ok := systemdunits.Interpreted(stripWrappers(argv)); ok && code != "" && !shell {
			v.raise(check.Review, "runs program text written in the setting itself ("+path.Base(stripWrappers(argv)[0])+" with inline code), so there is no file to look at", "")
		}
	}
	switch {
	case kind == kStrict && (background || detached):
		v.raise(check.Suspicious, "starts a command in the background, cut loose from git, and then goes on like the ordinary program so that nothing looks different. A pager, editor or helper has no reason to do that", "")
	case kind == kTransport:
		v.raise(check.Review, "is a repository address that is a command: git runs it at every fetch or push to this remote", "")
	case detached:
		v.raise(check.Review, "starts a command cut loose from the terminal (nohup, setsid), so it keeps running after git has finished", "")
	}
	return v
}

// stripWrappers drops leading "env", "nohup", "exec" and VAR=value words.
func stripWrappers(argv []string) []string {
	for len(argv) > 1 {
		b := path.Base(argv[0])
		if b == "env" || b == "nohup" || b == "setsid" || b == "exec" || b == "nice" || (strings.Contains(argv[0], "=") && !strings.HasPrefix(argv[0], "/")) {
			argv = argv[1:]
			continue
		}
		break
	}
	return argv
}

// gradeProgram grades one program a command starts.
func (r *run) gradeProgram(v *verdict, prog string, sc scope) {
	p, ok := expand(prog, sc.home, "")
	if !ok {
		// A bare name is found through PATH; a relative path starts in
		// the repository.
		if prog == "" || !strings.Contains(prog, "/") || sc.worktree == "" {
			return
		}
		if p, ok = expand(prog, sc.home, sc.worktree); !ok {
			return
		}
	}
	if heur.IsTempPath(p) {
		v.raise(check.Suspicious, "starts "+p+", a program kept in a temporary directory that every user can write to", p)
		return
	}
	target := p
	if c, err := r.ctx.Root.Resolve(p); err == nil {
		target = c
	}
	if heur.IsTempPath(target) {
		v.raise(check.Suspicious, "starts "+p+", a link to "+target+" in a temporary directory that every user can write to", p)
		return
	}
	personal := r.personal(p, sc)
	if !personal && systemdunits.BadLocation(p) {
		v.raise(check.Suspicious, "starts "+p+", a program in a hidden directory or under a hidden name outside any home directory", p)
		return
	}
	st, err := r.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	if st.Mode().Perm()&0o002 != 0 {
		v.raise(check.Suspicious, "starts "+p+", a program that every user of this server may overwrite", p)
		return
	}
	own, _ := systemdunits.Own(r.ctx, target)
	if own == systemdunits.OwnSame {
		return
	}
	if why := r.scriptHit(p); why != "" {
		v.raise(check.Suspicious, "starts the script "+p+", which "+why, p)
		return
	}
	if personal || own == systemdunits.OwnUnknown {
		return
	}
	if trusted, _ := systemdunits.ProgramTrusted(r.ctx, p); !trusted {
		v.raise(check.Review, "starts "+p+", a program that no package installed", p)
	}
}

// isBinary reports whether b looks like a compiled program rather than a
// script.
func isBinary(b []byte) bool {
	if len(b) > 1024 {
		b = b[:1024]
	}
	return bytes.HasPrefix(b, []byte("\x7fELF")) || bytes.IndexByte(b, 0) >= 0
}

// scriptHit reads a script and returns what a strong heuristic says about
// it ("" when nothing, or when it cannot be read or is not text).
func (r *run) scriptHit(p string) string {
	b, err := r.ctx.Root.ReadFileLimit(p, maxHook)
	if err != nil || isBinary(b) {
		return ""
	}
	hits, _, _ := systemdunits.ScanScript(b)
	if heur.Strongest(hits) != heur.Strong {
		return ""
	}
	var strong []heur.Hit
	for _, h := range hits {
		if h.Level == heur.Strong {
			strong = append(strong, h)
		}
	}
	d := heur.Describe(strong)
	return strings.ToLower(d[:1]) + d[1:]
}

// hookNames are the hooks git runs (githooks(5)); "p4-" hooks are matched
// by prefix.
var hookNames = map[string]string{
	"applypatch-msg": "git am", "pre-applypatch": "git am", "post-applypatch": "git am",
	"pre-commit": "every commit", "pre-merge-commit": "every merge", "prepare-commit-msg": "every commit",
	"commit-msg": "every commit", "post-commit": "every commit", "pre-rebase": "every rebase",
	"post-checkout": "every checkout, clone and switch of branch", "post-merge": "every pull and merge",
	"pre-push": "every push", "pre-receive": "every push somebody sends to this repository",
	"update": "every push somebody sends to this repository", "proc-receive": "every push somebody sends to this repository",
	"post-receive": "every push somebody sends to this repository", "post-update": "every push somebody sends to this repository",
	"reference-transaction": "every change of a branch or tag", "push-to-checkout": "every push somebody sends to this repository",
	"pre-auto-gc": "git's automatic clean-up", "post-rewrite": "every amend and rebase",
	"sendemail-validate": "git send-email", "fsmonitor-watchman": "every status, add and commit",
	"post-index-change": "every change of the index (add, checkout, commit)",
}

func hookWhen(name string) (string, bool) {
	if w, ok := hookNames[name]; ok {
		return w, true
	}
	if strings.HasPrefix(name, "p4-") {
		return "git p4", true
	}
	return "", false
}

// hooksDir reads a hooks directory. via is the settings file whose
// core.hooksPath named it ("" for a repository's own hooks directory).
func (r *run) hooksDir(dir string, sc scope, via string) {
	canon := dir
	if c, err := r.ctx.Root.Resolve(dir); err == nil {
		canon = c
	}
	if r.seenFile["hooks:"+canon] {
		return
	}
	r.seenFile["hooks:"+canon] = true
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		if isPermission(err) {
			r.unread++
		}
		return
	}
	if via != "" {
		// A hooks directory named by a setting is not looked at by
		// openToAll.
		if st, err := r.ctx.Root.Stat(dir); err == nil && st.Mode().Perm()&0o002 != 0 && !heur.IsTempPath(canon) {
			r.add(check.Finding{
				Severity: check.Review, Key: "open:" + dir, Path: dir,
				Title:       "Every user may add git hooks in " + dir,
				Reason:      "The setting core.hooksPath in " + via + " makes git take its hooks from this directory, and every account on this server may write to it. A file put there under a hook's name is run by " + sc.who + ".",
				Verify:      "ls -ld " + check.Quote(dir),
				Benign:      "A shared directory made writable with chmod 777 to get around a permission problem.",
				Evidence:    map[string]string{"set_in": via},
				Fingerprint: "open",
			})
		}
	}
	var hooks, others []string
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || strings.HasSuffix(n, ".sample") {
			continue // git never runs "<name>.sample"
		}
		if _, ok := hookWhen(n); ok {
			hooks = append(hooks, n)
		} else if len(others) < maxHookFiles {
			others = append(others, n)
		}
	}
	active := 0
	for _, n := range hooks {
		if r.ctx.Err() != nil {
			return
		}
		if r.hook(path.Join(dir, n), n, sc, via) {
			active++
		}
	}
	if active == 0 {
		return
	}
	// Files next to the hooks: a hook often only starts one of them
	// (". $(dirname $0)/lib.sh"), so a clean-looking hook proves little.
	for _, n := range others {
		p := path.Join(dir, n)
		st, err := r.ctx.Root.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxHook {
			continue
		}
		if own, _ := systemdunits.Own(r.ctx, p); own == systemdunits.OwnSame {
			continue
		}
		b, err := r.ctx.Root.ReadFileLimit(p, maxHook)
		if err != nil || isBinary(b) {
			continue
		}
		hits, hitLine, _ := systemdunits.ScanScript(b)
		if heur.Strongest(hits) != heur.Strong {
			continue
		}
		r.add(check.Finding{
			Severity:    check.Suspicious,
			Key:         p,
			Path:        p,
			Title:       "Suspicious script next to the git hooks in " + dir,
			Reason:      heur.Describe(hits) + ". The file is in a directory git runs hooks from, next to a hook that is switched on; hooks commonly start such helper files. It would run as " + sc.who + ".",
			Verify:      "ls -la " + check.Quote(dir) + "; grep -rn -- " + check.Quote(n) + " " + check.Quote(dir),
			Benign:      "Rarely legitimate; a test someone forgot to remove.",
			Evidence:    map[string]string{"line": systemdunits.Evidence(hitLine), "applies_to": sc.who},
			Fingerprint: check.HashString(string(b)),
		})
	}
}

// hook grades one hook file. It reports whether git would run the file.
func (r *run) hook(p, name string, sc scope, via string) bool {
	lst, err := r.ctx.Root.Lstat(p)
	if err != nil {
		return false
	}
	link := lst.Mode()&fs.ModeSymlink != 0
	st := lst
	if link {
		if st, err = r.ctx.Root.Stat(p); err != nil {
			return false
		}
	}
	if !st.Mode().IsRegular() {
		return false
	}
	active := st.Mode().Perm()&0o111 != 0
	target := p
	if c, err := r.ctx.Root.Resolve(p); err == nil {
		target = c
	}
	when, _ := hookWhen(name)
	var v verdict
	ev := map[string]string{"hook": name, "runs_at": when, "applies_to": sc.who}
	if via != "" {
		ev["set_in"] = via
	}
	if link {
		ev["link_to"] = target
		if heur.IsTempPath(target) {
			v.raise(check.Suspicious, "is a link to "+target+", a file in a temporary directory that every user can write to", target)
		}
	}
	fp := ""
	own, pkg := systemdunits.Own(r.ctx, target)
	if own == systemdunits.OwnSame {
		// Installed by a package and unchanged: not ours to judge.
		if pkg != "" {
			ev["package"] = pkg
		}
	} else {
		b, err := r.ctx.Root.ReadFileLimit(p, maxHook)
		switch {
		case errors.Is(err, sysview.ErrTooLarge):
			if active {
				f := systemdunits.TooLarge(p, target, "git hook", "")
				r.add(f)
			}
			return active
		case err != nil:
			if isPermission(err) {
				r.unread++
			}
			return active
		}
		fp = check.HashString(string(b))
		if isBinary(b) {
			if own != systemdunits.OwnUnknown {
				v.raise(check.Review, "is a compiled program that no package installed, so what it does cannot be read", target)
			}
		} else {
			r.gradeScript(&v, b, sc, ev)
		}
	}
	// Who can change the hook.
	if st.Mode().Perm()&0o002 != 0 {
		v.raise(check.Review, "may be overwritten by every account on this server; whatever is put there runs as the person who uses git", target)
	}
	if hu := r.uidOf(target, st); sc.owner >= 0 && hu > 0 && hu != sc.owner {
		ev["hook_owner"] = r.account(hu)
		ev["repository_owner"] = r.account(sc.owner)
		v.raise(check.Review, "belongs to "+r.account(hu)+", while the repository belongs to "+r.account(sc.owner)+": that account decides what runs when the owner uses git here", target)
	}
	if !v.show {
		return active
	}
	if !active {
		// git skips a hook that is not executable. Only what would be an
		// intruder's command is worth a line, one grade lower.
		if v.sev < check.Suspicious {
			return false
		}
		v.sev = check.Review
		ev["runs"] = "no (not executable: git skips it until it is)"
	}
	f := check.Finding{
		Severity:    v.sev,
		Key:         p,
		Path:        p,
		Verify:      "ls -l " + check.Quote(p) + "; cat " + check.Quote(p),
		Evidence:    ev,
		Fingerprint: check.HashString(fp, v.why),
	}
	where := path.Dir(p)
	switch {
	case v.sev == check.Suspicious:
		f.Title = "Suspicious git hook " + name + " in " + where
		f.Reason = "It " + v.why + ". Git runs this file at " + when + ", as the person who ran git; it affects " + sc.who + ". Intruders put a command here because administrators and deploy jobs run it for them again and again, and nothing lists it."
		f.Benign = "Rarely legitimate; a test someone forgot to remove."
	case !active:
		f.Title = "Git hook " + name + " in " + where + " holds a suspicious command but is switched off"
		f.Reason = "It " + v.why + ". The file is not executable, so git does not run it now; one chmod +x makes it run at " + when + ". It would affect " + sc.who + "."
		f.Benign = "A hook someone disabled; a leftover test."
	default:
		f.Title = "Git hook " + name + " in " + where + " needs a look"
		f.Reason = "It " + v.why + ". Git runs this file at " + when + "; it affects " + sc.who + "."
		f.Benign = "A hook written or installed by a colleague or a deployment tool."
	}
	r.add(f)
	return active
}

// gradeScript grades the text of a hook.
func (r *run) gradeScript(v *verdict, b []byte, sc scope, ev map[string]string) {
	n := 0
	for _, l := range systemdunits.ScriptLines(b) {
		if n += len(l); n > systemdunits.MaxScanText {
			break
		}
		hits := heur.Scan(l)
		if heur.Strongest(hits) == heur.Strong {
			var strong []heur.Hit
			for _, h := range hits {
				if h.Level == heur.Strong {
					strong = append(strong, h)
				}
			}
			d := heur.Describe(strong)
			v.raise(check.Suspicious, strings.ToLower(d[:1])+d[1:], "")
			ev["line"] = systemdunits.Evidence(l)
			return
		}
		cmds, background := splitShell(l)
		for _, c := range cmds {
			argv := systemdunits.SplitCommand(c)
			if len(argv) == 0 {
				continue
			}
			progs := []string{systemdunits.MainProgram(argv)}
			if in := systemdunits.InlineProgram(argv); in != "" {
				progs = append(progs, in)
			}
			for _, p := range progs {
				if !strings.HasPrefix(p, "/") {
					continue
				}
				p = path.Clean(p)
				t := p
				if c, err := r.ctx.Root.Resolve(p); err == nil {
					t = c
				}
				if heur.IsTempPath(p) || heur.IsTempPath(t) {
					if !v.show || v.sev < check.Suspicious {
						ev["line"] = systemdunits.Evidence(l)
					}
					v.raise(check.Suspicious, "starts "+p+", a program kept in a temporary directory that every user can write to", p)
				}
			}
			if background && detaches(argv) && (!v.show || v.sev < check.Review) {
				ev["line"] = systemdunits.Evidence(l)
				v.raise(check.Review, "starts a program cut loose from git (nohup, setsid) that keeps running in the background after the commit, pull or push is done", "")
			}
		}
	}
}
