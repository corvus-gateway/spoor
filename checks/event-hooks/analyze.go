package eventhooks

import (
	"bytes"
	"path"
	"regexp"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// verdict is what a hook's commands were found to do.
type verdict struct {
	// commands counts the simple commands seen.
	commands int
	// active is the first command that is not on the short list of
	// harmless ones (printing, signalling a service, tidying a cache).
	// Empty when every command is harmless.
	active string
	// foreign is the first command that starts a program (or a script)
	// which is not an unchanged file of an installed package. In a file
	// the administrator normally writes (/etc/network/interfaces, an
	// edited settings file of a package) this is what separates "calls
	// iptables-restore" from "calls something nobody can vouch for".
	foreign string
	// bad says why the commands are suspicious ("opens a remote shell to
	// another machine"), "" when they are not.
	bad string
	// badLine is the command line bad is about.
	badLine string
	// badProgram is the program or script bad is about, when it is one
	// file with an absolute path ("" otherwise). It goes into the finding
	// as evidence, so that what other checks say about the same file
	// (it lies in /tmp, anyone can create it) is shown as related.
	badProgram string
	// weak are the weaker heuristic hits (worth a look, not an alarm).
	weak []heur.Hit
	// weakLine is the first line with a weak hit.
	weakLine string
	// incomplete is set when the text was too long to scan fully.
	incomplete bool
}

// merge folds another verdict (of a second command block of the same
// file) into v.
func (v *verdict) merge(o verdict) {
	v.commands += o.commands
	if v.active == "" {
		v.active = o.active
	}
	if v.foreign == "" {
		v.foreign = o.foreign
	}
	if v.bad == "" {
		v.bad, v.badLine, v.badProgram = o.bad, o.badLine, o.badProgram
	}
	if len(v.weak) == 0 {
		v.weakLine = o.weakLine
	}
	v.weak = append(v.weak, o.weak...)
	v.incomplete = v.incomplete || o.incomplete
}

// analyzer judges command text. It caches package lookups of programs.
type analyzer struct {
	ctx      *check.Context
	packaged map[string]bool
	// found caches where a program name was found in the standard
	// program directories ("" when nowhere).
	found map[string]string
	// moduleRule is set while the commands of a kernel module settings
	// file are judged: loading a second module is what those are for.
	moduleRule bool
	// units are the system unit files, listed once when a hook starts a
	// unit; unitWhy caches what was found about each unit name.
	units    []systemdunits.UnitFile
	unitsSet bool
	unitWhy  map[string][2]string
}

func newAnalyzer(ctx *check.Context) *analyzer {
	return &analyzer{ctx: ctx, packaged: map[string]bool{}, found: map[string]string{}}
}

// maxFollow caps the size of a script that is read because a hook runs it.
const maxFollow = 256 << 10

// script judges a whole script file: shell scripts are parsed, scripts in
// other languages only go through the line heuristics.
func (a *analyzer) script(b []byte) verdict {
	if isShellScript(b) {
		return a.shell(string(b), 0)
	}
	v := a.lines(string(b))
	if v.bad == "" {
		// Not a shell script: a path in a temporary directory next to a
		// call that starts programs.
		for _, l := range systemdunits.ScriptLines(b) {
			if otherExecRe.MatchString(l) {
				if p := tempPathRe.FindString(l); p != "" {
					v.bad, v.badLine = "starts "+strings.Trim(p, `'"`)+", a program kept in a temporary directory", l
					break
				}
			}
		}
	}
	if v.bad == "" {
		t := string(b)
		if strings.Contains(t, "socket") && strings.Contains(t, "connect(") && (strings.Contains(t, "dup2(") || strings.Contains(t, "pty.spawn")) {
			v.bad, v.badLine = "connects to another machine and attaches a command shell to the connection (reverse shell)", "socket ... connect( ... dup2("
		}
	}
	v.commands++
	v.active = "a script that is not a shell script"
	return v
}

var (
	otherExecRe = regexp.MustCompile(`\b(os\.system|os\.popen|os\.exec[lv]p?e?|os\.spawn\w*|subprocess\.\w+|Popen|pty\.spawn|system|exec|popen|proc_open|shell_exec|passthru|spawn|execFile|qx)\b`)
	tempPathRe  = regexp.MustCompile(`['"]/(tmp|var/tmp|dev/shm)/[^'"\s]+['"]`)
)

// evalDownloadRe matches a download handed to eval or source
// (eval "$(curl ...)", source <(wget ...)), which the shared heuristics know
// only for "sh -c".
var evalDownloadRe = regexp.MustCompile("(?i)(^|[\\s;&|(])(eval|source|\\.)\\s+[\"']?(\\$\\(|`|<\\()\\s*(curl|wget)\\b")

// isShellScript reports whether a file is run by a POSIX-style shell: it
// has a shell "#!" line or none at all.
func isShellScript(b []byte) bool {
	if !bytes.HasPrefix(b, []byte("#!")) {
		return true
	}
	line := string(b[2:])
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	f := strings.Fields(line)
	if len(f) == 0 {
		return true
	}
	interp := path.Base(f[0])
	if interp == "env" {
		for _, w := range f[1:] {
			if !strings.HasPrefix(w, "-") && !isAssignment(w) {
				interp = path.Base(w)
				break
			}
		}
	}
	switch interp {
	case "sh", "bash", "dash", "ash", "ksh", "zsh", "mksh", "busybox":
		return true
	}
	return false
}

// lines runs the shared command-line heuristics over each logical line.
func (a *analyzer) lines(text string) verdict {
	var v verdict
	n := 0
	for _, l := range systemdunits.ScriptLines([]byte(text)) {
		if n += len(l); n > systemdunits.MaxScanText {
			v.incomplete = true
			break
		}
		hits := heur.Scan(l)
		if evalDownloadRe.MatchString(l) {
			hits = append(hits, heur.Hit{Rule: "download-eval", Level: heur.Strong, Desc: "downloads a script and runs it immediately"})
		}
		if len(hits) == 0 {
			continue
		}
		var strong []heur.Hit
		for _, h := range hits {
			if h.Level == heur.Strong {
				strong = append(strong, h)
			} else {
				v.weak = append(v.weak, h)
				if v.weakLine == "" {
					v.weakLine = l
				}
			}
		}
		if len(strong) > 0 && v.bad == "" {
			v.bad, v.badLine = lowerFirst(heur.Describe(strong)), l
		}
	}
	return v
}

// shell judges shell command text: the heuristics over its lines, then
// every simple command in it.
func (a *analyzer) shell(text string, depth int) verdict {
	v := a.lines(text)
	if v.incomplete {
		return v
	}
	cmds, funcs := parseShell(text)
	var downloads []string
	pathOK := true
	// Variables set to a plain value and the directory changed to, so that
	// "D=/tmp/.x; cd $D; ./run" is seen for what it is.
	vars := map[string]string{}
	cwd := ""
	setVar := func(as string) {
		name, val, _ := strings.Cut(as, "=")
		name = strings.TrimSuffix(name, "+")
		if strings.ContainsAny(val, "$`") {
			delete(vars, name)
		} else {
			vars[name] = val
		}
	}
	expand := func(w string) string {
		if !strings.Contains(w, "$") {
			return w
		}
		return varRe.ReplaceAllStringFunc(w, func(m string) string {
			if val, ok := vars[strings.Trim(m, "${}")]; ok {
				return val
			}
			return m
		})
	}
	abs := func(w string) string {
		w = expand(w)
		if cwd != "" && w != "" && !strings.HasPrefix(w, "/") && !strings.ContainsAny(w, "$`") {
			return path.Join(cwd, w)
		}
		return w
	}
	for _, c := range cmds {
		if a.ctx.Err() != nil {
			break
		}
		rest, assigns := strip(c.argv)
		if len(rest) == 0 && len(assigns) == 0 && len(c.writes) == 0 && !c.opaque {
			continue
		}
		v.commands++
		for _, as := range assigns {
			if !pathAssignOK(as) {
				pathOK = false
			}
			setVar(as)
		}
		inner, wrapped := unwrap(rest)
		if len(vars) > 0 {
			ex := make([]string, len(inner))
			for i, w := range inner {
				ex[i] = expand(w)
			}
			inner = ex
		}
		if len(inner) > 0 {
			switch inner[0] {
			case "export", "local", "readonly", "declare", "typeset":
				for _, w := range inner[1:] {
					if isAssignment(w) {
						setVar(w)
					}
				}
			case "cd":
				cwd = ""
				if len(inner) > 1 {
					if d := abs(inner[1]); strings.HasPrefix(d, "/") {
						cwd = path.Clean(d)
					}
				}
			}
		}
		// Shown without the "then" or "do" the command follows.
		words := c.argv
		for len(words) > 1 && controlWords[words[0]] {
			words = words[1:]
		}
		shown := heur.Truncate(strings.Join(words, " "), 120)
		// Where the program lives, and whether it was just downloaded.
		var cands []string
		inlineOK := false
		if len(inner) > 0 {
			// A bare name is looked up in the program directories; a name
			// with a slash is a file, relative to the current directory.
			if prog := expand(inner[0]); strings.Contains(prog, "/") {
				cands = append(cands, abs(prog))
			}
			script, code, isShell, ok := systemdunits.Interpreted(inner)
			if ok && script != "" {
				cands = append(cands, abs(script))
			}
			if b := path.Base(inner[0]); (b == "." || b == "source") && len(inner) > 1 {
				cands = append(cands, abs(inner[1]))
			}
			// "at -f FILE now" hands FILE to the job daemon, which runs it.
			if b := path.Base(inner[0]); b == "at" || b == "batch" {
				for i, w := range inner[1:] {
					if w == "-f" && i+2 < len(inner) {
						cands = append(cands, abs(inner[i+2]))
					} else if len(w) > 2 && strings.HasPrefix(w, "-f") {
						cands = append(cands, abs(w[2:]))
					}
				}
			}
			if ok && isShell && code != "" && depth < 3 {
				iv := a.shell(code, depth+1)
				if iv.bad != "" && v.bad == "" {
					v.bad, v.badLine, v.badProgram = iv.bad, shown, iv.badProgram
				}
				if iv.active != "" && v.active == "" {
					v.active = shown
				}
				if iv.foreign != "" && v.foreign == "" {
					v.foreign = shown
				}
				// "sh -c 'echo hi'" is as harmless as its code.
				inlineOK = iv.bad == "" && iv.active == "" && !iv.incomplete && a.programOK(inner[0])
			} else if ok && code != "" {
				// Program text given on the command line (python -c,
				// perl -e): nobody can vouch for it.
				if v.active == "" {
					v.active = shown
				}
				if v.foreign == "" {
					v.foreign = shown
				}
			}
			downloads = append(downloads, downloadTargets(inner)...)
		}
		if v.foreign == "" && len(inner) > 0 {
			if prog := inner[0]; strings.ContainsAny(prog, "$`*?") || !funcs[prog] && !a.programOK(prog) {
				v.foreign = shown
			}
			for _, p := range cands {
				if !strings.HasPrefix(p, "/") || !a.isPackaged(path.Clean(p)) {
					v.foreign = shown
				}
			}
		}
		for _, p := range cands {
			if v.bad != "" {
				break
			}
			if !strings.HasPrefix(p, "/") {
				continue
			}
			p = path.Clean(p)
			switch {
			case systemdunits.BadLocation(p):
				v.bad, v.badLine, v.badProgram = "starts "+p+", a program kept in "+locationWord(p), shown, p
			case contains(downloads, p):
				v.bad, v.badLine, v.badProgram = "downloads a file to "+p+" and then runs it", shown, p
			case depth < 2:
				if why := a.follow(p, depth); why != "" {
					v.bad, v.badLine, v.badProgram = "runs "+p+", which "+why, shown, p
				}
			}
		}
		if v.bad == "" && len(inner) > 1 && path.Base(inner[0]) == "chmod" {
			for _, arg := range inner[1:] {
				if contains(downloads, path.Clean(arg)) {
					v.bad, v.badLine = "downloads a file to "+path.Clean(arg)+" and makes it a program", shown
				}
			}
		}
		if v.bad == "" {
			if why := backdoor(c, inner, expand); why != "" {
				v.bad, v.badLine = why, shown
			}
		}
		if v.bad == "" && depth < 2 {
			for _, u := range startedUnits(inner) {
				if file, why := a.unitBad(u, depth); why != "" {
					v.bad, v.badLine, v.badProgram = "starts the systemd unit "+u+" ("+file+"), whose command "+why, shown, file
					break
				}
			}
		}
		if v.active == "" && (wrapped || c.opaque || !pathOK || !(inlineOK && writesOK(c)) && !a.harmless(c, inner, assigns, funcs)) {
			v.active = shown
		}
	}
	return v
}

var (
	setuidSymRe = regexp.MustCompile(`^[ugoa]*[+=][rwxXt]*s`)
	setuidNumRe = regexp.MustCompile(`^0?[4-7][0-7]{3}$`)
)

// accessFile says what writing to p gives an intruder ("" for an ordinary
// file): these are the files that decide who may log in and who is root.
func accessFile(p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	p = path.Clean(p)
	switch b := path.Base(p); {
	case b == "authorized_keys" || b == "authorized_keys2":
		return "adds a login key for SSH (it writes to " + p + ")"
	case p == "/etc/sudoers" || strings.HasPrefix(p, "/etc/sudoers.d/"):
		return "changes who may become root (it writes to " + p + ")"
	case p == "/etc/passwd" || p == "/etc/shadow":
		return "changes the login accounts directly (it writes to " + p + ")"
	case p == "/etc/ld.so.preload":
		return "forces a library into every program (it writes to " + p + ")"
	}
	return ""
}

// backdoor says whether one command does what intruders put in a hook to
// keep access: it writes a login key, a sudo rule or an account, makes a
// program set-user-ID, or gives an account root's user number. No hook has
// a reason to do any of these at every login or package installation.
func backdoor(c simple, argv []string, expand func(string) string) string {
	for _, w := range c.writes {
		if why := accessFile(expand(w.target)); why != "" {
			return why
		}
	}
	if len(argv) < 2 {
		return ""
	}
	args := argv[1:]
	switch path.Base(argv[0]) {
	case "tee":
		for _, a := range nonOptions(args) {
			if why := accessFile(a); why != "" {
				return why
			}
		}
	case "chmod":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			// The first argument that is not an option is the mode.
			if setuidNumRe.MatchString(a) || setuidSymRe.MatchString(a) && !strings.HasPrefix(a, "g") && !strings.HasPrefix(a, "o") {
				return "makes a program run with its owner's rights for every user (set-user-ID, the usual way to keep a hidden root shell)"
			}
			break
		}
	case "useradd", "usermod", "adduser":
		for i, a := range args {
			if (a == "-u" || a == "--uid" || strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "u")) && i+1 < len(args) && args[i+1] == "0" || a == "--uid=0" || a == "-u0" {
				return "creates or changes an account so that it has root's user number (0)"
			}
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// varRe matches a variable reference.
var varRe = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*`)

// locationWord names the kind of place a badly located program is in.
func locationWord(p string) string {
	if heur.IsTempPath(p) {
		if strings.Contains(p, "/.") {
			return "a hidden folder of a temporary directory"
		}
		return "a temporary directory"
	}
	return "a hidden directory"
}

// follow reads a script a hook runs (when no package installed it, or it
// was changed) and returns why it is suspicious, or "".
func (a *analyzer) follow(p string, depth int) string {
	if len(p) > maxPath {
		return ""
	}
	st, err := a.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxFollow {
		return ""
	}
	if own, _ := systemdunits.Own(a.ctx, p); own == systemdunits.OwnSame {
		return ""
	}
	b, err := a.ctx.Root.ReadFileLimit(p, maxFollow)
	if err != nil || bytes.HasPrefix(b, []byte("\x7fELF")) || bytes.IndexByte(b, 0) >= 0 {
		return ""
	}
	if isShellScript(b) {
		return a.shell(string(b), depth+1).bad
	}
	return a.script(b).bad
}

// startVerbs are the systemctl verbs that start a unit.
var startVerbs = map[string]bool{"start": true, "restart": true, "try-restart": true, "reload-or-restart": true, "try-reload-or-restart": true, "enable": true, "reenable": true, "isolate": true}

// startedUnits returns the units a systemctl command starts.
func startedUnits(argv []string) []string {
	if len(argv) < 3 || path.Base(argv[0]) != "systemctl" {
		return nil
	}
	verb, rest := firstVerb(argv[1:], systemctlValued)
	if !startVerbs[verb] {
		return nil
	}
	var out []string
	for _, u := range nonOptions(rest) {
		if len(out) < 8 {
			out = append(out, unitName(u))
		}
	}
	return out
}

// unitName completes a unit name the way systemctl does ("x" is
// "x.service").
func unitName(u string) string {
	u = path.Base(u)
	if path.Ext(u) == "" {
		u += ".service"
	}
	return u
}

// unitBad looks at the system unit a hook starts. When no package
// installed the unit file (or it was changed) its commands are read: file
// is the unit file and why says what is suspicious about them ("" when
// nothing is, or the unit is not found or is as packaged).
func (a *analyzer) unitBad(name string, depth int) (file, why string) {
	if len(name) > 255 || strings.ContainsAny(name, "$`*?") {
		return "", ""
	}
	if r, ok := a.unitWhy[name]; ok {
		return r[0], r[1]
	}
	if !a.unitsSet {
		a.units, a.unitsSet = systemdunits.Units(a.ctx), true
	}
	// "x@eth0.service" is an instance of the template "x@.service".
	tmpl := name
	if i := strings.IndexByte(name, '@'); i >= 0 {
		tmpl = name[:i+1] + path.Ext(name)
	}
	best := -1
	for i, u := range a.units {
		if !u.Dropin && (u.Unit == name || u.Unit == tmpl) && (best < 0 || u.Prio < a.units[best].Prio) {
			best = i
		}
	}
	if a.unitWhy == nil {
		a.unitWhy = map[string][2]string{}
	}
	a.unitWhy[name] = [2]string{}
	if best < 0 {
		return "", ""
	}
	file = a.units[best].File
	if own, _ := systemdunits.Own(a.ctx, file); own == systemdunits.OwnSame {
		return "", ""
	}
	b, err := a.ctx.Root.ReadFileLimit(file, maxFollow)
	if err != nil {
		return "", ""
	}
	for _, e := range systemdunits.Parse(b) {
		if !systemdunits.IsExecKey(e.Key) {
			continue
		}
		if v := a.shell(systemdunits.StripPrefixes(e.Value), depth+1); v.bad != "" {
			why = v.bad
			break
		}
	}
	a.unitWhy[name] = [2]string{file, why}
	return file, why
}

// wrappers run the program given as their argument. The neutral ones do
// not change what the command is; the others (detaching, changing user)
// make it worth a look by themselves.
var wrappers = map[string]bool{"exec": true, "command": true, "builtin": true, "nice": true, "ionice": true, "env": false, "nohup": false, "setsid": false, "sudo": false, "timeout": false, "stdbuf": false, "chroot": false, "flock": false, "busybox": false, "systemd-run": false}

// wrapperValue lists wrapper options that take a value.
var wrapperValue = map[string]bool{"-n": true, "-c": true, "-u": true, "-p": true, "-C": true, "-g": true, "-k": true, "-s": true, "-i": false, "-o": true, "-e": true, "--unset": true, "--adjustment": true, "--chdir": true, "--class": true, "--classdata": true, "--user": true, "--group": true, "--signal": true, "--kill-after": true}

// systemdRunValue lists the systemd-run options that take a value as their
// next word.
var systemdRunValue = map[string]bool{"-u": true, "--unit": true, "-p": true, "--property": true, "--description": true, "--slice": true, "--uid": true, "--gid": true, "--nice": true, "-E": true, "--setenv": true, "-M": true, "--machine": true, "-H": true, "--host": true, "--on-active": true, "--on-boot": true, "--on-startup": true, "--on-unit-active": true, "--on-unit-inactive": true, "--on-calendar": true, "--timer-property": true, "--path-property": true, "--socket-property": true, "--working-directory": true, "--service-type": true, "-t": false}

// unwrap skips leading wrapper commands and returns the command they run.
// wrapped is true when a wrapper other than a neutral one was skipped.
func unwrap(argv []string) (inner []string, wrapped bool) {
	for len(argv) > 0 {
		b := path.Base(argv[0])
		neutral, ok := wrappers[b]
		if !ok || strings.ContainsAny(argv[0], "$`") {
			break
		}
		if b == "command" && len(argv) > 1 && (argv[1] == "-v" || argv[1] == "-V") {
			break // "command -v x" only looks a program up
		}
		if b == "env" && len(argv) == 1 {
			break // prints the environment
		}
		i := 1
		for i < len(argv) && strings.HasPrefix(argv[i], "-") && argv[i] != "-" {
			if b == "systemd-run" && systemdRunValue[argv[i]] || b != "systemd-run" && wrapperValue[argv[i]] {
				i++
			}
			i++
		}
		for i < len(argv) && (isAssignment(argv[i])) {
			i++
			neutral = false // "env LD_PRELOAD=x prog"
		}
		switch b {
		case "timeout":
			i++ // the duration
		case "chroot", "flock":
			i++ // the directory, the lock file
		}
		if !neutral {
			wrapped = true
		}
		if i > len(argv) {
			i = len(argv)
		}
		argv = argv[i:]
	}
	return argv, wrapped
}

// downloadTargets returns the files a curl or wget command writes.
func downloadTargets(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	switch path.Base(argv[0]) {
	case "curl", "wget":
	default:
		return nil
	}
	var out []string
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case (a == "-o" || a == "-O" || a == "--output" || a == "--output-document") && i+1 < len(argv):
			if strings.HasPrefix(argv[i+1], "/") {
				out = append(out, path.Clean(argv[i+1]))
			}
		case strings.HasPrefix(a, "--output=") || strings.HasPrefix(a, "--output-document="):
			if v := a[strings.IndexByte(a, '=')+1:]; strings.HasPrefix(v, "/") {
				out = append(out, path.Clean(v))
			}
		case len(a) > 2 && (strings.HasPrefix(a, "-o/") || strings.HasPrefix(a, "-O/")):
			out = append(out, path.Clean(a[2:]))
		}
	}
	return out
}

// stdBin are the directories a root hook finds programs in.
var stdBin = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// pathAssignOK reports whether an assignment leaves the search path and
// the loader alone: PATH may only name the standard directories, and the
// variables that inject code into other programs must not be set.
func pathAssignOK(as string) bool {
	name, val, _ := strings.Cut(as, "=")
	name = strings.TrimSuffix(name, "+")
	switch name {
	case "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "IFS", "PYTHONPATH", "PYTHONSTARTUP", "PERL5LIB", "PERL5OPT", "RUBYOPT", "NODE_OPTIONS", "GCONV_PATH", "SHELLOPTS":
		return false
	case "PATH":
		for _, d := range strings.Split(val, ":") {
			switch d {
			case "$PATH", "${PATH}", "/snap/bin", "/usr/games", "/usr/local/games":
				continue
			}
			if !contains(stdBin, path.Clean(d)) || d == "" {
				return false
			}
		}
	}
	return true
}

// programOK reports whether the program a command names is one a package
// installed and nobody changed (or a shell builtin), so that its name can
// be trusted to say what it does.
func (a *analyzer) programOK(prog string) bool {
	if strings.HasPrefix(prog, "/") {
		return a.isPackaged(path.Clean(prog))
	}
	if strings.Contains(prog, "/") {
		return false // a relative path
	}
	if builtins[prog] {
		return true
	}
	if p := a.lookPath(prog); p != "" {
		return a.isPackaged(p)
	}
	// Not installed: the command fails, nothing runs.
	return true
}

// lookPath returns the file a bare program name stands for in the
// standard program directories, "" when there is none.
func (a *analyzer) lookPath(name string) string {
	if p, ok := a.found[name]; ok {
		return p
	}
	p := ""
	if len(name) <= 255 {
		for _, d := range stdBin {
			c := path.Join(d, name)
			if _, err := a.ctx.Root.Stat(c); err == nil {
				p = c
				break
			}
		}
	}
	if len(a.found) < 50000 {
		a.found[name] = p
	}
	return p
}

// maxPath is the longest path the kernel accepts. Longer ones name no
// file, and are not looked up: resolving a path costs a call per part.
const maxPath = 4096

func (a *analyzer) isPackaged(p string) bool {
	if len(p) > maxPath {
		return false
	}
	if v, ok := a.packaged[p]; ok {
		return v
	}
	var v bool
	if !a.ctx.Pkg.Known() {
		// Without a package database the standard program directories are
		// taken at their word.
		v = contains(stdBin, path.Dir(p)) && !strings.HasPrefix(p, "/usr/local/")
	} else {
		own, _ := systemdunits.Own(a.ctx, p)
		v = own == systemdunits.OwnSame
	}
	a.packaged[p] = v
	return v
}

// builtins are commands the shell runs itself, whatever is installed
// under the same name.
var builtins = map[string]bool{"echo": true, "printf": true, "test": true, "[": true, "[[": true, "true": true, "false": true, ":": true, "kill": true, "read": true, "cd": true, "exit": true, "return": true, "set": true, "unset": true, "export": true, "readonly": true, "local": true, "declare": true, "typeset": true, "shift": true, "wait": true, "umask": true, "type": true, "command": true, "hash": true, "shopt": true, "break": true, "continue": true, "let": true, "for": true, "case": true, "select": true, "function": true, "pwd": true, ".": true, "source": true, "eval": true, "exec": true, "trap": true}

// harmless reports whether a simple command only prints, tests, signals a
// service or tidies a cache: the things ordinary hook files are full of.
// The list is short on purpose; every other command "does something" and
// makes the hook worth a look when no package installed it.
func (a *analyzer) harmless(c simple, argv, assigns []string, funcs map[string]bool) bool {
	if !writesOK(c) {
		return false
	}
	// A word that still holds a command substitution was written in single
	// quotes. Printing it is harmless, but bash runs it when the word is
	// used as a number or a variable name (let, [[ -eq ]], printf -v, read,
	// unset), also later through the variable it is assigned to.
	for _, as := range assigns {
		if literalSubst(as) {
			return false
		}
	}
	if len(argv) == 0 {
		return true // assignments or a bare redirection
	}
	prog := argv[0]
	if strings.ContainsAny(prog, "$`*?") {
		return false
	}
	base := path.Base(prog)
	if !printers[base] || len(argv) > 1 && argv[1] == "-v" {
		for _, w := range argv[1:] {
			if literalSubst(w) {
				return false
			}
		}
	}
	for _, w := range argv[1:] {
		if promptExpandRe.MatchString(w) {
			return false // "${x@P}" runs the commands held in x
		}
	}
	if !strings.Contains(prog, "/") && funcs[prog] && !a.inPath(prog) {
		// A function defined in the same text, judged there. When a
		// program of the same name exists the name proves nothing: the
		// definition may sit in a branch that is never run, or be removed
		// again with "unset -f".
		return true
	}
	if base == "modprobe" && !a.moduleRule {
		return false
	}
	if helperProgram(prog) && len(argv) == 1 && !c.piped && !systemdunits.IsInterpreter(base) && a.isPackaged(path.Clean(prog)) {
		// A package's own helper, unchanged, started without arguments
		// and without input: /usr/lib/rsyslog/rsyslog-rotate in a
		// hand-written log rotation rule.
		return true
	}
	rule, ok := harmlessProgs[base]
	if !ok || !a.programOK(prog) {
		return false
	}
	return rule == nil || rule(a, argv[1:])
}

// helperProgram reports whether p is a full path below the directories
// packages keep their helper programs in.
func helperProgram(p string) bool {
	return under(p, "/usr/lib/", "/usr/libexec/", "/usr/share/")
}

// printers only write their arguments out.
var printers = map[string]bool{"echo": true, "printf": true, "figlet": true, "toilet": true, "cowsay": true, "cowthink": true, "logger": true}

var (
	literalSubstRe = regexp.MustCompile("`|\\$\\([^)]")
	promptExpandRe = regexp.MustCompile(`\$\{[^}]*@[A-Za-z]\}`)
)

// literalSubst reports whether a word holds the text of a command
// substitution (one the shell did not run when it read the word).
func literalSubst(w string) bool { return literalSubstRe.MatchString(w) }

// inPath reports whether a program of this name exists in the standard
// program directories.
func (a *analyzer) inPath(name string) bool { return a.lookPath(name) != "" }

// optionsOK accepts a command whose options all start with one of the
// given prefixes, and whose arguments name no sensitive file.
func optionsOK(prefixes ...string) func(*analyzer, []string) bool {
	return func(a *analyzer, args []string) bool {
		for _, arg := range args {
			if !strings.HasPrefix(arg, "-") || arg == "-" {
				continue
			}
			ok := false
			for _, p := range prefixes {
				if strings.HasPrefix(arg, p) {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
		return plainArgs(a, args)
	}
}

// sortOK accepts sort without the options that write a file (-o), run a
// program (--compress-program) or choose a work directory (-T).
func sortOK(a *analyzer, args []string) bool {
	for _, arg := range args {
		switch {
		case !strings.HasPrefix(arg, "-") || arg == "-":
		case strings.HasPrefix(arg, "--"):
			name, _, _ := strings.Cut(arg, "=")
			switch name {
			case "--reverse", "--numeric-sort", "--unique", "--human-numeric-sort", "--version-sort", "--key", "--field-separator", "--ignore-case", "--general-numeric-sort", "--month-sort", "--random-sort", "--stable", "--ignore-leading-blanks":
			default:
				return false
			}
		case strings.HasPrefix(arg, "-k") || strings.HasPrefix(arg, "-t"):
		case strings.ContainsAny(arg[1:], "oTS") || strings.ContainsAny(arg, "=/"):
			return false
		}
	}
	return plainArgs(a, args)
}

// uniqOK accepts uniq with at most one file: a second one is written.
func uniqOK(a *analyzer, args []string) bool {
	files := 0
	for _, arg := range nonOptions(args) {
		if !isDigits(arg) {
			files++
		}
	}
	return files <= 1 && plainArgs(a, args)
}

// writesOK reports whether every redirection of a command is harmless.
func writesOK(c simple) bool {
	for _, w := range c.writes {
		if !writeOK(w) {
			return false
		}
	}
	return true
}

// writeOK reports whether a redirection only discards output or appends to
// a log file.
func writeOK(w redirect) bool {
	switch w.target {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/console":
		return true
	}
	return w.append && under(w.target, "/var/log/")
}

// under reports whether p is a plain path below one of the directories.
func under(p string, dirs ...string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, "$`") {
		return false
	}
	for _, d := range dirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// sensitiveWords mark files whose contents a hook has no reason to print.
var sensitiveWords = []string{"shadow", "/root/", ".ssh", "id_rsa", "id_ed25519", "id_ecdsa", "sudoers", "ssh_host_", "authorized_keys", "_history", "kcore", "keytab", "private", ".pem", ".key", "/proc/", "passwd-", "credentials", "secret", "token"}

// plainArgs reports whether no argument names a sensitive file.
func plainArgs(_ *analyzer, args []string) bool {
	for _, arg := range args {
		l := strings.ToLower(arg)
		for _, w := range sensitiveWords {
			if strings.Contains(l, w) {
				// /proc/loadavg, /proc/uptime and friends are what login
				// banners print.
				if w == "/proc/" && procInfoRe.MatchString(arg) {
					continue
				}
				return false
			}
		}
	}
	return true
}

var procInfoRe = regexp.MustCompile(`^/proc/(loadavg|uptime|meminfo|cpuinfo|version|stat|swaps|mounts|sys/kernel/(hostname|osrelease|ostype))$`)

// nonOptions returns the arguments that are not options.
func nonOptions(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") || a == "-" {
			out = append(out, a)
		}
	}
	return out
}

func hasOption(args []string, opts ...string) bool {
	for _, a := range args {
		for _, o := range opts {
			if a == o || strings.HasPrefix(o, "--") && strings.HasPrefix(a, o+"=") {
				return true
			}
		}
	}
	return false
}

// serviceActions are what a hook asks a service to do after its files
// changed. Stopping, disabling or masking is not among them.
var serviceActions = map[string]bool{"reload": true, "restart": true, "try-restart": true, "reload-or-restart": true, "try-reload-or-restart": true, "reload-or-try-restart": true, "force-reload": true, "condrestart": true, "rotate": true, "reopen": true, "reopen-logs": true, "graceful": true, "flush": true, "status": true, "is-active": true, "is-enabled": true, "is-failed": true, "is-system-running": true, "show": true, "kill": true, "daemon-reload": true, "list-units": true, "configtest": true, "flushlogs": true}

// reloadSignals ask a daemon to reopen its logs or reread its settings.
var reloadSignals = map[string]bool{"HUP": true, "USR1": true, "USR2": true, "WINCH": true, "CONT": true, "0": true, "1": true, "10": true, "12": true, "28": true, "18": true}

func reloadSignal(s string) bool {
	return reloadSignals[strings.TrimPrefix(strings.ToUpper(s), "SIG")]
}

// signalOK reports whether a kill-like command sends one of the reload
// signals (and names one at all: the default signal ends the process).
func signalOK(_ *analyzer, args []string) bool {
	for i, a := range args {
		switch {
		case (a == "-s" || a == "--signal") && i+1 < len(args):
			return reloadSignal(args[i+1])
		case strings.HasPrefix(a, "--signal="):
			return reloadSignal(a[len("--signal="):])
		case strings.HasPrefix(a, "-") && len(a) > 1 && a != "--":
			if reloadSignal(a[1:]) {
				return true
			}
			if isDigits(a[1:]) || strings.ToUpper(a[1:]) == a[1:] {
				return false // another signal
			}
		}
	}
	return false
}

// firstVerb returns the first argument that is not an option (options that
// take a value are skipped with it).
func firstVerb(args []string, valued map[string]bool) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if valued[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a, args[i+1:]
	}
	return "", nil
}

var systemctlValued = map[string]bool{"-s": true, "--signal": true, "-t": true, "--type": true, "-p": true, "--property": true, "--kill-who": true, "--kill-whom": true, "--state": true, "-n": true, "--lines": true, "-o": true, "--output": true, "--job-mode": true}

func systemctlOK(a *analyzer, args []string) bool {
	if hasOption(args, "-H", "--host", "-M", "--machine", "--root", "--image") {
		return false
	}
	verb, _ := firstVerb(args, systemctlValued)
	if !serviceActions[verb] {
		return false
	}
	if verb == "kill" {
		return signalOK(a, args)
	}
	return true
}

func serviceOK(_ *analyzer, args []string) bool {
	n := nonOptions(args)
	return len(n) == 2 && serviceActions[n[1]] && n[1] != "kill"
}

func verbOK(verbs ...string) func(*analyzer, []string) bool {
	return func(_ *analyzer, args []string) bool {
		n := nonOptions(args)
		return len(n) >= 1 && contains(verbs, n[0])
	}
}

func containerKillOK(a *analyzer, args []string) bool {
	verb, rest := firstVerb(args, map[string]bool{})
	if verb == "container" {
		verb, rest = firstVerb(rest, map[string]bool{})
	}
	return verb == "kill" && signalOK(a, rest)
}

// sedOK accepts sed used as a filter: no in-place editing, and a script
// that only substitutes, prints or deletes lines (sed scripts can also
// write files and run commands).
func sedOK(a *analyzer, args []string) bool {
	script := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-e" && i+1 < len(args):
			i++
			if !sedScriptOK(args[i]) {
				return false
			}
			script = true
		case arg == "-n" || arg == "-E" || arg == "-r" || arg == "-u":
		case strings.HasPrefix(arg, "-"):
			return false
		case !script:
			if !sedScriptOK(arg) {
				return false
			}
			script = true
		default:
			if !plainArgs(a, []string{arg}) {
				return false
			}
		}
	}
	return true
}

var sedSimpleRe = regexp.MustCompile(`^([0-9,$]*[pdq]|/[^;]*/[pd])$`)

func sedScriptOK(s string) bool {
	if strings.ContainsAny(s, ";\n{}") {
		return false
	}
	if sedSimpleRe.MatchString(s) {
		return true
	}
	if len(s) < 4 || s[0] != 's' {
		return false
	}
	last := strings.LastIndexByte(s, s[1])
	if last < 2 {
		return false
	}
	return strings.Trim(s[last+1:], "gIip0123456789") == ""
}

func awkOK(a *analyzer, args []string) bool {
	for _, arg := range args {
		if strings.Contains(arg, "system") || strings.ContainsAny(arg, "|>") || strings.Contains(arg, "getline") {
			return false
		}
		// Only a field separator and variables: -f, -i, -l and -e load
		// program text or extensions from files.
		if strings.HasPrefix(arg, "-") && arg != "-" && !strings.HasPrefix(arg, "-F") && !strings.HasPrefix(arg, "-v") {
			return false
		}
	}
	return plainArgs(a, args)
}

// cacheDirs hold files that are downloaded or built again when missing.
var cacheDirs = []string{"/var/cache/", "/var/lib/apt/lists/"}

func rmOK(_ *analyzer, args []string) bool {
	n := nonOptions(args)
	if len(n) == 0 {
		return false
	}
	for _, p := range n {
		if !under(p, cacheDirs...) {
			return false
		}
	}
	return true
}

// stateDirs hold logs and run-time state a hook may create files in.
var stateDirs = []string{"/var/log/", "/run/", "/var/run/", "/var/cache/", "/var/lib/"}

func touchOK(_ *analyzer, args []string) bool {
	if hasOption(args, "-r", "-d", "-t", "--reference", "--date") {
		return false
	}
	n := nonOptions(args)
	for _, p := range n {
		if !under(p, stateDirs...) {
			return false
		}
	}
	return len(n) > 0
}

var modeRe = regexp.MustCompile(`^0?[0-7]{3}$`)

// logPermOK accepts chmod, chown and chgrp on log files only, and for
// chmod only plain permission bits (no set-user-ID).
func logPermOK(needMode bool) func(*analyzer, []string) bool {
	return func(_ *analyzer, args []string) bool {
		n := nonOptions(args)
		if len(n) < 2 || needMode && !modeRe.MatchString(n[0]) || strings.ContainsAny(n[0], "$`/") {
			return false
		}
		for _, p := range n[1:] {
			if !under(p, "/var/log/") {
				return false
			}
		}
		return true
	}
}

func noOption(opts ...string) func(*analyzer, []string) bool {
	return func(a *analyzer, args []string) bool {
		return !hasOption(args, opts...) && plainArgs(a, args)
	}
}

func onlyOptions(_ *analyzer, args []string) bool { return len(nonOptions(args)) == 0 }

func sysctlOK(_ *analyzer, args []string) bool {
	if hasOption(args, "-w", "--write", "-p", "--load", "-f") {
		return false
	}
	for _, a := range args {
		if strings.Contains(a, "=") && !strings.HasPrefix(a, "--pattern") {
			return false
		}
	}
	return true
}

// sourceOK accepts ". file" only for files a package installed and nobody
// changed: sourcing runs whatever the file holds.
func sourceOK(a *analyzer, args []string) bool {
	if len(args) == 0 || !strings.HasPrefix(args[0], "/") || strings.ContainsAny(args[0], "$`*?") {
		return false
	}
	p := path.Clean(args[0])
	if !a.ctx.Pkg.Known() {
		return p == "/etc/os-release" || p == "/usr/lib/os-release" || p == "/etc/lsb-release" || p == "/lib/lsb/init-functions"
	}
	if len(p) > maxPath {
		return false
	}
	if _, err := a.ctx.Root.Stat(p); err != nil {
		return true // missing: nothing is run
	}
	return a.isPackaged(p)
}

func commandOK(_ *analyzer, args []string) bool {
	return len(args) > 0 && (args[0] == "-v" || args[0] == "-V")
}

func exportOK(_ *analyzer, args []string) bool {
	for _, a := range args {
		if isAssignment(a) && !pathAssignOK(a) {
			return false
		}
	}
	return true
}

// harmlessProgs maps a program name to the test its arguments must pass
// (nil: any arguments). The names are trusted only for shell builtins and
// for programs a package installed and nobody changed (programOK).
var harmlessProgs = map[string]func(*analyzer, []string) bool{
	// printing and looking
	"echo": nil, "printf": nil, "uname": nil, "uptime": nil, "figlet": nil, "toilet": nil, "lolcat": nil,
	"cowsay": nil, "cowthink": nil, "fortune": nil, "neofetch": nil, "screenfetch": nil, "fastfetch": nil,
	"linux_logo": nil, "lsb_release": nil, "tput": nil, "clear": nil, "who": nil, "w": nil, "users": nil,
	"df": nil, "free": nil, "nproc": nil, "whoami": nil, "id": nil, "basename": nil, "dirname": nil,
	"tr": nil, "seq": nil, "expr": nil, "column": nil, "fold": nil, "fmt": nil, "pidof": nil, "pgrep": nil,
	"which": nil, "pwd": nil, "arch": nil, "landscape-sysinfo": nil, "getent": plainArgs,
	"hostname": onlyOptions, "date": noOption("-s", "--set"),
	"cat": plainArgs, "head": plainArgs, "tail": plainArgs, "grep": plainArgs, "egrep": plainArgs, "fgrep": plainArgs,
	"wc": plainArgs, "cut": plainArgs, "ls": plainArgs, "stat": plainArgs, "readlink": plainArgs, "realpath": plainArgs,
	"sort": sortOK, "uniq": uniqOK, "sed": sedOK, "awk": awkOK, "gawk": awkOK, "mawk": awkOK,
	// the shell itself
	"test": nil, "[": nil, "[[": nil, "true": nil, "false": nil, ":": nil, "exit": nil, "return": nil,
	"read": nil, "shift": nil, "unset": nil, "set": nil, "shopt": nil, "break": nil, "continue": nil,
	"sleep": nil, "wait": nil, "cd": nil, "type": nil, "hash": nil, "umask": nil, "let": nil,
	"for": nil, "case": nil, "select": nil, "function": nil, "logger": optionsOK("-t", "-p", "-i", "-s", "--tag", "--priority", "--id", "--stderr", "--"),
	"local": exportOK, "export": exportOK, "readonly": exportOK, "declare": exportOK, "typeset": exportOK,
	"command": commandOK, ".": sourceOK, "source": sourceOK,
	// telling a service that its files changed
	"systemctl": systemctlOK, "service": serviceOK, "invoke-rc.d": serviceOK,
	"kill": signalOK, "pkill": signalOK, "killall": signalOK, "killall5": signalOK,
	"nginx": func(_ *analyzer, args []string) bool {
		return len(args) == 2 && args[0] == "-s" && (args[1] == "reload" || args[1] == "reopen")
	},
	"apachectl": verbOK("graceful", "configtest"), "apache2ctl": verbOK("graceful", "configtest"),
	"httpd": func(_ *analyzer, args []string) bool {
		return len(args) == 2 && args[0] == "-k" && args[1] == "graceful"
	},
	"postfix": verbOK("reload", "flush"), "rndc": verbOK("reload", "reconfig", "flush"),
	"fail2ban-client": verbOK("flushlogs", "reload"),
	"docker":          containerKillOK, "podman": containerKillOK,
	// tidying
	"rm": rmOK, "touch": touchOK, "chmod": logPermOK(true), "chown": logPermOK(false), "chgrp": logPermOK(false),
	"mkdir": func(_ *analyzer, args []string) bool {
		n := nonOptions(args)
		for _, p := range n {
			if !under(p, stateDirs...) {
				return false
			}
		}
		return len(n) > 0 && !hasOption(args, "-m", "--mode")
	},
	// module loading rules
	"modprobe": noOption("-d", "--dirname", "-C", "--config", "-f", "--force", "-S", "--set-version"), "sysctl": sysctlOK,
}

// lowerFirst lower-cases the first letter of s.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
