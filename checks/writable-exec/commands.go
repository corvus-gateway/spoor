package writableexec

import (
	"bytes"
	"io"
	"path"
	"regexp"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
)

// shellEnv is what a command line runs with.
type shellEnv struct {
	search []string          // PATH directories for bare names (nil: bare names are not looked up)
	cwd    string            // working directory ("" when unknown)
	vars   map[string]string // simple VAR=value assignments seen so far (scripts)
}

// found is a path a command line runs or reads.
type found struct {
	path    string
	dir     bool // a directory whose programs are all run (run-parts)
	sourced bool // read as shell code by the running shell ("." / source)
}

const maxNest = 8

// cmdPrograms returns what the shell command line cmd runs: for every
// simple command, the program, the program behind wrappers (env, nice,
// timeout, flock, sudo, su root -c, ...), the script an interpreter runs,
// what inline "sh -c" code runs, and files sourced with "." or "source".
// "cd DIR" changes env.cwd for the commands after it.
func (c *collector) cmdPrograms(cmd string, env *shellEnv, depth int, out []found) []found {
	if depth > maxNest {
		return out
	}
	for _, seg := range splitShell(cmd) {
		argv := dropRedirects(systemdunits.SplitCommand(seg))
		for len(argv) > 0 && keyword[argv[0]] {
			argv = argv[1:]
		}
		if len(argv) == 0 {
			continue
		}
		if argv[0] == "cd" || argv[0] == "pushd" {
			env.cwd = ""
			if len(argv) > 1 && !strings.ContainsAny(argv[1], "$`~") {
				if strings.HasPrefix(argv[1], "/") {
					env.cwd = path.Clean(argv[1])
				}
			}
			continue
		}
		out = c.argvPrograms(argv, env, depth, out)
	}
	return out
}

// argvPrograms is cmdPrograms for one simple command, already split.
func (c *collector) argvPrograms(argv []string, env *shellEnv, depth int, out []found) []found {
	for ; depth <= maxNest && len(argv) > 0; depth++ {
		for len(argv) > 0 && isAssign(argv[0]) {
			argv = argv[1:]
		}
		if len(argv) == 0 {
			return out
		}
		name := argv[0]
		if name == "." || name == "source" {
			if len(argv) > 1 {
				if p := c.resolveFile(argv[1], env); p != "" {
					out = appendFound(out, found{path: p, sourced: true})
				}
			}
			return out
		}
		if p := c.resolveProgram(name, env); p != "" {
			out = appendFound(out, found{path: p})
		}
		base := path.Base(name)
		if base == "run-parts" {
			if d := firstArg(argv[1:], map[string]bool{"-u": true, "--umask": true, "-a": true, "--arg": true, "--regex": true}); strings.HasPrefix(d, "/") {
				out = appendFound(out, found{path: path.Clean(d), dir: true})
			}
			return out
		}
		inner, code, more := c.unwrap(base, argv)
		if code != "" {
			sub := *env
			return c.cmdPrograms(code, &sub, depth+1, out)
		}
		if more {
			argv = inner
			continue
		}
		if script, code, shell, ok := systemdunits.Interpreted(argv); ok {
			if code != "" && shell {
				sub := *env
				return c.cmdPrograms(code, &sub, depth+1, out)
			}
			if script != "" {
				if p := c.resolveFile(script, env); p != "" {
					out = appendFound(out, found{path: p})
				}
			}
		}
		return out
	}
	return out
}

func appendFound(out []found, f found) []found {
	for _, x := range out {
		if x.path == f.path {
			return out
		}
	}
	return append(out, f)
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

func isAssign(w string) bool { return assignRe.MatchString(w) }

// resolveProgram turns a program as written into a guest path: absolute
// names as they are, relative ones ("./run.sh", "bin/x") against the
// working directory when it is known and the file exists, bare names
// through the search path.
func (c *collector) resolveProgram(name string, env *shellEnv) string {
	switch {
	case name == "" || strings.ContainsAny(name, "$`*?["):
		return ""
	case strings.HasPrefix(name, "/"):
		return path.Clean(name)
	case strings.Contains(name, "/"):
		return c.relative(name, env)
	}
	if env.search == nil {
		return ""
	}
	return c.lookPath(name, env.search)
}

// resolveFile turns a script or sourced file as written into a guest
// path: absolute as it is, relative against the working directory when
// the file exists there.
func (c *collector) resolveFile(name string, env *shellEnv) string {
	if name == "" || strings.ContainsAny(name, "$`*?[") || strings.HasPrefix(name, "-") {
		return ""
	}
	if strings.HasPrefix(name, "/") {
		return path.Clean(name)
	}
	return c.relative(name, env)
}

// relative resolves a relative name against env.cwd, only when the file
// exists there: a misread argument must not become a finding.
func (c *collector) relative(name string, env *shellEnv) string {
	if env.cwd == "" {
		return ""
	}
	p := path.Join(env.cwd, name)
	if st, err := c.ctx.Root.Stat(p); err == nil && st.Mode().IsRegular() {
		return p
	}
	return ""
}

// firstArg returns the first non-option word of args; val lists the
// options that take a separate value.
func firstArg(args []string, val map[string]bool) string {
	if i := skipOpts(args, val); i < len(args) {
		return args[i]
	}
	return ""
}

// skipOpts returns the index of the first non-option word of args.
func skipOpts(args []string, val map[string]bool) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return i + 1
		case a == "-" || !strings.HasPrefix(a, "-"):
			return i
		case val[a]:
			i++
		}
	}
	return len(args)
}

// unwrap looks through programs that run another command. It returns the
// wrapped command (more is true), or inline shell code, or nothing when
// the program is not a wrapper or runs the command as another user.
func (c *collector) unwrap(base string, argv []string) (inner []string, code string, more bool) {
	args := argv[1:]
	rest := func(i int) ([]string, string, bool) {
		if i >= len(args) {
			return nil, "", false
		}
		return args[i:], "", true
	}
	switch base {
	case "nohup", "setsid", "chronic", "cronic", "unbuffer", "catchsegv", "nocache", "time", "builtin":
		return rest(skipOpts(args, nil))
	case "exec":
		return rest(skipOpts(args, map[string]bool{"-a": true}))
	case "command":
		for _, a := range args {
			if a == "-v" || a == "-V" {
				return nil, "", false
			}
		}
		return rest(skipOpts(args, nil))
	case "env":
		i := 0
		for ; i < len(args); i++ {
			a := args[i]
			if a == "-S" || a == "--split-string" {
				if i+1 < len(args) {
					return append(systemdunits.SplitCommand(args[i+1]), args[i+2:]...), "", true
				}
				return nil, "", false
			}
			if strings.HasPrefix(a, "-S") {
				return append(systemdunits.SplitCommand(a[2:]), args[i+1:]...), "", true
			}
			if a == "--" {
				i++
				break
			}
			if a == "-u" || a == "-C" || a == "--unset" || a == "--chdir" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") || isAssign(a) {
				continue
			}
			break
		}
		return rest(i)
	case "nice":
		return rest(skipOpts(args, map[string]bool{"-n": true, "--adjustment": true}))
	case "ionice":
		for _, a := range args {
			if a == "-p" || a == "-P" || a == "-u" || strings.HasPrefix(a, "--pid") || strings.HasPrefix(a, "--pgid") || strings.HasPrefix(a, "--uid") {
				return nil, "", false
			}
		}
		return rest(skipOpts(args, map[string]bool{"-c": true, "-n": true, "--class": true, "--classdata": true}))
	case "stdbuf":
		return rest(skipOpts(args, map[string]bool{"-i": true, "-o": true, "-e": true}))
	case "systemd-cat":
		return rest(skipOpts(args, map[string]bool{"-t": true, "-p": true, "--identifier": true, "--priority": true, "--stderr-priority": true}))
	case "xargs":
		return rest(skipOpts(args, map[string]bool{"-I": true, "-n": true, "-d": true, "-P": true, "-L": true, "-s": true, "-a": true, "-E": true, "--arg-file": true, "--delimiter": true, "--max-args": true, "--max-procs": true}))
	case "timeout":
		i := skipOpts(args, map[string]bool{"-s": true, "-k": true, "--signal": true, "--kill-after": true})
		return rest(i + 1) // the duration
	case "flock":
		i := skipOpts(args, map[string]bool{"-w": true, "-E": true, "--timeout": true, "--wait": true, "--conflict-exit-code": true})
		i++ // the lock file or descriptor
		if i < len(args) && (args[i] == "-c" || args[i] == "--command") {
			if i+1 < len(args) {
				return nil, args[i+1], false
			}
			return nil, "", false
		}
		return rest(i)
	case "taskset", "chrt":
		for _, a := range args {
			if a == "-p" || a == "--pid" {
				return nil, "", false
			}
		}
		i := skipOpts(args, map[string]bool{"-T": true, "-P": true, "-D": true, "--sched-runtime": true, "--sched-period": true, "--sched-deadline": true})
		return rest(i + 1) // the CPU mask or priority
	case "sudo", "doas":
		val := map[string]bool{"-u": true, "-g": true, "-C": true, "-D": true, "-h": true, "-p": true, "-r": true, "-t": true, "-U": true, "-T": true, "-R": true,
			"--user": true, "--group": true, "--close-from": true, "--chdir": true, "--host": true, "--prompt": true, "--role": true, "--type": true, "--other-user": true, "--command-timeout": true, "--chroot": true}
		for i := 0; i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "--"; i++ {
			a := args[i]
			if (a == "-u" || a == "--user") && i+1 < len(args) && !c.isRoot(args[i+1]) {
				return nil, "", false
			}
			if v, ok := strings.CutPrefix(a, "--user="); ok && !c.isRoot(v) {
				return nil, "", false
			}
			if a == "-e" || a == "--edit" || a == "-l" || a == "--list" || a == "-v" || a == "-k" || a == "-K" {
				return nil, "", false
			}
			if val[a] {
				i++
			}
		}
		return rest(skipOpts(args, val))
	case "su", "runuser":
		return c.unwrapSu(base, args)
	case "start-stop-daemon":
		var exe, startas string
		for i := 0; i < len(args); i++ {
			a := args[i]
			next := ""
			if i+1 < len(args) {
				next = args[i+1]
			}
			k, v, eq := strings.Cut(a, "=")
			if !eq {
				v = next
			}
			switch k {
			case "-x", "--exec":
				exe = v
			case "-a", "--startas":
				startas = v
			case "-c", "--chuid":
				u, _, _ := strings.Cut(v, ":")
				if !c.isRoot(u) {
					return nil, "", false
				}
			}
			if a == "--" {
				break
			}
		}
		if startas != "" {
			return []string{startas}, "", true
		}
		if exe != "" {
			return []string{exe}, "", true
		}
	case "daemon": // RHEL init functions: daemon [--user u] [--pidfile f] [+/-nice] prog args
		for i := 0; i < len(args); i++ {
			a := args[i]
			k, v, eq := strings.Cut(a, "=")
			switch {
			case k == "--user":
				if !eq && i+1 < len(args) {
					v = args[i+1]
					i++
				}
				if !c.isRoot(v) {
					return nil, "", false
				}
			case (k == "--check" || k == "--pidfile") && !eq:
				i++
			case a == "--":
				return rest(i + 1)
			case strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+"):
			default:
				return rest(i)
			}
		}
	}
	return nil, "", false
}

// unwrapSu handles "su [user] -c CODE" and "runuser -u USER CMD": only
// commands that stay root are followed.
func (c *collector) unwrapSu(base string, args []string) ([]string, string, bool) {
	user, code := "root", ""
	userSet := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case base == "runuser" && (a == "-u" || a == "--user"):
			if !c.isRoot(next) {
				return nil, "", false
			}
			j := i + 2
			if j < len(args) && args[j] == "--" {
				j++
			}
			if j < len(args) {
				return args[j:], "", true
			}
			return nil, "", false
		case a == "-c" || a == "--command" || a == "--session-command":
			code = next
			i++
		case strings.HasPrefix(a, "--command="):
			code = strings.TrimPrefix(a, "--command=")
		case a == "-s" || a == "--shell" || a == "-g" || a == "--group" || a == "-G" || a == "--supp-group" || a == "-w" || a == "--whitelist-environment":
			i++
		case a == "-" || a == "--" || strings.HasPrefix(a, "-"):
		default:
			if !userSet {
				user, userSet = a, true
			}
		}
	}
	if code == "" || !c.isRoot(user) {
		return nil, "", false
	}
	return nil, code, false
}

// --- following scripts ------------------------------------------------------

const (
	maxFollowDepth = 3
	maxFollowed    = 1000
	sniffLen       = 4096
)

// follow reads the shell scripts root runs or sources and collects what
// they run in turn: absolute program paths, interpreted scripts, sourced
// files, and programs named through simple "VAR=value" assignments
// (NAME=x; DAEMON=/opt/$NAME/bin/x ... --exec $DAEMON). Bare names are not looked up
// in scripts: their PATH is not known, and the directories of root's PATH
// are checked on their own.
func (c *collector) follow() {
	done := 0
	for i := 0; i < len(c.order) && done < maxFollowed; i++ {
		if c.ctx.Err() != nil {
			return
		}
		p := c.order[i]
		t := c.byPath[p]
		var from *source
		sourced := false
		for j := range t.srcs {
			s := &t.srcs[j]
			if s.exec || s.sourced {
				if from == nil {
					from = s
				}
				sourced = sourced || s.sourced
			}
		}
		if from == nil || c.depth[p] >= maxFollowDepth {
			continue
		}
		b := c.script(p, sourced)
		if b == nil {
			continue
		}
		done++
		c.scriptLines(p, systemdunits.ScriptLines(b), *from, c.depth[p]+1)
	}
}

// script returns the content of p when it is a shell script: it has a
// shell "#!" line, or it is sourced by a shell. Binaries and scripts for
// other interpreters are left alone.
func (c *collector) script(p string, sourced bool) []byte {
	f, err := c.ctx.Root.Open(p)
	if err != nil {
		return nil
	}
	head := make([]byte, sniffLen)
	n, _ := io.ReadFull(f, head)
	f.Close()
	head = head[:n]
	if bytes.IndexByte(head, 0) >= 0 {
		return nil
	}
	if !sourced && !shellShebang(head) {
		return nil
	}
	b, ok := c.read(p)
	if !ok {
		return nil
	}
	return b
}

func shellShebang(b []byte) bool {
	if !bytes.HasPrefix(b, []byte("#!")) {
		return false
	}
	line, _, _ := bytes.Cut(b[2:], []byte("\n"))
	w := strings.Fields(string(line))
	if len(w) == 0 {
		return false
	}
	interp := path.Base(w[0])
	if interp == "env" {
		w = w[1:]
		for len(w) > 0 && strings.HasPrefix(w[0], "-") {
			w = w[1:]
		}
		if len(w) == 0 {
			return false
		}
		interp = path.Base(w[0])
	}
	switch interp {
	case "sh", "bash", "dash", "ksh", "zsh", "ash", "mksh", "busybox":
		return true
	}
	return false
}

var (
	heredocRe = regexp.MustCompile(`<<-?\s*\\?["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
	varAssign = regexp.MustCompile(`^(?:export\s+|readonly\s+|local\s+|declare\s+)?([A-Za-z_][A-Za-z0-9_]*)=(\S*)$`)
	varRef    = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
)

// scriptLines collects what the lines of script p (or of a script block in
// a configuration file) run, as programs root runs through p.
func (c *collector) scriptLines(p string, lines []string, from source, depth int) {
	env := &shellEnv{vars: map[string]string{}}
	heredoc := ""
	for _, ln := range lines {
		if heredoc != "" {
			if strings.TrimSpace(ln) == heredoc {
				heredoc = ""
			}
			continue
		}
		if m := heredocRe.FindStringSubmatch(ln); m != nil && !strings.Contains(ln, "<<<") {
			heredoc = m[1]
		}
		ln = expandVars(ln, env.vars)
		if m := varAssign.FindStringSubmatch(ln); m != nil {
			v := strings.Trim(m[2], `"'`)
			if v != "" && !strings.ContainsAny(v, "$`*?[ \"'(){};|&<>") {
				env.vars[m[1]] = v
			} else {
				delete(env.vars, m[1])
			}
			continue
		}
		for _, f := range c.cmdPrograms(ln, env, 0, nil) {
			c.addFound(f, source{
				role:    ", which root runs through " + p,
				desc:    "run by " + p + " (" + from.desc + ")",
				file:    p,
				verify:  "grep -n " + check.Quote(path.Base(f.path)) + " " + check.Quote(p),
				attack:  from.attack,
				exec:    true,
				sourced: f.sourced,
			}, depth)
		}
	}
}

func expandVars(s string, vars map[string]string) string {
	if len(vars) == 0 || !strings.Contains(s, "$") {
		return s
	}
	return varRef.ReplaceAllStringFunc(s, func(m string) string {
		name := strings.Trim(m, "${}")
		if v, ok := vars[name]; ok {
			return v
		}
		return m
	})
}

// addFound records a path found in a command line with source s. A
// run-parts directory counts itself and every file in it.
func (c *collector) addFound(f found, s source, depth int) {
	if f.dir {
		ds := s
		ds.dir, ds.exec, ds.sourced = true, false, false
		c.addAt(f.path, ds, depth)
		for _, p := range c.files(f.path) {
			fs := s
			fs.sourced = false
			c.addAt(p, fs, depth)
		}
		return
	}
	s.sourced = f.sourced
	c.addAt(f.path, s, depth)
}

// addAt is add for paths found while following scripts, remembering how
// deep new paths were found.
func (c *collector) addAt(p string, s source, depth int) {
	if !strings.HasPrefix(p, "/") {
		return
	}
	known := c.byPath[path.Clean(p)] != nil
	c.add(p, s)
	if !known && c.byPath[path.Clean(p)] != nil {
		c.depth[path.Clean(p)] = depth
	}
}
