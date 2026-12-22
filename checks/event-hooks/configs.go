package eventhooks

import (
	"path"
	"regexp"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// command is one command found in a settings file.
type command struct {
	label string // the setting it belongs to ("DPkg::Post-Invoke", "postrotate")
	text  string
	// progOnly is set when the text names a program (not a shell command
	// line): it is harmless when a package installed the program.
	progOnly bool
}

// settings grades a settings file from the commands found in it.
func (r *run) settings(h hook, cmds []command) {
	for _, c := range cmds {
		if r.ctx.Err() != nil {
			return
		}
		var v verdict
		if c.progOnly {
			v = r.an.program(c.text)
		} else {
			v = r.an.shell(c.text, 0)
		}
		first := h.v.bad == "" && v.bad != "" || h.v.bad == "" && h.v.active == "" && v.active != "" || h.label == ""
		h.v.merge(v)
		if first {
			h.label = c.label
		}
	}
	r.report(h)
}

// program judges a setting that names a program to run.
func (a *analyzer) program(text string) verdict {
	v := a.lines(text)
	argv := systemdunits.SplitCommand(text)
	if len(argv) == 0 {
		return v
	}
	v.commands = 1
	p := argv[0]
	if !strings.HasPrefix(p, "/") {
		return v // a name looked up in the program directories
	}
	p = path.Clean(p)
	switch {
	case v.bad != "":
	case systemdunits.BadLocation(p):
		v.bad, v.badLine, v.badProgram = "uses "+p+", a file kept in "+locationWord(p), text, p
	case a.isPackaged(p):
	default:
		if st, err := a.ctx.Root.Stat(p); err == nil && st.IsDir() && under(p, "/usr/lib/", "/usr/libexec/") {
			return v
		}
		if why := a.follow(p, 0); why != "" {
			v.bad, v.badLine, v.badProgram = "runs "+p+", which "+why, text, p
		}
		v.active, v.foreign = text, text
	}
	return v
}

// --- APT ---------------------------------------------------------------------

// aptItem is one "Key value;" of an APT configuration file.
type aptItem struct{ key, value string }

// parseApt reads the APT configuration syntax: "A::B "value";",
// "A::B { "one"; "two"; };" and nested "A { B "value"; };" with //, /* */
// and # comments.
func parseApt(b []byte) []aptItem {
	s := string(b)
	var out []aptItem
	var prefix []string
	type tok struct {
		text   string
		quoted bool
	}
	var pend []tok
	join := func(name string) string {
		parts := append(append([]string(nil), prefix...), name)
		var keep []string
		for _, p := range parts {
			if p = strings.Trim(p, ":"); p != "" {
				keep = append(keep, p)
			}
		}
		return strings.Join(keep, "::")
	}
	flush := func() {
		switch {
		case len(pend) == 1 && pend[0].quoted:
			out = append(out, aptItem{join(""), pend[0].text})
		case len(pend) >= 2:
			out = append(out, aptItem{join(pend[0].text), pend[len(pend)-1].text})
		}
		pend = nil
	}
	lineStart := true
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\n':
			lineStart = true
			i++
			continue
		case c == ' ' || c == '\t' || c == '\r':
			i++
			continue
		case strings.HasPrefix(s[i:], "//") || c == '#' && lineStart:
			j := i
			for i < len(s) && s[i] != '\n' {
				i++
			}
			// "#include /path" reads another file.
			if f := strings.Fields(s[j:i]); len(f) >= 2 && f[0] == "#include" {
				out = append(out, aptItem{"#include", strings.Trim(strings.TrimSuffix(f[1], ";"), `"`)})
			}
			continue
		case strings.HasPrefix(s[i:], "/*"):
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				i = len(s)
			} else {
				i += j + 4
			}
			continue
		case c == '"':
			j := strings.IndexByte(s[i+1:], '"')
			if j < 0 {
				pend = append(pend, tok{s[i+1:], true})
				i = len(s)
			} else {
				pend = append(pend, tok{s[i+1 : i+1+j], true})
				i += j + 2
			}
		case c == ';':
			flush()
			i++
		case c == '{':
			name := ""
			if len(pend) > 0 {
				name = pend[0].text
			}
			pend = nil
			prefix = append(prefix, name)
			i++
		case c == '}':
			flush()
			if len(prefix) > 0 {
				prefix = prefix[:len(prefix)-1]
			}
			i++
		default:
			j := i
			for j < len(s) && strings.IndexByte(" \t\r\n{};\"", s[j]) < 0 {
				j++
			}
			pend = append(pend, tok{s[i:j], false})
			i = j
		}
		lineStart = false
	}
	flush()
	return out
}

// aptHook reports whether an APT setting holds a command (or names a
// program) that APT runs.
func aptHook(key string) (hook, progOnly bool) {
	k := strings.ToLower(strings.Trim(key, ":"))
	last := k
	if i := strings.LastIndex(k, "::"); i >= 0 {
		last = k[i+2:]
	}
	switch last {
	case "pre-invoke", "post-invoke", "post-invoke-success", "post-invoke-stats", "pre-install-pkgs":
		return true, false
	case "proxy-auto-detect", "proxyautodetect":
		return true, true
	}
	if strings.HasPrefix(k, "dir::bin::") {
		return true, true
	}
	// The hooks of the apt command itself ("AptCli::Hooks::Install").
	if strings.HasPrefix(k, "aptcli::hooks::") {
		return true, false
	}
	return false, false
}

// dpkgOptionHook returns the command of a dpkg option that makes dpkg run
// one ("--post-invoke=cmd", or "post-invoke=cmd" in dpkg.cfg), and the
// option's name.
func dpkgOptionHook(opt string) (name, cmd string, ok bool) {
	opt = strings.TrimLeft(strings.TrimSpace(opt), "-")
	name, cmd, found := strings.Cut(opt, "=")
	if !found {
		// dpkg.cfg also takes "option value".
		name, cmd, found = strings.Cut(opt, " ")
	}
	name = strings.ToLower(strings.TrimSpace(name))
	cmd = strings.Trim(strings.TrimSpace(cmd), `"'`)
	switch name {
	case "pre-invoke", "post-invoke", "status-logger":
		return name, cmd, found && cmd != ""
	}
	return "", "", false
}

// aptFileName reports whether APT reads a file of apt.conf.d: names of
// letters, digits, "_", "-" and "." with no extension or ".conf".
func aptFileName(n string) bool {
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	ext := path.Ext(n)
	return ext == "" || ext == ".conf"
}

// aptCommands returns the commands APT would run for a settings text,
// following "#include" (a file, or a directory of files) two levels deep.
func (r *run) aptCommands(b []byte, depth int) []command {
	var cmds []command
	for _, it := range parseApt(b) {
		if it.key == "#include" {
			p := path.Clean(it.value)
			if !strings.HasPrefix(p, "/") {
				continue
			}
			if systemdunits.BadLocation(p) {
				// progOnly: graded by where the file is.
				cmds = append(cmds, command{label: "#include", text: p, progOnly: true})
				continue
			}
			files := []string{p}
			if st, err := r.ctx.Root.Stat(p); err == nil && st.IsDir() {
				files = r.list(p, 0, "", skipRunParts)
			}
			for _, f := range files {
				if depth >= 2 || !r.claim(f) {
					continue
				}
				if own, _ := systemdunits.Own(r.ctx, f); own == systemdunits.OwnSame {
					continue
				}
				if inc, err := r.ctx.Root.ReadFileLimit(f, 1<<20); err == nil {
					cmds = append(cmds, r.aptCommands(inc, depth+1)...)
				}
			}
			continue
		}
		if is, prog := aptHook(it.key); is && strings.TrimSpace(it.value) != "" {
			cmds = append(cmds, command{label: it.key, text: it.value, progOnly: prog})
		}
		// Options APT hands to dpkg can themselves name a command.
		if strings.HasPrefix(strings.ToLower(strings.Trim(it.key, ":")), "dpkg::options") {
			if name, cmd, ok := dpkgOptionHook(it.value); ok {
				cmds = append(cmds, command{label: it.key + " --" + name, text: cmd})
			}
		}
	}
	return cmds
}

func (r *run) apt() {
	files := []string{"/etc/apt/apt.conf"}
	for _, p := range r.list("/etc/apt/apt.conf.d", 0, "", skipRunParts) {
		if aptFileName(path.Base(p)) {
			files = append(files, p)
		}
	}
	for _, p := range files {
		h, ok := r.read(p, kindApt)
		if !ok {
			continue
		}
		r.settings(h, r.aptCommands(h.data, 0))
	}
}

// dpkgCfg reads dpkg's own settings files, where "pre-invoke=", "post-invoke="
// and "status-logger=" lines name commands dpkg runs at every package
// operation.
func (r *run) dpkgCfg() {
	files := []string{"/etc/dpkg/dpkg.cfg"}
	files = append(files, r.list("/etc/dpkg/dpkg.cfg.d", 0, "", skipRunParts)...)
	for _, p := range files {
		h, ok := r.read(p, kindDpkgCfg)
		if !ok {
			continue
		}
		var cmds []command
		for _, l := range systemdunits.ScriptLines(h.data) {
			if name, cmd, ok := dpkgOptionHook(l); ok {
				cmds = append(cmds, command{label: name, text: cmd})
			}
		}
		r.settings(h, cmds)
	}
}

// --- dnf and yum --------------------------------------------------------------

var dnfPluginGlobs = []string{
	"/usr/lib/python3*/site-packages/dnf-plugins", "/usr/lib64/python3*/site-packages/dnf-plugins",
	"/usr/lib/python3/dist-packages/dnf-plugins", "/usr/local/lib/python3*/site-packages/dnf-plugins",
	"/usr/lib/yum-plugins", "/usr/share/yum-plugins",
}

var pluginPathRe = regexp.MustCompile(`(?m)^[ \t]*pluginpath[ \t]*=[ \t]*(.+)$`)

func (r *run) dnf() {
	var dirs []string
	for _, g := range dnfPluginGlobs {
		ms, _ := r.ctx.Root.Glob(g)
		dirs = append(dirs, ms...)
	}
	// A "pluginpath" setting makes dnf load plugins from other directories.
	confs := map[string]bool{}
	for _, conf := range []string{"/etc/dnf/dnf.conf", "/etc/yum.conf"} {
		c, err := r.ctx.Root.Resolve(conf)
		if err != nil || confs[c] {
			continue
		}
		confs[c] = true
		if own, _ := systemdunits.Own(r.ctx, conf); own == systemdunits.OwnSame {
			continue
		}
		b, err := r.ctx.Root.ReadFileLimit(conf, 1<<20)
		if err != nil {
			continue
		}
		for _, m := range pluginPathRe.FindAllStringSubmatch(string(b), -1) {
			for _, d := range strings.FieldsFunc(m[1], func(c rune) bool { return c == ',' || c == ' ' || c == '\t' }) {
				if !strings.HasPrefix(d, "/") {
					continue
				}
				d = path.Clean(d)
				dirs = append(dirs, d)
				if systemdunits.BadLocation(d) {
					r.add(check.Finding{
						Severity:    check.Suspicious,
						Key:         conf + ":pluginpath:" + d,
						Path:        conf,
						Attack:      kindDnfPlugin.attack,
						Title:       "Package manager loads plugins from " + locationWord(d) + ": " + d,
						Reason:      "The pluginpath setting in " + conf + " makes dnf load every Python file in " + d + " as root each time it runs. Plugins belong in the system's Python directories; " + locationWord(d) + " is where intruders keep their files.",
						Verify:      "grep -n pluginpath " + check.Quote(conf) + "; ls -la " + check.Quote(d),
						Benign:      "Rarely legitimate; a plugin under development.",
						Evidence:    map[string]string{"setting": "pluginpath", "directory": d},
						Fingerprint: check.HashString(d),
					})
				}
			}
		}
	}
	for _, d := range dirs {
		for _, p := range r.list(d, 0, ".py", nil) {
			r.scriptFile(p, kindDnfPlugin)
		}
	}
	// Action files: "package:state:command" (dnf, yum) and
	// "callback:package:direction:options:command" (dnf5).
	actions := []struct {
		dir, suffix string
		fields      int
	}{
		{"/etc/dnf/plugins/post-transaction-actions.d", ".action", 3},
		{"/etc/yum/post-actions", ".action", 3},
		{"/etc/dnf/libdnf5-plugins/actions.d", ".actions", 5},
	}
	for _, a := range actions {
		for _, p := range r.list(a.dir, 0, a.suffix, nil) {
			h, ok := r.read(p, kindDnfAction)
			if !ok {
				continue
			}
			var cmds []command
			for _, l := range systemdunits.ScriptLines(h.data) {
				f := strings.SplitN(l, ":", a.fields)
				if len(f) == a.fields && strings.TrimSpace(f[a.fields-1]) != "" {
					cmds = append(cmds, command{label: strings.TrimSpace(strings.Join(f[:a.fields-1], ":")), text: f[a.fields-1]})
				}
			}
			r.settings(h, cmds)
		}
	}
}

// --- logrotate ----------------------------------------------------------------

// logrotateScripts are the keywords that start a command block.
var logrotateScripts = map[string]bool{"prerotate": true, "postrotate": true, "firstaction": true, "lastaction": true, "preremove": true}

// parseLogrotate returns the command blocks of a logrotate file, the
// programs named by compresscmd and uncompresscmd, and the top-level
// include targets.
func parseLogrotate(b []byte) (cmds []command, includes []string) {
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		f := strings.Fields(t)
		switch {
		case logrotateScripts[f[0]]:
			var body []string
			// logrotate takes what follows the keyword on the same line
			// as the first line of the script.
			if rest := strings.TrimSpace(t[len(f[0]):]); rest != "" {
				body = append(body, rest)
			}
			for i++; i < len(lines); i++ {
				l := strings.TrimSuffix(lines[i], "\r")
				if strings.TrimSpace(l) == "endscript" {
					break
				}
				body = append(body, l)
			}
			cmds = append(cmds, command{label: f[0], text: strings.Join(body, "\n")})
		case (f[0] == "compresscmd" || f[0] == "uncompresscmd") && len(f) > 1:
			cmds = append(cmds, command{label: f[0], text: f[1], progOnly: true})
		case f[0] == "include" && len(f) > 1:
			includes = append(includes, f[1])
		}
	}
	return cmds, includes
}

// maxLogrotateFiles caps the files read by following "include" lines.
const maxLogrotateFiles = 5000

func (r *run) logrotate() {
	files := []string{"/etc/logrotate.conf"}
	files = append(files, r.list("/etc/logrotate.d", 0, "", skipLogrotate)...)
	seenDir := map[string]bool{"/etc/logrotate.d": true}
	// include adds the file or directory an "include" line names, in
	// whichever file the line is (also one a package installed).
	include := func(inc []string) {
		for _, p := range inc {
			if !strings.HasPrefix(p, "/") || len(files) >= maxLogrotateFiles {
				continue
			}
			p = path.Clean(p)
			st, err := r.ctx.Root.Stat(p)
			switch {
			case err != nil:
			case st.IsDir() && !seenDir[p]:
				seenDir[p] = true
				files = append(files, r.list(p, 0, "", skipLogrotate)...)
			case st.Mode().IsRegular():
				files = append(files, p)
			}
		}
	}
	for i := 0; i < len(files) && i < maxLogrotateFiles; i++ {
		p := files[i]
		if r.ctx.Err() != nil {
			return
		}
		h, ok := r.read(p, kindLogrotate)
		if !ok {
			// Skipped as packaged and unchanged (or read before): its
			// include lines still count.
			if b, err := r.ctx.Root.ReadFileLimit(p, 1<<20); err == nil && r.includeOnce(p) {
				_, inc := parseLogrotate(b)
				include(inc)
			}
			continue
		}
		cmds, inc := parseLogrotate(h.data)
		if r.includeOnce(p) {
			include(inc)
		}
		r.settings(h, cmds)
	}
}

// includeOnce reports whether the include lines of p have not been
// followed yet.
func (r *run) includeOnce(p string) bool {
	c, err := r.ctx.Root.Resolve(p)
	if err != nil {
		c = p
	}
	if r.included[c] {
		return false
	}
	r.included[c] = true
	return true
}

// --- modprobe -----------------------------------------------------------------

var modprobeDirs = []string{"/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"}

// noop are the commands hardening guides put after "install <module>" to
// keep a module from loading. They run nothing.
var noop = map[string]bool{"/bin/true": true, "/bin/false": true, "/usr/bin/true": true, "/usr/bin/false": true, "true": true, "false": true}

func (r *run) modprobe() {
	for _, d := range modprobeDirs {
		for _, p := range r.list(d, 0, ".conf", nil) {
			h, ok := r.read(p, kindModprobe)
			if !ok {
				continue
			}
			var cmds []command
			for _, l := range systemdunits.ScriptLines(h.data) {
				f := strings.Fields(l)
				if len(f) < 3 || f[0] != "install" && f[0] != "remove" {
					continue
				}
				text := strings.Join(f[2:], " ")
				if noop[text] {
					continue
				}
				cmds = append(cmds, command{label: f[0] + " " + f[1], text: text})
			}
			r.an.moduleRule = true
			r.settings(h, cmds)
			r.an.moduleRule = false
		}
	}
}

// --- inetd and xinetd ---------------------------------------------------------

// shellServers are programs that give a connecting client a command
// prompt, or relay the connection to anything.
var shellServers = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "csh": true, "tcsh": true, "busybox": true, "nc": true, "ncat": true, "netcat": true, "socat": true}

// service is one inetd or xinetd service entry.
type service struct {
	name, server, args, user string
}

// parseInetd reads /etc/inetd.conf: "service type protocol wait user
// server arguments".
func parseInetd(b []byte) []service {
	var out []service
	for _, l := range systemdunits.ScriptLines(b) {
		f := strings.Fields(l)
		if len(f) < 6 || f[5] == "internal" {
			continue
		}
		// The arguments start with the program's own name (argv[0]).
		args := ""
		if len(f) > 7 {
			args = strings.Join(f[7:], " ")
		}
		s := service{name: f[0], user: f[4], server: f[5], args: args}
		if path.Base(f[5]) == "tcpd" && len(f) > 6 {
			// The TCP wrapper starts the program named after it.
			s.server = f[6]
		}
		out = append(out, s)
	}
	return out
}

// parseXinetd reads "service name { key = value ... }" blocks, leaving out
// disabled services.
func parseXinetd(b []byte) []service {
	var out []service
	var cur *service
	disabled := false
	for _, l := range systemdunits.ScriptLines(b) {
		f := strings.Fields(l)
		switch {
		case f[0] == "service" && len(f) >= 2:
			cur = &service{name: strings.TrimSuffix(f[1], "{")}
			disabled = false
		case f[0] == "}" && cur != nil:
			if !disabled && cur.server != "" {
				out = append(out, *cur)
			}
			cur = nil
		case cur != nil:
			k, v, ok := strings.Cut(l, "=")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(k), "+")), strings.TrimSpace(v)
			switch k {
			case "server":
				cur.server = v
			case "server_args":
				cur.args = v
			case "user":
				cur.user = v
			case "disable":
				disabled = strings.EqualFold(v, "yes")
			}
		}
	}
	return out
}

func (r *run) inetd() {
	type src struct {
		path  string
		parse func([]byte) []service
	}
	srcs := []src{{"/etc/inetd.conf", parseInetd}, {"/etc/xinetd.conf", parseXinetd}}
	for _, p := range r.list("/etc/xinetd.d", 0, "", skipXinetd) {
		srcs = append(srcs, src{p, parseXinetd})
	}
	for _, s := range srcs {
		h, ok := r.read(s.path, kindInetd)
		if !ok {
			continue
		}
		for _, svc := range s.parse(h.data) {
			text := strings.TrimSpace(svc.server + " " + svc.args)
			v := r.an.shell(text, 0)
			base := path.Base(svc.server)
			if inner, _ := unwrap(systemdunits.SplitCommand(text)); len(inner) > 0 {
				base = path.Base(inner[0]) // "/usr/bin/env bash -i"
			}
			switch {
			case v.bad != "":
			case shellServers[strings.TrimRight(base, "0123456789.")] || shellServers[base]:
				v.bad, v.badLine = "gives whoever connects to the \""+svc.name+"\" port a command shell or relay ("+svc.server+") running as "+userOr(svc.user), text
			case v.active != "" && strings.HasPrefix(svc.server, "/") && r.an.isPackaged(path.Clean(svc.server)) && !systemdunits.IsInterpreter(base):
				v.active = "" // a packaged server program: listed
			}
			first := h.v.bad == "" && v.bad != "" || h.v.bad == "" && h.v.active == "" && v.active != "" || h.label == ""
			h.v.merge(v)
			if first {
				h.label = "service " + svc.name
			}
		}
		if h.v.bad == "" && h.v.active == "" && h.v.commands > 0 {
			// Packaged server programs only: say what the listing is.
			h.extra = map[string]string{"services": heur.Truncate(serviceNames(s.parse(h.data)), 150)}
		}
		r.report(h)
	}
}

func userOr(u string) string {
	if u == "" {
		return "root"
	}
	return u
}

func serviceNames(svcs []service) string {
	var n []string
	for _, s := range svcs {
		n = append(n, s.name)
	}
	return strings.Join(n, ", ")
}

// --- /etc/network/interfaces --------------------------------------------------

var (
	ifaceCmdRe    = regexp.MustCompile(`^(pre-up|up|post-up|pre-down|down|post-down)\s+(.+)$`)
	ifaceSourceRe = regexp.MustCompile(`^(source|source-directory)\s+(\S+)`)
)

// maxIfaceFiles caps the files read by following "source" lines.
const maxIfaceFiles = 200

func (r *run) interfaces() {
	files := []string{"/etc/network/interfaces"}
	files = append(files, r.list("/etc/network/interfaces.d", 0, "", nil)...)
	for i := 0; i < len(files) && i < maxIfaceFiles; i++ {
		p := files[i]
		h, ok := r.read(p, kindInterfaces)
		if !ok {
			continue
		}
		var cmds []command
		for _, l := range systemdunits.ScriptLines(h.data) {
			if m := ifaceCmdRe.FindStringSubmatch(l); m != nil {
				cmds = append(cmds, command{label: m[1], text: m[2]})
				continue
			}
			// "source" reads more files, wherever they are.
			m := ifaceSourceRe.FindStringSubmatch(l)
			if m == nil || len(files) >= maxIfaceFiles {
				continue
			}
			t := m[2]
			if !strings.HasPrefix(t, "/") {
				t = path.Join("/etc/network", t)
			}
			if m[1] == "source-directory" {
				files = append(files, r.list(path.Clean(t), 0, "", skipRunParts)...)
				continue
			}
			ms, _ := r.ctx.Root.Glob(t)
			for _, f := range ms {
				if st, err := r.ctx.Root.Stat(f); err == nil && st.Mode().IsRegular() && len(files) < maxIfaceFiles {
					files = append(files, f)
				}
			}
		}
		r.settings(h, cmds)
	}
}

// --- dpkg maintainer scripts ----------------------------------------------------

// maintainerExt are the scripts dpkg keeps for each package and runs as
// root when the package is configured, upgraded or removed.
var maintainerExt = map[string]bool{".preinst": true, ".postinst": true, ".prerm": true, ".postrm": true, ".config": true}

// dpkgScripts reports maintainer scripts in /var/lib/dpkg/info that belong
// to no package in dpkg's status database. dpkg removes a package's
// scripts together with its database entry, so such a file was put there
// by hand, or the package's entry was removed to hide it.
func (r *run) dpkgScripts() {
	if r.ctx.Pkg.Kind() != "dpkg" {
		return
	}
	const info = "/var/lib/dpkg/info"
	st, err := r.ctx.Root.ReadFileLimit("/var/lib/dpkg/status", 256<<20)
	if err != nil {
		return
	}
	known := map[string]bool{}
	for _, l := range strings.Split(string(st), "\n") {
		if v, ok := strings.CutPrefix(l, "Package:"); ok {
			known[strings.TrimSpace(v)] = true
		}
	}
	if len(known) == 0 {
		return
	}
	ents, err := r.ctx.Root.ReadDir(info)
	if err != nil {
		r.noteErr(info, err)
		return
	}
	n := 0
	for _, e := range ents {
		name := e.Name()
		ext := path.Ext(name)
		if !maintainerExt[ext] || !e.Type().IsRegular() {
			continue
		}
		pkg := strings.TrimSuffix(name, ext)
		if i := strings.IndexByte(pkg, ':'); i >= 0 {
			pkg = pkg[:i] // "libc6:amd64"
		}
		if known[pkg] {
			continue
		}
		if n++; n > 50 || r.ctx.Err() != nil {
			break
		}
		p := path.Join(info, name)
		b, err := r.ctx.Root.ReadFileLimit(p, maxFile)
		if err != nil {
			r.noteErr(p, err)
			continue
		}
		v := r.an.script(b)
		f := check.Finding{
			Severity:    check.Review,
			Key:         p,
			Path:        p,
			Attack:      []string{"T1546.016"},
			Title:       "Package script of a package dpkg does not know: " + p,
			Reason:      "The file is an install or removal script in dpkg's database directory, but no package named " + pkg + " is recorded there. dpkg deletes these scripts together with the package's record, so the file was either placed by hand or the record was removed to hide an installed package.",
			Verify:      "dpkg -s " + check.Quote(pkg) + "; ls -l " + check.Quote(p) + "; sudo cat " + check.Quote(p),
			Benign:      "A package database that was repaired or copied by hand after a crash.",
			Evidence:    map[string]string{"package_name": pkg},
			Fingerprint: check.HashString(string(b)),
		}
		if v.bad != "" {
			f.Severity = check.Suspicious
			f.Reason = "It " + v.bad + ". " + f.Reason
			f.Evidence["command"] = systemdunits.Evidence(v.badLine)
		}
		r.add(f)
	}
}
