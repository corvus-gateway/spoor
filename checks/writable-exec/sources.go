package writableexec

import (
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/checks/cron"
	"github.com/corvus-gateway/spoor/checks/pam"
	"github.com/corvus-gateway/spoor/checks/sudoers"
	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
)

// source is one reason a path matters: something root runs, reads or
// loads automatically.
type source struct {
	role   string // clause after the path in titles: ", which cron runs as root (/etc/crontab)"
	desc   string // short form for the run_by evidence: "cron /etc/crontab line 3"
	file   string // the file that names the path ("" when the path is the source itself)
	verify string // command showing the source
	attack string // ATT&CK technique of the source
	dir    bool   // the path is a directory whose entries are used
}

// target is a path with every source that makes it matter.
type target struct {
	path string
	srcs []source
}

// Limits that keep a hostile system from costing much.
const (
	maxTargets  = 5000
	maxDirFiles = 2000
	maxRead     = 1 << 20
	maxFindings = 300
	maxDepth    = 8
)

// collector gathers the targets.
type collector struct {
	ctx     *check.Context
	byPath  map[string]*target
	order   []string
	capped  bool
	unread  []string // sources that could not be read
	ldSeen  map[string]bool
	sysPath []string // directories systemd searches for bare program names
}

func newCollector(ctx *check.Context) *collector {
	return &collector{ctx: ctx, byPath: map[string]*target{}, ldSeen: map[string]bool{},
		sysPath: []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}}
}

// add records that s makes path p matter. Paths with shell variables,
// systemd specifiers or wildcards cannot be resolved and are skipped.
func (c *collector) add(p string, s source) {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "$%`*?[\x00\n") {
		return
	}
	p = path.Clean(p)
	t := c.byPath[p]
	if t == nil {
		if len(c.order) >= maxTargets {
			c.capped = true
			return
		}
		t = &target{path: p}
		c.byPath[p] = t
		c.order = append(c.order, p)
	}
	for _, x := range t.srcs {
		if x.desc == s.desc {
			return
		}
	}
	t.srcs = append(t.srcs, s)
}

// read reads a source file, remembering files that exist but could not be
// read (so the check never claims they are fine).
func (c *collector) read(p string) ([]byte, bool) {
	b, err := c.ctx.Root.ReadFileLimit(p, maxRead)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.unread = append(c.unread, p)
		}
		return nil, false
	}
	return b, true
}

// files lists the regular files (or links to them) in dir, skipping hidden
// names and editor or package-manager leftovers that are never run.
func (c *collector) files(dir string) []string {
	ents, err := c.ctx.Root.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.unread = append(c.unread, dir)
		}
		return nil
	}
	var out []string
	for i, e := range ents {
		if i >= maxDirFiles {
			c.ctx.Note("writable-exec: %s has more than %d entries; the rest were skipped", dir, maxDirFiles)
			break
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") || leftover(n) {
			continue
		}
		p := path.Join(dir, n)
		if st, err := c.ctx.Root.Stat(p); err != nil || !st.Mode().IsRegular() {
			continue
		}
		out = append(out, p)
	}
	return out
}

func leftover(n string) bool {
	for _, s := range []string{"~", ".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-tmp", ".rpmsave", ".rpmnew", ".rpmorig", ".swp", ".bak", ".disabled"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// lookPath finds a bare program name in dirs, like a shell would.
func (c *collector) lookPath(name string, dirs []string) string {
	if name == "" || strings.Contains(name, "/") || shellWords[name] {
		return ""
	}
	for _, d := range dirs {
		if !strings.HasPrefix(d, "/") {
			continue
		}
		p := path.Join(d, name)
		if st, err := c.ctx.Root.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// shellWords are builtins and keywords that are not programs.
var shellWords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true, "for": true, "while": true, "until": true, "do": true, "done": true,
	"case": true, "esac": true, "in": true, "function": true, "!": true, "{": true, "}": true, "[[": true, "]]": true, "time": true,
	"cd": true, "test": true, "[": true, "echo": true, "printf": true, "exit": true, "return": true, "true": true, "false": true,
	"export": true, "set": true, "unset": true, "source": true, ".": true, "exec": true, "eval": true, "read": true, "shift": true,
	"local": true, "trap": true, "wait": true, "ulimit": true, "umask": true, ":": true, "let": true, "declare": true, "sleep": true,
}

// programs returns the programs and scripts a shell command line starts:
// for every simple command (split at ; & | && || and parentheses), the
// program, the script an interpreter runs, and the program inline shell
// code starts. Bare names are looked up in search.
func (c *collector) programs(cmd string, search []string) []string {
	var out []string
	for _, seg := range splitShell(cmd) {
		argv := dropRedirects(systemdunits.SplitCommand(seg))
		for len(argv) > 0 && keyword[argv[0]] {
			argv = argv[1:]
		}
		if len(argv) == 0 {
			continue
		}
		for _, p := range []string{argv[0], systemdunits.MainProgram(argv), systemdunits.InlineProgram(argv)} {
			if p == "" {
				continue
			}
			if !strings.HasPrefix(p, "/") {
				p = c.lookPath(p, search)
			}
			if p != "" {
				out = appendUnique(out, p)
			}
		}
	}
	return out
}

// keyword are words that start a command without being the program.
var keyword = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "until": true, "!": true, "time": true, "{": true}

// splitShell cuts a command line into simple commands at unquoted ; & |
// newlines, parentheses and backquotes.
func splitShell(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	flush := func() {
		if t := strings.TrimSpace(cur.String()); t != "" {
			out = append(out, t)
		}
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
			cur.WriteByte(ch)
		case ch == '\\' && i+1 < len(s):
			cur.WriteByte(ch)
			cur.WriteByte(s[i+1])
			i++
		case ch == '\'' || ch == '"':
			quote = ch
			cur.WriteByte(ch)
		case ch == '&' && i > 0 && (s[i-1] == '>' || s[i-1] == '<'), ch == '&' && i+1 < len(s) && s[i+1] == '>':
			cur.WriteByte(ch) // 2>&1, &>file
		case strings.IndexByte(";&|\n()`", ch) >= 0:
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return out
}

// dropRedirects removes redirections ("> /var/log/x", "2>&1", "</dev/null")
// from argv.
func dropRedirects(argv []string) []string {
	var out []string
	for i := 0; i < len(argv); i++ {
		a := strings.TrimLeft(argv[i], "0123456789")
		if strings.HasPrefix(a, ">") || strings.HasPrefix(a, "<") || strings.HasPrefix(a, "&>") {
			if strings.TrimLeft(a, "<>&|") == "" {
				i++ // the target is the next word
			}
			continue
		}
		out = append(out, argv[i])
	}
	return out
}

// --- systemd -----------------------------------------------------------------

// systemd collects what system units run as root.
func (c *collector) systemd() {
	units := systemdunits.Units(c.ctx)
	main := map[string]systemdunits.UnitFile{}
	var dropins []systemdunits.UnitFile
	for _, u := range units {
		if u.Dropin {
			dropins = append(dropins, u)
			continue
		}
		if cur, ok := main[u.Unit]; !ok || u.Prio < cur.Prio {
			main[u.Unit] = u
		}
	}
	names := make([]string, 0, len(main))
	for n := range main {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, d := range systemdunits.UnitDirs {
		if st, err := c.ctx.Root.Stat(d); err == nil && st.IsDir() && !strings.HasSuffix(d, ".control") {
			c.add(d, source{role: ", where systemd looks for the services it starts as root", desc: "systemd unit directory", attack: "T1543.002", dir: true})
		}
	}
	for _, name := range names {
		if c.ctx.Err() != nil {
			return
		}
		c.unit(main[name], applicable(name, dropins))
	}
}

// applicable returns the drop-ins that apply to unit name, one per file
// name (the highest-priority directory wins), sorted by file name like
// systemd applies them.
func applicable(name string, dropins []systemdunits.UnitFile) []systemdunits.UnitFile {
	ext := path.Ext(name)
	best := map[string]systemdunits.UnitFile{}
	for _, d := range dropins {
		ok := d.Unit == name || d.Unit == strings.TrimPrefix(ext, ".")
		if !ok && strings.HasSuffix(d.Unit, "-"+ext) {
			ok = strings.HasPrefix(name, strings.TrimSuffix(d.Unit, ext))
		}
		if !ok {
			continue
		}
		b := path.Base(d.Path)
		if cur, seen := best[b]; !seen || d.Prio < cur.Prio {
			best[b] = d
		}
	}
	out := make([]systemdunits.UnitFile, 0, len(best))
	for _, d := range best {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return path.Base(out[i].Path) < path.Base(out[j].Path) })
	return out
}

// unit collects the files of one unit: the unit file and drop-ins always
// (whoever changes them can set User=root), and, when the unit runs as
// root, its programs, scripts and environment files.
func (c *collector) unit(u systemdunits.UnitFile, dropins []systemdunits.UnitFile) {
	verify := "systemctl cat " + check.Quote(u.Unit)
	c.add(u.Path, source{role: ", which systemd reads to start " + u.Unit, desc: "systemd unit file of " + u.Unit, verify: verify, attack: "T1543.002"})
	var entries []systemdunits.Entry
	files := []string{u.File}
	if b, ok := c.read(u.File); ok {
		entries = append(entries, systemdunits.Parse(b)...)
	}
	for _, d := range dropins {
		c.add(d.Path, source{role: ", which systemd reads to start " + u.Unit, desc: "systemd drop-in for " + u.Unit, verify: verify, attack: "T1543.002"})
		if b, ok := c.read(d.File); ok {
			entries = append(entries, systemdunits.Parse(b)...)
			files = append(files, d.File)
		}
	}
	entries = systemdunits.ExpandHome(entries, "/root")
	user, dynamic := "", false
	execs := map[string][]string{} // key -> commands, "Key=" resets
	var keys []string
	var envFiles []string
	for _, e := range entries {
		switch {
		case e.Key == "User" && (e.Section == "Service" || e.Section == "Socket"):
			user = e.Value
		case e.Key == "DynamicUser":
			dynamic = yes(e.Value)
		case systemdunits.IsExecKey(e.Key):
			if _, seen := execs[e.Key]; !seen {
				keys = append(keys, e.Key)
			}
			if strings.TrimSpace(e.Value) == "" {
				execs[e.Key] = nil
				continue
			}
			execs[e.Key] = append(execs[e.Key], e.Value)
		case e.Key == "EnvironmentFile":
			if strings.TrimSpace(e.Value) == "" {
				envFiles = nil
				continue
			}
			envFiles = append(envFiles, strings.TrimPrefix(strings.TrimSpace(e.Value), "-"))
		}
	}
	unitRoot := !dynamic && (user == "" || user == "root" || user == "0")
	if user == "" && dynamic {
		unitRoot = false
	}
	runs := ", which systemd runs as root (" + u.Unit + ")"
	from := strings.Join(files, " ")
	for _, k := range keys {
		for _, v := range execs[k] {
			prefix := v[:len(v)-len(strings.TrimLeft(v, "-@:+!| \t"))]
			asRoot := unitRoot || strings.Contains(prefix, "+") || (strings.Contains(prefix, "!") && !strings.Contains(prefix, "!!"))
			if !asRoot {
				continue
			}
			argv := systemdunits.SplitCommand(systemdunits.StripPrefixes(v))
			if len(argv) == 0 {
				continue
			}
			for _, p := range []string{argv[0], systemdunits.MainProgram(argv), systemdunits.InlineProgram(argv)} {
				if p != "" && !strings.HasPrefix(p, "/") {
					p = c.lookPath(p, c.sysPath)
				}
				if p != "" {
					c.add(p, source{role: runs, desc: "systemd " + u.Unit + " " + k, file: firstFile(from), verify: verify, attack: "T1543.002"})
				}
			}
		}
	}
	if unitRoot {
		for _, p := range envFiles {
			c.add(p, source{role: ", which sets the environment (LD_PRELOAD, PATH) of " + u.Unit + ", run as root", desc: "systemd " + u.Unit + " EnvironmentFile", file: firstFile(from), verify: verify, attack: "T1543.002"})
		}
	}
}

func firstFile(s string) string {
	f, _, _ := strings.Cut(s, " ")
	return f
}

func yes(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "yes", "true", "on":
		return true
	}
	return false
}

// --- cron --------------------------------------------------------------------

func (c *collector) cron() {
	c.crontab("/etc/crontab", cron.System, "")
	c.crontab("/etc/anacrontab", cron.Anacron, "")
	for _, p := range c.files("/etc/cron.d") {
		c.crontab(p, cron.System, "")
	}
	seen := map[string]bool{}
	for _, d := range cron.UserDirs() {
		p := path.Join(d, "root")
		if r, err := c.ctx.Root.Resolve(p); err == nil {
			if seen[r] {
				continue
			}
			seen[r] = true
		}
		if st, err := c.ctx.Root.Stat(p); err == nil && st.IsDir() {
			continue
		}
		c.crontab(p, cron.User, "root")
	}
	for _, d := range cron.ScriptDirs() {
		if st, err := c.ctx.Root.Stat(d); err != nil || !st.IsDir() {
			continue
		}
		every := strings.TrimPrefix(d, "/etc/cron.")
		c.add(d, source{role: ", whose scripts cron runs as root " + every, desc: "cron runs every script in " + d, verify: "ls -la " + check.Quote(d), attack: "T1053.003", dir: true})
		for _, p := range c.files(d) {
			c.add(p, source{role: ", which cron runs as root " + every + " (" + d + ")", desc: "cron " + d, verify: "ls -la " + check.Quote(d), attack: "T1053.003"})
		}
	}
}

// crontab collects the programs of root's jobs in one crontab. owner is
// the crontab's user for per-user crontabs.
func (c *collector) crontab(p string, f cron.Format, owner string) {
	b, ok := c.read(p)
	if !ok {
		return
	}
	jobs, vars := cron.Parse(b, f)
	search := []string{"/usr/bin", "/bin"}
	for _, v := range vars {
		if v.Name == "PATH" {
			search = strings.Split(v.Value, ":")
		}
	}
	verify := "cat " + check.Quote(p)
	if owner != "" {
		verify = "sudo crontab -l -u " + check.Quote(owner)
	}
	for _, j := range jobs {
		if f == cron.System && j.User != "root" && j.User != "0" {
			continue
		}
		cmd := cronCommand(j.Cmd)
		for _, prog := range c.programs(cmd, search) {
			c.add(prog, source{role: ", which cron runs as root (" + p + ")", desc: "cron " + p + " line " + itoa(j.Line), file: p, verify: verify, attack: "T1053.003"})
		}
	}
}

// cronCommand cuts a cron command at the first unescaped "%", after which
// cron feeds the rest as standard input.
func cronCommand(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '%' {
			return s[:i]
		}
	}
	return s
}

// --- init scripts ------------------------------------------------------------

func (c *collector) initScripts() {
	for _, d := range []string{"/etc/init.d", "/etc/rc.d/init.d"} {
		for _, p := range c.files(d) {
			c.add(p, source{role: ", which runs as root when its service starts (SysV init script)", desc: "init script " + p, verify: "ls -l " + check.Quote(p), attack: "T1037.004"})
		}
	}
	for _, p := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		st, err := c.ctx.Root.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
			continue // systemd runs rc.local only when it is executable
		}
		c.add(p, source{role: ", which runs as root at every boot", desc: "rc.local", verify: "cat " + check.Quote(p), attack: "T1037.004"})
		b, ok := c.read(p)
		if !ok {
			continue
		}
		for _, l := range systemdunits.ScriptLines(b) {
			for _, prog := range c.programs(l, []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}) {
				c.add(prog, source{role: ", which " + p + " runs as root at every boot", desc: "rc.local " + p, file: p, verify: "cat " + check.Quote(p), attack: "T1037.004"})
			}
		}
	}
}

// --- shell start files -------------------------------------------------------

func (c *collector) shells() {
	for _, p := range []string{"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment"} {
		if _, err := c.ctx.Root.Lstat(p); err != nil {
			continue
		}
		c.add(p, source{role: ", which every login shell reads, root's too", desc: "shell start file " + p, verify: "cat " + check.Quote(p), attack: "T1546.004"})
	}
	if st, err := c.ctx.Root.Stat("/etc/profile.d"); err == nil && st.IsDir() {
		c.add("/etc/profile.d", source{role: ", whose scripts every login shell runs, root's too", desc: "shell start directory /etc/profile.d", verify: "ls -la /etc/profile.d", attack: "T1546.004", dir: true})
		for _, p := range c.files("/etc/profile.d") {
			c.add(p, source{role: ", which every login shell runs, root's too (/etc/profile.d)", desc: "shell start file " + p, verify: "cat " + check.Quote(p), attack: "T1546.004"})
		}
	}
	homes := []string{"/root"}
	if us, err := c.ctx.Root.Users(); err == nil {
		for _, u := range us {
			if u.UID == 0 && strings.HasPrefix(u.Home, "/") && path.Clean(u.Home) != "/" {
				homes = appendUnique(homes, path.Clean(u.Home))
			}
		}
	}
	for _, h := range homes {
		for _, f := range []string{".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc"} {
			p := path.Join(h, f)
			c.add(p, source{role: ", which root's shell reads", desc: "root's shell start file", verify: "sudo cat " + check.Quote(p), attack: "T1546.004"})
		}
	}
}

// --- dynamic linker ----------------------------------------------------------

func (c *collector) linker() {
	const preload = "/etc/ld.so.preload"
	c.add(preload, source{role: ", which lists libraries every program loads, root's too", desc: "dynamic linker preload list", verify: "cat " + preload, attack: "T1574.006"})
	if b, ok := c.read(preload); ok {
		for _, ln := range strings.Split(string(b), "\n") {
			if i := strings.IndexByte(ln, '#'); i >= 0 {
				ln = ln[:i]
			}
			for _, w := range strings.FieldsFunc(ln, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' || r == '\r' }) {
				c.add(w, source{role: ", which every program loads, root's too (" + preload + ")", desc: "library in " + preload, file: preload, verify: "cat " + preload, attack: "T1574.006"})
			}
		}
	}
	c.ldConf("/etc/ld.so.conf", 0)
	if st, err := c.ctx.Root.Stat("/etc/ld.so.conf.d"); err == nil && st.IsDir() {
		c.add("/etc/ld.so.conf.d", source{role: ", whose files tell every program where to find libraries", desc: "library search path directory", verify: "ls -la /etc/ld.so.conf.d", attack: "T1574.006", dir: true})
		for _, p := range c.files("/etc/ld.so.conf.d") {
			if strings.HasSuffix(p, ".conf") {
				c.ldConf(p, 0)
			}
		}
	}
}

// ldConf collects an ld.so.conf file, the files it includes and the
// library directories it lists.
func (c *collector) ldConf(p string, depth int) {
	if depth > maxDepth {
		return
	}
	canon, err := c.ctx.Root.Resolve(p)
	if err != nil || c.ldSeen[canon] {
		return
	}
	c.ldSeen[canon] = true
	b, ok := c.read(p)
	if !ok {
		return
	}
	verify := "cat " + check.Quote(p)
	c.add(p, source{role: ", which tells every program where to find libraries", desc: "library search path file", verify: verify, attack: "T1574.006"})
	for _, ln := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(ln, '#'); i >= 0 {
			ln = ln[:i]
		}
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "hwcap") {
			continue
		}
		if rest, ok := strings.CutPrefix(ln, "include"); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			for _, pat := range strings.Fields(rest) {
				if !strings.HasPrefix(pat, "/") {
					pat = path.Join(path.Dir(p), pat)
				}
				m, _ := c.ctx.Root.Glob(pat)
				for i, inc := range m {
					if i >= maxDirFiles {
						break
					}
					c.ldConf(inc, depth+1)
				}
			}
			continue
		}
		for _, d := range strings.FieldsFunc(ln, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ':' }) {
			d, _, _ = strings.Cut(d, "=")
			c.add(d, source{role: ", where every program looks for libraries, root's too (" + p + ")", desc: "library directory in " + p, file: p, verify: verify, attack: "T1574.006", dir: true})
		}
	}
}

// --- PAM ---------------------------------------------------------------------

func (c *collector) pam() {
	var files []string
	if _, err := c.ctx.Root.Lstat("/etc/pam.conf"); err == nil {
		files = append(files, "/etc/pam.conf")
	}
	files = append(files, c.files("/etc/pam.d")...)
	for _, p := range files {
		b, ok := c.read(p)
		if !ok {
			continue
		}
		mods, progs := pam.Referenced(p, b)
		verify := "cat " + check.Quote(p)
		for _, m := range mods {
			c.add(m, source{role: ", which login services load as root (" + p + ")", desc: "PAM module in " + p, file: p, verify: verify, attack: "T1556.003"})
		}
		for _, x := range progs {
			c.add(x, source{role: ", which PAM runs as root at login (" + p + ")", desc: "pam_exec program in " + p, file: p, verify: verify, attack: "T1556.003"})
		}
	}
}

// --- sudo --------------------------------------------------------------------

func (c *collector) sudo() {
	if _, err := c.ctx.Root.Lstat(sudoers.MainFile); err != nil {
		return
	}
	if _, ok := c.read(sudoers.MainFile); !ok {
		return // unreadable (noted) or gone
	}
	s := sudoers.Load(c.ctx.Root)
	if s == nil {
		return
	}
	for _, r := range s.Rules {
		who := strings.Join(s.Principals(r), ", ")
		if who == "" {
			continue
		}
		for _, cm := range s.Commands(r) {
			if !cm.AsRoot {
				continue
			}
			w := strings.Fields(cm.Command)
			if len(w) == 0 || !strings.HasPrefix(w[0], "/") {
				continue // ALL, aliases that did not resolve, sudoedit
			}
			how := "may run as root with sudo"
			if cm.NoPasswd {
				how += " without a password"
			}
			c.add(w[0], source{role: ", which " + who + " " + how + " (" + r.File + ")", desc: "sudo rule for " + who + " in " + r.File + " line " + itoa(r.Line), file: r.File, verify: "sudo grep -n " + check.Quote(w[0]) + " " + check.Quote(r.File), attack: "T1548.003"})
		}
	}
}
