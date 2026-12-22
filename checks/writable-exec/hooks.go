package writableexec

import (
	"path"
	"regexp"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// rootUsers returns the uid 0 accounts of the scanned system.
func (c *collector) rootUsers() []sysview.User {
	us, _ := c.ctx.Root.Users()
	var out []sysview.User
	for _, u := range us {
		if u.UID == 0 {
			out = append(out, u)
		}
	}
	return out
}

// dropinDirs adds the drop-in directories ("ssh.service.d") of a unit
// directory: whoever can write one can add a drop-in that changes what
// the unit runs and as whom, even when it holds no file yet.
func (c *collector) dropinDirs(d string) {
	ents, err := c.ctx.Root.ReadDir(d)
	if err != nil {
		return
	}
	for i, e := range ents {
		if i >= maxDirFiles {
			break
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".d") {
			continue
		}
		p := path.Join(d, n)
		if st, err := c.ctx.Root.Stat(p); err != nil || !st.IsDir() {
			continue
		}
		unit := strings.TrimSuffix(n, ".d")
		c.add(p, source{role: ", whose drop-in files systemd reads to start " + unit, desc: "systemd drop-in directory of " + unit, verify: "systemctl cat " + check.Quote(unit), attack: "T1543.002", dir: true})
	}
}

// envFileVars returns the NAME=value words of an environment file.
func envFileVars(b []byte) []string {
	var out []string
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(strings.TrimSuffix(ln, "\r"))
		if ln == "" || ln[0] == '#' || ln[0] == ';' {
			continue
		}
		ln = strings.TrimPrefix(ln, "export ")
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out = append(out, strings.TrimSpace(k)+"="+v)
	}
	return out
}

// environment adds what environment variables of a root process point
// to: libraries every program loads (LD_PRELOAD), library and program
// search directories (LD_LIBRARY_PATH, PATH), and files the shell reads
// first (BASH_ENV, ENV).
func (c *collector) environment(vars []string, who, desc, file, verify, attack string) {
	for _, kv := range vars {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			continue
		}
		switch k {
		case "LD_PRELOAD":
			for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ' ' }) {
				c.add(p, source{role: ", which LD_PRELOAD loads into " + who, desc: desc + " LD_PRELOAD", file: file, verify: verify, attack: "T1574.006"})
			}
		case "LD_LIBRARY_PATH":
			for _, p := range strings.Split(v, ":") {
				c.add(p, source{role: ", where " + who + " looks for libraries first (LD_LIBRARY_PATH)", desc: desc + " LD_LIBRARY_PATH", file: file, verify: verify, attack: "T1574.007", dir: true})
			}
		case "PATH":
			for _, p := range strings.Split(v, ":") {
				c.add(p, source{role: ", which is in the PATH of " + who, desc: desc + " PATH", file: file, verify: verify, attack: "T1574.007", dir: true})
			}
		case "BASH_ENV", "ENV":
			c.add(v, source{role: ", which the shells of " + who + " read first (" + k + ")", desc: desc + " " + k, file: file, verify: verify, attack: attack, sourced: true})
		}
	}
}

// hookDir is a directory whose programs root runs on some event, or
// whose files tell a root program what to run.
type hookDir struct {
	dirs   []string
	role   string // for the directory; files get "which ..." from when
	when   string
	attack string
	conf   bool // the files are configuration, not programs
}

var hookDirs = []hookDir{
	{dirs: []string{"/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators", "/usr/lib/systemd/system-generators", "/lib/systemd/system-generators",
		"/etc/systemd/system-environment-generators", "/usr/local/lib/systemd/system-environment-generators", "/usr/lib/systemd/system-environment-generators", "/lib/systemd/system-environment-generators"},
		when: "systemd runs as root at boot and on every reload (generator)", attack: "T1543.002"},
	{dirs: []string{"/usr/lib/systemd/system-shutdown", "/lib/systemd/system-shutdown"}, when: "systemd runs as root at shutdown", attack: "T1543.002"},
	{dirs: []string{"/etc/systemd/system-sleep", "/usr/lib/systemd/system-sleep", "/lib/systemd/system-sleep"}, when: "systemd runs as root on suspend and resume", attack: "T1543.002"},
	{dirs: []string{"/etc/update-motd.d"}, when: "runs as root at every login (pam_motd)", attack: "T1546"},
	{dirs: []string{"/etc/network/if-up.d", "/etc/network/if-down.d", "/etc/network/if-pre-up.d", "/etc/network/if-post-down.d", "/etc/NetworkManager/dispatcher.d",
		"/etc/NetworkManager/dispatcher.d/pre-up.d", "/etc/NetworkManager/dispatcher.d/pre-down.d", "/etc/NetworkManager/dispatcher.d/no-wait.d",
		"/usr/lib/NetworkManager/dispatcher.d", "/usr/lib/NetworkManager/dispatcher.d/pre-up.d", "/usr/lib/NetworkManager/dispatcher.d/pre-down.d", "/usr/lib/NetworkManager/dispatcher.d/no-wait.d",
		"/etc/networkd-dispatcher/routable.d", "/etc/networkd-dispatcher/dormant.d", "/etc/networkd-dispatcher/no-carrier.d", "/etc/networkd-dispatcher/off.d",
		"/etc/networkd-dispatcher/carrier.d", "/etc/networkd-dispatcher/degraded.d", "/etc/networkd-dispatcher/configuring.d", "/etc/networkd-dispatcher/configured.d",
		"/usr/lib/networkd-dispatcher/routable.d", "/usr/lib/networkd-dispatcher/dormant.d", "/usr/lib/networkd-dispatcher/no-carrier.d", "/usr/lib/networkd-dispatcher/off.d",
		"/usr/lib/networkd-dispatcher/carrier.d", "/usr/lib/networkd-dispatcher/degraded.d", "/usr/lib/networkd-dispatcher/configuring.d", "/usr/lib/networkd-dispatcher/configured.d",
		"/etc/dhcp/dhclient-enter-hooks.d", "/etc/dhcp/dhclient-exit-hooks.d", "/etc/dhcp/dhclient.d"}, when: "runs as root when a network interface changes", attack: "T1546"},
	{dirs: []string{"/etc/logrotate.d"}, when: "logrotate (run as root every day) reads; its prerotate/postrotate scripts run as root", attack: "T1053", conf: true},
	{dirs: []string{"/etc/apt/apt.conf.d"}, when: "apt reads; its Pre-Invoke/Post-Invoke commands run as root", attack: "T1546.016", conf: true},
	{dirs: []string{"/etc/systemd/system.conf.d"}, when: "systemd reads; DefaultEnvironment= there reaches every service", attack: "T1543.002", conf: true},
}

// rootDirs collects the event hook directories root runs programs from,
// and the configuration that makes root run commands (logrotate, apt,
// systemd's own environment).
func (c *collector) rootDirs() {
	seen := map[string]bool{}
	for _, h := range hookDirs {
		for _, d := range h.dirs {
			st, err := c.ctx.Root.Stat(d)
			if err != nil || !st.IsDir() {
				continue
			}
			if r, err := c.ctx.Root.Resolve(d); err == nil {
				if seen[r] {
					continue
				}
				seen[r] = true
			}
			verify := "ls -la " + check.Quote(d)
			c.add(d, source{role: ", whose files " + h.when, desc: "directory " + d, verify: verify, attack: h.attack, dir: true})
			for _, p := range c.files(d) {
				c.add(p, source{role: ", which " + h.when, desc: d, verify: verify, attack: h.attack, exec: !h.conf})
			}
		}
	}
	c.logrotate("/etc/logrotate.conf")
	for _, p := range c.files("/etc/logrotate.d") {
		c.logrotate(p)
	}
	for _, p := range c.files("/etc/apt/apt.conf.d") {
		c.aptHooks(p)
	}
	c.add("/etc/apt/apt.conf", source{role: ", which apt reads; its Pre-Invoke/Post-Invoke commands run as root", desc: "apt configuration", verify: "cat /etc/apt/apt.conf", attack: "T1546.016"})
	c.aptHooks("/etc/apt/apt.conf")
	for _, p := range []string{"/etc/systemd/system.conf"} {
		c.add(p, source{role: ", which systemd reads; DefaultEnvironment= there reaches every service", desc: "systemd manager configuration", verify: "cat " + check.Quote(p), attack: "T1543.002"})
	}
	for _, p := range append([]string{"/etc/systemd/system.conf"}, c.files("/etc/systemd/system.conf.d")...) {
		b, ok := c.read(p)
		if !ok {
			continue
		}
		var vars []string
		for _, ln := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "DefaultEnvironment="); ok {
				vars = append(vars, systemdunits.SplitCommand(v)...)
			}
			if v, ok := strings.CutPrefix(strings.TrimSpace(ln), "ManagerEnvironment="); ok {
				vars = append(vars, systemdunits.SplitCommand(v)...)
			}
		}
		c.environment(vars, "every service", "systemd DefaultEnvironment in "+p, p, "cat "+check.Quote(p), "T1543.002")
	}
}

var logrotateScript = regexp.MustCompile(`^(prerotate|postrotate|firstaction|lastaction|preremove)\b`)

// logrotate collects what the script blocks of a logrotate file run.
func (c *collector) logrotate(p string) {
	b, ok := c.read(p)
	if !ok {
		return
	}
	var block []string
	in := false
	for _, ln := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(ln)
		switch {
		case !in && logrotateScript.MatchString(t):
			in = true
			block = block[:0]
		case in && t == "endscript":
			in = false
			c.scriptLines(p, systemdunits.ScriptLines([]byte(strings.Join(block, "\n"))), source{desc: "logrotate " + p, attack: "T1053"}, 1)
		case in:
			block = append(block, ln)
		}
	}
}

var (
	aptInvoke = regexp.MustCompile(`(?s)-Invoke(?:-Success)?\s*\{(.*?)\}`)
	aptString = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
)

// aptHooks collects what the Pre-Invoke/Post-Invoke commands of an apt
// configuration file run.
func (c *collector) aptHooks(p string) {
	b, ok := c.read(p)
	if !ok {
		return
	}
	for _, m := range aptInvoke.FindAllStringSubmatch(string(b), -1) {
		for _, s := range aptString.FindAllStringSubmatch(m[1], -1) {
			for _, f := range c.cmdPrograms(s[1], &shellEnv{search: c.sysPath}, 0, nil) {
				c.addFound(f, source{role: ", which apt runs as root (" + p + ")", desc: "apt hook in " + p, file: p, verify: "grep -n Invoke " + check.Quote(p), attack: "T1546.016", exec: true}, 1)
			}
		}
	}
}

// rootPath adds the directories of root's command search path: a program
// put in one that comes before the real one, or one that does not exist,
// runs as root whenever root types or a script calls its name.
func (c *collector) rootPath() {
	for _, d := range c.sysPath {
		if st, err := c.ctx.Root.Stat(d); err == nil && st.IsDir() {
			c.add(d, source{role: ", where systemd and root's shells look for programs named without a path", desc: "default PATH directory", verify: "ls -ld " + check.Quote(d), attack: "T1574.007", dir: true})
		}
	}
	if b, ok := c.read("/etc/environment"); ok {
		c.environment(onlyPath(envFileVars(b)), "every login, root's too (/etc/environment)", "/etc/environment", "/etc/environment", "cat /etc/environment", "T1574.007")
	}
	if b, ok := c.read("/etc/login.defs"); ok {
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) == 2 && f[0] == "ENV_SUPATH" {
				c.environment([]string{f[1]}, "root's shells (ENV_SUPATH in /etc/login.defs)", "/etc/login.defs ENV_SUPATH", "/etc/login.defs", "grep -n ENV_SUPATH /etc/login.defs", "T1574.007")
			}
		}
	}
}

func onlyPath(vars []string) []string {
	var out []string
	for _, v := range vars {
		if strings.HasPrefix(v, "PATH=") {
			out = append(out, v)
		}
	}
	return out
}
