package writableexec

import (
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/corvus-gateway/spoor/checks/cron"
	eventhooks "github.com/corvus-gateway/spoor/checks/event-hooks"
	kernelexec "github.com/corvus-gateway/spoor/checks/kernel-exec"
	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
)

// Programs root runs when something happens to the machine rather than at
// a time or at boot: a device appears (udev), a bus name is called
// (D-Bus), a program crashes or a module is asked for (the kernel's own
// helpers), a queued at job comes due, a module is loaded, a connection
// reaches inetd, a package is installed. The files are parsed by the
// checks that judge their content (event-hooks, kernel-exec, cron); here
// only who can change what they name is looked at, so files that packages
// installed count too.

// addDir adds a directory that exists.
func (c *collector) addDir(d string, s source) {
	if st, err := c.ctx.Root.Stat(d); err == nil && st.IsDir() {
		s.dir = true
		c.add(d, s)
	}
}

// command adds the programs a command line starts.
func (c *collector) command(text string, env *shellEnv, s source) {
	for _, f := range c.cmdPrograms(text, env, 0, nil) {
		c.addFound(f, s, 0)
	}
}

// --- udev --------------------------------------------------------------------

func (c *collector) udev() {
	const when = "udev runs as root whenever a matching device appears, changes or goes away"
	for _, d := range eventhooks.UdevDirs() {
		c.addDir(d, source{role: ", whose rule files name the programs " + when, desc: "udev rules directory " + d, verify: "ls -la " + check.Quote(d), attack: "T1546.017"})
	}
	cmds, files := eventhooks.UdevCommands(c.ctx.Root)
	for _, p := range files {
		c.add(p, source{role: ", whose RUN, PROGRAM and IMPORT lines name the programs " + when, desc: "udev rules file", verify: "cat " + check.Quote(p), attack: "T1546.017"})
	}
	for _, cmd := range cmds {
		c.command(cmd.Text, &shellEnv{}, source{role: ", which " + when + " (" + cmd.File + ")", desc: "udev " + cmd.Label + " in " + cmd.File, file: cmd.File,
			verify: "grep -n -E 'RUN|PROGRAM|IMPORT' " + check.Quote(cmd.File), attack: "T1546.017", exec: true})
	}
}

// --- D-Bus -------------------------------------------------------------------

func (c *collector) dbus() {
	const when = "the system message bus (D-Bus) starts as root when the bus name it serves is called"
	cmds, files, dirs := eventhooks.DBusCommands(c.ctx.Root)
	for _, d := range dirs {
		c.addDir(d, source{role: ", whose service files name the programs " + when, desc: "D-Bus system service directory " + d, verify: "ls -la " + check.Quote(d), attack: "T1543"})
	}
	for _, p := range files {
		c.add(p, source{role: ", whose Exec line names the program " + when, desc: "D-Bus system service file", verify: "cat " + check.Quote(p), attack: "T1543"})
	}
	for _, cmd := range cmds {
		if cmd.Label == "servicehelper" {
			c.add(cmd.Text, source{role: ", which the system message bus runs as root every time it starts a service (servicehelper in " + cmd.File + ")", desc: "D-Bus servicehelper in " + cmd.File, file: cmd.File,
				verify: "grep -n servicehelper " + check.Quote(cmd.File), attack: "T1543", exec: true})
			continue
		}
		if cmd.User != "" && !c.isRoot(cmd.User) {
			continue
		}
		c.command(cmd.Text, &shellEnv{}, source{role: ", which " + when + " (" + cmd.File + ")", desc: "D-Bus Exec in " + cmd.File, file: cmd.File,
			verify: "cat " + check.Quote(cmd.File), attack: "T1543", exec: true})
	}
}

// --- programs the kernel starts ---------------------------------------------

// kernelWhen says, per kind of setting, when the kernel runs the program.
var kernelWhen = map[string]string{
	"core_pattern":  "the kernel runs as root every time a program crashes",
	"modprobe":      "the kernel runs as root whenever a module is asked for that is not loaded",
	"uevent_helper": "the kernel runs as root for every device event",
	"poweroff_cmd":  "the kernel runs as root when it powers the machine off by itself",
	"binfmt":        "the kernel starts in place of every file of a registered format, as root when root runs such a file",
	"init":          "the kernel starts as root as the first program at every boot",
	"systemd.run":   "systemd runs as root at boot",
}

func (c *collector) kernel() {
	list, host := kernelexec.Settings(c.ctx)
	for _, s := range list {
		when, ok := kernelWhen[s.Kind]
		// A live value read inside a container names a file of the
		// server, not of the scanned root; rdinit= names a file inside
		// the boot image.
		if !ok || s.Disabled || s.Live && !host {
			continue
		}
		where := s.File
		attack := "T1546"
		if s.Live {
			where = "the running kernel"
		}
		if s.Kind == "init" || s.Kind == "systemd.run" {
			attack = "T1542"
		}
		name := s.Name
		if s.Kind == "binfmt" {
			name = "binfmt_misc handler " + s.Name
		}
		src := source{role: ", which " + when + " (" + name + " in " + where + ")", desc: name + " in " + where, file: s.File, verify: s.Verify, attack: attack, exec: true}
		if s.Kind == "binfmt" {
			// The handler is given the matched file; nothing else on the
			// line is a program.
			c.add(s.Argv[0], src)
			continue
		}
		for _, f := range c.argvPrograms(s.Argv, &shellEnv{}, 0, nil) {
			c.addFound(f, src, 0)
		}
	}

	files, dirs, scripts := kernelexec.SettingFiles(c.ctx)
	role := func(p string) (string, string) {
		switch {
		case strings.Contains(p, "sysctl"):
			return ", which sets kernel values at boot, among them the programs the kernel runs as root at every crash (kernel.core_pattern) and module request (kernel.modprobe)", "kernel settings (sysctl)"
		case strings.Contains(p, "binfmt"):
			return ", which registers program-format handlers at boot: programs the kernel starts in place of matching files, as root when root runs one", "program-format settings (binfmt)"
		case p == "/etc/grub.d":
			return ", whose scripts grub-mkconfig runs as root every time the boot menu is rebuilt (at each kernel update)", "boot menu generator scripts"
		case strings.HasPrefix(p, "/etc/default/grub") || p == "/etc/sysconfig/grub":
			return ", which grub-mkconfig reads as a shell script, as root, every time the boot menu is rebuilt; it also sets the kernel command line (init= names the first program of every boot)", "boot loader settings"
		}
		return ", which holds the kernel command line of the next boot: init= there names the first program the kernel starts as root", "boot menu"
	}
	for _, d := range dirs {
		r, desc := role(d)
		c.addDir(d, source{role: r, desc: desc + " directory " + d, verify: "ls -la " + check.Quote(d), attack: "T1542"})
	}
	for _, p := range files {
		r, desc := role(p)
		s := source{role: r, desc: desc + " file", verify: "ls -l " + check.Quote(p), attack: "T1542"}
		// grub-mkconfig sources the settings files: their commands run.
		s.sourced = strings.HasPrefix(desc, "boot loader settings")
		c.add(p, s)
	}
	for _, p := range scripts {
		if leftover(path.Base(p)) || strings.HasPrefix(path.Base(p), ".") {
			continue
		}
		c.add(p, source{role: ", which grub-mkconfig runs as root every time the boot menu is rebuilt (at each kernel update)", desc: "boot menu generator script", verify: "ls -l " + check.Quote(p), attack: "T1542", exec: true})
	}
}

// --- at jobs -----------------------------------------------------------------

// ownedByRoot reports whether the file at guest path p with owner uid is
// root's: uid 0, or, in an offline tree unpacked by an unprivileged user
// (and the fake roots of the tests), the owner of "/".
func (c *collector) ownedByRoot(p string, uid int) bool {
	if o, ok := c.fake[p]; ok {
		uid = o.uid
	}
	if uid == 0 {
		return true
	}
	if uid < 0 || c.ctx.Root.IsLive() {
		return false
	}
	if st, err := os.Lstat(c.ctx.Root.Lexical("/")); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			return int(s.Uid) == uid
		}
	}
	return false
}

// atJobs collects what the queued at jobs of root run. A job file belongs
// to whoever queued it and atd runs it as that user, so only root's jobs
// count, and the job file itself is not a target: the programs it starts
// are.
func (c *collector) atJobs() {
	for _, j := range cron.AtJobs(c.ctx.Root) {
		if !c.ownedByRoot(j.Path, j.UID) {
			continue
		}
		verify := "sudo cat " + check.Quote(j.Path)
		env := &shellEnv{search: []string{"/usr/bin", "/bin"}, cwd: j.Dir, vars: map[string]string{}}
		for _, v := range j.Vars {
			switch v.Name {
			case "PATH":
				env.search = strings.Split(v.Value, ":")
				for _, d := range env.search {
					c.add(d, source{role: ", which is in the PATH of a queued at job of root (" + j.Path + "), so a program put there runs as root instead of the one the job names", desc: "PATH of at job " + j.Path, file: j.Path, verify: verify, attack: "T1574.007", dir: true})
				}
			case "SHELL":
				c.add(v.Value, source{role: ", the shell atd runs root's queued job with (" + j.Path + ")", desc: "SHELL of at job " + j.Path, file: j.Path, verify: verify, attack: "T1053.002", exec: true})
			case "BASH_ENV", "ENV":
				c.add(v.Value, source{role: ", which the shell of root's queued at job reads first (" + v.Name + " in " + j.Path + ")", desc: v.Name + " of at job " + j.Path, file: j.Path, verify: verify, attack: "T1053.002", sourced: true})
			}
		}
		src := source{role: ", which atd runs as root when a queued at job comes due (" + j.Path + ")", desc: "at job " + j.Path, file: j.Path, verify: verify, attack: "T1053.002", exec: true}
		for _, ln := range systemdunits.ScriptLines(j.Commands) {
			ln = expandVars(ln, env.vars)
			if m := varAssign.FindStringSubmatch(ln); m != nil {
				if v := strings.Trim(m[2], `"'`); v != "" && !strings.ContainsAny(v, "$`*?[ \"'(){};|&<>") {
					env.vars[m[1]] = v
				} else {
					delete(env.vars, m[1])
				}
				continue
			}
			c.command(ln, env, src)
		}
	}
}

// --- more event hooks --------------------------------------------------------

// moreHooks collects what settings files make root run on other events:
// modprobe's install and remove commands, the servers of inetd and
// xinetd services that run as root, dpkg's invoke hooks, and the dhclient
// hook files outside the ".d" directories.
func (c *collector) moreHooks() {
	root := c.ctx.Root
	const mod = "modprobe runs as root when the module is loaded or removed, which a device or a user's program can cause"
	for _, d := range eventhooks.ModprobeDirs() {
		c.addDir(d, source{role: ", whose install and remove lines name the commands " + mod, desc: "modprobe settings directory " + d, verify: "ls -la " + check.Quote(d), attack: "T1546"})
	}
	cmds, files := eventhooks.ModprobeCommands(root)
	for _, p := range files {
		c.add(p, source{role: ", whose install and remove lines name the commands " + mod, desc: "modprobe settings file", verify: "cat " + check.Quote(p), attack: "T1546"})
	}
	for _, cmd := range cmds {
		c.command(cmd.Text, &shellEnv{search: c.sysPath}, source{role: ", which " + mod + " (" + cmd.File + ")", desc: "modprobe " + cmd.Label + " in " + cmd.File, file: cmd.File,
			verify: "grep -n -E '^(install|remove)' " + check.Quote(cmd.File), attack: "T1546", exec: true})
	}

	const inetd = "inetd or xinetd starts as root for every connection to the service's port"
	c.addDir("/etc/xinetd.d", source{role: ", whose files name the programs " + inetd, desc: "xinetd service directory", verify: "ls -la /etc/xinetd.d", attack: "T1543"})
	cmds, files = eventhooks.InetdCommands(root)
	for _, p := range files {
		c.add(p, source{role: ", which names the programs " + inetd, desc: "inetd service settings", verify: "cat " + check.Quote(p), attack: "T1543"})
	}
	for _, cmd := range cmds {
		// xinetd runs a service without "user" as root; inetd.conf always
		// names one.
		if cmd.User != "" && !c.isRoot(cmd.User) {
			continue
		}
		c.command(cmd.Text, &shellEnv{}, source{role: ", which " + inetd + " (" + cmd.Label + " in " + cmd.File + ")", desc: "inetd " + cmd.Label + " in " + cmd.File, file: cmd.File,
			verify: "cat " + check.Quote(cmd.File), attack: "T1543", exec: true})
	}

	const dpkg = "dpkg runs as root at every package operation"
	c.addDir("/etc/dpkg/dpkg.cfg.d", source{role: ", whose pre-invoke and post-invoke lines name the commands " + dpkg, desc: "dpkg settings directory", verify: "ls -la /etc/dpkg/dpkg.cfg.d", attack: "T1546.016"})
	cmds, files = eventhooks.DpkgCommands(root)
	for _, p := range files {
		c.add(p, source{role: ", whose pre-invoke and post-invoke lines name the commands " + dpkg, desc: "dpkg settings file", verify: "cat " + check.Quote(p), attack: "T1546.016"})
	}
	for _, cmd := range cmds {
		c.command(cmd.Text, &shellEnv{search: c.sysPath}, source{role: ", which " + dpkg + " (" + cmd.File + ")", desc: "dpkg " + cmd.Label + " in " + cmd.File, file: cmd.File,
			verify: "grep -n invoke " + check.Quote(cmd.File), attack: "T1546.016", exec: true})
	}

	// dhclient-script sources these files as root at every DHCP lease.
	for _, p := range []string{"/etc/dhcp/dhclient-enter-hooks", "/etc/dhcp/dhclient-exit-hooks", "/etc/dhclient-enter-hooks", "/etc/dhclient-exit-hooks"} {
		if st, err := root.Stat(p); err == nil && st.Mode().IsRegular() {
			c.add(p, source{role: ", which dhclient reads as a shell script, as root, at every DHCP lease", desc: "dhclient hook file", verify: "cat " + check.Quote(p), attack: "T1546", sourced: true})
		}
	}
}
