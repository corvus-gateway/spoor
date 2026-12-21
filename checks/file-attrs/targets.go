package fileattrs

import (
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// class says what kind of place a path is; the grade follows from it.
type class int

const (
	// clPersist: places that start programs or let someone in (cron,
	// authorized_keys, ld.so.preload, units, shell start files, boot
	// scripts). Locking one of them is what droppers do.
	clPersist class = iota
	// clAccount: passwd, shadow, group, gshadow, sudoers. Hardening guides
	// lock these too; reported together as one finding.
	clAccount
	// clConfig: hosts, PAM and SSH server configuration.
	clConfig
	// clResolv: /etc/resolv.conf, very often locked on purpose.
	clResolv
	// clTemp: /tmp, /var/tmp, /dev/shm.
	clTemp
	// clSysProg: /usr/bin, /usr/sbin (package territory).
	clSysProg
	// clLocal: /usr/local/bin, /usr/local/sbin, /opt.
	clLocal
	// clRunning: the program file of a running process that lies in none
	// of the listed places.
	clRunning
	// clUserStart: shell start files of accounts other than root (locked
	// by administrators for restricted shells; only root can set the
	// flag, so a dropper that could would lock root's).
	clUserStart
	// clEtc: everything else in /etc. Miners keep their program, its
	// configuration and the preloaded library there (/etc/sysupdate,
	// /etc/config.json, /etc/libsystem.so).
	clEtc
	// clHome: home directories, /root included (Outlaw's ~/.configrc5,
	// perfctl's ~/.config/cron/perfcc).
	clHome
	// clSystem: library and other system directories (/usr/lib,
	// /usr/libexec, /var/lib, the top of the file system).
	clSystem
)

// target is one file or directory whose flags are read.
type target struct {
	path string // resolved guest path
	cl   class
	what string // "cron file", "SSH key file", ...
	dir  bool
	info fs.FileInfo
}

// Bounds: one ioctl per path is cheap, but trees under /opt or /tmp can be
// huge.
const (
	maxWalk     = 20000 // entries per walked tree
	maxHomeWalk = 2000  // entries per home directory
	maxHomes    = 20000 // entries of all home directories together
	maxTargets  = 60000 // paths in total
	maxPreload  = 64    // libraries named in /etc/ld.so.preload
)

type collector struct {
	ctx    *check.Context
	seen   map[string]bool
	list   []target
	capped []string
	homes  int // entries walked in home directories
}

// pseudo reports whether a resolved guest path lies on a kernel file
// system that has no files of its own to lock.
func pseudo(g string) bool {
	for _, p := range []string{"/proc", "/sys", "/dev"} {
		if g == p || strings.HasPrefix(g, p+"/") {
			return g != "/dev/shm" && !strings.HasPrefix(g, "/dev/shm/")
		}
	}
	return false
}

// add records p (links are resolved inside the scanned root) when it is a
// regular file or a directory. The first class given to a path wins.
func (c *collector) add(p string, cl class, whatFile, whatDir string) {
	if len(c.list) >= maxTargets {
		return
	}
	g, err := c.ctx.Root.Resolve(p)
	if err != nil || c.seen[g] || pseudo(g) {
		return
	}
	c.seen[g] = true
	st, err := c.ctx.Root.Lstat(g)
	if err != nil {
		return
	}
	switch {
	case st.Mode().IsRegular():
		c.list = append(c.list, target{path: g, cl: cl, what: whatFile, info: st})
	case st.IsDir() && whatDir != "":
		c.list = append(c.list, target{path: g, cl: cl, what: whatDir, dir: true, info: st})
	}
}

// tree records start and what lies below it, down to depth levels, at most
// maxWalk entries. Symbolic links below start are never followed.
func (c *collector) tree(start string, depth int, cl class, whatFile, whatDir string) {
	c.walk(start, depth, maxWalk, false, cl, whatFile, whatDir)
}

// walk is tree with its own limit; it returns the number of entries seen.
// A tree cut short is named in a note: what was not looked at is said.
func (c *collector) walk(start string, depth, limit int, skipStart bool, cl class, whatFile, whatDir string) int {
	g, err := c.ctx.Root.Resolve(start)
	if err != nil || pseudo(g) {
		return 0
	}
	if st, err := c.ctx.Root.Lstat(g); err != nil || !st.IsDir() {
		return 0
	}
	n := 0
	base := strings.Count(strings.TrimSuffix(g, "/"), "/")
	_ = c.ctx.Root.Walk(g, sysview.WalkOptions{MaxDepth: depth}, func(p string, d fs.DirEntry, err error) error {
		if err != nil || c.ctx.Err() != nil {
			return fs.SkipAll
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		at := strings.Count(p, "/") - base
		if at > depth {
			return nil
		}
		if n++; n > limit {
			c.capped = append(c.capped, fmt.Sprintf("more than %d entries under %s", limit, g))
			return fs.SkipAll
		}
		if p == g {
			if !skipStart {
				c.add(p, cl, whatFile, whatDir)
			}
			return nil
		}
		// Below a resolved directory nothing but the entry itself could be
		// a link, and links were skipped above.
		c.addResolved(p, cl, whatFile, whatDir, d)
		if d.IsDir() && at == depth {
			// Its entries are too deep: do not even list them (it may
			// hold a million files).
			return fs.SkipDir
		}
		return nil
	})
	return n
}

func (c *collector) addResolved(g string, cl class, whatFile, whatDir string, d fs.DirEntry) {
	if len(c.list) >= maxTargets || c.seen[g] || pseudo(g) {
		return
	}
	c.seen[g] = true
	st, err := d.Info()
	if err != nil {
		return
	}
	switch {
	case st.Mode().IsRegular():
		c.list = append(c.list, target{path: g, cl: cl, what: whatFile, info: st})
	case st.IsDir() && whatDir != "":
		c.list = append(c.list, target{path: g, cl: cl, what: whatDir, dir: true, info: st})
	}
}

// startFiles are the shell start files looked at in every home directory.
var startFiles = []string{".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".cshrc", ".tcshrc"}

// preloaded returns the libraries /etc/ld.so.preload names (separated by
// white space or colons, "#" starts a comment), as guest paths.
func (c *collector) preloaded() []string {
	b, err := c.ctx.Root.ReadFileLimit("/etc/ld.so.preload", 64<<10)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		for _, f := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ':' || r == '\r' }) {
			if strings.HasPrefix(f, "/") && len(out) < maxPreload {
				out = append(out, f)
			}
		}
	}
	return out
}

// running adds the program files of the scanned system's own processes.
// Processes of containers name paths of another file system and are left
// out, and so is a program that a private mount hides from the scanned
// root.
func (c *collector) running() {
	if c.ctx.Proc == nil {
		return
	}
	procs, err := c.ctx.Proc.Processes()
	if err != nil {
		return
	}
	cont := c.ctx.Proc.Containers(c.ctx.Root)
	asked := map[string]bool{}
	for _, p := range procs {
		if p.Kernel || p.Exe == "" || p.ExeDeleted || !strings.HasPrefix(p.Exe, "/") || asked[p.Exe] {
			continue
		}
		if cont.Foreign(p.PID) || cont.ExeShadowed(p.PID, p.Exe) {
			continue
		}
		asked[p.Exe] = true
		c.add(p.Exe, clRunning, "running program", "")
	}
}

// rootHome reports whether the home directory belongs to root or to
// another account with user ID 0.
func rootHome(h sysview.Home) bool {
	if h.Dir == "/root" {
		return true
	}
	for _, u := range h.Users {
		if u.UID == 0 {
			return true
		}
	}
	return false
}

// collect lists every path whose flags are read, most specific class
// first.
func (c *collector) collect() {
	// Persistence and access.
	for _, p := range []string{"/etc/crontab", "/etc/anacrontab"} {
		c.add(p, clPersist, "cron file", "")
	}
	for _, d := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
		"/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/var/spool/at", "/var/spool/cron/atjobs"} {
		c.tree(d, 1, clPersist, "cron file", "cron directory")
	}
	c.add("/etc/ld.so.preload", clPersist, "library preload list", "")
	for _, p := range c.preloaded() {
		c.add(p, clPersist, "preloaded library", "")
	}
	homes := c.ctx.Root.Homes()
	for _, h := range homes {
		c.tree(path.Join(h.Dir, ".ssh"), 1, clPersist, "SSH file", "SSH directory")
		start := clUserStart
		if rootHome(h) {
			start = clPersist
		}
		for _, f := range startFiles {
			c.add(path.Join(h.Dir, f), start, "shell start file", "")
		}
		c.tree(path.Join(h.Dir, ".config/systemd/user"), 2, clPersist, "systemd unit file", "systemd unit directory")
	}
	for _, d := range []string{"/etc/systemd/system", "/etc/systemd/user", "/usr/local/lib/systemd/system",
		"/usr/lib/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/user"} {
		c.tree(d, 2, clPersist, "systemd unit file", "systemd unit directory")
	}
	for _, p := range []string{"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment", "/etc/zsh/zshrc", "/etc/zshrc"} {
		c.add(p, clPersist, "shell start file", "")
	}
	c.tree("/etc/profile.d", 1, clPersist, "shell start file", "shell start directory")
	for _, p := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		c.add(p, clPersist, "boot script", "")
	}
	for _, d := range []string{"/etc/init.d", "/etc/rc.d/init.d"} {
		c.tree(d, 1, clPersist, "boot script", "boot script directory")
	}

	// Accounts and sudo.
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"} {
		c.add(p, clAccount, "account file", "")
	}
	c.tree("/etc/sudoers.d", 1, clAccount, "sudo rule file", "sudo rule directory")

	// Other configuration intruders lock after changing it.
	c.add("/etc/resolv.conf", clResolv, "DNS configuration", "")
	c.add("/etc/hosts", clConfig, "hosts file", "")
	c.add("/etc/pam.conf", clConfig, "PAM file", "")
	c.tree("/etc/pam.d", 1, clConfig, "PAM file", "PAM directory")
	c.add("/etc/ssh/sshd_config", clConfig, "SSH server configuration", "")
	c.tree("/etc/ssh/sshd_config.d", 1, clConfig, "SSH server configuration", "SSH server configuration directory")

	// Programs.
	for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		c.tree(d, 6, clTemp, "file", "directory")
	}
	for _, d := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
		c.tree(d, 1, clSysProg, "file", "program directory")
	}
	for _, d := range []string{"/usr/local/bin", "/usr/local/sbin"} {
		c.tree(d, 2, clLocal, "file", "program directory")
	}
	c.tree("/opt", 3, clLocal, "file", "directory")

	// The rest of /etc: miners keep programs, their configuration and
	// preloaded libraries there.
	c.tree("/etc", 2, clEtc, "file", "directory")

	// Home directories. WalkDir goes in name order, so the hidden
	// directories droppers use come first when a home is cut short.
	for _, h := range homes {
		left := maxHomes - c.homes
		if left <= 0 {
			c.capped = append(c.capped, fmt.Sprintf("more than %d entries in the home directories together, from %s on", maxHomes, h.Dir))
			break
		}
		if left > maxHomeWalk {
			left = maxHomeWalk
		}
		// Some system accounts have /bin, /usr/sbin or /dev as their
		// home; those were listed above or are not looked at.
		if g, err := c.ctx.Root.Resolve(h.Dir); err != nil || c.seen[g] {
			continue
		}
		c.homes += c.walk(h.Dir, 3, left, false, clHome, "file", "directory")
	}

	// Library and other system directories, one level: dropped libraries
	// and programs with system-like names (/usr/lib/libgcwrap.so,
	// /usr/lib/systemd/systemd-udeved, /var/lib/.kswapd). The top
	// directory itself is left out: image-based systems (OSTree) lock it.
	libs := []string{"/usr/lib", "/usr/lib64", "/usr/lib32", "/lib", "/lib64", "/usr/libexec", "/usr/local/lib", "/usr/local/lib64",
		"/usr/lib/systemd", "/usr/share", "/var/lib", "/usr/local"}
	if m, err := c.ctx.Root.Glob("/usr/lib/*-linux-gnu*"); err == nil {
		libs = append(libs, m...)
	}
	for _, d := range libs {
		c.tree(d, 1, clSystem, "file", "directory")
	}
	c.walk("/", 1, maxWalk, true, clSystem, "file", "directory")

	// What is running now, when its file is in none of the places above.
	c.running()
}
