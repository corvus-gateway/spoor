package fileattrs

import (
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
	// clLocal: /usr/local/bin, /usr/local/sbin, /opt, /root.
	clLocal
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
	maxWalk    = 5000  // entries per walked tree
	maxTargets = 60000 // paths in total
)

type collector struct {
	ctx    *check.Context
	seen   map[string]bool
	list   []target
	capped []string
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
	g, err := c.ctx.Root.Resolve(start)
	if err != nil || pseudo(g) {
		return
	}
	if st, err := c.ctx.Root.Lstat(g); err != nil || !st.IsDir() {
		return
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
		if strings.Count(p, "/")-base > depth {
			return nil
		}
		if n++; n > maxWalk {
			c.capped = append(c.capped, g)
			return fs.SkipAll
		}
		if p == g {
			c.add(p, cl, whatFile, whatDir)
			return nil
		}
		// Below a resolved directory nothing but the entry itself could be
		// a link, and links were skipped above.
		c.addResolved(p, cl, whatFile, whatDir, d)
		return nil
	})
}

func (c *collector) addResolved(g string, cl class, whatFile, whatDir string, d fs.DirEntry) {
	if len(c.list) >= maxTargets || c.seen[g] {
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

// collect lists every path whose flags are read, most specific class
// first.
func (c *collector) collect() {
	// Persistence and access.
	for _, p := range []string{"/etc/crontab", "/etc/anacrontab"} {
		c.add(p, clPersist, "cron file", "")
	}
	for _, d := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
		"/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs"} {
		c.tree(d, 1, clPersist, "cron file", "cron directory")
	}
	c.add("/etc/ld.so.preload", clPersist, "library preload list", "")
	for _, h := range c.ctx.Root.Homes() {
		c.add(path.Join(h.Dir, ".ssh"), clPersist, "", "SSH directory")
		c.add(path.Join(h.Dir, ".ssh/authorized_keys"), clPersist, "SSH key file", "")
		c.add(path.Join(h.Dir, ".ssh/authorized_keys2"), clPersist, "SSH key file", "")
		for _, f := range startFiles {
			c.add(path.Join(h.Dir, f), clPersist, "shell start file", "")
		}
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
		c.tree(d, 3, clTemp, "file", "directory")
	}
	for _, d := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
		c.tree(d, 1, clSysProg, "file", "program directory")
	}
	for _, d := range []string{"/usr/local/bin", "/usr/local/sbin"} {
		c.tree(d, 2, clLocal, "file", "program directory")
	}
	c.tree("/opt", 3, clLocal, "file", "directory")
	c.tree("/root", 3, clLocal, "file", "directory")
}
