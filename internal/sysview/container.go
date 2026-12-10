package sysview

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"sync"
	"syscall"
)

// Containers tells processes that run in a container (another root file
// system, whose paths are not paths of the scanned root) from processes of
// the scanned system itself.
//
// A different mount namespace alone does not make a container: systemd
// starts every service with PrivateTmp=, ProtectSystem=, ProtectHome=,
// ReadOnlyPaths= and similar sandboxing in its own mount namespace, and so
// does `unshare -m`. Such a process still has the host's root directory, so
// its executable and libraries are the scanned root's files and must be
// judged like any other. A process counts as foreign only when both
//
//   - its mount namespace differs from PID 1's, and
//   - its root directory (/proc/PID/root, device and inode) is neither PID
//     1's root directory nor the scanned root.
//
// An intruder who can create a mount namespace or chroot can also build
// what this calls a container; the checks therefore keep judging temporary
// and hidden paths as suspicious for foreign processes too. Creating a
// mount namespace without changing the root directory no longer hides
// anything from host checks.
//
// When PID 1's mount namespace cannot be read (spoor runs without root, or
// with a procfs of another machine), no process is foreign. When a
// process's mount namespace differs but its root directory cannot be read,
// the namespace decides (the earlier behavior).
type Containers struct {
	proc  *Proc
	root  *Root
	refNS string
	refs  []devIno
	mu    sync.Mutex
	memo  map[int]procView
}

// procView is what is known about one process.
type procView struct {
	ownMounts bool // mount namespace differs from PID 1's
	foreign   bool // and the root directory differs too
}

type devIno struct{ dev, ino uint64 }

// Containers returns a container test for the processes of p, with root as
// the scanned root. It may be used from several goroutines.
func (p *Proc) Containers(root *Root) *Containers {
	c := &Containers{proc: p, root: root, memo: map[int]procView{}}
	if p == nil {
		return c
	}
	c.refNS, _ = os.Readlink(p.File("1/ns/mnt"))
	if d, ok := statDevIno(p.File("1/root") + "/"); ok {
		c.refs = append(c.refs, d)
	}
	if root != nil {
		if d, ok := statDevIno(root.Path()); ok {
			c.refs = append(c.refs, d)
		}
	}
	return c
}

// Foreign reports whether pid runs in a container whose files are not the
// scanned root's.
func (c *Containers) Foreign(pid int) bool { return c.view(pid).foreign }

// OwnMounts reports whether pid has a mount namespace of its own (a
// container, or a sandboxed service whose /tmp, /home or other directories
// may differ from the host's). Files such a process names are best read
// through Proc.OpenInRoot.
func (c *Containers) OwnMounts(pid int) bool { return c.view(pid).ownMounts }

func (c *Containers) view(pid int) procView {
	if c == nil || c.proc == nil || c.refNS == "" {
		return procView{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.memo[pid]; ok {
		return v
	}
	v := c.read(pid)
	c.memo[pid] = v
	return v
}

func (c *Containers) read(pid int) procView {
	dir := c.proc.File(strconv.Itoa(pid))
	ns, err := os.Readlink(dir + "/ns/mnt")
	if err != nil || ns == "" || ns == c.refNS {
		return procView{}
	}
	v := procView{ownMounts: true, foreign: true}
	d, ok := statDevIno(dir + "/root/")
	if !ok || len(c.refs) == 0 {
		return v
	}
	for _, r := range c.refs {
		if r == d {
			v.foreign = false
		}
	}
	return v
}

// Shadowed reports whether guest path p, as process pid sees it, is
// another file than the scanned root's file at p: pid runs on the scanned
// root (it is not Foreign) but has its own mount namespace, and in that
// namespace something is mounted over p, or p exists only there.
//
// Creating a mount namespace and bind-mounting a file over a packaged
// path (unshare -m; mount --bind /tmp/x /usr/lib/libz.so.1) makes the
// process use a file that the scanned root does not show; such a file must
// not be judged by the scanned root's file at the same path. Shadowed is
// false when either side cannot be read.
func (c *Containers) Shadowed(pid int, guest string) bool {
	if c == nil || c.root == nil {
		return false
	}
	if v := c.view(pid); !v.ownMounts || v.foreign {
		return false
	}
	pst, err := c.proc.ProcRoot(pid).Stat(guest)
	if err != nil {
		return false
	}
	return c.differs(pst, guest)
}

// ExeShadowed reports whether the program that process pid runs
// (/proc/PID/exe) is another file than the scanned root's file at guest
// path p, the path the process names for it, for a process on the scanned
// root with its own mount namespace (see Shadowed).
func (c *Containers) ExeShadowed(pid int, guest string) bool {
	if c == nil || c.root == nil {
		return false
	}
	if v := c.view(pid); !v.ownMounts || v.foreign {
		return false
	}
	est, err := os.Stat(c.proc.ExeFile(pid))
	if err != nil {
		return false
	}
	return c.differs(est, guest)
}

// differs reports whether st is not the scanned root's file at guest path
// p (also when p does not exist in the scanned root).
func (c *Containers) differs(st os.FileInfo, guest string) bool {
	hst, err := c.root.Stat(guest)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	return !os.SameFile(st, hst)
}

// ProcRoot returns the file system as process pid sees it, through
// /proc/PID/root. Symbolic links are resolved inside it, so an absolute
// link does not lead back to spoor's own view.
func (p *Proc) ProcRoot(pid int) *Root {
	return &Root{host: p.File(strconv.Itoa(pid) + "/root")}
}

// OpenInRoot opens guest path p as process pid sees it, through
// /proc/PID/root. Like Root.Open it refuses FIFOs, sockets and devices
// without blocking and does not follow a final symbolic link.
func (p *Proc) OpenInRoot(pid int, guest string) (*os.File, error) {
	return p.ProcRoot(pid).Open(guest)
}

func statDevIno(p string) (devIno, bool) {
	st, err := os.Stat(p)
	if err != nil || !st.IsDir() {
		return devIno{}, false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return devIno{}, false
	}
	return devIno{uint64(s.Dev), uint64(s.Ino)}, true
}
