// Package sysview reads the scanned system: files under a root directory
// (the live "/" or an offline disk), accounts, and live processes.
//
// All paths given to and returned by this package are guest paths: absolute
// paths as seen by the scanned system ("/etc/passwd"), never host paths
// ("/mnt/disk/etc/passwd"). Symbolic links are resolved inside the root, so
// an absolute link on an offline disk never escapes to the host.
//
// spoor runs as root and reads files an intruder may control, so every
// reader here refuses non-regular files (FIFOs, devices) and caps how much
// it reads.
package sysview

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// DefaultMaxRead is the most ReadFile returns. Config files are far smaller;
// anything larger is not something a check should parse in memory.
const DefaultMaxRead = 16 << 20

// ErrNotRegular is returned when a reader is asked to read a FIFO, device or
// socket.
var ErrNotRegular = errors.New("not a regular file")

// ErrTooLarge is returned when a file exceeds the read limit.
var ErrTooLarge = errors.New("file too large")

// Root is a read-only view of a file system tree.
type Root struct {
	host string // absolute host path of the root, no trailing slash ("" for "/")
}

// NewRoot returns a view of the tree at hostPath ("/" for the live system).
func NewRoot(hostPath string) (*Root, error) {
	if hostPath == "" {
		hostPath = "/"
	}
	abs, err := filepath.Abs(hostPath)
	if err != nil {
		return nil, err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", abs)
	}
	if abs == "/" {
		abs = ""
	}
	return &Root{host: abs}, nil
}

// Path returns the host path of the root ("/" for the live system).
func (r *Root) Path() string {
	if r.host == "" {
		return "/"
	}
	return r.host
}

// IsLive reports whether the root is the running system's "/".
func (r *Root) IsLive() bool { return r.host == "" }

// clean makes p an absolute, lexically clean guest path.
func clean(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// Lexical returns the host path for guest path p without resolving any
// symbolic link. Use it only when p is known to have no linked components;
// prefer HostPath.
func (r *Root) Lexical(p string) string {
	p = clean(p)
	if r.host == "" {
		return p
	}
	if p == "/" {
		return r.host
	}
	return r.host + p
}

const maxLinks = 64

// resolve walks guest path p component by component, resolving symbolic
// links inside the root. When followLast is false the final component is
// not resolved (lstat semantics). It returns the resolved guest path; the
// result may name a file that does not exist when only the last component
// is missing.
func (r *Root) resolve(p string, followLast bool) (string, error) {
	p = clean(p)
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	links := 0
	for i := 0; i < len(parts); i++ {
		name := parts[i]
		if name == "" || name == "." {
			continue
		}
		if name == ".." {
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, name)
		last := i == len(parts)-1
		if last && !followLast {
			cur = next
			break
		}
		st, err := os.Lstat(r.Lexical(next))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// Keep the rest lexically: the caller gets ENOENT on use.
				rest := append([]string{next}, parts[i+1:]...)
				return clean(path.Join(rest...)), nil
			}
			return "", err
		}
		if st.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		links++
		if links > maxLinks {
			return "", &fs.PathError{Op: "resolve", Path: p, Err: syscall.ELOOP}
		}
		target, err := os.Readlink(r.Lexical(next))
		if err != nil {
			return "", err
		}
		var restParts []string
		if strings.HasPrefix(target, "/") {
			restParts = append(strings.Split(strings.TrimPrefix(path.Clean(target), "/"), "/"), parts[i+1:]...)
			cur = "/"
		} else {
			restParts = append(strings.Split(target, "/"), parts[i+1:]...)
		}
		parts = restParts
		i = -1
	}
	return clean(cur), nil
}

// Resolve returns the canonical guest path of p, following every symbolic
// link inside the root ("/bin/ls" -> "/usr/bin/ls" on a merged-/usr system).
func (r *Root) Resolve(p string) (string, error) { return r.resolve(p, true) }

// ResolveDir resolves every component of p except the last one. The result
// names p itself, not what p links to.
func (r *Root) ResolveDir(p string) (string, error) {
	p = clean(p)
	if p == "/" {
		return p, nil
	}
	dir, err := r.resolve(path.Dir(p), true)
	if err != nil {
		return "", err
	}
	return path.Join(dir, path.Base(p)), nil
}

// HostPath returns the host path for guest path p, following links.
func (r *Root) HostPath(p string) (string, error) {
	g, err := r.Resolve(p)
	if err != nil {
		return "", err
	}
	return r.Lexical(g), nil
}

// Stat is os.Stat on a guest path.
func (r *Root) Stat(p string) (fs.FileInfo, error) {
	h, err := r.HostPath(p)
	if err != nil {
		return nil, err
	}
	return os.Lstat(h) // already resolved: Lstat sees the final file
}

// Lstat is os.Lstat on a guest path: the last component is not followed.
func (r *Root) Lstat(p string) (fs.FileInfo, error) {
	g, err := r.ResolveDir(p)
	if err != nil {
		return nil, err
	}
	return os.Lstat(r.Lexical(g))
}

// Readlink returns the target of the link at p, as written in the link.
func (r *Root) Readlink(p string) (string, error) {
	g, err := r.ResolveDir(p)
	if err != nil {
		return "", err
	}
	return os.Readlink(r.Lexical(g))
}

// Exists reports whether p exists (following links).
func (r *Root) Exists(p string) bool {
	_, err := r.Stat(p)
	return err == nil
}

// Open opens a regular file for reading. FIFOs, sockets and devices are
// refused without blocking.
func (r *Root) Open(p string) (*os.File, error) {
	h, err := r.HostPath(p)
	if err != nil {
		return nil, err
	}
	return openRegular(h)
}

func openRegular(h string) (*os.File, error) {
	f, err := os.OpenFile(h, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, &fs.PathError{Op: "open", Path: h, Err: ErrNotRegular}
	}
	return f, nil
}

// ReadFile reads a regular file of at most DefaultMaxRead bytes.
func (r *Root) ReadFile(p string) ([]byte, error) { return r.ReadFileLimit(p, DefaultMaxRead) }

// ReadFileLimit reads a regular file of at most max bytes; larger files
// return ErrTooLarge.
func (r *Root) ReadFileLimit(p string, max int64) ([]byte, error) {
	f, err := r.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, &fs.PathError{Op: "read", Path: p, Err: ErrTooLarge}
	}
	return b, nil
}

// ReadDir lists a directory (following links to it). Entries are sorted by
// name.
func (r *Root) ReadDir(p string) ([]fs.DirEntry, error) {
	h, err := r.HostPath(p)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(h)
}

// Glob returns guest paths matching pattern (path.Match syntax per
// component). Links in directory components are followed.
func (r *Root) Glob(pattern string) ([]string, error) {
	pattern = clean(pattern)
	parts := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	cur := []string{"/"}
	for _, part := range parts {
		var next []string
		for _, dir := range cur {
			if !hasMeta(part) {
				p := path.Join(dir, part)
				if _, err := r.Lstat(p); err == nil {
					next = append(next, p)
				}
				continue
			}
			ents, err := r.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range ents {
				if ok, _ := path.Match(part, e.Name()); ok {
					// Like the shell, "*" does not match hidden names unless
					// the pattern starts with ".".
					if strings.HasPrefix(e.Name(), ".") && !strings.HasPrefix(part, ".") {
						continue
					}
					next = append(next, path.Join(dir, e.Name()))
				}
			}
		}
		cur = next
		if len(cur) == 0 {
			return nil, nil
		}
	}
	sort.Strings(cur)
	return cur, nil
}

func hasMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// WalkOptions controls Walk.
type WalkOptions struct {
	// SameDevice stops at mount points (like find -xdev).
	SameDevice bool
	// Skip lists guest directories not to enter ("/proc").
	Skip []string
	// MaxDepth limits depth below the start (0 = unlimited).
	MaxDepth int
}

// DefaultSkip lists pseudo file systems never worth walking.
var DefaultSkip = []string{"/proc", "/sys", "/dev", "/run/user"}

// Walk calls fn for every entry under the guest directory start, like
// filepath.WalkDir. Symbolic links are reported, never followed. fn gets
// guest paths. Unreadable directories are skipped silently.
func (r *Root) Walk(start string, opt WalkOptions, fn fs.WalkDirFunc) error {
	g, err := r.Resolve(start)
	if err != nil {
		return err
	}
	hostStart := r.Lexical(g)
	var dev uint64
	if opt.SameDevice {
		if st, err := os.Lstat(hostStart); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				dev = uint64(s.Dev)
			}
		}
	}
	skip := map[string]bool{}
	for _, s := range opt.Skip {
		skip[clean(s)] = true
	}
	baseDepth := strings.Count(g, "/")
	if g == "/" {
		baseDepth = 0
	}
	return filepath.WalkDir(hostStart, func(h string, d fs.DirEntry, err error) error {
		gp := r.guest(h)
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			if h == hostStart {
				return err
			}
			return nil
		}
		if d.IsDir() && h != hostStart {
			if skip[gp] {
				return fs.SkipDir
			}
			if opt.MaxDepth > 0 && strings.Count(gp, "/")-baseDepth > opt.MaxDepth {
				return fs.SkipDir
			}
			if opt.SameDevice {
				if info, err := d.Info(); err == nil {
					if s, ok := info.Sys().(*syscall.Stat_t); ok && uint64(s.Dev) != dev {
						return fs.SkipDir
					}
				}
			}
		}
		return fn(gp, d, nil)
	})
}

// guest converts a host path under the root back to a guest path.
func (r *Root) guest(h string) string {
	if r.host == "" {
		return clean(h)
	}
	return clean(strings.TrimPrefix(h, r.host))
}

// OSRelease parses /etc/os-release (or /usr/lib/os-release).
func (r *Root) OSRelease() map[string]string {
	out := map[string]string{}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		b, err := r.ReadFileLimit(p, 64<<10)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || strings.HasPrefix(k, "#") {
				continue
			}
			out[k] = strings.Trim(v, `"'`)
		}
		break
	}
	return out
}

// Hostname returns /etc/hostname of the scanned system, or the live
// hostname when scanning "/".
func (r *Root) Hostname() string {
	if r.IsLive() {
		if h, err := os.Hostname(); err == nil {
			return h
		}
	}
	if b, err := r.ReadFileLimit("/etc/hostname", 4096); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	return "unknown"
}
