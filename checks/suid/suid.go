// Package suid implements the "suid" check: SUID and SGID programs, and
// programs with powerful file capabilities.
//
// A SUID-root program runs as root no matter who starts it. Intruders who
// once had root leave a copy of a shell with the SUID bit set (often in
// /tmp, /dev/shm or a home directory) so they can become root again at any
// time, or set the bit on an existing tool such as find or python. File
// capabilities (cap_setuid and friends) do the same without the SUID bit.
//
// Every SUID/SGID file is compared with the package database: one that came
// from a package unchanged is normal and not reported.
package suid

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "suid" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "suid",
		Title:     "SUID and SGID programs",
		Attack:    []string{"T1548.001"},
		Tier:      check.TierDaily,
		Watch:     nil,
		NeedsProc: false,
	}
}

const (
	// maxItems caps how many SUID/SGID/capability files are evaluated.
	maxItems = 5000
	// maxHash is the largest file hashed for the malware lookup.
	maxHash = 256 << 20
)

// skipDirs are never walked: pseudo file systems and container, VM and snap
// image stores (their SUID files belong to the image's packages, not to the
// host's).
var skipDirs = []string{
	"/var/lib/docker", "/var/lib/containerd", "/var/lib/containers",
	"/var/lib/lxd", "/var/lib/lxc", "/var/lib/incus", "/var/lib/machines",
	"/var/lib/kubelet/pods", "/var/lib/rancher", "/var/lib/snapd",
	"/snap", "/var/snap", "/proc", "/sys",
	// Running containers' root file systems (containerd, k3s) and RPM
	// build chroots.
	"/run/containerd", "/run/k3s", "/var/lib/mock",
}

// keepOverlay lists mount points that stay walked even when they are overlay
// mounts (some appliance images overlay these); any other overlay mount
// below the root is a container's root file system.
var keepOverlay = map[string]bool{"/usr": true, "/etc": true, "/var": true, "/home": true, "/opt": true, "/srv": true, "/root": true}

// storeConfigs are configuration files that may move a container store
// away from its default place, with a pattern capturing the new place.
var storeConfigs = []struct {
	path string
	re   *regexp.Regexp
}{
	{"/etc/containers/storage.conf", regexp.MustCompile(`(?m)^\s*(?:graphroot|rootless_storage_path)\s*=\s*"([^"]+)"`)},
	{"/etc/containerd/config.toml", regexp.MustCompile(`(?m)^\s*root\s*=\s*"([^"]+)"`)},
}

// homeSkip are per-home directories holding rootless container storage.
var homeSkip = []string{".local/share/containers", ".local/share/docker"}

// skipFSTypes are mounted file system types that are pseudo, network or
// read-only image file systems: slow or pointless to walk.
var skipFSTypes = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "cgroup": true,
	"cgroup2": true, "securityfs": true, "debugfs": true, "tracefs": true,
	"pstore": true, "bpf": true, "configfs": true, "fusectl": true, "mqueue": true,
	"hugetlbfs": true, "autofs": true, "binfmt_misc": true, "efivarfs": true,
	"selinuxfs": true, "rpc_pipefs": true, "nsfs": true, "nfs": true, "nfs4": true,
	"cifs": true, "smb3": true, "smbfs": true, "ncpfs": true, "9p": true,
	"afs": true, "ceph": true, "glusterfs": true, "lustre": true, "gpfs": true,
	"squashfs": true, "iso9660": true, "fuse": true, "sshfs": true,
}

// tempDirs are world-writable scratch directories.
var tempDirs = []string{"/tmp", "/var/tmp", "/dev/shm", "/run/shm"}

// systemDirs are where packaged SUID programs normally live; used only to
// grade files when no package database is available.
var systemDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib", "/lib", "/usr/libexec/"}

// shellLike matches shells, interpreters and tools that hand out a shell or
// arbitrary file access when they run with root rights (the GTFOBins SUID
// list). No distribution ships any of them SUID/SGID or with privilege
// capabilities. Programs that are SUID/SGID by design (passwd, su, mount,
// crontab, screen, at, write, ssh-agent, ...) are deliberately absent.
var shellLike = regexp.MustCompile(`^(` +
	// shells
	`(ba|da|z|k|c|tc|fi|a|mk|y|rba|lk|po|pdk|mir)?sh|busybox|toybox|elvish|xonsh|pwsh|nu|` +
	// interpreters and debuggers
	`python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|irb[0-9.]*|node(js)?[0-9.]*|php[0-9.]*(-cgi|-cli)?|` +
	`lua[0-9.]*|luajit|tclsh[0-9.]*|wish[0-9.]*|expect|guile[0-9.]*|R|Rscript|julia|java|jjs|jrunscript|` +
	`gdb|strace|ltrace|valgrind|` +
	// editors and pagers
	`vim?(\.[a-z]+)?|rvim|view|rview|nvim|nano|pico|joe|mg|emacs[0-9.-]*|ed|less|more|most|pg|` +
	// file and text tools that read or write any file
	`[gmn]?awk|find|xargs|env|cp|mv|dd|tee|cat|tac|head|tail|sed|chmod|chown|ln|install|` +
	`base64|base32|basenc|xxd|od|hexdump|cut|sort|uniq|nl|fold|fmt|comm|paste|diff|grep|jq|` +
	`tar|zip|unzip|cpio|rsync|` +
	// tools that run another program
	`timeout|nice|ionice|stdbuf|taskset|setarch|flock|run-parts|start-stop-daemon|script|` +
	`unshare|nsenter|chroot|capsh|setpriv|watch|time|systemctl|journalctl|busctl|tmux|ip|` +
	// network and build tools
	`nmap|socat|nc|ncat|netcat|openssl|curl|wget|ssh|scp|sftp|make|gcc|cc|git|docker|podman|pip[0-9.]*|npm|gem` +
	`)$`)

var (
	shellName  = regexp.MustCompile(`^((ba|da|z|k|c|tc|fi|a|mk|y|rba|lk|po|pdk|mir)?sh|busybox|toybox|elvish|xonsh|pwsh|nu)$`)
	interpName = regexp.MustCompile(`^(python|pypy|perl|ruby|irb|node|php|lua|tclsh|wish|guile|julia|java|R$|Rscript)`)
)

// Capability bits that amount to root.
const (
	capChown         = 0
	capDacOverride   = 1
	capDacReadSearch = 2
	capFowner        = 3
	capSetgid        = 6
	capSetuid        = 7
	capSysModule     = 16
	capSysRawio      = 17
	capSysPtrace     = 19
	capSysAdmin      = 21
	capSetfcap       = 31
)

var capNames = map[int]string{
	0: "cap_chown", 1: "cap_dac_override", 2: "cap_dac_read_search", 3: "cap_fowner",
	4: "cap_fsetid", 5: "cap_kill", 6: "cap_setgid", 7: "cap_setuid", 8: "cap_setpcap",
	9: "cap_linux_immutable", 10: "cap_net_bind_service", 11: "cap_net_broadcast",
	12: "cap_net_admin", 13: "cap_net_raw", 14: "cap_ipc_lock", 15: "cap_ipc_owner",
	16: "cap_sys_module", 17: "cap_sys_rawio", 18: "cap_sys_chroot", 19: "cap_sys_ptrace",
	20: "cap_sys_pacct", 21: "cap_sys_admin", 22: "cap_sys_boot", 23: "cap_sys_nice",
	24: "cap_sys_resource", 25: "cap_sys_time", 26: "cap_sys_tty_config", 27: "cap_mknod",
	28: "cap_lease", 29: "cap_audit_write", 30: "cap_audit_control", 31: "cap_setfcap",
	32: "cap_mac_override", 33: "cap_mac_admin", 34: "cap_syslog", 35: "cap_wake_alarm",
	36: "cap_block_suspend", 37: "cap_audit_read", 38: "cap_perfmon", 39: "cap_bpf",
	40: "cap_checkpoint_restore",
}

// dangerousCaps are the capabilities that let a program become root or read
// and write any file: changing user or group, bypassing file permissions,
// taking ownership of or changing the mode of any file (cap_chown,
// cap_fowner), giving other programs capabilities (cap_setfcap), loading
// kernel code, raw device access, tracing other processes, and
// cap_sys_admin.
const dangerousCaps uint64 = 1<<capChown | 1<<capDacOverride | 1<<capDacReadSearch |
	1<<capFowner | 1<<capSetgid | 1<<capSetuid | 1<<capSysModule | 1<<capSysRawio |
	1<<capSysPtrace | 1<<capSysAdmin | 1<<capSetfcap

// readCapXattr reads the security.capability attribute of a host path. It
// is a variable so tests can fake it (setting the attribute needs root).
var readCapXattr = func(hostPath string) ([]byte, error) {
	buf := make([]byte, 64)
	n, err := lgetxattr(hostPath, "security.capability", buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// lgetxattr is lgetxattr(2): unlike syscall.Getxattr it never follows a
// symbolic link, so a file swapped for a link between the walk and this
// call cannot make spoor read an attribute outside the scanned root.
func lgetxattr(p, attr string, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, syscall.EINVAL
	}
	pp, err := syscall.BytePtrFromString(p)
	if err != nil {
		return 0, err
	}
	ap, err := syscall.BytePtrFromString(attr)
	if err != nil {
		return 0, err
	}
	r, _, e := syscall.Syscall6(syscall.SYS_LGETXATTR, uintptr(unsafe.Pointer(pp)), uintptr(unsafe.Pointer(ap)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

// mountsFile is the host mount table; a variable for tests.
var mountsFile = "/proc/self/mounts"

// FileCaps is a decoded security.capability attribute.
type FileCaps struct {
	Permitted   uint64
	Inheritable uint64
	Effective   bool
}

// ParseCaps decodes a vfs_cap_data attribute (revisions 1, 2 and 3).
func ParseCaps(b []byte) (FileCaps, bool) {
	if len(b) < 12 {
		return FileCaps{}, false
	}
	magic := binary.LittleEndian.Uint32(b[0:4])
	c := FileCaps{
		Effective:   magic&1 != 0,
		Permitted:   uint64(binary.LittleEndian.Uint32(b[4:8])),
		Inheritable: uint64(binary.LittleEndian.Uint32(b[8:12])),
	}
	switch magic &^ 1 {
	case 0x01000000:
	case 0x02000000, 0x03000000:
		if len(b) < 20 {
			return FileCaps{}, false
		}
		c.Permitted |= uint64(binary.LittleEndian.Uint32(b[12:16])) << 32
		c.Inheritable |= uint64(binary.LittleEndian.Uint32(b[16:20])) << 32
	default:
		return FileCaps{}, false
	}
	return c, true
}

// String renders capabilities like getcap ("cap_setuid,cap_net_raw=ep").
func (c FileCaps) String() string {
	var names []string
	all := c.Permitted | c.Inheritable
	for i := 0; i < 64; i++ {
		if all&(1<<uint(i)) == 0 {
			continue
		}
		n, ok := capNames[i]
		if !ok {
			n = "cap_" + strconv.Itoa(i)
		}
		names = append(names, n)
	}
	flags := ""
	if c.Effective {
		flags += "e"
	}
	if c.Inheritable != 0 {
		flags += "i"
	}
	if c.Permitted != 0 {
		flags += "p"
	}
	return strings.Join(names, ",") + "=" + flags
}

// Dangerous reports whether the capabilities amount to root.
func (c FileCaps) Dangerous() bool { return (c.Permitted|c.Inheritable)&dangerousCaps != 0 }

// item is a file with SUID/SGID bits or file capabilities.
type item struct {
	path  string
	info  fs.FileInfo
	caps  *FileCaps
	links []string // other paths of the same file (hard links)
}

func (it item) suid() bool { return it.info.Mode()&fs.ModeSetuid != 0 }
func (it item) sgid() bool { return it.info.Mode()&fs.ModeSetgid != 0 }

// Run walks the file system and grades SUID/SGID and capability files.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	homes := homeDirs(ctx.Root)
	skip := append([]string(nil), sysview.DefaultSkip...)
	skip = append(skip, skipDirs...)
	for _, h := range homes {
		for _, s := range homeSkip {
			skip = append(skip, path.Join(h, s))
		}
	}
	skip = append(skip, mountSkips(ctx.Root)...)
	skip = append(skip, storeSkips(ctx.Root)...)

	items, err := collect(ctx, skip, homes)
	if err != nil {
		return nil, err
	}
	refs := &shellRefs{root: ctx.Root}
	var out []check.Finding
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f, ok := c.evaluate(ctx, it, homes, refs); ok {
			out = append(out, f)
		}
	}
	return out, nil
}

// storeSkips returns container stores moved away from their default place
// by configuration: Docker's "data-root" (or the older "graph") in
// /etc/docker/daemon.json, podman's graphroot and containerd's root. Image
// layers hold the SUID programs of every image, none owned by the host's
// packages.
func storeSkips(r *sysview.Root) []string {
	var out []string
	if b, err := r.ReadFileLimit("/etc/docker/daemon.json", 1<<20); err == nil {
		var cfg struct {
			DataRoot string `json:"data-root"`
			Graph    string `json:"graph"`
		}
		if json.Unmarshal(b, &cfg) == nil {
			for _, d := range []string{cfg.DataRoot, cfg.Graph} {
				if strings.HasPrefix(d, "/") && path.Clean(d) != "/" {
					out = append(out, path.Clean(d))
				}
			}
		}
	}
	for _, sc := range storeConfigs {
		b, err := r.ReadFileLimit(sc.path, 1<<20)
		if err != nil {
			continue
		}
		for _, m := range sc.re.FindAllStringSubmatch(string(b), -1) {
			if d := m[1]; strings.HasPrefix(d, "/") && path.Clean(d) != "/" {
				out = append(out, path.Clean(d))
			}
		}
	}
	// The walk compares real paths: add the resolved form too.
	for _, d := range out {
		if g, err := r.Resolve(d); err == nil && g != d && g != "/" {
			out = append(out, g)
		}
	}
	return out
}

// collect walks "/" (and /dev/shm, which the default skip list hides) and
// returns the files with SUID/SGID bits or capabilities.
func collect(ctx *check.Context, skip, homes []string) ([]item, error) {
	var items []item
	seen := map[string]bool{}
	n := 0
	var ctxErr error
	visit := func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		n++
		if n%2048 == 0 {
			if ctxErr = ctx.Err(); ctxErr != nil {
				return fs.SkipAll
			}
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		mode := info.Mode()
		it := item{path: p, info: info}
		if mode.Perm()&0o111 != 0 {
			if b, err := readCapXattr(ctx.Root.Lexical(p)); err == nil {
				if fc, ok := ParseCaps(b); ok && fc.Permitted|fc.Inheritable != 0 {
					it.caps = &fc
				}
			}
		}
		if mode&(fs.ModeSetuid|fs.ModeSetgid) == 0 && it.caps == nil {
			return nil
		}
		if seen[p] {
			return nil
		}
		seen[p] = true
		if len(items) >= maxItems {
			return fs.SkipAll
		}
		items = append(items, it)
		return nil
	}
	if err := ctx.Root.Walk("/", sysview.WalkOptions{Skip: skip}, visit); err != nil && ctxErr == nil {
		return nil, err
	}
	if ctxErr != nil {
		return nil, ctxErr
	}
	if st, err := ctx.Root.Lstat("/dev/shm"); err == nil && st.IsDir() {
		_ = ctx.Root.Walk("/dev/shm", sysview.WalkOptions{}, visit)
	}
	if ctxErr != nil {
		return nil, ctxErr
	}
	if len(items) >= maxItems {
		ctx.Note("suid: stopped after %d SUID/SGID/capability files", maxItems)
	}
	return mergeHardLinks(items, homes), nil
}

// mergeHardLinks folds hard links of one file (perl and perl5.32.1) into
// one item. The reported path is a misplaced one if any (a hard link to a
// SUID program planted in /tmp must stay visible), else the first by name.
func mergeHardLinks(items []item, homes []string) []item {
	type ino struct{ dev, ino uint64 }
	groups := map[ino][]item{}
	var order []ino
	var out []item
	for _, it := range items {
		st, ok := it.info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink < 2 {
			out = append(out, it)
			continue
		}
		k := ino{uint64(st.Dev), uint64(st.Ino)}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], it)
	}
	for _, k := range order {
		g := groups[k]
		sort.Slice(g, func(i, j int) bool {
			_, mi := locationProblem(g[i].path, homes)
			_, mj := locationProblem(g[j].path, homes)
			if mi != mj {
				return mi
			}
			return g[i].path < g[j].path
		})
		first := g[0]
		for _, o := range g[1:] {
			first.links = append(first.links, o.path)
		}
		out = append(out, first)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// homeDirs returns the guest home directories people log in to: /root,
// everything under /home, and homes of regular (UID >= 1000) accounts.
// System accounts' homes (/usr/sbin for "daemon", /bin for "bin") are not
// homes in this sense.
func homeDirs(r *sysview.Root) []string {
	set := map[string]bool{"/root": true}
	for _, h := range r.Homes() {
		if h.Dir == "/root" || strings.HasPrefix(h.Dir, "/home/") {
			set[h.Dir] = true
			continue
		}
		for _, u := range h.Users {
			if u.UID >= 1000 && u.UID < 65534 && !isSystemPath(h.Dir) {
				set[h.Dir] = true
			}
		}
	}
	// Entries of /home that are links to directories elsewhere.
	if ents, err := r.ReadDir("/home"); err == nil {
		for _, e := range ents {
			if e.Type()&fs.ModeSymlink != 0 {
				if st, err := r.Stat(path.Join("/home", e.Name())); err == nil && st.IsDir() {
					set[path.Join("/home", e.Name())] = true
				}
			}
		}
	}
	// Also the real location when a home is reached through a link
	// (/home -> /data/home): the walk reports real paths.
	for d := range set {
		if g, err := r.Resolve(d); err == nil && g != d && !isSystemPath(g) {
			set[g] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// isSystemPath reports whether dir is a system location that is never a
// person's home ("/", "/usr/...", "/var/lib/...").
func isSystemPath(dir string) bool {
	if dir == "/" {
		return true
	}
	for _, p := range []string{"/usr", "/bin", "/sbin", "/lib", "/etc", "/dev", "/proc", "/sys", "/var/lib", "/var/spool", "/var/cache", "/run"} {
		if dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return false
}

// mountSkips returns the guest mount points (below the scanned root) whose
// file system type is in skipFSTypes, a FUSE file system, or an overlay
// (a running container's root file system).
func mountSkips(r *sysview.Root) []string {
	b, err := os.ReadFile(mountsFile) // host mount table, not a guest file
	if err != nil {
		return nil
	}
	return parseMounts(string(b), r.Path())
}

// parseMounts parses /proc/mounts content and returns mount points of
// skipped types translated to guest paths under hostRoot.
func parseMounts(content, hostRoot string) []string {
	var out []string
	hostRoot = strings.TrimSuffix(hostRoot, "/")
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		mp, typ := unescapeMount(f[1]), f[2]
		if !skipFSTypes[typ] && !strings.HasPrefix(typ, "fuse.") && typ != "overlay" {
			continue
		}
		var g string
		switch {
		case hostRoot == "":
			g = mp
		case mp == hostRoot:
			continue // never skip the root itself
		case strings.HasPrefix(mp, hostRoot+"/"):
			g = strings.TrimPrefix(mp, hostRoot)
		default:
			continue
		}
		g = path.Clean(g)
		if g == "/" || !strings.HasPrefix(g, "/") || (typ == "overlay" && keepOverlay[g]) {
			continue
		}
		out = append(out, g)
	}
	return out
}

// unescapeMount decodes the octal escapes /proc/mounts uses ("\040" for a
// space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// placeProblem describes a location where no legitimate privileged
// program lives.
type placeProblem struct {
	short string // for titles ("a temporary directory")
	long  string // for reasons
}

// locationProblem reports whether p is in a place where no legitimate
// SUID/SGID or capability program lives: temporary directories, home
// directories, hidden directories or hidden file names.
func locationProblem(p string, homes []string) (placeProblem, bool) {
	for _, d := range tempDirs {
		if under(p, d) {
			return placeProblem{"a temporary directory", "it is in " + d + ", a temporary directory anyone can write to"}, true
		}
	}
	for _, h := range homes {
		if under(p, h) {
			return placeProblem{"a home directory", "it is inside the home directory " + h}, true
		}
	}
	for _, comp := range strings.Split(strings.TrimPrefix(path.Dir(p), "/"), "/") {
		if strings.HasPrefix(comp, ".") {
			return placeProblem{"a hidden directory", "it is inside the hidden directory " + comp}, true
		}
	}
	if strings.HasPrefix(path.Base(p), ".") {
		return placeProblem{"a hidden file", "its name starts with a dot, so a normal \"ls\" does not show it"}, true
	}
	return placeProblem{}, false
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

func inSystemDir(p string) bool {
	for _, d := range systemDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// bitsName describes the special rights of a file ("SUID-root",
// "SUID-root/SGID", "capability").
func bitsName(it item) string {
	var parts []string
	st, _ := it.info.Sys().(*syscall.Stat_t)
	if it.suid() {
		if st != nil && st.Uid == 0 {
			parts = append(parts, "SUID-root")
		} else {
			parts = append(parts, "SUID")
		}
	}
	if it.sgid() {
		parts = append(parts, "SGID")
	}
	if len(parts) == 0 && it.caps != nil {
		return "capability"
	}
	return strings.Join(parts, "/")
}

// rightsPhrase describes what the file has, for titles ("the SUID-root
// bit", "root-level capabilities (cap_setuid)").
func rightsPhrase(it item) string {
	if it.suid() || it.sgid() {
		return "the " + bitsName(it) + " bit"
	}
	if it.caps != nil {
		return "root-level capabilities (" + strings.TrimSuffix(strings.SplitN(it.caps.String(), "=", 2)[0], ",") + ")"
	}
	return "special rights"
}

// evaluate grades one file. ok is false when there is nothing to report.
func (Check) evaluate(ctx *check.Context, it item, homes []string, refs *shellRefs) (check.Finding, bool) {
	special := it.suid() || it.sgid()
	capsBad := it.caps != nil && it.caps.Dangerous()
	name := path.Base(it.path)
	shell := shellLike.MatchString(name) && (special || capsBad)
	place, misplaced := locationProblem(it.path, homes)
	if !special && !capsBad && !misplaced {
		return check.Finding{}, false // harmless capabilities (cap_net_raw on ping)
	}

	ev := map[string]string{
		"mode":     it.info.Mode().String(),
		"modified": it.info.ModTime().UTC().Format("2006-01-02 15:04:05Z"),
	}
	var uid, gid string
	if st, ok := it.info.Sys().(*syscall.Stat_t); ok {
		uid = strconv.FormatUint(uint64(st.Uid), 10)
		gid = strconv.FormatUint(uint64(st.Gid), 10)
		ev["owner_uid"], ev["group_gid"] = uid, gid
	}
	if it.caps != nil {
		ev["capabilities"] = it.caps.String()
	}
	if len(it.links) > 0 {
		ev["same_file_at"] = strings.Join(it.links, ", ")
	}

	res := pkgdb.Result{Status: pkgdb.NotOwned}
	if ctx.Pkg.Known() {
		res = ctx.Pkg.Verify(it.path)
		if res.Status != pkgdb.NotOwned {
			ev["package"] = res.File.Pkg
		}
		if res.Status == pkgdb.Unreadable {
			ctx.Note("suid: could not verify %s: %v", it.path, res.Err)
		}
		if res.Status == pkgdb.Mismatch {
			ev["expected"] = res.File.Algo + ":" + res.File.Digest
		}
	}
	// A package listing this very path with this very content: the package
	// put it there, whatever the place. Only shells and interpreters are
	// still reported, because their SUID bit or capability is not packaged.
	if res.Status == pkgdb.Match && !shell {
		return check.Finding{}, false
	}
	unowned := ctx.Pkg.Known() && res.Status == pkgdb.NotOwned

	sum := sha256File(ctx, it.path)
	copyOf := ""
	if !shell && (special || capsBad) && sum != "" {
		if ref := refs.match(it.path, it.info.Size(), sum); ref != "" {
			shell, copyOf = true, ref
			ev["copy_of"] = ref
		}
	}
	nested := ""
	if unowned && !misplaced && !shell {
		nested = nestedSystem(ctx.Root, it.path)
	}

	kind := bitsName(it)
	q := check.Quote(it.path)
	f := check.Finding{
		Key:    it.path,
		Path:   it.path,
		Verify: fmt.Sprintf("ls -la %s; getcap %s; %s", q, q, ownerCmd(ctx.Pkg.Kind(), it.path)),
	}
	backdoor := "Intruders who once had root leave such a program behind to become root again at any time."
	switch {
	case shell:
		f.Severity = check.Suspicious
		where := ""
		if misplaced {
			where = " in " + place.short
		}
		gain := "anyone who runs it gets its owner's or group's rights"
		if strings.Contains(kind, "SUID-root") || capsBad {
			gain = "anyone who runs it can become root"
		}
		tool, what := describeTool(name), "\""+name+"\""
		if copyOf != "" {
			tool, what = "Copy of "+copyOf, "It is a copy of "+copyOf+", which"
			f.Title = fmt.Sprintf("%s at %s%s has %s: %s", tool, it.path, where, rightsPhrase(it), gain)
			f.Reason = what + " can start a shell or change any file, so with these rights it hands them out to every local user. A renamed SUID copy of a shell is a classic backdoor."
		} else {
			f.Title = fmt.Sprintf("%s %s%s has %s: %s", tool, it.path, where, rightsPhrase(it), gain)
			f.Reason = what + " can start a shell or change any file, so with these rights it hands them out to every local user. Distributions never ship it this way; it is a classic backdoor."
		}
		if misplaced {
			f.Reason += " Also, " + place.long + "."
		}
		f.Benign = "Very rare: an administrator experimenting. Remove the rights (sudo chmod u-s,g-s " + q + "; sudo setcap -r " + q + ") unless you know who set them."
	case misplaced && !special && !capsBad:
		// Only harmless capabilities (cap_net_bind_service on a program a
		// developer runs from their home): worth a look, not an alarm.
		f.Severity = check.Review
		f.Title = fmt.Sprintf("%s in %s", subject(it), place.short)
		f.Reason = "A program with extra privileges (" + it.caps.String() + ") was found where system programs do not live: " + place.long + ". These capabilities do not make it root, but someone gave them on purpose."
		f.Benign = "A developer letting their own server program use a low port or raw sockets without running it as root."
	case misplaced:
		f.Severity = check.Suspicious
		f.Title = fmt.Sprintf("%s in %s", subject(it), place.short)
		f.Reason = "A program that runs with raised privileges was found where none belong: " + place.long + ". " + backdoor
		f.Benign = "Very rare: a developer testing a program they built. Find out who created it before deleting it."
	case res.Status == pkgdb.Mismatch:
		f.Severity = check.Suspicious
		f.Title = fmt.Sprintf("%s differs from the copy in package %s", subject(it), res.File.Pkg)
		f.Reason = "The program came from a package, but its content no longer matches the hash the package manager recorded. A changed privileged program is a typical root backdoor."
		f.Benign = "A half-finished package upgrade or a manual hot-fix; reinstalling the package restores the original."
	case nested != "":
		f.Severity = check.Review
		f.Title = fmt.Sprintf("%s belongs to another system's files under %s", subject(it), nested)
		f.Reason = "No package of this server installed it, but it lies inside a separate operating system tree (" + nested + "), such as a chroot, a container image or a backup, whose own packages usually include such programs."
		f.Benign = "A build chroot, an unpacked container image or a copy of another server's disk. Delete the tree if nobody needs it."
		ev["inside"] = nested
	case unowned:
		f.Severity = check.Suspicious
		f.Title = fmt.Sprintf("%s was not installed by any package", subject(it))
		if special {
			f.Reason = "No installed package provides this program, yet it runs with raised privileges. Copies of shells or small helper programs with the SUID bit are a classic way to keep root access."
		} else {
			f.Reason = "No installed package provides this program, yet it has file capabilities (" + it.caps.String() + ") that amount to root. " + backdoor
		}
		f.Benign = "Vendor software installed without a package (often under /opt or /usr/local) that ships a privileged helper, such as a sandbox or license manager."
	case !ctx.Pkg.Known() && inSystemDir(it.path):
		f.Severity = check.Info
		f.Title = subject(it)
		f.Reason = "Listed because no package database is available to confirm that it came from a package."
		f.Benign = "Most privileged programs in system directories (passwd, sudo, su, mount) are normal parts of the system."
	case !ctx.Pkg.Known():
		f.Severity = check.Review
		f.Title = subject(it) + " is outside the system program directories"
		f.Reason = "It runs with raised privileges and lives outside the usual system directories; without a package database spoor cannot tell whether the system installed it."
		f.Benign = "Vendor software under /opt or /usr/local that ships a privileged helper."
	default:
		return check.Finding{}, false // packaged, no digest or unreadable
	}

	if sum != "" {
		ev["sha256"] = sum
		if h, ok := ctx.IOC.LookupHash(sum); ok {
			f.Severity = check.Malicious
			f.Title = fmt.Sprintf("Known malware (%s) with %s at %s", h.Family, rightsPhrase(it), it.path)
			f.Reason = "The file's hash is on a list of known malicious files (" + h.Source + ")."
			f.Benign = "None known: a match on a malware hash list is not a normal state."
			ev["malware"] = h.Family
		}
	}
	f.Evidence = ev
	f.Fingerprint = check.HashString(sum, it.info.Mode().String(), ev["capabilities"], uid, gid)
	return f, true
}

// nestedSystem returns the top of a separate operating system tree (a
// chroot, an unpacked image) that contains p, or "" when there is none. A
// directory counts when it has its own package database. Temporary and home
// directories are never asked.
func nestedSystem(r *sysview.Root, p string) string {
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		for _, db := range []string{"var/lib/dpkg/status", "var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "usr/lib/sysimage/rpm/rpmdb.sqlite", "lib/apk/db/installed"} {
			if st, err := r.Lstat(path.Join(d, db)); err == nil && st.Mode().IsRegular() {
				return d
			}
		}
	}
	return ""
}

// shellRefs finds out whether a privileged file is a renamed copy of a shell
// or interpreter of the scanned system (an intruder's "cp /bin/bash
// /usr/sbin/dbus-helper; chmod u+s"). Reference programs are only hashed
// when their size equals the file's, so this costs nothing in the normal
// case.
type shellRefs struct {
	root   *sysview.Root
	once   sync.Once
	bySize map[int64][]string
	sums   map[string]string
}

// refDirs hold the reference shells and interpreters.
var refDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// maxRefs caps how many reference programs are considered.
const maxRefs = 400

func (s *shellRefs) load() {
	s.bySize = map[int64][]string{}
	s.sums = map[string]string{}
	seen := map[string]bool{}
	n := 0
	for _, d := range refDirs {
		ents, err := s.root.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !shellLike.MatchString(e.Name()) || n >= maxRefs {
				continue
			}
			g, err := s.root.Resolve(path.Join(d, e.Name()))
			if err != nil || seen[g] {
				continue
			}
			seen[g] = true
			st, err := s.root.Lstat(g)
			if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > maxHash {
				continue
			}
			n++
			s.bySize[st.Size()] = append(s.bySize[st.Size()], g)
		}
	}
}

// match returns the reference program whose content equals the file's
// (sha256 sum), or "".
func (s *shellRefs) match(p string, size int64, sum string) string {
	if s == nil || s.root == nil {
		return ""
	}
	s.once.Do(s.load)
	for _, ref := range s.bySize[size] {
		if ref == p {
			continue
		}
		rs, ok := s.sums[ref]
		if !ok {
			rs = sha256Guest(s.root, ref)
			s.sums[ref] = rs
		}
		if rs != "" && rs == sum {
			return ref
		}
	}
	return ""
}

// subject names the file and its rights for titles ("SUID-root program
// /tmp/.x", "Program /opt/x with capabilities cap_setuid=ep").
func subject(it item) string {
	if it.suid() || it.sgid() {
		return bitsName(it) + " program " + it.path
	}
	if it.caps != nil {
		return "Program " + it.path + " with capabilities " + it.caps.String()
	}
	return "Program " + it.path
}

// describeTool names the kind of program for titles.
func describeTool(name string) string {
	switch {
	case shellName.MatchString(name):
		return "Shell"
	case interpName.MatchString(name):
		return "Interpreter"
	}
	return "Tool"
}

// ownerCmd asks the package manager who owns a file.
func ownerCmd(kind, p string) string {
	q := check.Quote(p)
	switch kind {
	case "dpkg":
		return "dpkg -S " + q
	case "rpm":
		return "rpm -qf " + q
	case "apk":
		return "apk info --who-owns " + q
	}
	return "echo 'no package manager known'"
}

// sha256File hashes a guest file up to maxHash bytes ("" on error).
func sha256File(ctx *check.Context, p string) string { return sha256Guest(ctx.Root, p) }

// sha256Guest hashes a guest file up to maxHash bytes ("" on error).
func sha256Guest(r *sysview.Root, p string) string {
	fh, err := r.Open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(fh, maxHash+1))
	if err != nil || n > maxHash {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
