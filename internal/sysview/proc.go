package sysview

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Proc reads live processes, sockets and kernel modules from a procfs mount
// (normally /proc) and sysfs (normally /sys).
type Proc struct {
	proc string
	sys  string
}

// NewProc returns a process view. procPath is the procfs mount ("/proc");
// sysPath the sysfs mount ("/sys", may be "").
func NewProc(procPath, sysPath string) (*Proc, error) {
	st, err := os.Stat(filepath.Join(procPath, "self"))
	if err != nil {
		return nil, fmt.Errorf("%s does not look like procfs: %w", procPath, err)
	}
	_ = st
	return &Proc{proc: filepath.Clean(procPath), sys: sysPath}, nil
}

// Path returns the procfs mount path.
func (p *Proc) Path() string { return p.proc }

// SysPath returns the sysfs mount path ("" if none).
func (p *Proc) SysPath() string { return p.sys }

// File returns the host path of a file under procfs ("1/exe" ->
// "/proc/1/exe").
func (p *Proc) File(rel string) string { return filepath.Join(p.proc, rel) }

// PIDs lists the numeric entries of the procfs root, sorted.
func (p *Proc) PIDs() ([]int, error) {
	ents, err := os.ReadDir(p.proc)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out, nil
}

// Process is a snapshot of one process.
type Process struct {
	PID  int
	PPID int
	// Comm is the short command name (may be forged by the process).
	Comm string
	// Cmdline is argv (may be forged by the process).
	Cmdline []string
	// Exe is the target of /proc/PID/exe without the " (deleted)" suffix.
	// Empty for kernel threads or when unreadable.
	Exe string
	// ExeDeleted is true when the executable was removed after start.
	ExeDeleted bool
	// Cwd is the working directory ("" if unreadable).
	Cwd string
	// UID is the real user ID.
	UID int
	// State is the one-letter state from stat ("S", "R", "Z").
	State string
	// StartTicks is the start time in clock ticks after boot.
	StartTicks uint64
	// Kernel is true for kernel threads (no exe, PPID 2 or PID 2).
	Kernel bool
	// Tasks is the number of threads.
	Tasks int
}

// Process reads /proc/PID. A process that exits while being read returns an
// error wrapping fs.ErrNotExist.
func (p *Proc) Process(pid int) (*Process, error) {
	dir := filepath.Join(p.proc, strconv.Itoa(pid))
	stat, err := readSmall(filepath.Join(dir, "stat"))
	if err != nil {
		return nil, err
	}
	pr := &Process{PID: pid}
	// comm is in parentheses and may itself contain ")" and spaces.
	s := string(stat)
	open := strings.IndexByte(s, '(')
	close := strings.LastIndexByte(s, ')')
	if open < 0 || close < open {
		return nil, fmt.Errorf("pid %d: malformed stat", pid)
	}
	pr.Comm = s[open+1 : close]
	rest := strings.Fields(s[close+1:])
	if len(rest) > 19 {
		pr.State = rest[0]
		pr.PPID, _ = strconv.Atoi(rest[1])
		pr.StartTicks, _ = strconv.ParseUint(rest[19], 10, 64)
	}
	if b, err := readSmall(filepath.Join(dir, "cmdline")); err == nil {
		b = bytes.TrimRight(b, "\x00")
		if len(b) > 0 {
			pr.Cmdline = strings.Split(string(b), "\x00")
		}
	}
	if st, err := readSmall(filepath.Join(dir, "status")); err == nil {
		for _, line := range strings.Split(string(st), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			f := strings.Fields(v)
			switch k {
			case "Uid":
				if len(f) > 0 {
					pr.UID, _ = strconv.Atoi(f[0])
				}
			case "Threads":
				if len(f) > 0 {
					pr.Tasks, _ = strconv.Atoi(f[0])
				}
			}
		}
	}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		if strings.HasSuffix(exe, " (deleted)") {
			pr.ExeDeleted = true
			exe = strings.TrimSuffix(exe, " (deleted)")
		}
		pr.Exe = exe
	}
	if cwd, err := os.Readlink(filepath.Join(dir, "cwd")); err == nil {
		pr.Cwd = strings.TrimSuffix(cwd, " (deleted)")
	}
	pr.Kernel = pr.PID == 2 || pr.PPID == 2 || (pr.Exe == "" && len(pr.Cmdline) == 0 && pr.PID != 1)
	return pr, nil
}

// Processes reads every process; ones that vanish meanwhile are skipped.
func (p *Proc) Processes() ([]*Process, error) {
	pids, err := p.PIDs()
	if err != nil {
		return nil, err
	}
	out := make([]*Process, 0, len(pids))
	for _, pid := range pids {
		pr, err := p.Process(pid)
		if err != nil {
			continue
		}
		out = append(out, pr)
	}
	return out, nil
}

// ExeFile returns the host path that opens the process's executable even
// when it was deleted ("/proc/PID/exe").
func (p *Proc) ExeFile(pid int) string { return filepath.Join(p.proc, strconv.Itoa(pid), "exe") }

// OpenExe opens a process's executable through /proc/PID/exe.
func (p *Proc) OpenExe(pid int) (*os.File, error) {
	f, err := os.Open(p.ExeFile(pid))
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = ErrNotRegular
		}
		return nil, err
	}
	return f, nil
}

func readSmall(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// Socket is one entry of /proc/net/{tcp,tcp6,udp,udp6}.
type Socket struct {
	Proto  string // "tcp", "tcp6", "udp", "udp6"
	Local  netip.AddrPort
	Remote netip.AddrPort
	State  string // "LISTEN", "ESTABLISHED", ... (UDP: "UNCONN" or "ESTABLISHED")
	UID    int
	Inode  uint64
}

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

// netDir returns the net directory of the host network namespace when
// possible (PID 1's view), else the reader's own.
func (p *Proc) netDir() string {
	d := filepath.Join(p.proc, "1", "net")
	if _, err := os.Stat(filepath.Join(d, "tcp")); err == nil {
		return d
	}
	return filepath.Join(p.proc, "net")
}

// Sockets parses TCP and UDP sockets (IPv4 and IPv6) of the host network
// namespace.
func (p *Proc) Sockets() ([]Socket, error) {
	dir := p.netDir()
	var out []Socket
	var firstErr error
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := readSmallN(filepath.Join(dir, proto), 64<<20)
		if err != nil {
			if firstErr == nil && !errors.Is(err, fs.ErrNotExist) {
				firstErr = err
			}
			continue
		}
		socks, err := ParseNetFile(proto, b)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		out = append(out, socks...)
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func readSmallN(p string, n int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}

// ParseNetFile parses the contents of /proc/net/tcp-style files.
func ParseNetFile(proto string, b []byte) ([]Socket, error) {
	var out []Socket
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		local, err1 := parseHexAddr(f[1])
		remote, err2 := parseHexAddr(f[2])
		if err1 != nil || err2 != nil {
			continue
		}
		st := tcpStates[f[3]]
		if strings.HasPrefix(proto, "udp") {
			if f[3] == "07" {
				st = "UNCONN"
			} else {
				st = "ESTABLISHED"
			}
		}
		uid, _ := strconv.Atoi(f[7])
		inode, _ := strconv.ParseUint(f[9], 10, 64)
		out = append(out, Socket{Proto: proto, Local: local, Remote: remote, State: st, UID: uid, Inode: inode})
	}
	return out, sc.Err()
}

// parseHexAddr parses "0100007F:0016" (IPv4) or a 32-hex-digit IPv6 address.
// The kernel prints each 32-bit word in host byte order (little endian on
// all platforms spoor supports).
func parseHexAddr(s string) (netip.AddrPort, error) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	raw, err := hex.DecodeString(a)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	var addr netip.Addr
	switch len(raw) {
	case 4:
		addr = netip.AddrFrom4([4]byte(raw))
	case 16:
		addr = netip.AddrFrom16([16]byte(raw)).Unmap()
	default:
		return netip.AddrPort{}, fmt.Errorf("bad address length %q", s)
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

// SocketOwners maps socket inodes to the PIDs holding them, by reading
// /proc/*/fd. Processes that cannot be read are skipped.
func (p *Proc) SocketOwners() map[uint64][]int {
	out := map[uint64][]int{}
	pids, _ := p.PIDs()
	for _, pid := range pids {
		fdDir := filepath.Join(p.proc, strconv.Itoa(pid), "fd")
		ents, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			l, err := os.Readlink(filepath.Join(fdDir, e.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]"), 10, 64)
			if err != nil {
				continue
			}
			if n := len(out[ino]); n == 0 || out[ino][n-1] != pid {
				out[ino] = append(out[ino], pid)
			}
		}
	}
	return out
}

// Module is one line of /proc/modules.
type Module struct {
	Name  string
	Size  int
	Refs  int
	Deps  []string
	State string // "Live", "Loading", "Unloading"
	// Taint holds flags such as "(OE)" for out-of-tree, unsigned modules.
	Taint string
}

// Modules parses /proc/modules.
func (p *Proc) Modules() ([]Module, error) {
	b, err := readSmall(filepath.Join(p.proc, "modules"))
	if err != nil {
		return nil, err
	}
	return ParseModules(b), nil
}

// ParseModules parses the contents of /proc/modules.
func ParseModules(b []byte) []Module {
	var out []Module
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		m := Module{Name: f[0], State: f[4]}
		m.Size, _ = strconv.Atoi(f[1])
		m.Refs, _ = strconv.Atoi(f[2])
		if f[3] != "-" {
			for _, d := range strings.Split(strings.TrimSuffix(f[3], ","), ",") {
				if d != "" {
					m.Deps = append(m.Deps, d)
				}
			}
		}
		if len(f) > 6 && strings.HasPrefix(f[6], "(") {
			m.Taint = f[6]
		}
		out = append(out, m)
	}
	return out
}

// SysModules lists loadable modules present in /sys/module (those with an
// "initstate" file; built-in modules have none). A module in /sys/module but
// missing from /proc/modules may be hidden by a rootkit.
func (p *Proc) SysModules() ([]string, error) {
	if p.sys == "" {
		return nil, errors.New("no sysfs")
	}
	ents, err := os.ReadDir(filepath.Join(p.sys, "module"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if _, err := os.Stat(filepath.Join(p.sys, "module", e.Name(), "initstate")); err == nil {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// TaintedKernel returns /proc/sys/kernel/tainted (0 if unreadable).
func (p *Proc) TaintedKernel() int {
	b, err := readSmall(filepath.Join(p.proc, "sys", "kernel", "tainted"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// BootTime returns seconds since the epoch at boot (btime in /proc/stat).
func (p *Proc) BootTime() int64 {
	b, err := readSmall(filepath.Join(p.proc, "stat"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "btime ") {
			n, _ := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64)
			return n
		}
	}
	return 0
}
