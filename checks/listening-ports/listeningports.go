// Package listeningports implements the "listening-ports" check: listening
// ports and the programs behind them.
//
// Every listening TCP socket and bound UDP socket is listed (Info) with the
// program that owns it, so the background watcher reports any new one. A
// listener is graded higher when the program behind it looks like a
// backdoor: a shell or network relay tool waiting for connections (bind
// shell), a program in a temporary or hidden directory, an unpackaged file
// in a system directory, a deleted program, or a socket no process admits
// to holding.
package listeningports

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "listening-ports" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "listening-ports",
		Title:     "Listening ports and the programs behind them",
		Attack:    []string{"T1205", "T1571"},
		Tier:      check.TierQuick,
		Watch:     nil,
		NeedsProc: true,
	}
}

// maxPIDs caps how many PIDs are listed in the evidence.
const maxPIDs = 10

var (
	// shellRe matches shells; a shell holding a listening socket is a bind
	// shell.
	shellRe = regexp.MustCompile(`^(ba|da|z|k|mk|c|tc|y|fi)?sh$|^ash$|^pwsh$`)
	// relayRe matches netcat variants and telnet daemons. A telnetd that
	// listens itself (not through inetd) was started by hand, typically
	// "busybox telnetd -l /bin/sh".
	relayRe = regexp.MustCompile(`^(nc|ncat|netcat|nc\.openbsd|nc\.traditional|pnc|telnetd|in\.telnetd|utelnetd)$`)
	// interpRe matches script interpreters.
	interpRe = regexp.MustCompile(`^(python[0-9.]*|perl[0-9.]*|php[0-9.]*(-cli)?|ruby[0-9.]*|node(js)?|lua[0-9.]*)$`)
	// socatListenRe matches socat listening addresses ("TCP-LISTEN:4444").
	socatListenRe = regexp.MustCompile(`(?i)\b(tcp|tcp4|tcp6|udp|udp4|udp6|ssl|openssl|sctp)-listen:`)
	// socatExecRe matches socat addresses that run a program.
	socatExecRe = regexp.MustCompile(`(?i)\b(exec|system):`)
)

// systemDirs are program directories where every file should come from a
// package; systemPrefixes are matched as prefixes.
var (
	systemDirs     = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}
	systemPrefixes = []string{"/usr/libexec/", "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"}
)

// listener is one (protocol, port, program) group.
type listener struct {
	proto   string // "tcp" or "udp"
	port    uint16
	portKey string // port number, or "ephemeral" for the local port range
	prog    string // program path, "(kernel)", "(no process)" or "comm:<name>"
	addrs   map[netip.Addr]bool
	procs   []*sysview.Process
	inodes  map[uint64]bool
	kernel  bool // no inode: socket opened inside the kernel
	orphan  bool // inode not held by any visible process
}

// run is the state of one Run.
type run struct {
	ctx     *check.Context
	procs   map[int]*sysview.Process
	cont    *sysview.Containers
	lowEph  uint16
	highEph uint16
}

// Run lists listening sockets and grades the programs behind them.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if ctx.Proc == nil {
		return nil, nil
	}
	socks, err := ctx.Proc.Sockets()
	if err != nil {
		return nil, fmt.Errorf("read sockets: %w", err)
	}
	socks = listening(socks)
	r := &run{ctx: ctx, procs: map[int]*sysview.Process{}}
	r.lowEph, r.highEph = r.ephemeralRange()
	r.cont = ctx.Proc.Containers(ctx.Root)
	owners := ctx.Proc.SocketOwners()
	if missing(socks, owners) {
		// A process may have been starting or exiting between the two
		// reads; look again before calling a socket ownerless.
		again := ctx.Proc.SocketOwners()
		fresh, err := ctx.Proc.Sockets()
		if err == nil {
			socks = listening(fresh)
		}
		owners = again
	}
	canSee := r.canSeeOwners(socks, owners)
	if !canSee {
		ctx.Note("listening-ports: cannot read the file descriptors of every process (run spoor as root with CAP_SYS_PTRACE); sockets without a visible owner are not graded")
	}
	groups := map[string]*listener{}
	for i, s := range socks {
		if i%256 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		proto := strings.TrimSuffix(s.Proto, "6")
		portKey := strconv.Itoa(int(s.Local.Port()))
		if r.ephemeral(s.Local.Port()) {
			portKey = "ephemeral"
		}
		pids := owners[s.Inode]
		var progs []string
		var kernel, orphan bool
		switch {
		case s.Inode == 0:
			progs, kernel = []string{"(kernel)"}, true
		case len(pids) == 0:
			progs, orphan = []string{"(no process)"}, true
		default:
			progs = r.programs(pids)
		}
		for _, prog := range progs {
			k := proto + "/" + portKey + " " + prog
			l := groups[k]
			if l == nil {
				l = &listener{proto: proto, port: s.Local.Port(), portKey: portKey, prog: prog, addrs: map[netip.Addr]bool{}, inodes: map[uint64]bool{}, kernel: kernel, orphan: orphan}
				groups[k] = l
			}
			l.addrs[s.Local.Addr()] = true
			if s.Local.Port() < l.port {
				l.port = s.Local.Port()
			}
			l.inodes[s.Inode] = true
			for _, pid := range pids {
				if p := r.procs[pid]; p != nil && progName(p) == prog && !hasProc(l.procs, pid) {
					l.procs = append(l.procs, p)
				}
			}
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]check.Finding, 0, len(keys))
	for _, k := range keys {
		out = append(out, r.finding(k, groups[k], canSee))
	}
	return out, ctx.Err()
}

// listening keeps listening TCP sockets and bound, unconnected UDP sockets.
func listening(socks []sysview.Socket) []sysview.Socket {
	var out []sysview.Socket
	for _, s := range socks {
		if s.Local.Port() == 0 {
			continue
		}
		switch {
		case strings.HasPrefix(s.Proto, "tcp") && s.State == "LISTEN":
		case strings.HasPrefix(s.Proto, "udp") && s.State == "UNCONN":
		default:
			continue
		}
		out = append(out, s)
	}
	return out
}

// missing reports whether some socket with an inode has no owner.
func missing(socks []sysview.Socket, owners map[uint64][]int) bool {
	for _, s := range socks {
		if s.Inode != 0 && len(owners[s.Inode]) == 0 {
			return true
		}
	}
	return false
}

// canSeeOwners reports whether every process's descriptors are readable,
// so that a socket without an owner really has none. Root without
// CAP_SYS_PTRACE (inside a container, under some hardening profiles)
// cannot read the descriptors of processes of other users; their
// sockets would look ownerless. Every process is only tried when some
// socket has no owner.
func (r *run) canSeeOwners(socks []sysview.Socket, owners map[uint64][]int) bool {
	if !fdReadable(r.ctx.Proc.File("1/fd")) {
		return false
	}
	if !missing(socks, owners) {
		return true
	}
	pids, err := r.ctx.Proc.PIDs()
	if err != nil {
		return false
	}
	for _, pid := range pids {
		if !fdReadable(r.ctx.Proc.File(strconv.Itoa(pid) + "/fd")) {
			return false
		}
	}
	return true
}

// fdReadable reports whether the descriptors in a /proc/PID/fd directory
// can be resolved. Listing the directory may work while reading the links
// is denied (no ptrace access), so one link is read too. A process that
// exits meanwhile counts as readable.
func fdReadable(dir string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	if len(ents) == 0 {
		return true
	}
	_, err = os.Readlink(dir + "/" + ents[0].Name())
	return err == nil || errors.Is(err, fs.ErrNotExist)
}

// programs returns the distinct program names of pids, reading and caching
// each process. A process whose parent also holds the socket and runs a
// different program only inherited the descriptor (a daemon that started a
// helper script without closing it), so it does not count as a listener.
func (r *run) programs(pids []int) []string {
	var ps []*sysview.Process
	for _, pid := range pids {
		p := r.process(pid)
		if p != nil {
			ps = append(ps, p)
		}
	}
	var out []string
	for _, p := range ps {
		n := progName(p)
		if parent := r.process(p.PPID); parent != nil && parent.PID != p.PID && slices.Contains(pids, parent.PID) && progName(parent) != n {
			continue
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		out = []string{"(exited)"}
	}
	return out
}

// process reads and caches a process; nil when it is gone.
func (r *run) process(pid int) *sysview.Process {
	if pid <= 0 {
		return nil
	}
	if p, ok := r.procs[pid]; ok {
		return p
	}
	p, err := r.ctx.Proc.Process(pid)
	if err != nil {
		p = nil
	}
	r.procs[pid] = p
	return p
}

// progName is the program identity used in keys: the executable path, or
// the command name when the executable cannot be read.
func progName(p *sysview.Process) string {
	if p.Exe != "" {
		return p.Exe
	}
	return "comm:" + p.Comm
}

// ephemeralRange reads the kernel's local port range (default 32768-60999).
func (r *run) ephemeralRange() (uint16, uint16) {
	lo, hi := uint16(32768), uint16(60999)
	b, err := os.ReadFile(r.ctx.Proc.File("sys/net/ipv4/ip_local_port_range"))
	if err != nil {
		return lo, hi
	}
	f := strings.Fields(string(b))
	if len(f) == 2 {
		a, err1 := strconv.ParseUint(f[0], 10, 16)
		b, err2 := strconv.ParseUint(f[1], 10, 16)
		if err1 == nil && err2 == nil && a > 1024 && a <= b {
			return uint16(a), uint16(b)
		}
	}
	return lo, hi
}

// ephemeral reports whether port is in the local (client) port range. Such
// ports change on every start (RPC services, DHCP and DNS clients), so they
// are grouped under one key.
func (r *run) ephemeral(port uint16) bool { return port >= r.lowEph && port <= r.highEph }

// grade is the outcome of looking at a listener.
type grade struct {
	sev    check.Severity
	reason string
	benign string
	what   string // how the title describes the program ("a shell")
}

// finding builds the finding for one group.
func (r *run) finding(key string, l *listener, canSee bool) check.Finding {
	exposed := networkFacing(l.addrs)
	where := "only on this machine (loopback)"
	if exposed {
		where = "to the network"
	}
	portText := strconv.Itoa(int(l.port))
	if l.portKey == "ephemeral" {
		portText += " (a random high port)"
	}
	proto := strings.ToUpper(l.proto)
	f := check.Finding{
		Severity:    check.Info,
		Key:         key,
		Fingerprint: check.HashString(where),
		Evidence:    map[string]string{"address": addrList(l.addrs, l.port)},
	}
	var g grade
	var who string
	switch {
	case l.kernel:
		who = "the kernel"
		f.Evidence["owner"] = "kernel (no process)"
		f.Verify = fmt.Sprintf("sudo ss -%sanpe 'sport = :%d'", ssFlag(l.proto), l.port)
		f.Benign = "Kernel services such as the NFS server, NFS locking or WireGuard VPN tunnels open sockets that belong to no process."
	case l.orphan:
		who = "no visible process"
		f.Evidence["owner"] = "none found in /proc/*/fd"
		if !canSee {
			who = "unknown program (spoor could not see which process holds it)"
			f.Evidence["owner"] = "unknown (spoor could not read the open files of every process)"
		}
		f.Verify = fmt.Sprintf("sudo ss -%sanpe 'sport = :%d'", ssFlag(l.proto), l.port)
		f.Benign = "Kernel services (NFS, WireGuard) and sockets that were just being opened or closed during the scan."
		if exposed && canSee {
			g = grade{check.Review, fmt.Sprintf("%s port %d is open to the network, but no running process holds the socket. A rootkit can hide the process behind a backdoor this way.", proto, l.port), f.Benign, ""}
		}
	default:
		p := l.procs
		if len(p) > 0 {
			who = p[0].Comm
			f.PID = p[0].PID
			f.Evidence["process"] = p[0].Comm
			f.Evidence["pids"] = pidList(p)
			f.Evidence["uid"] = strconv.Itoa(p[0].UID)
			if c := strings.Join(p[0].Cmdline, " "); c != "" {
				f.Evidence["command"] = heur.Truncate(c, 160)
			}
		}
		if exe := strings.TrimPrefix(l.prog, "comm:"); exe != l.prog {
			who = exe
		} else {
			who = exe
			f.Path = exe
			if len(p) > 0 && !r.foreign(p[0]) && r.ctx.Pkg.Known() && !r.cont.Shadowed(p[0].PID, exe) {
				if e, ok := r.ctx.Pkg.Lookup(exe); ok {
					f.Evidence["package"] = e.Pkg
				}
			}
		}
		if len(p) > 0 {
			f.Verify = fmt.Sprintf("sudo ss -%sanp 'sport = :%d'; sudo ls -l /proc/%d/exe; sudo cat /proc/%d/cmdline | tr '\\0' ' '; echo", ssFlag(l.proto), l.port, p[0].PID, p[0].PID)
			if r.foreign(p[0]) {
				f.Evidence["container"] = "yes (path inside the container's file system)"
			}
			g = r.gradeProcess(l, p[0], exposed)
		} else {
			f.Verify = fmt.Sprintf("sudo ss -%sanp 'sport = :%d'", ssFlag(l.proto), l.port)
		}
		if f.Benign == "" {
			f.Benign = "A service you installed on purpose (web server, database, SSH, mail, monitoring agent)."
		}
	}
	f.Title = fmt.Sprintf("%s port %s is open %s: %s", proto, portText, where, who)
	f.Reason = "Listed so that new listening ports are noticed. Each open port is a way into the server; make sure you know why this one is open."
	if g.sev > check.Info {
		f.Severity = g.sev
		f.Reason = g.reason
		if g.benign != "" {
			f.Benign = g.benign
		}
		// The title states facts in neutral words; the judgement is in
		// Reason. "by a suspicious program" alarms beginners for every
		// development server.
		f.Title = fmt.Sprintf("%s port %s is open %s; the program is %s", proto, portText, where, g.what)
		if l.orphan {
			f.Title = fmt.Sprintf("%s port %s is open %s, but no process owns it", proto, portText, where)
		}
	}
	return f
}

// gradeProcess applies the escalation rules to the listener's program.
func (r *run) gradeProcess(l *listener, p *sysview.Process, exposed bool) grade {
	exe := p.Exe
	base := path.Base(exe)
	if base == "busybox" || exe == "" {
		base = p.Comm // busybox applets show their applet name
	}
	cmd := strings.Join(p.Cmdline, " ")
	switch {
	case shellRe.MatchString(base):
		return grade{check.Suspicious, fmt.Sprintf("A shell (%s) is waiting for network connections on port %d. This is a \"bind shell\": anyone who connects gets a command prompt on this server.", base, l.port), "Practically never legitimate; possibly a test by an administrator.", fmt.Sprintf("a shell (%s), a possible bind shell", base)}
	case relayRe.MatchString(base):
		return grade{check.Suspicious, fmt.Sprintf("The network tool %s is listening on port %d. Attackers use it to offer a shell or relay traffic (bind shell, backdoor).", base, l.port), "An administrator copying a file or testing a firewall with netcat for a moment.", fmt.Sprintf("the network tool %s, a possible bind shell", base)}
	case isSocat(base) || socatListenRe.MatchString(cmd):
		// A renamed socat is recognised by its address syntax.
		if socatExecRe.MatchString(cmd) {
			return grade{check.Suspicious, fmt.Sprintf("socat listens on port %d and runs a program for each connection. This is a common way to offer a shell to the network (bind shell).", l.port), "A hand-made service wrapper; rare on servers.", socatName(base) + ", set to run a program for each connection (a possible bind shell)"}
		}
	}
	// A plain socat forwarder is graded after the location rules, so that
	// a socat copy in /tmp is still Suspicious.
	socatFwd := exposed && (isSocat(base) || socatListenRe.MatchString(cmd))
	if sh := shellArg(p.Cmdline); sh != "" {
		return grade{check.Suspicious, fmt.Sprintf("The program listening on port %d was told to start the shell %s for each connection. This is how a bind shell is built with a renamed netcat or similar tool.", l.port, sh), "Practically never legitimate on a server.", fmt.Sprintf("%s, set to run the shell %s for each connection (a possible bind shell)", base, sh)}
	}
	if exe != "" {
		switch {
		case strings.HasPrefix(exe, "/memfd:"):
			return grade{check.Suspicious, "The program listening on this port has no file on disk: it was loaded straight into memory. Fileless malware runs this way to leave nothing for scanners to find.", "Very rare for legitimate servers; some self-updating agents re-execute themselves from memory.", "running from memory only (no file on disk): " + exe}
		case heur.IsTempPath(exe):
			return grade{check.Suspicious, "The program listening on this port runs from a temporary directory, where anyone can write. Backdoors dropped through a break-in typically run from there.", "A program you are testing that was unpacked in /tmp.", "in a temporary directory: " + exe}
		case heur.IsHiddenPath(exe):
			return grade{check.Suspicious, "The program listening on this port runs from a hidden directory. Backdoors hide this way.", "A tool installed into a hidden folder of a home directory.", "in a hidden directory: " + exe}
		case !p.ExeDeleted && r.cont.Shadowed(p.PID, exe):
			return grade{check.Suspicious, "The program listening on this port is not the system's file at its path: another file was mounted over the path in the process's own mount namespace, so the system's file, its package and file scanners describe a program that is not running. Backdoors can hide behind an ordinary name this way.", "Very rare: a service whose unit mounts another program over a system path (BindReadOnlyPaths=, ExtensionImages=).", "not the system's file at " + exe + " (mounted over it in its own mount namespace)"}
		case !r.foreign(p) && r.ctx.Pkg.Known() && oddDir(exe) && !p.ExeDeleted && !r.ctx.Pkg.Owned(exe) && r.exists(exe):
			return grade{check.Suspicious, "The program listening on this port lives in a directory meant for configuration or devices (/etc, /dev, /boot), where programs are not kept, and no installed package owns it. Malware such as Kinsing drops itself there.", "Practically never legitimate; possibly a vendor tool installed in an unusual place.", "an unpackaged program in an unusual directory: " + exe}
		case !r.foreign(p) && r.ctx.Pkg.Known() && inSystemDir(exe) && !p.ExeDeleted && !r.ctx.Pkg.Owned(exe) && r.exists(exe):
			return grade{check.Suspicious, "The program listening on this port lives in a system directory, where every file normally comes from a package, but no installed package owns it. Intruders hide backdoors there under ordinary names.", "Server software copied into /usr/bin or /usr/sbin by hand or by a vendor installer instead of through the package manager.", "not from any installed package: " + exe}
		case p.ExeDeleted:
			return grade{check.Review, "The program listening on this port was deleted from disk after it started. Malware deletes itself to hide; but this also happens after a software update until the service is restarted.", "The program was updated by the package manager and the service has not been restarted yet (restart it to be sure).", "no longer on disk (deleted after it started): " + exe}
		}
	}
	if socatFwd {
		return grade{check.Review, fmt.Sprintf("socat is relaying port %d to the network. Attackers use it to tunnel traffic, but administrators also use it as a quick port forwarder.", l.port), "A port forwarder set up by an administrator or a container tool.", "the relay tool " + socatName(base)}
	}
	if exposed && interpRe.MatchString(base) && !r.ownedScript(p) {
		return grade{check.Review, fmt.Sprintf("A script interpreter (%s) accepts connections from the network on port %d. Web shells and backdoors written in scripting languages look like this.", base, l.port), "A web application or development server written in Python, Node.js, PHP, Ruby or Perl.", fmt.Sprintf("a script interpreter (%s)", base)}
	}
	return grade{}
}

// ownedScript reports whether an interpreter runs a script file that a
// package installed (a packaged daemon written in Python, for example).
func (r *run) ownedScript(p *sysview.Process) bool {
	if r.foreign(p) || !r.ctx.Pkg.Known() {
		return false
	}
	for _, a := range p.Cmdline[min(1, len(p.Cmdline)):] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		// A process in its own mount namespace may see another file
		// there than the packaged one (mounted over it).
		if strings.HasPrefix(a, "/") && r.ctx.Pkg.Owned(a) && !r.cont.Shadowed(p.PID, a) {
			return true
		}
		break
	}
	return false
}

// exists reports whether p is a file in the scanned root (the process view
// and the root may belong to different systems).
func (r *run) exists(p string) bool {
	st, err := r.ctx.Root.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// foreign reports whether pr runs in a container (another root file
// system), so its paths are not paths of the scanned root. A service in its
// own mount namespace with the host's root (systemd sandboxing) is not
// foreign; see sysview.Containers.
func (r *run) foreign(pr *sysview.Process) bool { return r.cont.Foreign(pr.PID) }

// networkFacing reports whether any address is reachable from other
// machines (anything but loopback).
func networkFacing(addrs map[netip.Addr]bool) bool {
	for a := range addrs {
		if !a.IsLoopback() {
			return true
		}
	}
	return false
}

// addrList formats the listening addresses, sorted.
func addrList(addrs map[netip.Addr]bool, port uint16) string {
	var s []string
	for a := range addrs {
		s = append(s, netip.AddrPortFrom(a, port).String())
	}
	sort.Strings(s)
	if len(s) > 8 {
		s = append(s[:8], fmt.Sprintf("… (%d addresses)", len(addrs)))
	}
	return strings.Join(s, ", ")
}

func pidList(ps []*sysview.Process) string {
	var s []string
	for i, p := range ps {
		if i == maxPIDs {
			s = append(s, fmt.Sprintf("… (%d processes)", len(ps)))
			break
		}
		s = append(s, strconv.Itoa(p.PID))
	}
	return strings.Join(s, ", ")
}

func ssFlag(proto string) string {
	if proto == "udp" {
		return "u"
	}
	return "t"
}

// socatVersionRe matches the versioned names packages install socat under
// (Ubuntu 24.04: /usr/bin/socat1, with /usr/bin/socat linking to it).
var socatVersionRe = regexp.MustCompile(`^socat[0-9]+$`)

// isSocat reports whether a program file name is socat's own.
func isSocat(base string) bool { return base == "socat" || socatVersionRe.MatchString(base) }

// socatName names socat, and the file name it was renamed to.
func socatName(base string) string {
	if isSocat(base) {
		return "socat"
	}
	return "socat (renamed " + base + ")"
}

// oddDirs are directories that hold configuration, devices or the boot
// loader, never programs.
var oddDirs = []string{"/etc/", "/dev/", "/boot/"}

// oddDir reports whether p is in a directory where programs are not kept.
func oddDir(p string) bool {
	for _, d := range oddDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// shellArg returns the shell a listener was told to run for connections
// ("nc -l -p 4444 -e /bin/sh", "ncat --sh-exec ..."), or "".
func shellArg(args []string) string {
	for i, a := range args {
		var v string
		switch {
		case a == "-e" || a == "--exec" || a == "--sh-exec" || a == "-c" && i > 0 && !shellRe.MatchString(path.Base(args[0])):
			if i+1 < len(args) {
				v = args[i+1]
			}
		case strings.HasPrefix(a, "--exec=") || strings.HasPrefix(a, "--sh-exec="):
			_, v, _ = strings.Cut(a, "=")
		case strings.HasPrefix(a, "-e/"):
			v = a[2:]
		default:
			continue
		}
		f := strings.Fields(v)
		if len(f) > 0 && strings.HasPrefix(f[0], "/") && shellRe.MatchString(path.Base(f[0])) {
			return f[0]
		}
	}
	return ""
}

// inSystemDir reports whether p is in a system program or library directory.
func inSystemDir(p string) bool {
	d := path.Dir(p)
	for _, s := range systemDirs {
		if d == s {
			return true
		}
	}
	for _, s := range systemPrefixes {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

func hasProc(ps []*sysview.Process, pid int) bool {
	for _, p := range ps {
		if p.PID == pid {
			return true
		}
	}
	return false
}
