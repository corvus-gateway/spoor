// Package packetsniffers implements the "packet-sniffers" check: programs
// that read network traffic below the port level, through raw and packet
// sockets or eBPF programs.
//
// A passive backdoor opens no listening port. BPFDoor, Symbiote and the
// cd00r family hold a packet or raw socket with a filter and wake up when
// a "magic" packet arrives; newer implants (boopkit, ebpfkit, TripleCross,
// LinkPro) load eBPF programs into the kernel for the same purpose. A list
// of listening ports does not show any of them.
//
// DHCP clients, network managers, routing daemons and monitoring agents
// hold the same kinds of sockets, and systemd and container runtimes load
// eBPF programs for every service. So the check judges the program that
// holds the socket or the program, with facts an intruder cannot easily
// fake: whether the file still exists, where it is, whether an installed
// package provides it unchanged, and whether the name in the process list
// is the program's own.
package packetsniffers

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "packet-sniffers" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "packet-sniffers",
		Title:     "Programs reading raw network traffic (packet sockets, eBPF)",
		Attack:    []string{"T1205", "T1205.002", "T1040", "T1014"},
		Tier:      check.TierQuick,
		Watch:     nil,
		NeedsProc: true,
	}
}

const (
	// maxPIDs caps how many PIDs are listed in the evidence.
	maxPIDs = 10
	// maxJudged caps how many processes of one program are judged.
	maxJudged = 1024
	// magicTail explains the threat in a Suspicious finding.
	magicTail = "A backdoor can wait on such a socket for a special \"magic\" packet and open no port at all, so it never shows in a list of listening ports."
)

// run is the state of one Run.
type run struct {
	ctx      *check.Context
	cont     *sysview.Containers
	procs    map[int]*sysview.Process
	verified map[string]pkgdb.Result
	view     *fdView
	verdicts map[int]verdict
}

// group is every process of one program, with what they hold.
type group struct {
	prog  string // executable path, or "comm:<name>" when unreadable
	procs []*sysview.Process
	socks []sock
	bpf   *bpfSummary
}

// Run lists raw and packet sockets and BPF objects by holding program.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if ctx.Proc == nil {
		return nil, nil
	}
	r := &run{ctx: ctx, cont: ctx.Proc.Containers(ctx.Root), procs: map[int]*sysview.Process{}, verified: map[string]pkgdb.Result{}, verdicts: map[int]verdict{}}
	socks, ok := readSockets(ctx)
	view := scanFDs(ctx, wantedInodes(socks), false)
	if view.unreadable == 0 && len(orphans(socks, view)) > 0 {
		// A process may have been starting or exiting between the two
		// reads; look again before calling a socket ownerless, this
		// time also in the tables of threads that have their own.
		socks, ok = readSockets(ctx)
		view = scanFDs(ctx, wantedInodes(socks), true)
		if view.truncated {
			ctx.Note("packet-sniffers: this machine has very many threads; the open files of some threads were not searched for the sockets that have no visible holder")
		}
	}
	r.view = view
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ok {
		ctx.Note("packet-sniffers: /proc/net/packet could not be read (the kernel has no packet sockets, or access was denied); only raw IP sockets and BPF objects were looked at")
	}

	var out []check.Finding
	sockGroups, bpfGroups := r.groups(socks, view)
	for _, g := range sockGroups {
		out = append(out, r.socketFinding(g))
	}
	for _, g := range bpfGroups {
		out = append(out, r.bpfFinding(g))
	}
	lost := orphans(socks, view)
	switch {
	case len(lost) == 0:
	case view.unreadable > 0:
		ctx.Note("packet-sniffers: %d raw or packet socket(s) have no visible holder; the open files of %d processes could not be read (spoor needs root), so these sockets and BPF programs of those processes were not judged", len(lost), view.unreadable)
	case !inInitPIDNamespace(ctx.Proc):
		ctx.Note("packet-sniffers: %d raw or packet socket(s) are held by a process outside this container; run spoor on the host to judge them", len(lost))
	default:
		out = append(out, orphanFindings(lost)...)
	}
	if len(lost) == 0 && view.unreadable > 0 {
		ctx.Note("packet-sniffers: the open files of %d processes could not be read (spoor needs root); BPF programs held by them are not seen", view.unreadable)
	}
	out = append(out, r.pinned()...)
	return out, ctx.Err()
}

func wantedInodes(socks []sock) map[uint64]bool {
	m := make(map[uint64]bool, len(socks))
	for _, s := range socks {
		m[s.inode] = true
	}
	return m
}

// orphans returns the sockets no visible process holds.
func orphans(socks []sock, view *fdView) []sock {
	var out []sock
	for _, s := range socks {
		if len(view.owners[s.inode]) == 0 {
			out = append(out, s)
		}
	}
	return out
}

// process reads and caches a process; nil when it is gone.
//
// A process whose main thread has exited while another thread holds the
// socket shows as a zombie without a program or a command line; those are
// read from the thread instead.
func (r *run) process(pid int) *sysview.Process {
	if pid <= 0 {
		return nil
	}
	if p, ok := r.procs[pid]; ok {
		return p
	}
	p, err := r.ctx.Proc.Process(pid)
	switch tid := r.thread(pid); {
	case err != nil:
		p = nil
	case p.Exe == "" && tid != 0:
		dir := r.ctx.Proc.File(strconv.Itoa(pid) + "/task/" + strconv.Itoa(tid))
		if exe, err := os.Readlink(dir + "/exe"); err == nil {
			p.Exe = strings.TrimSuffix(exe, " (deleted)")
			p.ExeDeleted = p.Exe != exe
		}
		if b, err := readLimited(dir+"/cmdline", 64<<10); err == nil {
			if b = bytes.TrimRight(b, "\x00"); len(b) > 0 {
				p.Cmdline = strings.Split(string(b), "\x00")
			}
		}
		if cwd, err := os.Readlink(dir + "/cwd"); err == nil {
			p.Cwd = strings.TrimSuffix(cwd, " (deleted)")
		}
	case p.State == "Z":
		p = nil
	}
	r.procs[pid] = p
	return p
}

// thread returns the thread of pid whose table of open files showed what
// the main thread's did not, or 0.
func (r *run) thread(pid int) int {
	if r.view == nil {
		return 0
	}
	if h := r.view.byPID[pid]; h != nil {
		return h.tid
	}
	return 0
}

// exeLink is the /proc path of the program link of p, for a command.
func (r *run) exeLink(p *sysview.Process) string {
	if tid := r.thread(p.PID); tid != 0 && p.State == "Z" {
		return fmt.Sprintf("/proc/%d/task/%d", p.PID, tid)
	}
	return fmt.Sprintf("/proc/%d", p.PID)
}

// progName is the program identity used in keys: the executable path, or
// the command name when the executable cannot be read.
func progName(p *sysview.Process) string {
	if p.Exe != "" {
		return p.Exe
	}
	return "comm:" + p.Comm
}

// groups sorts what the processes hold by program. A process whose parent
// holds the same socket and runs another program only inherited the
// descriptor (a DHCP client running its hook script), so it is not counted
// as a holder of that socket; but only when nothing is wrong with its own
// program. A backdoor can open the socket, fork, and turn the parent into
// an innocent packaged program that keeps the descriptor open.
func (r *run) groups(socks []sock, view *fdView) (sockGroups, bpfGroups []*group) {
	byInode := make(map[uint64]sock, len(socks))
	for _, s := range socks {
		byInode[s.inode] = s
	}
	sg, bg := map[string]*group{}, map[string]*group{}
	get := func(m map[string]*group, p *sysview.Process) *group {
		n := progName(p)
		g := m[n]
		if g == nil {
			g = &group{prog: n}
			m[n] = g
		}
		if !slices.ContainsFunc(g.procs, func(q *sysview.Process) bool { return q.PID == p.PID }) {
			g.procs = append(g.procs, p)
		}
		return g
	}
	pids := make([]int, 0, len(view.byPID))
	for pid := range view.byPID {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		h := view.byPID[pid]
		p := r.process(pid)
		if p == nil {
			continue
		}
		for _, ino := range h.socks {
			if parent := r.process(p.PPID); parent != nil && parent.PID != p.PID && slices.Contains(view.owners[ino], parent.PID) && progName(parent) != progName(p) && r.judge(p).sev == check.Info {
				continue
			}
			g := get(sg, p)
			g.socks = append(g.socks, byInode[ino])
		}
		if h.bpf() {
			g := get(bg, p)
			if g.bpf == nil {
				g.bpf = newBPFSummary()
			}
			g.bpf.add(h)
		}
	}
	return sorted(sg), sorted(bg)
}

func sorted(m map[string]*group) []*group {
	out := make([]*group, 0, len(m))
	for _, g := range m {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].prog < out[j].prog })
	return out
}

// worst judges the processes of g (at most maxJudged) and returns the
// highest verdict with its process.
func (r *run) worst(g *group) (verdict, *sysview.Process) {
	best, bp := r.judge(g.procs[0]), g.procs[0]
	for _, p := range g.procs[1:min(len(g.procs), maxJudged)] {
		if v := r.judge(p); v.sev > best.sev {
			best, bp = v, p
		}
	}
	return best, bp
}

// sockKinds returns the distinct descriptions and kinds of socks, sorted.
func sockKinds(socks []sock) (desc, kinds []string) {
	n := map[string]int{}
	for _, s := range socks {
		d := s.describe()
		if s.otherNS {
			d += " (in a container's network)"
		}
		if n[d] == 0 {
			kinds = append(kinds, s.kind())
		}
		n[d]++
	}
	for d, c := range n {
		if c > 1 {
			d += " x" + strconv.Itoa(c)
		}
		desc = append(desc, d)
	}
	sort.Strings(desc)
	sort.Strings(kinds)
	return desc, slices.Compact(kinds)
}

// sockSentence says in plain words what the sockets of a group see.
func sockSentence(socks []sock) string {
	var packet, all bool
	for _, s := range socks {
		packet = packet || s.family == famPacket
		all = all || s.all()
	}
	switch {
	case all:
		return "This process holds a packet socket that receives a copy of all network traffic of the machine, before the firewall sees it."
	case packet:
		return "This process holds a packet socket, which receives network frames directly from the network card, before the firewall sees them."
	}
	return "This process holds a raw IP socket, which receives every packet of its protocol sent to the machine, whatever port it is for."
}

// evidence lists the processes of a group.
func (r *run) evidence(g *group, p *sysview.Process, v verdict) map[string]string {
	ev := map[string]string{"process": p.Comm, "uid": strconv.Itoa(p.UID)}
	var pids []string
	for i, q := range g.procs {
		if i == maxPIDs {
			pids = append(pids, fmt.Sprintf("… (%d processes)", len(g.procs)))
			break
		}
		pids = append(pids, strconv.Itoa(q.PID))
	}
	ev["pids"] = strings.Join(pids, ", ")
	if tid := r.thread(p.PID); tid != 0 {
		if p.State == "Z" {
			ev["thread"] = fmt.Sprintf("%d (the main thread has exited, so ps shows the process as <defunct> and /proc/%d/fd is empty)", tid, p.PID)
		} else {
			ev["thread"] = fmt.Sprintf("%d (this thread has its own open files, which /proc/%d/fd does not show; see /proc/%d/task/%d/fd)", tid, p.PID, p.PID, tid)
		}
	}
	if c := strings.Join(p.Cmdline, " "); c != "" {
		ev["command"] = heur.Truncate(strings.Map(printable, c), 160)
	}
	if v.pkg != "" {
		ev["package"] = v.pkg
	}
	if v.foreign {
		ev["container"] = "yes (the path is inside the container's file system)"
	}
	if p.Exe == "" {
		ev["program"] = "unreadable (spoor needs root to see the program of another user's process)"
	}
	return ev
}

// socketFinding builds the finding for the sockets of one program.
func (r *run) socketFinding(g *group) check.Finding {
	v, p := r.worst(g)
	desc, kinds := sockKinds(g.socks)
	who := strings.TrimPrefix(g.prog, "comm:")
	f := check.Finding{
		Severity:    check.Info,
		Key:         "sock:" + g.prog,
		PID:         p.PID,
		Title:       fmt.Sprintf("Raw network socket held by %s (%s)", who, strings.Join(desc, ", ")),
		Reason:      "Listed so that a new program reading raw network traffic is noticed. Raw and packet sockets see traffic that no listening port shows.",
		Benign:      "DHCP clients, network managers (LLDP, IPv6 router discovery), routing and failover daemons, ping and monitoring agents hold such sockets all the time.",
		Verify:      fmt.Sprintf("sudo ss -0 -w -n -p | grep -w 'pid=%d'; sudo ls -l %s/exe; sudo cat %s/cmdline | tr '\\0' ' '; echo", p.PID, r.exeLink(p), r.exeLink(p)),
		Evidence:    r.evidence(g, p, v),
		Fingerprint: check.HashString(append([]string{v.tag}, kinds...)...),
	}
	f.Evidence["sockets"] = strings.Join(desc, ", ")
	if p.Exe != "" {
		f.Path = p.Exe
	}
	switch {
	case v.sev > check.Info:
		f.Severity = v.sev
		f.Title = "A program reading raw network traffic " + v.what
		f.Reason = sockSentence(g.socks) + " " + v.reason
		if v.sev == check.Suspicious {
			f.Reason += " " + magicTail
		} else {
			f.Reason += " Backdoors that wait for a \"magic\" packet hold the same kind of socket, so check that you know this program."
		}
		f.Benign = v.benign
	case v.capture && capturing(g.socks):
		f.Severity = check.Review
		f.Fingerprint = check.HashString(append([]string{"capture"}, kinds...)...)
		f.Title = fmt.Sprintf("A network capture is running: %s (PID %d)", who, p.PID)
		f.Reason = "The packet capture tool " + who + " is running and receives a copy of the network traffic of this machine. Intruders use the installed tools to collect passwords and session data, or to wait for a \"magic\" packet and run a command; an administrator diagnosing a network problem looks the same. Check who started it and where its output goes."
		f.Benign = "You or a colleague are capturing traffic right now. The finding goes away when the capture stops."
	}
	return f
}

// capturing reports whether some packet socket is bound to a protocol,
// that is, receives frames.
func capturing(socks []sock) bool {
	for _, s := range socks {
		if s.family == famPacket && s.proto != 0 {
			return true
		}
	}
	return false
}

// bpfFinding builds the finding for the BPF objects of one program.
func (r *run) bpfFinding(g *group) check.Finding {
	v, p := r.worst(g)
	who := strings.TrimPrefix(g.prog, "comm:")
	what := g.bpf.describe()
	f := check.Finding{
		Severity:    check.Info,
		Key:         "bpf:" + g.prog,
		PID:         p.PID,
		Title:       fmt.Sprintf("Kernel (eBPF) programs held by %s (%s)", who, what),
		Reason:      "Listed so that a new program loading code into the kernel is noticed. eBPF programs run inside the kernel and can watch or change network packets and system calls.",
		Benign:      "systemd loads eBPF programs for services with device, address or file system restrictions, and container runtimes for every container; monitoring and security agents use them to observe the system.",
		Verify:      fmt.Sprintf("sudo grep -H -e prog_type -e prog_id -e link_type %s/fdinfo/*; sudo ls -l %s/exe; sudo bpftool prog show", r.exeLink(p), r.exeLink(p)),
		Evidence:    r.evidence(g, p, v),
		Fingerprint: check.HashString(v.tag, counts(g.bpf.types), counts(g.bpf.links)),
	}
	f.Evidence["bpf"] = what
	if len(g.bpf.ids) > 0 {
		f.Evidence["program_ids"] = strings.Join(g.bpf.ids, ", ")
	}
	if p.Exe != "" {
		f.Path = p.Exe
	}
	// Programs of the control group kind are loaded by every container
	// runtime, packaged or not (k3s unpacks its own runc); a holder that
	// is merely unpackaged is not reported for them.
	if v.sev == check.Info || (v.sev == check.Review && g.bpf.cgroupOnly()) {
		return f
	}
	f.Severity = v.sev
	f.Title = "A program that loaded code into the kernel (eBPF) " + v.what
	f.Reason = "This process holds eBPF objects (" + what + "): small programs that run inside the kernel and can watch or change network packets and system calls. " + v.reason
	if v.sev == check.Suspicious {
		f.Reason += " Rootkits such as boopkit, TripleCross and LinkPro use eBPF programs to wait for a \"magic\" packet without opening a port, and to hide their files and processes."
	} else {
		f.Reason += " eBPF rootkits look the same from outside, so check that you know this program."
	}
	f.Benign = v.benign + " Monitoring and security agents installed without a package (Falco, Tetragon, Datadog, bpftrace scripts) load eBPF programs too."
	if s := r.kernelBPFSettings(); s != "" {
		f.Evidence["kernel"] = s
	}
	return f
}

// orphanFindings reports sockets that no process holds although every
// process's descriptors were readable, one finding per kind of socket.
func orphanFindings(lost []sock) []check.Finding {
	byKind := map[string][]sock{}
	for _, s := range lost {
		byKind[s.kind()] = append(byKind[s.kind()], s)
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	var out []check.Finding
	for _, k := range kinds {
		ss := byKind[k]
		flag := "-w"
		if ss[0].family == famPacket {
			flag = "-0"
		}
		out = append(out, check.Finding{
			Severity: check.Review,
			Key:      "sock:(no process) " + k,
			Title:    fmt.Sprintf("A %s is open, but no process holds it", ss[0].describe()),
			Reason:   "The kernel lists this socket, which reads raw network traffic, but it is not among the open files of any process spoor can see. Every such socket belongs to a process; a rootkit that hides a backdoor's process leaves exactly this.",
			Verify:   "sudo ss " + flag + " -n -p -e",
			Benign:   "A program that opened or closed the socket during the scan (spoor looks twice), or one that keeps the socket where /proc does not show it (files registered with io_uring, a descriptor in transit over a Unix socket). spoor also searched the open files of every thread.",
			Evidence: map[string]string{
				"sockets": fmt.Sprintf("%d", len(ss)),
				"uid":     strconv.Itoa(ss[0].uid),
				"owner":   "none found in /proc/*/fd",
			},
		})
	}
	return out
}
