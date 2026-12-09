// Package outboundconn implements the "outbound-conn" check: connections to
// mining pools and miner ports.
//
// Cryptocurrency miners are the most common payload on compromised Linux
// servers. They connect out to a mining pool, usually with the "stratum"
// protocol on a handful of well-known ports, and are started with the pool
// address on their command line. This check looks at live TCP connections
// to those ports and at command lines naming a known pool or a stratum URL.
// It never resolves pool names (a DNS lookup of a pool domain would itself
// trigger abuse alerts at some providers).
package outboundconn

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "outbound-conn" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "outbound-conn",
		Title:     "Connections to mining pools and miner ports",
		Attack:    []string{"T1496"},
		Tier:      check.TierQuick,
		Watch:     nil,
		NeedsProc: true,
	}
}

const (
	// maxEnviron caps how much of a process environment is read.
	maxEnviron = 64 << 10
	// maxList caps PIDs and addresses listed in evidence.
	maxList = 10
)

var (
	// stratumRe matches stratum pool URLs ("stratum+tcp://", "stratum+ssl://",
	// "stratum2+tcp://").
	stratumRe = regexp.MustCompile(`(?i)\bstratum[0-9]?\+(tcp|ssl|tls)://`)
	// hostRe matches a host name, optionally with a port.
	hostRe = regexp.MustCompile(`^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(:[0-9]{1,5})?$`)
	// walletRe matches a Monero wallet address (95 base58 characters
	// starting with 4 or 8; integrated addresses are 106). Miners are
	// started with the intruder's wallet as user name (-u WALLET), often
	// together with a pool given as a bare IP address.
	walletRe = regexp.MustCompile(`(?:^|[^1-9A-HJ-NP-Za-km-z])([48][1-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?)(?:$|[^1-9A-HJ-NP-Za-km-z])`)
	// minerFlags are options only XMRig-style miners have.
	minerFlags = map[string]bool{"--donate-level": true, "--randomx-1gb-pages": true, "--cpu-max-threads-hint": true, "--randomx-mode": true, "--nicehash": true, "--randomx-no-numa": true}
	// minerAlgos are values of --algo/-a/--coin that name a mining
	// algorithm or coin.
	minerAlgos = map[string]bool{"rx/0": true, "randomx": true, "cn/r": true, "cryptonight": true, "monero": true, "xmr": true, "ghostrider": true}
	// poolFlags are miner options whose value is a pool address.
	poolFlags = map[string]bool{"-o": true, "--url": true, "-url": true, "--pool": true, "-pool": true, "-P": true, "--server": true, "-s": true}
)

// conn is one group of connections: one program to one remote port.
type conn struct {
	key     string
	prog    string
	port    uint16
	label   string
	remotes map[netip.AddrPort]string // remote -> state
	procs   []*sysview.Process
}

// run is the state of one Run.
type run struct {
	ctx    *check.Context
	procs  map[int]*sysview.Process
	refNS  string
	nsMemo map[int]string
}

// Run looks at live connections and process command lines.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if ctx.Proc == nil {
		return nil, nil
	}
	r := &run{ctx: ctx, procs: map[int]*sysview.Process{}, nsMemo: map[int]string{}}
	r.refNS = r.mountNS(1)
	var out []check.Finding
	seen := map[int]bool{} // PIDs already reported with a connection
	socks, err := ctx.Proc.Sockets()
	if err != nil {
		ctx.Note("outbound-conn: cannot read sockets: %v", err)
	} else {
		conns := r.miningConns(socks)
		for _, c := range conns {
			out = append(out, r.connFinding(c))
			for _, p := range c.procs {
				seen[p.PID] = true
			}
		}
	}
	procs, err := ctx.Proc.Processes()
	if err != nil {
		return out, fmt.Errorf("list processes: %w", err)
	}
	cmdFindings := map[string]*check.Finding{}
	for i, p := range procs {
		if i%256 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if seen[p.PID] || p.Kernel || len(p.Cmdline) == 0 {
			continue
		}
		refs := r.poolRefs(p.Cmdline)
		if len(refs) == 0 {
			continue
		}
		r.cmdFinding(cmdFindings, p, refs)
	}
	keys := make([]string, 0, len(cmdFindings))
	for k := range cmdFindings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, *cmdFindings[k])
	}
	return out, ctx.Err()
}

// miningConns groups outgoing TCP connections to listed mining ports by
// program and remote port.
func (r *run) miningConns(socks []sysview.Socket) []*conn {
	listening := map[uint16]bool{}
	for _, s := range socks {
		if strings.HasPrefix(s.Proto, "tcp") && s.State == "LISTEN" {
			listening[s.Local.Port()] = true
		}
	}
	var cand []sysview.Socket
	for _, s := range socks {
		if !strings.HasPrefix(s.Proto, "tcp") || (s.State != "ESTABLISHED" && s.State != "SYN_SENT") {
			continue
		}
		ra := s.Remote.Addr()
		if ra.IsLoopback() || ra.IsUnspecified() || listening[s.Local.Port()] {
			continue // local traffic, or a client connected to our own service
		}
		if _, ok := r.ctx.IOC.Port(int(s.Remote.Port())); !ok {
			continue
		}
		cand = append(cand, s)
	}
	if len(cand) == 0 {
		return nil
	}
	owners := r.ctx.Proc.SocketOwners()
	groups := map[string]*conn{}
	for _, s := range cand {
		port := s.Remote.Port()
		label, _ := r.ctx.IOC.Port(int(port))
		var ps []*sysview.Process
		for _, pid := range owners[s.Inode] {
			if p := r.process(pid); p != nil {
				ps = append(ps, p)
			}
		}
		progs := map[string][]*sysview.Process{}
		if len(ps) == 0 {
			progs["(no process)"] = nil
		}
		for _, p := range ps {
			progs[progName(p)] = append(progs[progName(p)], p)
		}
		for prog, pp := range progs {
			k := "conn:" + prog + " port " + strconv.Itoa(int(port))
			c := groups[k]
			if c == nil {
				c = &conn{key: k, prog: prog, port: port, label: label, remotes: map[netip.AddrPort]string{}}
				groups[k] = c
			}
			c.remotes[s.Remote] = s.State
			for _, p := range pp {
				if !hasProc(c.procs, p.PID) {
					c.procs = append(c.procs, p)
				}
			}
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*conn, 0, len(keys))
	for _, k := range keys {
		out = append(out, groups[k])
	}
	return out
}

// connFinding grades one connection group.
func (r *run) connFinding(c *conn) check.Finding {
	f := check.Finding{
		Severity: check.Review,
		Key:      c.key,
		Evidence: map[string]string{"remote": remoteList(c.remotes), "port": fmt.Sprintf("%d (%s)", c.port, c.label)},
		Benign:   fmt.Sprintf("Port %d is also used by ordinary services (application servers, game servers, remote debugging); a program you know may simply talk to such a service.", c.port),
	}
	who := c.prog
	var why []string
	if len(c.procs) > 0 {
		p := c.procs[0]
		f.PID = p.PID
		f.Evidence["process"] = p.Comm
		f.Evidence["pids"] = pidList(c.procs)
		f.Evidence["uid"] = strconv.Itoa(p.UID)
		if cmd := strings.Join(p.Cmdline, " "); cmd != "" {
			f.Evidence["command"] = heur.Truncate(cmd, 160)
		}
		if strings.HasPrefix(c.prog, "comm:") {
			who = p.Comm
		} else {
			f.Path = p.Exe
		}
		f.Verify = fmt.Sprintf("sudo ss -tnp 'dport = :%d'; sudo ls -l /proc/%d/exe; sudo cat /proc/%d/cmdline | tr '\\0' ' '; echo", c.port, p.PID, p.PID)
		why = r.markers(p)
		if r.foreign(p) {
			f.Evidence["container"] = "yes (path inside the container's file system)"
		}
	} else {
		f.Verify = fmt.Sprintf("sudo ss -tnpe 'dport = :%d'", c.port)
	}
	f.Title = fmt.Sprintf("%s is connected to port %d, a port used by mining pools", who, c.port)
	f.Reason = fmt.Sprintf("Port %d is commonly used by cryptocurrency mining pools (%s). Miners are the most common payload on hacked servers.", c.port, c.label)
	if len(why) > 0 {
		f.Severity = check.Suspicious
		f.Evidence["indicators"] = strings.Join(why, "; ")
		f.Title = fmt.Sprintf("%s looks like a cryptocurrency miner: connected to mining port %d", who, c.port)
		f.Reason = fmt.Sprintf("The program is connected to port %d, which mining pools use, and %s. Miners planted by intruders look exactly like this.", c.port, strings.Join(why, " and "))
		f.Benign = "Mining software you installed and run on purpose."
	}
	return f
}

// markers lists what makes a process connected to a mining port look like
// a miner: an unpackaged or temporary program, or a pool on its command
// line or in its environment.
func (r *run) markers(p *sysview.Process) []string {
	var why []string
	exe := p.Exe
	switch {
	case exe == "":
	case heur.IsTempPath(exe):
		why = append(why, "it runs from a temporary directory")
	case heur.IsHiddenPath(exe):
		why = append(why, "it runs from a hidden directory")
	case p.ExeDeleted:
		why = append(why, "its program file was deleted after it started")
	case !r.foreign(p) && r.ctx.Pkg.Known() && !r.ctx.Pkg.Owned(exe) && r.exists(exe):
		why = append(why, "no installed package owns its program")
	}
	if refs := r.poolRefs(p.Cmdline); len(refs) > 0 {
		why = append(why, "its command line names "+strings.Join(refs, ", "))
	} else if refs := r.poolRefs(r.environ(p.PID)); len(refs) > 0 {
		why = append(why, "its environment names "+strings.Join(refs, ", "))
	}
	return why
}

// cmdFinding records a process whose command line names a pool.
func (r *run) cmdFinding(m map[string]*check.Finding, p *sysview.Process, refs []string) {
	prog := progName(p)
	key := "cmd:" + prog + " " + strings.Join(refs, ",")
	if f := m[key]; f != nil {
		if n := strings.Count(f.Evidence["pids"], ",") + 1; n < maxList {
			f.Evidence["pids"] += ", " + strconv.Itoa(p.PID)
		} else if n == maxList {
			f.Evidence["pids"] += ", …"
		}
		return
	}
	who := p.Comm
	f := &check.Finding{
		Severity: check.Suspicious,
		Key:      key,
		PID:      p.PID,
		Title:    fmt.Sprintf("Process %s was started with cryptocurrency miner settings: %s", strconv.Quote(who), strings.Join(refs, ", ")),
		Reason:   "The command line names a mining pool, a wallet address or options only mining software uses. Miners planted by intruders are started exactly like this, often under a harmless-looking name.",
		Verify:   fmt.Sprintf("sudo ls -l /proc/%d/exe; sudo cat /proc/%d/cmdline | tr '\\0' ' '; echo", p.PID, p.PID),
		Benign:   "Mining software you installed and run on purpose.",
		Evidence: map[string]string{
			"process":   p.Comm,
			"pids":      strconv.Itoa(p.PID),
			"uid":       strconv.Itoa(p.UID),
			"command":   heur.Truncate(strings.Join(p.Cmdline, " "), 160),
			"indicator": strings.Join(refs, ", "),
		},
	}
	if !strings.HasPrefix(prog, "comm:") {
		f.Path = p.Exe
		f.Evidence["program"] = p.Exe
	}
	m[key] = f
}

// poolRefs returns the pools named in args: stratum URLs, and listed pool
// domains used as an address (with a scheme, with a port, or as the value
// of a pool option such as -o). A domain merely mentioned (grep
// supportxmr.com log) is not counted.
func (r *run) poolRefs(args []string) []string {
	var out []string
	add := func(s string) {
		for _, x := range out {
			if x == s {
				return
			}
		}
		out = append(out, s)
	}
	var toks []string
	for _, a := range args {
		toks = append(toks, strings.FieldsFunc(a, func(c rune) bool {
			return c == ' ' || c == '\t' || c == '\n' || c == '"' || c == '\'' || c == ',' || c == ';' || c == '=' || c == '@'
		})...)
	}
	for i, t := range toks {
		if wallet(t) {
			add("a Monero wallet address")
		}
		if minerFlags[t] {
			add("miner option " + t)
		} else if i > 0 && (toks[i-1] == "--algo" || toks[i-1] == "-a" || toks[i-1] == "--coin") && minerAlgos[strings.ToLower(t)] {
			add("miner option " + toks[i-1] + " " + strings.ToLower(t))
		}
		host, scheme := t, false
		if m := stratumRe.FindStringIndex(t); m != nil {
			add(strings.ToLower(strings.TrimSuffix(t[m[0]:m[1]], "://")) + " URL")
			host, scheme = t[m[1]:], true
		} else if j := strings.Index(t, "://"); j > 0 {
			host, scheme = t[j+3:], true
		}
		if j := strings.IndexAny(host, "/?#"); j >= 0 {
			host = host[:j]
		}
		if !hostRe.MatchString(host) {
			continue
		}
		name, _, hasPort := strings.Cut(host, ":")
		d, ok := r.ctx.IOC.MatchDomain(name)
		if !ok {
			continue
		}
		if scheme || hasPort || (i > 0 && poolFlags[toks[i-1]]) {
			add("pool " + d)
		}
	}
	return out
}

// wallet reports whether a token contains a Monero wallet address. Hex
// strings (one letter case) never count.
func wallet(t string) bool {
	m := walletRe.FindStringSubmatch(t)
	return m != nil && strings.ContainsAny(m[1], "ABCDEFGHJKLMNPQRSTUVWXYZ") && strings.ContainsAny(m[1], "abcdefghijkmnopqrstuvwxyz")
}

// environ reads a process's environment (capped) as separate variables.
func (r *run) environ(pid int) []string {
	f, err := os.Open(r.ctx.Proc.File(strconv.Itoa(pid) + "/environ"))
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxEnviron))
	if err != nil {
		return nil
	}
	var out []string
	for _, v := range bytes.Split(b, []byte{0}) {
		if len(v) > 0 {
			out = append(out, string(v))
		}
	}
	return out
}

// process reads and caches a process; nil when it is gone.
func (r *run) process(pid int) *sysview.Process {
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

// progName is the program identity used in keys.
func progName(p *sysview.Process) string {
	if p.Exe != "" {
		return p.Exe
	}
	return "comm:" + p.Comm
}

// exists reports whether p is a regular file in the scanned root.
func (r *run) exists(p string) bool {
	st, err := r.ctx.Root.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// foreign reports whether pr runs in another mount namespace than PID 1
// (a container), so its paths are not paths of the scanned root.
func (r *run) foreign(pr *sysview.Process) bool {
	if r.refNS == "" {
		return false
	}
	ns := r.mountNS(pr.PID)
	return ns != "" && ns != r.refNS
}

func (r *run) mountNS(pid int) string {
	if ns, ok := r.nsMemo[pid]; ok {
		return ns
	}
	l, err := os.Readlink(r.ctx.Proc.File(strconv.Itoa(pid) + "/ns/mnt"))
	if err != nil {
		l = ""
	}
	r.nsMemo[pid] = l
	return l
}

func remoteList(m map[netip.AddrPort]string) string {
	var s []string
	for a, st := range m {
		x := a.String()
		if st != "ESTABLISHED" {
			x += " (" + strings.ToLower(st) + ")"
		}
		s = append(s, x)
	}
	sort.Strings(s)
	if len(s) > maxList {
		s = append(s[:maxList], fmt.Sprintf("… (%d connections)", len(m)))
	}
	return strings.Join(s, ", ")
}

func pidList(ps []*sysview.Process) string {
	var s []string
	for i, p := range ps {
		if i == maxList {
			s = append(s, fmt.Sprintf("… (%d processes)", len(ps)))
			break
		}
		s = append(s, strconv.Itoa(p.PID))
	}
	return strings.Join(s, ", ")
}

func hasProc(ps []*sysview.Process, pid int) bool {
	for _, p := range ps {
		if p.PID == pid {
			return true
		}
	}
	return false
}
