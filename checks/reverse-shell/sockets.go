package reverseshell

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

const (
	// maxNetFile caps one /proc/PID/net table.
	maxNetFile = 64 << 20
	// maxRelayFDs caps how many descriptors of one relay tool are read.
	maxRelayFDs = 4096
)

// sockKind says what a socket inode turned out to be.
type sockKind int

const (
	sockUnknown sockKind = iota // in no table that was read
	sockUnix                    // a Unix socket (socketpair, journal stream)
	sockInet                    // TCP or UDP, IPv4 or IPv6
)

// nsTables are the socket tables of one network namespace.
type nsTables struct {
	inet map[uint64]sysview.Socket
	unix map[uint64]bool
	// listen holds the TCP ports that have a listener.
	listen map[uint16]bool
}

// resolver turns socket inodes into addresses. A socket is listed in the
// tables of the network namespace it was created in, so the tables of the
// process's own namespace (/proc/PID/net) are read first; a socket that is
// in none of them is looked for in every other namespace that has a
// process, because a process keeps its connections when it moves to a new
// namespace (unshare -n) and would otherwise hide them that way.
type resolver struct {
	ctx    *check.Context
	tables map[string]*nsTables // by namespace link, or by directory
	keyOf  map[int]string
	all    bool
}

func newResolver(ctx *check.Context) *resolver {
	return &resolver{ctx: ctx, tables: map[string]*nsTables{}, keyOf: map[int]string{}}
}

// tablesOf returns the tables of the network namespace of pid.
func (r *resolver) tablesOf(pid int) *nsTables {
	if k, ok := r.keyOf[pid]; ok {
		return r.tables[k]
	}
	base := r.ctx.Proc.File(strconv.Itoa(pid))
	dir := base + "/net"
	if _, err := os.Stat(dir + "/tcp"); err != nil {
		// No per-process view (an old kernel, a fixture): the reader's.
		dir = r.ctx.Proc.File("net")
	}
	key, err := os.Readlink(base + "/ns/net")
	if err != nil || key == "" {
		key = dir
	}
	r.keyOf[pid] = key
	if t := r.tables[key]; t != nil {
		return t
	}
	t := readTables(dir)
	r.tables[key] = t
	return t
}

func readTables(dir string) *nsTables {
	t := &nsTables{inet: map[uint64]sysview.Socket{}, unix: map[uint64]bool{}, listen: map[uint16]bool{}}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := readLimited(dir+"/"+proto, maxNetFile)
		if err != nil {
			continue
		}
		socks, _ := sysview.ParseNetFile(proto, b)
		for _, s := range socks {
			if s.Inode != 0 {
				t.inet[s.Inode] = s
			}
			if s.State == "LISTEN" {
				t.listen[s.Local.Port()] = true
			}
		}
	}
	if b, err := readLimited(dir+"/unix", maxNetFile); err == nil {
		// Num RefCount Protocol Flags Type St Inode Path
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 7 {
				continue
			}
			if ino, err := strconv.ParseUint(f[6], 10, 64); err == nil && ino != 0 {
				t.unix[ino] = true
			}
		}
	}
	return t
}

// lookup resolves socket inode ino held by pid. The returned tables are
// the ones the socket was found in.
func (r *resolver) lookup(pid int, ino uint64) (sysview.Socket, sockKind, *nsTables) {
	t := r.tablesOf(pid)
	if s, ok := t.inet[ino]; ok {
		return s, sockInet, t
	}
	if t.unix[ino] {
		return sysview.Socket{}, sockUnix, t
	}
	r.loadAll()
	for _, o := range r.tables {
		if o == t {
			continue
		}
		if s, ok := o.inet[ino]; ok {
			return s, sockInet, o
		}
		if o.unix[ino] {
			return sysview.Socket{}, sockUnix, o
		}
	}
	return sysview.Socket{}, sockUnknown, nil
}

// loadAll reads the tables of every network namespace that has a process.
func (r *resolver) loadAll() {
	if r.all {
		return
	}
	r.all = true
	pids, _ := r.ctx.Proc.PIDs()
	for i, pid := range pids {
		if i%256 == 0 && r.ctx.Err() != nil {
			return
		}
		r.tablesOf(pid)
	}
}

// socketInode parses a descriptor link ("socket:[12345]").
func socketInode(link string) (uint64, bool) {
	if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
		return 0, false
	}
	ino, err := strconv.ParseUint(link[len("socket:["):len(link)-1], 10, 64)
	return ino, err == nil
}

// connected reports whether s can carry a session: a TCP socket that is
// not a listener (FastCGI programs and inetd "wait" services get the
// listening socket as standard input), or a UDP socket with a peer (inetd
// datagram services get an unconnected one).
func connected(s sysview.Socket) bool {
	if s.State == "LISTEN" || !s.Remote.IsValid() {
		return false
	}
	return s.Remote.Port() != 0 && !s.Remote.Addr().IsUnspecified()
}

// inetSockets lists the connected TCP and UDP sockets among all open
// files of pid (used for relay tools, whose connection is not on stdio).
func (r *resolver) inetSockets(pid int) []conn {
	dir := r.ctx.Proc.File(strconv.Itoa(pid) + "/fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	if len(ents) > maxRelayFDs {
		ents = ents[:maxRelayFDs]
	}
	var out []conn
	seen := map[uint64]bool{}
	for _, e := range ents {
		l, err := os.Readlink(dir + "/" + e.Name())
		if err != nil {
			continue
		}
		ino, ok := socketInode(l)
		if !ok || seen[ino] {
			continue
		}
		seen[ino] = true
		if s, k, t := r.lookup(pid, ino); k == sockInet && connected(s) {
			out = append(out, conn{sock: s, tables: t})
		}
	}
	return out
}

func readLimited(p string, n int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}
