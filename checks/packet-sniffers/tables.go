package packetsniffers

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

const (
	// maxTable caps how much of one /proc/net file is read.
	maxTable = 8 << 20
	// maxNamespaces caps how many network namespaces besides the host's
	// are read (one per container).
	maxNamespaces = 256
	// initPIDNS is the link text of the first PID namespace of a machine;
	// the kernel gives it a fixed number (PROC_PID_INIT_INO).
	initPIDNS = "pid:[4026531836]"
)

// Socket families.
const (
	famPacket = "packet" // AF_PACKET: whole frames, below the firewall
	famRaw    = "raw"    // AF_INET SOCK_RAW
	famRaw6   = "raw6"   // AF_INET6 SOCK_RAW
)

// Packet socket types (the "Type" column of /proc/net/packet).
const (
	sockDgram  = 2
	sockRaw    = 3
	sockPacket = 10 // obsolete SOCK_PACKET, still used by old sniffers
)

// ethAll is ETH_P_ALL: every frame of every protocol.
const ethAll = 0x0003

// sock is one raw or packet socket.
type sock struct {
	family string
	typ    int    // packet sockets: SOCK_RAW, SOCK_DGRAM or SOCK_PACKET
	proto  uint64 // packet: Ethernet protocol; raw: IP protocol number
	uid    int
	inode  uint64
	// otherNS is true for a socket of another network namespace than
	// PID 1's (a container's network).
	otherNS bool
}

// kind is the stable name of what the socket receives ("packet/raw/0003",
// "raw/1"); it goes into fingerprints.
func (s sock) kind() string {
	if s.family == famPacket {
		return fmt.Sprintf("packet/%s/%04x", typeName(s.typ), s.proto)
	}
	return s.family + "/" + strconv.FormatUint(s.proto, 10)
}

// all reports whether the socket receives every frame (ETH_P_ALL).
func (s sock) all() bool { return s.family == famPacket && s.proto == ethAll }

func typeName(t int) string {
	switch t {
	case sockDgram:
		return "dgram"
	case sockRaw:
		return "raw"
	case sockPacket:
		return "packet"
	}
	return strconv.Itoa(t)
}

var etherNames = map[uint64]string{
	0x0000: "not bound to a protocol yet",
	ethAll: "all traffic (ETH_P_ALL)",
	0x0800: "IPv4",
	0x0806: "ARP",
	0x86dd: "IPv6",
	0x8100: "VLAN",
	0x8809: "LACP",
	0x888e: "802.1X / Wi-Fi authentication (EAPOL)",
	0x88cc: "LLDP (switch discovery)",
	0x88f7: "PTP (time synchronisation)",
}

var ipNames = map[uint64]string{
	1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6",
	89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP", 255: "any IP protocol",
}

// describe says in words what the socket receives.
func (s sock) describe() string {
	if s.family == famPacket {
		n, ok := etherNames[s.proto]
		if !ok {
			n = fmt.Sprintf("Ethernet protocol 0x%04x", s.proto)
		}
		return "packet socket: " + n
	}
	n, ok := ipNames[s.proto]
	if !ok {
		n = "IP protocol " + strconv.FormatUint(s.proto, 10)
	}
	if s.family == famRaw6 {
		return "raw IPv6 socket: " + n
	}
	return "raw IP socket: " + n
}

// parsePacket parses /proc/net/packet:
//
//	sk               RefCnt Type Proto  Iface R Rmem   User   Inode
//	0000000000000000 3      3    0003   2     1 0      0      12345
func parsePacket(b []byte) []sock {
	var out []sock
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 9 || f[0] == "sk" {
			continue
		}
		typ, err1 := strconv.Atoi(f[2])
		proto, err2 := strconv.ParseUint(f[3], 16, 16)
		uid, err3 := strconv.Atoi(f[7])
		inode, err4 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		out = append(out, sock{family: famPacket, typ: typ, proto: proto, uid: uid, inode: inode})
	}
	return out
}

// parseRaw parses /proc/net/raw and raw6, which have the layout of
// /proc/net/udp with the IP protocol number in place of the local port.
func parseRaw(family string, b []byte) []sock {
	rows, _ := sysview.ParseNetFile(family, b)
	out := make([]sock, 0, len(rows))
	for _, r := range rows {
		out = append(out, sock{family: family, proto: uint64(r.Local.Port()), uid: r.UID, inode: r.Inode})
	}
	return out
}

// netTable is the /proc/.../net directory of one network namespace.
type netTable struct {
	dir     string
	otherNS bool
}

// tables returns the net directory of the host's network namespace (PID
// 1's view when readable, else spoor's own) and of every other network
// namespace a process lives in. Namespaces can only be told apart as root.
func tables(ctx *check.Context) []netTable {
	p := ctx.Proc
	host := p.File("net")
	if _, err := os.Stat(p.File("1/net/packet")); err == nil {
		host = p.File("1/net")
	}
	out := []netTable{{dir: host}}
	ref, err := os.Readlink(p.File("1/ns/net"))
	if err != nil || ref == "" {
		return out
	}
	pids, _ := p.PIDs()
	seen := map[string]bool{ref: true}
	for _, pid := range pids {
		ns, err := os.Readlink(p.File(strconv.Itoa(pid) + "/ns/net"))
		if err != nil || ns == "" || seen[ns] {
			continue
		}
		seen[ns] = true
		if len(out) > maxNamespaces {
			ctx.Note("packet-sniffers: more than %d network namespaces; the rest were not read", maxNamespaces)
			break
		}
		out = append(out, netTable{dir: p.File(strconv.Itoa(pid) + "/net"), otherNS: true})
	}
	return out
}

// readSockets reads the packet and raw sockets of every table. ok is false
// when not even the host's packet socket list could be read.
func readSockets(ctx *check.Context) (socks []sock, ok bool) {
	seen := map[uint64]bool{}
	for i, t := range tables(ctx) {
		for _, name := range []string{famPacket, famRaw, famRaw6} {
			b, err := readLimited(filepath.Join(t.dir, name), maxTable)
			if err != nil {
				continue
			}
			if i == 0 && name == famPacket {
				ok = true
			}
			var rows []sock
			if name == famPacket {
				rows = parsePacket(b)
			} else {
				rows = parseRaw(name, b)
			}
			for _, s := range rows {
				// Sockets opened inside the kernel have no inode;
				// no process can hold them.
				if s.inode == 0 || seen[s.inode] {
					continue
				}
				seen[s.inode] = true
				s.otherNS = t.otherNS
				socks = append(socks, s)
			}
		}
	}
	return socks, ok
}

func readLimited(p string, n int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}

// inInitPIDNamespace reports whether the process view is the machine's
// own (first) PID namespace, where every process of the machine is
// visible. Inside a container a socket of the shared network may belong to
// a process outside, so "no process holds it" means nothing there.
func inInitPIDNamespace(p *sysview.Proc) bool {
	l, err := os.Readlink(p.File("self/ns/pid"))
	return err == nil && l == initPIDNS
}
