package packetsniffers

import (
	"errors"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

const (
	// maxBPFPerProc caps how many BPF descriptors of one process are
	// read in detail (an agent may hold thousands of maps).
	maxBPFPerProc = 512
	// maxFdinfo caps the size of one fdinfo file.
	maxFdinfo = 16 << 10
)

// bpfProg is one loaded eBPF program a process holds a descriptor of.
type bpfProg struct {
	typ int // prog_type from fdinfo, -1 when unreadable
	id  string
	tag string
}

// held is what one process holds open.
type held struct {
	socks []uint64  // inodes of raw and packet sockets
	progs []bpfProg // anon_inode:bpf-prog
	links []string  // anon_inode:bpf_link, by link_type ("" unreadable)
	maps  int       // anon_inode:bpf-map
	more  int       // BPF descriptors beyond maxBPFPerProc
}

func (h *held) bpf() bool { return len(h.progs) > 0 || len(h.links) > 0 || h.maps > 0 || h.more > 0 }

// fdView is the result of one pass over /proc/*/fd.
type fdView struct {
	byPID map[int]*held
	// owners maps a socket inode to the PIDs holding it, ascending.
	owners map[uint64][]int
	// unreadable counts processes whose descriptors could not be read
	// (spoor is not root, or root without CAP_SYS_PTRACE).
	unreadable int
}

// scanFDs reads the descriptor links of every process once, keeping the
// sockets in wanted and every BPF object. Nothing is opened but the small
// fdinfo text files of BPF descriptors.
func scanFDs(ctx *check.Context, wanted map[uint64]bool) *fdView {
	v := &fdView{byPID: map[int]*held{}, owners: map[uint64][]int{}}
	pids, _ := ctx.Proc.PIDs()
	for i, pid := range pids {
		if i%128 == 0 && ctx.Err() != nil {
			break
		}
		dir := ctx.Proc.File(strconv.Itoa(pid))
		ents, err := os.ReadDir(dir + "/fd")
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				v.unreadable++
			}
			continue
		}
		h := &held{}
		denied := false
		nbpf := 0
		for _, e := range ents {
			l, err := os.Readlink(dir + "/fd/" + e.Name())
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					denied = true
					break
				}
				continue
			}
			switch {
			case strings.HasPrefix(l, "socket:["):
				ino, err := strconv.ParseUint(strings.TrimSuffix(l[len("socket:["):], "]"), 10, 64)
				if err == nil && wanted[ino] && !containsU64(h.socks, ino) {
					h.socks = append(h.socks, ino)
					v.owners[ino] = append(v.owners[ino], pid)
				}
			case strings.HasPrefix(l, "anon_inode:bpf"):
				if nbpf++; nbpf > maxBPFPerProc {
					h.more++
					continue
				}
				info := readFdinfo(dir + "/fdinfo/" + e.Name())
				switch strings.TrimPrefix(l, "anon_inode:") {
				case "bpf-prog":
					h.progs = append(h.progs, bpfProg{typ: atoiOr(info["prog_type"], -1), id: info["prog_id"], tag: info["prog_tag"]})
				case "bpf-map":
					h.maps++
				case "bpf_link", "bpf-link":
					h.links = append(h.links, info["link_type"])
				default:
					// bpf-btf, bpf-token: type data, not code.
				}
			}
		}
		if denied {
			v.unreadable++
			continue
		}
		if len(h.socks) > 0 || h.bpf() {
			v.byPID[pid] = h
		}
	}
	for _, p := range v.owners {
		sort.Ints(p)
	}
	return v
}

// readFdinfo parses the "key:\tvalue" lines of a /proc/PID/fdinfo file.
func readFdinfo(p string) map[string]string {
	out := map[string]string{}
	b, err := readLimited(p, maxFdinfo)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, val, ok := strings.Cut(line, ":")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
	}
	return out
}

func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 1<<16 {
		return def
	}
	return n
}

func containsU64(s []uint64, v uint64) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
