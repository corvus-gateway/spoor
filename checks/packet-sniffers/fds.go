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
	// maxThreadsPerProc caps how many per-thread tables of one process
	// are read, and maxThreadLinks how many descriptor links in
	// per-thread tables in one pass (about two seconds of work).
	maxThreadsPerProc = 4096
	maxThreadLinks    = 2_000_000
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
	nbpf  int       // BPF descriptors seen
	// tid is the thread whose table showed what the main thread's did
	// not (0: everything is in the main thread's table).
	tid int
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
	// truncated: more links in per-thread tables than maxThreadLinks.
	truncated bool
}

// scanFDs reads the descriptor links of every process once, keeping the
// sockets in wanted and every BPF object. Nothing is opened but the small
// fdinfo text files of BPF descriptors.
//
// /proc/PID/fd is the table of the main thread. Two cases hide a
// descriptor from it, and both are looked at through /proc/PID/task/TID/fd:
//
//   - the main thread has exited while other threads run on (ps shows the
//     process as "<defunct>"): its table is empty, so the first thread
//     that still has one is read instead, always;
//   - a thread was created with its own table (clone without CLONE_FILES):
//     with deep set, the tables of all threads are searched for the wanted
//     sockets. The caller asks for this only when a socket has no holder.
func scanFDs(ctx *check.Context, wanted map[uint64]bool, deep bool) *fdView {
	v := &fdView{byPID: map[int]*held{}, owners: map[uint64][]int{}}
	pids, _ := ctx.Proc.PIDs()
	budget := maxThreadLinks
	for i, pid := range pids {
		if i%128 == 0 && ctx.Err() != nil {
			break
		}
		dir := ctx.Proc.File(strconv.Itoa(pid))
		h := &held{}
		n, err := v.table(dir, pid, h, wanted, false)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				v.unreadable++
			}
			continue
		}
		denied := false
		if n == 0 || deep {
			empty := n == 0
			for _, tid := range threadIDs(dir, pid) {
				if budget <= 0 {
					v.truncated = true
					break
				}
				before := len(h.socks)
				tn, err := v.table(dir+"/task/"+strconv.Itoa(tid), pid, h, wanted, !empty)
				budget -= tn + 1
				if err != nil {
					if !errors.Is(err, fs.ErrNotExist) {
						denied = true
						break
					}
					continue
				}
				if empty && tn > 0 {
					// The table that stands in for the main thread's.
					empty = false
					if h.tid == 0 && (len(h.socks) > 0 || h.bpf()) {
						h.tid = tid
					}
					if !deep {
						break
					}
					continue
				}
				if len(h.socks) > before && h.tid == 0 {
					h.tid = tid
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

// table reads one table of open files (base is /proc/PID or
// /proc/PID/task/TID) into h and returns how many descriptors it has.
// With socksOnly, BPF objects are skipped: the table is searched only for
// sockets the main thread's table does not show.
func (v *fdView) table(base string, pid int, h *held, wanted map[uint64]bool, socksOnly bool) (int, error) {
	ents, err := os.ReadDir(base + "/fd")
	if err != nil {
		return 0, err
	}
	for _, e := range ents {
		l, err := os.Readlink(base + "/fd/" + e.Name())
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return 0, err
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
		case socksOnly:
		case strings.HasPrefix(l, "anon_inode:bpf"):
			if h.nbpf++; h.nbpf > maxBPFPerProc {
				h.more++
				continue
			}
			info := readFdinfo(base + "/fdinfo/" + e.Name())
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
	return len(ents), nil
}

// threadIDs lists the threads of a process other than the main thread,
// ascending, at most maxThreadsPerProc.
func threadIDs(dir string, pid int) []int {
	ents, err := os.ReadDir(dir + "/task")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		tid, err := strconv.Atoi(e.Name())
		if err != nil || tid <= 0 || tid == pid {
			continue
		}
		out = append(out, tid)
	}
	sort.Ints(out)
	if len(out) > maxThreadsPerProc {
		out = out[:maxThreadsPerProc]
	}
	return out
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
