package packetsniffers

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

// progTypes are the kernel's eBPF program types (enum bpf_prog_type), as
// the number in the prog_type line of /proc/PID/fdinfo/N.
var progTypes = []string{
	"unspec", "socket_filter", "kprobe", "sched_cls", "sched_act", "tracepoint", "xdp", "perf_event",
	"cgroup_skb", "cgroup_sock", "lwt_in", "lwt_out", "lwt_xmit", "sock_ops", "sk_skb", "cgroup_device",
	"sk_msg", "raw_tracepoint", "cgroup_sock_addr", "lwt_seg6local", "lirc_mode2", "sk_reuseport",
	"flow_dissector", "cgroup_sysctl", "raw_tracepoint_writable", "cgroup_sockopt", "tracing",
	"struct_ops", "ext", "lsm", "sk_lookup", "syscall", "netfilter",
}

// cgroupTypes are program types that are attached to a control group to
// restrict what the processes in it may do (devices, addresses, socket
// options). Container runtimes and service managers load them for every
// container and service; they do not see the machine's other traffic.
var cgroupTypes = map[string]bool{
	"cgroup_skb": true, "cgroup_sock": true, "cgroup_device": true,
	"cgroup_sock_addr": true, "cgroup_sysctl": true, "cgroup_sockopt": true,
}

func progTypeName(t int) string {
	if t >= 0 && t < len(progTypes) {
		return progTypes[t]
	}
	if t < 0 {
		return "unknown"
	}
	return "type " + strconv.Itoa(t)
}

// bpfSummary is what the processes of one program hold together.
type bpfSummary struct {
	types map[string]int // program type -> count
	links map[string]int // link type -> count ("unknown" when unreadable)
	maps  int
	more  int
	ids   []string
}

func newBPFSummary() *bpfSummary {
	return &bpfSummary{types: map[string]int{}, links: map[string]int{}}
}

func (s *bpfSummary) add(h *held) {
	for _, p := range h.progs {
		s.types[progTypeName(p.typ)]++
		if p.id != "" && len(s.ids) < 8 {
			s.ids = append(s.ids, p.id)
		}
	}
	for _, l := range h.links {
		if l == "" {
			l = "unknown"
		}
		s.links[l]++
	}
	s.maps += h.maps
	s.more += h.more
}

// cgroupOnly reports whether everything held is of the control group
// kind: at least one program or link, none of another type, and no maps
// beyond what such programs use.
func (s *bpfSummary) cgroupOnly() bool {
	if len(s.types)+len(s.links) == 0 || s.more > 0 {
		return false
	}
	for t := range s.types {
		if !cgroupTypes[t] {
			return false
		}
	}
	for l := range s.links {
		if l != "cgroup" {
			return false
		}
	}
	return true
}

// counts formats "kprobe x2, xdp x1", sorted.
func counts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		keys[i] = fmt.Sprintf("%s x%d", k, m[k])
	}
	return strings.Join(keys, ", ")
}

// describe says what is held, for titles and evidence.
func (s *bpfSummary) describe() string {
	var parts []string
	if len(s.types) > 0 {
		parts = append(parts, "programs: "+counts(s.types))
	}
	if len(s.links) > 0 {
		parts = append(parts, "links: "+counts(s.links))
	}
	if s.maps > 0 {
		parts = append(parts, fmt.Sprintf("maps: %d", s.maps))
	}
	if s.more > 0 {
		parts = append(parts, fmt.Sprintf("and %d more objects", s.more))
	}
	return strings.Join(parts, "; ")
}

const (
	// maxPins caps how many entries under /sys/fs/bpf are walked.
	maxPins = 4000
	// maxPinFindings caps how many entries of /sys/fs/bpf are listed.
	maxPinFindings = 200
	// maxPinDepth caps how deep the walk goes.
	maxPinDepth = 8
)

// pinned lists what is pinned in the BPF file system, one Info finding per
// entry of /sys/fs/bpf. A pinned program stays loaded when the process
// that loaded it has exited. What a pinned object is (a program or only a
// table, and of which type) cannot be read without asking the kernel
// through bpf(), which spoor does not do; so these are listed, not graded.
func (r *run) pinned() []check.Finding {
	sys := r.ctx.Proc.SysPath()
	if sys == "" {
		return nil
	}
	base := filepath.Join(sys, "fs", "bpf")
	ents, err := os.ReadDir(base)
	if err != nil {
		if os.IsPermission(err) {
			r.ctx.Note("packet-sniffers: /sys/fs/bpf could not be read (spoor needs root); pinned BPF objects were not listed")
		}
		return nil
	}
	var out []check.Finding
	budget := maxPins
	for _, e := range ents {
		if budget <= 0 || len(out) >= maxPinFindings {
			r.ctx.Note("packet-sniffers: /sys/fs/bpf has very many entries (%d at the top); only the first %d were listed", len(ents), len(out))
			break
		}
		guest := "/sys/fs/bpf/" + e.Name()
		n := 1
		if e.IsDir() {
			n = countFiles(filepath.Join(base, e.Name()), 1, &budget)
			if n == 0 {
				continue // an empty directory pins nothing
			}
		}
		budget--
		f := check.Finding{
			Severity:    check.Info,
			Key:         "pin:" + guest,
			Path:        guest,
			Title:       fmt.Sprintf("BPF objects are pinned at %s (%d)", guest, n),
			Reason:      "Listed so that new pinned BPF objects are noticed. A program pinned here stays loaded in the kernel after the process that loaded it has exited.",
			Verify:      "sudo ls -laR " + check.Quote(guest) + "; sudo bpftool prog show",
			Benign:      "snapd (/sys/fs/bpf/snap), Cilium and Calico (tc, cilium, calico), libxdp (xdp, dispatch-*) and systemd pin their objects here.",
			Evidence:    map[string]string{"objects": strconv.Itoa(n)},
			Fingerprint: "",
		}
		if st, err := e.Info(); err == nil {
			f.Evidence["created"] = st.ModTime().UTC().Format("2006-01-02 15:04:05 UTC")
		}
		out = append(out, f)
	}
	return out
}

// countFiles counts the non-directory entries below dir.
func countFiles(dir string, depth int, budget *int) int {
	if depth > maxPinDepth || *budget <= 0 {
		return 0
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if *budget--; *budget <= 0 {
			break
		}
		if e.IsDir() {
			n += countFiles(filepath.Join(dir, e.Name()), depth+1, budget)
		} else {
			n++
		}
	}
	return n
}

// kernelBPFSettings reads the kernel switches that say who may load BPF
// programs, as context for a graded finding.
func (r *run) kernelBPFSettings() string {
	var parts []string
	for _, s := range []struct{ file, name string }{
		{"sys/kernel/unprivileged_bpf_disabled", "unprivileged_bpf_disabled"},
		{"sys/net/core/bpf_jit_enable", "bpf_jit_enable"},
		{"sys/net/core/bpf_jit_harden", "bpf_jit_harden"},
		{"sys/kernel/tainted", "tainted"},
	} {
		b, err := readLimited(r.ctx.Proc.File(s.file), 64)
		if err != nil {
			continue
		}
		if v := strings.TrimSpace(string(b)); v != "" && len(v) <= 20 {
			parts = append(parts, s.name+"="+v)
		}
	}
	return strings.Join(parts, " ")
}
