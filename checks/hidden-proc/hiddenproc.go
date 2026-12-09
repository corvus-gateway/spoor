// Package hiddenproc implements the "hidden-proc" check: processes hidden
// from the process list.
//
// Rootkits hide their processes in two ways:
//
//   - kernel rootkits (Diamorphine, Reptile, ...) filter the /proc directory
//     listing inside the kernel. The process still answers when it is asked
//     for by number, so spoor asks the kernel about every possible PID and
//     compares the answer with the listing;
//   - user-space rootkits (libprocesshider and other LD_PRELOAD libraries,
//     usually installed through /etc/ld.so.preload) filter what the C
//     library returns to programs such as ps and top. spoor is a static Go
//     binary that reads /proc without the C library, so it is not affected;
//     it runs the system's ps and reports processes that ps does not show.
package hiddenproc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "hidden-proc" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "hidden-proc",
		Title:     "Processes hidden from the process list",
		Attack:    []string{"T1014"},
		Tier:      check.TierQuick,
		Watch:     nil,
		NeedsProc: true,
	}
}

const (
	// maxCandidates caps PIDs that answer but are not listed (threads are
	// such PIDs too; a busy server has a few thousand).
	maxCandidates = 200000
	// probeMargin is how far above the highest PID in use the probe looks.
	// PIDs are handed out upwards, so a hidden process has a PID at or
	// below the last PID handed out (ns_last_pid); the margin covers
	// processes started during the scan. Probing all of pid_max (4194304
	// on most 64-bit systems) cost about a second of CPU per run.
	probeMargin = 1024
	// fsProbeBudget bounds the time of the slower procfs probe.
	fsProbeBudget = 15 * time.Second
	// psTimeout bounds the ps run.
	psTimeout = 20 * time.Second
	// maxHash caps the size of a hidden process image that is hashed.
	maxHash = 128 << 20
)

// Run performs both cross-checks.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if ctx.Proc == nil {
		return nil, nil
	}
	var out []check.Finding
	pr := newProber(ctx)
	start := time.Now()
	hidden, err := hiddenPIDs(ctx, pr)
	if err != nil {
		ctx.Note("hidden-proc: PID probe skipped: %v", err)
	} else {
		ctx.Note("hidden-proc: probed PIDs 1-%d (%s) in %s", pr.upper, pr.kind, time.Since(start).Round(time.Millisecond))
	}
	for _, pid := range hidden {
		if f, ok := kernelHidden(ctx, pid); ok {
			out = append(out, f)
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if ctx.Root.IsLive() && ctx.Proc.Path() == "/proc" {
		if bin, err := psBinary(ctx); err != nil {
			ctx.Note("hidden-proc: ps comparison skipped: %v", err)
		} else {
			out = append(out, psCompare(ctx, func(c context.Context) ([]int, error) { return runPS(c, bin) })...)
		}
	}
	return dedupe(out), ctx.Err()
}

// prober answers whether a PID (process or thread) exists.
type prober struct {
	// list returns the PIDs in the procfs directory listing.
	list func() ([]int, error)
	// exists probes one PID.
	exists func(pid int) bool
	// upper is the highest PID to probe.
	upper int
	// budget limits the probe time (0 = none).
	budget time.Duration
	kind   string
}

// newProber picks the fastest correct probe. When the process view is the
// /proc of spoor's own PID namespace, getpriority(2) asks the kernel
// directly (about 0.2 µs per PID); it reads nothing and changes nothing.
// Otherwise (another procfs) each PID is looked up in the procfs, which is
// slower and therefore also time-bounded. Both probe PIDs 1 to
// probeUpper.
func newProber(ctx *check.Context) prober {
	upper := probeUpper(ctx)
	if ctx.Proc.Path() == "/proc" && ownPIDNamespace() {
		return prober{kind: "getpriority", list: ctx.Proc.PIDs, upper: upper, exists: func(pid int) bool {
			_, err := syscall.Getpriority(syscall.PRIO_PROCESS, pid)
			return err == nil || !errors.Is(err, syscall.ESRCH)
		}}
	}
	return prober{kind: "procfs", list: ctx.Proc.PIDs, upper: upper, budget: fsProbeBudget, exists: func(pid int) bool {
		_, err := os.Lstat(ctx.Proc.File(strconv.Itoa(pid)))
		return err == nil
	}}
}

// probeUpper is the highest PID to probe: the highest PID in use (listed,
// or last handed out) plus probeMargin, and never above pid_max. Only a
// hidden process that survived a wrap-around of the PID counter and has a
// higher PID than every other process could lie beyond it.
func probeUpper(ctx *check.Context) int {
	pidMax := readInt(ctx.Proc.File("sys/kernel/pid_max"))
	if pidMax <= 0 || pidMax > 1<<22 {
		pidMax = 1 << 22 // PID_MAX_LIMIT on 64-bit kernels
	}
	upper := highestPID(ctx) + probeMargin
	if upper > pidMax {
		upper = pidMax
	}
	return upper
}

// highestPID returns the larger of the last PID handed out and the highest
// listed PID.
func highestPID(ctx *check.Context) int {
	upper := readInt(ctx.Proc.File("sys/kernel/ns_last_pid"))
	if pids, err := ctx.Proc.PIDs(); err == nil && len(pids) > 0 && pids[len(pids)-1] > upper {
		upper = pids[len(pids)-1]
	}
	return upper
}

// ownPIDNamespace reports whether /proc belongs to spoor's PID namespace.
func ownPIDNamespace() bool {
	l, err := os.Readlink("/proc/self")
	return err == nil && l == strconv.Itoa(os.Getpid())
}

// hiddenPIDs returns processes that exist when asked for by number but are
// missing from two listings of the procfs directory taken before and after
// the probe (so short-lived processes do not count).
func hiddenPIDs(ctx *check.Context, pr prober) ([]int, error) {
	first, err := pr.list()
	if err != nil {
		return nil, err
	}
	listed := make(map[int]bool, len(first))
	for _, p := range first {
		listed[p] = true
	}
	start := time.Now()
	var cand []int
	for pid := 1; pid <= pr.upper; pid++ {
		if pid&0xffff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if pr.budget > 0 && time.Since(start) > pr.budget {
				ctx.Note("hidden-proc: PID probe stopped at %d of %d (time limit)", pid, pr.upper)
				break
			}
		}
		if listed[pid] || !pr.exists(pid) {
			continue
		}
		// Threads answer too; only thread group leaders are processes.
		if !isProcess(ctx, pid) {
			continue
		}
		cand = append(cand, pid)
		if len(cand) >= maxCandidates {
			break
		}
	}
	if len(cand) == 0 {
		return nil, nil
	}
	second, err := pr.list()
	if err != nil {
		return nil, err
	}
	for _, p := range second {
		listed[p] = true
	}
	var out []int
	for _, pid := range cand {
		if !listed[pid] && isProcess(ctx, pid) {
			out = append(out, pid)
		}
	}
	return out, nil
}

// isProcess reports whether /proc/PID/status is readable and PID is a
// thread group leader (Tgid == Pid), i.e. a process and not a thread.
func isProcess(ctx *check.Context, pid int) bool {
	b, err := readLimited(ctx.Proc.File(strconv.Itoa(pid)+"/status"), 64<<10)
	if err != nil {
		return false
	}
	tgid, pidField := -1, -2
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch k {
		case "Tgid":
			tgid, _ = strconv.Atoi(strings.TrimSpace(v))
		case "Pid":
			pidField, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return tgid == pidField && tgid == pid
}

// kernelHidden builds the finding for a PID hidden from the /proc listing.
func kernelHidden(ctx *check.Context, pid int) (check.Finding, bool) {
	p, err := ctx.Proc.Process(pid)
	if err != nil {
		return check.Finding{}, false
	}
	f := base(ctx, p)
	f.Key = "kernel-hidden:" + keyOf(p)
	f.Title = fmt.Sprintf("Process %s (PID %d) is hidden from the process list", label(p), pid)
	f.Reason = "The process exists, but the kernel leaves it out of the /proc directory listing, so ps, top and other tools cannot see it. Only a kernel-level rootkit does this."
	f.Benign = "None known on a normal server. Rarely, a security or tracing tool that hooks the kernel can cause it."
	f.Verify = fmt.Sprintf("ls /proc | grep -x %d; cat /proc/%d/status | head -5; sudo ls -l /proc/%d/exe; sudo cat /proc/%d/cmdline | tr '\\0' ' '; echo", pid, pid, pid, pid)
	return withIOC(ctx, f), true
}

// psCompare runs the system's ps and reports long-lived processes that
// spoor sees in /proc but ps does not list.
func psCompare(ctx *check.Context, run func(context.Context) ([]int, error)) []check.Finding {
	before, err := snapshot(ctx)
	if err != nil {
		ctx.Note("hidden-proc: ps comparison skipped: %v", err)
		return nil
	}
	psPIDs, err := run(ctx)
	if err != nil {
		ctx.Note("hidden-proc: ps comparison skipped: %v", err)
		return nil
	}
	if len(psPIDs) == 0 {
		ctx.Note("hidden-proc: ps comparison skipped: ps listed no processes")
		return nil
	}
	after, err := snapshot(ctx)
	if err != nil {
		ctx.Note("hidden-proc: ps comparison skipped: %v", err)
		return nil
	}
	seen := make(map[int]bool, len(psPIDs))
	for _, p := range psPIDs {
		seen[p] = true
	}
	var out []check.Finding
	pids := make([]int, 0, len(before))
	for pid := range before {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		b := before[pid]
		a, ok := after[pid]
		if !ok || a.StartTicks != b.StartTicks || seen[pid] {
			continue // short-lived, PID reused, or listed by ps
		}
		f := base(ctx, a)
		f.Key = "ps-hidden:" + keyOf(a)
		f.Title = fmt.Sprintf("Process %s (PID %d) is hidden from ps", label(a), pid)
		f.Reason = "The process runs, but the system's ps command does not show it. User-space rootkits (for example an LD_PRELOAD process hider listed in /etc/ld.so.preload) hide malware such as cryptocurrency miners this way."
		f.Benign = "Very rarely legitimate; a ps replaced by a wrapper script or a broken procps installation can cause it."
		f.Verify = fmt.Sprintf("ps -p %d -o pid,comm; ls -l /proc/%d/exe; cat /etc/ld.so.preload", pid, pid)
		out = append(out, withIOC(ctx, f))
	}
	return out
}

// snapshot reads the current processes by PID, without spoor itself.
func snapshot(ctx *check.Context) (map[int]*sysview.Process, error) {
	procs, err := ctx.Proc.Processes()
	if err != nil {
		return nil, err
	}
	self := 0
	if ctx.Proc.Path() == "/proc" {
		self = os.Getpid()
	}
	m := make(map[int]*sysview.Process, len(procs))
	for _, p := range procs {
		if p.PID != self {
			m[p.PID] = p
		}
	}
	return m, nil
}

// psBinary finds the system's ps. spoor runs it as root, so a ps whose
// contents differ from what its package installed is not run (a replaced
// ps is reported by the package verification checks instead).
func psBinary(ctx *check.Context) (string, error) {
	for _, p := range []string{"/bin/ps", "/usr/bin/ps"} {
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if ctx.Pkg.Known() {
			if res := ctx.Pkg.Verify(p); res.Status == pkgdb.Mismatch {
				return "", fmt.Errorf("%s differs from the file its package installed; not running it", p)
			}
		}
		return p, nil
	}
	return "", errors.New("no ps command installed")
}

// runPS runs "ps -e -o pid=" (bin) and parses the PIDs. This is the only
// external command spoor runs; it is executed with a fixed environment, so
// only system-wide preloads (/etc/ld.so.preload) apply to it, which is
// exactly what the comparison looks for.
func runPS(ctx context.Context, bin string) ([]int, error) {
	cctx, cancel := context.WithTimeout(ctx, psTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-e", "-o", "pid=")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Dir = "/"
	var stdout bytes.Buffer
	cmd.Stdout = &limitWriter{w: &stdout, n: 16 << 20}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", bin, err)
	}
	return parsePS(stdout.Bytes())
}

// parsePS parses one PID per line.
func parsePS(b []byte) ([]int, error) {
	var out []int
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		n, err := strconv.Atoi(line)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("unexpected ps output %q", heur.Truncate(line, 40))
		}
		out = append(out, n)
	}
	return out, nil
}

// limitWriter discards output beyond n bytes.
type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	q := p
	if len(q) > l.n {
		q = q[:l.n]
	}
	l.n -= len(q)
	if _, err := l.w.Write(q); err != nil {
		return 0, err
	}
	return len(p), nil
}

// base fills the fields shared by both kinds of finding.
func base(ctx *check.Context, p *sysview.Process) check.Finding {
	exe := p.Exe
	if p.ExeDeleted {
		exe += " (deleted)"
	}
	ev := map[string]string{"pid": strconv.Itoa(p.PID), "uid": strconv.Itoa(p.UID), "ppid": strconv.Itoa(p.PPID)}
	if exe != "" {
		ev["exe"] = exe
	}
	if c := commandEvidence(p.Cmdline); c != "" {
		ev["command"] = c
	}
	return check.Finding{Severity: check.Suspicious, Path: p.Exe, PID: p.PID, Evidence: ev}
}

// withIOC hashes the process image and upgrades the finding to Malicious
// on a known-malware match.
func withIOC(ctx *check.Context, f check.Finding) check.Finding {
	sum, err := hashPID(ctx, f.PID)
	if err != nil {
		return f
	}
	f.Evidence["sha256"] = sum
	f.Fingerprint = sum
	if h, ok := ctx.IOC.LookupHash(sum); ok {
		f.Severity = check.Malicious
		f.Evidence["known_malware"] = h.Family
		f.Title += " and is known malware (" + h.Family + ")"
	}
	return f
}

func hashPID(ctx *check.Context, pid int) (string, error) {
	fh, err := ctx.Proc.OpenExe(pid)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return "", err
	}
	if st.Size() > maxHash {
		return "", errors.New("too large")
	}
	return digest.Reader("sha256", io.LimitReader(fh, maxHash))
}

// keyOf identifies a process across runs: executable and command name,
// never the PID.
func keyOf(p *sysview.Process) string {
	exe := p.Exe
	if exe == "" {
		exe = "?"
	}
	return exe + "|" + p.Comm
}

func label(p *sysview.Process) string {
	if p.Comm != "" {
		return strconv.Quote(p.Comm)
	}
	if p.Exe != "" {
		return strconv.Quote(path.Base(p.Exe))
	}
	return "?"
}

// dedupe merges findings with the same key (several processes of one
// hidden program), listing their PIDs.
func dedupe(fs []check.Finding) []check.Finding {
	idx := map[string]int{}
	var out []check.Finding
	for _, f := range fs {
		if i, ok := idx[f.Key]; ok {
			if pids := out[i].Evidence["pid"]; strings.Count(pids, ",") < 9 {
				out[i].Evidence["pid"] = pids + ", " + f.Evidence["pid"]
			}
			continue
		}
		idx[f.Key] = len(out)
		out = append(out, f)
	}
	return out
}

func readInt(p string) int {
	b, err := readLimited(p, 64)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func readLimited(p string, n int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}
