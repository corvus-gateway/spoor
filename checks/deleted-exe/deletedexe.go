// Package deletedexe implements the "deleted-exe" check: processes running
// from an executable file that no longer exists on disk.
//
// Intruders often start a program and then delete it, so nothing is left on
// disk for a file scanner to find while the program keeps running in memory.
// "Fileless" malware goes one step further and runs from an anonymous memory
// file (memfd_create), whose /proc/PID/exe reads "/memfd:<name> (deleted)".
//
// The most common harmless cause is a package upgrade: the package manager
// replaces the program file, but a service started before the upgrade keeps
// running the old, now deleted, copy until it is restarted. Those cases are
// recognized (the same path exists again and belongs to a package) and only
// reported for review.
package deletedexe

import (
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "deleted-exe" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "deleted-exe",
		Title:     "Processes running from a deleted file",
		Attack:    []string{"T1070.004"},
		Tier:      check.TierQuick,
		Watch:     nil,
		NeedsProc: true,
	}
}

const (
	// maxHash caps the size of a running image that is hashed.
	maxHash = 128 << 20
	// maxPIDs caps how many PIDs are listed in the evidence.
	maxPIDs = 10
)

// benignMemfd reports whether a memfd executable belongs to a container
// runtime, which re-executes itself from a sealed in-memory copy to protect
// the host binary (CVE-2019-5736): runc ("runc_cloned:/proc/self/exe"),
// crun ("crun") and youki ("youki"). name is the memfd name after
// "/memfd:"; argv0 is the process's argv[0], which keeps the runtime's
// name ("runc init"). Both must fit, so a look-alike such as "crunchy" or a
// miner that merely names its memfd "crun" is still reported.
func benignMemfd(name, argv0 string) bool {
	var runtime string
	switch {
	case name == "crun", name == "youki":
		runtime = name
	case strings.HasPrefix(name, "runc_cloned:"):
		runtime = "runc"
	default:
		return false
	}
	return strings.Contains(path.Base(argv0), runtime)
}

// group is every process running the same deleted executable.
type group struct {
	exe     string
	procs   []*sysview.Process
	foreign bool // in another mount namespace (container)
	// shadowed: a process on the host root in its own mount namespace
	// sees another file at exe than the scanned root (mounted over it).
	shadowed bool
	sha256   string
	hashErr  error
}

// Run lists processes whose executable was deleted.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if ctx.Proc == nil {
		return nil, nil
	}
	procs, err := ctx.Proc.Processes()
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	self := selfInfo(ctx)
	cont := ctx.Proc.Containers(ctx.Root)
	groups := map[string]*group{}
	unreadable := 0
	for _, p := range procs {
		// Kernel threads have no executable. sysview's Process.Kernel is
		// not used: it also counts children of PID 2, which inside a
		// container's PID namespace are ordinary processes.
		if p.State == "Z" {
			continue
		}
		if p.Exe == "" {
			if len(p.Cmdline) > 0 {
				unreadable++
			}
			continue
		}
		if !p.ExeDeleted || self.is(ctx, p) {
			continue
		}
		g := groups[p.Exe]
		if g == nil {
			g = &group{exe: p.Exe}
			groups[p.Exe] = g
		}
		g.procs = append(g.procs, p)
		if cont.Foreign(p.PID) {
			g.foreign = true
		} else if !g.shadowed && cont.Shadowed(p.PID, p.Exe) {
			g.shadowed = true
		}
	}
	if unreadable > 0 {
		ctx.Note("deleted-exe: the program file of %d processes could not be read (spoor needs root outside a container to see all processes)", unreadable)
	}
	list := make([]*group, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].exe < list[j].exe })
	hashAll(ctx, list)

	homes := homeDirs(ctx)
	var out []check.Finding
	for _, g := range list {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if self.oldSpoor(ctx, g) {
			continue // spoor's own watcher, still running a replaced copy
		}
		if f, ok := judge(ctx, g, homes); ok {
			out = append(out, f)
		}
	}
	return out, ctx.Err()
}

// judge grades one group. ok is false when the group is known to be benign.
func judge(ctx *check.Context, g *group, homes []string) (check.Finding, bool) {
	p := g.procs[0]
	name := displayName(p)
	f := check.Finding{
		Key:      "exe:" + g.exe,
		Path:     g.exe,
		PID:      p.PID,
		Severity: check.Suspicious,
		Verify:   fmt.Sprintf("sudo ls -l /proc/%d/exe; sudo cat /proc/%d/cmdline | tr '\\0' ' '; echo", p.PID, p.PID),
		Evidence: evidence(g),
	}
	if g.sha256 != "" {
		f.Evidence["sha256"] = g.sha256
		f.Fingerprint = g.sha256
	}
	if g.foreign {
		f.Evidence["container"] = "yes (the path is inside the container's file system)"
	}
	if g.shadowed {
		f.Evidence["shadowed"] = "yes (in the process's own mount namespace this path is another file than the system's)"
	}

	switch memName, isMemfd := strings.CutPrefix(g.exe, "/memfd:"); {
	case isMemfd:
		argv0 := ""
		if len(p.Cmdline) > 0 {
			argv0 = p.Cmdline[0]
		}
		if benignMemfd(memName, argv0) {
			return f, false
		}
		f.Title = fmt.Sprintf("Process %s (PID %d) runs from memory only, without a program file", name, p.PID)
		f.Reason = "The program was loaded into an anonymous memory file (memfd) and has no file on disk. This is a known technique of fileless malware to avoid leaving traces on disk."
		f.Benign = "Rare on servers. Some packers and self-updating tools run from memory; container runtimes (runc, crun) do it too and are not reported."
	case heur.IsTempPath(g.exe) || oddName(g.exe) || (heur.IsHiddenPath(g.exe) && (g.foreign || !inHome(g.exe, homes))):
		// Hidden directories inside home directories are judged below:
		// user-installed tools live there and update themselves.
		where := "a temporary directory"
		if !heur.IsTempPath(g.exe) {
			where = "a hidden directory"
		}
		f.Title = fmt.Sprintf("Process %s (PID %d) runs from deleted file %s", name, p.PID, g.exe)
		f.Reason = fmt.Sprintf("The program was started from %s and its file was deleted afterwards. Intruders do this so the running malware leaves no file on disk.", where)
		f.Benign = "A program you built or downloaded to a temporary directory and removed while it was still running."
	default:
		exists, owner := current(ctx, g)
		switch {
		case exists && owner != "":
			f.Severity = check.Review
			f.Evidence["package"] = owner
			f.Title = fmt.Sprintf("Process %s (PID %d) still runs the old copy of %s", name, p.PID, g.exe)
			f.Reason = "The program file was replaced on disk after this process started, so the process runs a deleted older copy. This is almost always a package upgrade, but the process does not have the update yet."
			f.Benign = "Service not restarted after a package upgrade; restart it (or reboot) to run the updated program."
		case exists:
			f.Severity = check.Review
			f.Title = fmt.Sprintf("Process %s (PID %d) runs a deleted copy of %s", name, p.PID, g.exe)
			f.Reason = "The program file was replaced on disk after this process started, so the process runs a deleted older copy. Check that the replacement was an intended update."
			f.Benign = "A program updated by hand, by its own updater or inside a container, while it kept running; restart it to run the new version."
		case !g.foreign && inHome(g.exe, homes) && !strongSign(g):
			// Tools installed per user (editor servers, AI coding
			// assistants, language toolchains) update themselves into a
			// new versioned folder and delete the old one while old
			// sessions keep running.
			f.Severity = check.Review
			f.Title = fmt.Sprintf("Process %s (PID %d) runs from deleted file %s", name, p.PID, g.exe)
			f.Reason = "The program file of this running process, in a home directory, was deleted. Self-updating tools that a user installed do this when they remove an old version that is still running; intruders delete their programs to leave no file on disk, so check that you know this one."
			f.Benign = "A per-user tool (editor server, AI coding assistant, version manager) that updated itself and removed the old version; restarting the program makes this go away."
		default:
			f.Title = fmt.Sprintf("Process %s (PID %d) runs from deleted file %s", name, p.PID, g.exe)
			f.Reason = "The program file of this running process was deleted and nothing replaced it. Running from a deleted file hides the program from disk, which intruders use to hide malware."
			f.Benign = "A program that was uninstalled or cleaned up while it was still running; restarting or stopping it makes this go away."
		}
		if exists && !g.foreign {
			f.Verify += "; ls -l " + check.Quote(g.exe)
		}
	}
	if g.sha256 != "" {
		if h, ok := ctx.IOC.LookupHash(g.sha256); ok {
			f.Severity = check.Malicious
			f.Evidence["known_malware"] = h.Family
			f.Title = fmt.Sprintf("Process %s (PID %d) is known malware (%s)", name, p.PID, h.Family)
			f.Reason = fmt.Sprintf("The program this process runs matches a known malicious file (%s), and its file was deleted to hide it.", h.Family)
			f.Benign = "None known; a known-malware match is not a normal finding."
		}
	} else if g.hashErr != nil {
		f.Evidence["sha256"] = "unavailable: " + heur.Truncate(g.hashErr.Error(), 80)
	}
	return f, true
}

// strongSign reports whether the path or command line of g matches a
// strong heuristic (a miner's name or options, a reverse shell).
func strongSign(g *group) bool {
	return heur.Strongest(heur.Scan(g.exe+" "+strings.Join(g.procs[0].Cmdline, " "))) == heur.Strong
}

// current reports whether the deleted path exists again now and which
// package owns it ("" when unowned, unknown or inside a container).
func current(ctx *check.Context, g *group) (exists bool, owner string) {
	if g.foreign {
		// The path is relative to the container's root, reachable through
		// /proc/PID/root.
		_, err := os.Stat(ctx.Proc.File(strconv.Itoa(g.procs[0].PID) + "/root" + g.exe))
		return err == nil, ""
	}
	if g.shadowed {
		// Something else is mounted at this path in the process's own
		// mount namespace: the scanned root's file and its package say
		// nothing about what the process runs.
		return true, ""
	}
	st, err := ctx.Root.Stat(g.exe)
	if err != nil || !st.Mode().IsRegular() {
		return false, ""
	}
	if ctx.Pkg.Known() {
		if e, ok := ctx.Pkg.Lookup(g.exe); ok {
			return true, e.Pkg
		}
	}
	return true, ""
}

// evidence lists the PIDs, users and command line of a group.
func evidence(g *group) map[string]string {
	ev := map[string]string{}
	var pids, uids []string
	seenUID := map[int]bool{}
	for i, p := range g.procs {
		if i < maxPIDs {
			pids = append(pids, strconv.Itoa(p.PID))
		}
		if !seenUID[p.UID] && len(uids) < maxPIDs {
			seenUID[p.UID] = true
			uids = append(uids, strconv.Itoa(p.UID))
		}
	}
	s := strings.Join(pids, ", ")
	if len(g.procs) > maxPIDs {
		s += fmt.Sprintf(" … (%d processes)", len(g.procs))
	}
	ev["pids"] = s
	ev["uid"] = strings.Join(uids, ", ")
	if c := commandEvidence(g.procs[0].Cmdline); c != "" {
		ev["command"] = c
	}
	return ev
}

// displayName is a short name for titles: the command name, else the base
// name of the executable.
func displayName(p *sysview.Process) string {
	if p.Comm != "" {
		return strconv.Quote(p.Comm)
	}
	return strconv.Quote(path.Base(p.Exe))
}

// hashAll hashes the running image of each group through /proc/PID/exe
// (which works even though the file was deleted), using ctx.Workers
// goroutines.
func hashAll(ctx *check.Context, list []*group) {
	w := ctx.Workers
	if w < 1 {
		w = 1
	}
	sem := make(chan struct{}, w)
	var wg sync.WaitGroup
	for _, g := range list {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(g *group) {
			defer wg.Done()
			defer func() { <-sem }()
			g.sha256, g.hashErr = hashExe(ctx, g)
		}(g)
	}
	wg.Wait()
}

// hashExe returns the SHA-256 of the first readable process image in g.
func hashExe(ctx *check.Context, g *group) (string, error) {
	var lastErr error
	for _, p := range g.procs {
		sum, err := hashPID(ctx, p.PID)
		if err == nil {
			return sum, nil
		}
		lastErr = err
	}
	return "", lastErr
}

func hashPID(ctx *check.Context, pid int) (string, error) {
	f, err := ctx.Proc.OpenExe(pid)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if st.Size() > maxHash {
		return "", fmt.Errorf("larger than %d MiB, not hashed", maxHash>>20)
	}
	return digest.Reader("sha256", io.LimitReader(f, maxHash))
}
