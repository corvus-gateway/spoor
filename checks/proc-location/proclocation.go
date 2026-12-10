// Package proclocation implements the "proc-location" check: processes
// running from temporary or hidden directories, processes that pretend to
// be kernel threads, and programs in system directories that no package
// installed.
//
// Malware dropped by an exploit usually lands in a world-writable
// temporary directory (/tmp, /var/tmp, /dev/shm) or a hidden directory and
// runs from there, often renamed to look like a kernel thread
// ("[kworker/0:1]") so it blends into the process list.
package proclocation

import (
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "proc-location" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "proc-location",
		Title:     "Processes running from temporary or hidden directories",
		Attack:    []string{"T1036.005"},
		Tier:      check.TierQuick,
		Watch:     nil,
		NeedsProc: true,
	}
}

// maxPIDs caps how many PIDs are listed in the evidence.
const maxPIDs = 10

var (
	// interpRe matches the base name of script interpreters.
	interpRe = regexp.MustCompile(`^(python[0-9.]*|perl[0-9.]*|(ba|da|z|k|mk|c|tc)?sh|ash|php[0-9.]*(-cli)?|node(js)?|ruby[0-9.]*|lua[0-9.]*)$`)
	// shellRe matches the names BusyBox answers to as a shell.
	shellRe = regexp.MustCompile(`^(a|ba|hu)?sh$`)
	// kthreadRe matches command names of common kernel threads. A user
	// process with such a name is pretending to be one. Names that user
	// space daemons also use ("watchdog") are only matched in their
	// per-CPU kernel form ("watchdog/0").
	kthreadRe = regexp.MustCompile(`^((kworker|ksoftirqd|migration|cpuhp|watchdog|irq|jbd2|rcuo[ps]|idle_inject)/.*|kthreadd|kswapd[0-9]+|kcompactd[0-9]+|khugepaged|kdevtmpfs|kblockd|kintegrityd|kauditd|khungtaskd|oom_reaper|rcu_sched|rcu_preempt|rcu_gp|rcu_par_gp|ksmd|kthrotld|kstrp)$`)
	// bracketRe matches a command line shown like a kernel thread
	// ("[kworker/0:1]"): one word in square brackets.
	bracketRe = regexp.MustCompile(`^\[[A-Za-z0-9_./:+@-]+\]$`)
	// rpmTmpRe matches the temporary scriptlet files rpm runs during
	// package installs.
	rpmTmpRe = regexp.MustCompile(`^/var/tmp/rpm-tmp\.[A-Za-z0-9]+$`)
	// ansibleRe matches the per-task temporary directories of Ansible.
	ansibleRe = regexp.MustCompile(`/ansible-tmp-[^/]+/`)
)

// rpmParents are command names of programs that run rpm scriptlets.
var rpmParents = map[string]bool{"rpm": true, "dnf": true, "dnf-3": true, "dnf5": true, "yum": true, "microdnf": true, "packagekitd": true, "rpm-ostree": true, "dnf-automatic": true}

// systemDirs are program directories where every file should come from a
// package. Deeper library directories are matched by prefix.
var (
	systemDirs     = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}
	systemPrefixes = []string{"/usr/libexec/", "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"}
)

// item is one reported trace with every process showing it.
type item struct {
	f     check.Finding
	procs []*sysview.Process
}

// run holds the state of one Run.
type run struct {
	ctx   *check.Context
	byPID map[int]*sysview.Process
	items map[string]*item
	self  selfID
	cont  *sysview.Containers
	homes []string // home directories, see classify
}

// Run looks at every live process.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if ctx.Proc == nil {
		return nil, nil
	}
	procs, err := ctx.Proc.Processes()
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	r := &run{ctx: ctx, byPID: map[int]*sysview.Process{}, items: map[string]*item{}, self: selfInfo(ctx), homes: homeDirs(ctx)}
	r.cont = ctx.Proc.Containers(ctx.Root)
	for _, p := range procs {
		r.byPID[p.PID] = p
	}
	unreadable := 0
	for i, p := range procs {
		if i%256 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if p.State == "Z" || kernelThread(p) || r.self.is(ctx, p) {
			continue
		}
		if p.Exe == "" {
			unreadable++
		}
		r.masquerade(p)
		if p.Exe == "" || p.ExeDeleted {
			// Deleted executables are the deleted-exe check's job.
			continue
		}
		if r.location(p) {
			continue
		}
		r.shadowed(p)
		r.script(p)
		r.unowned(p)
	}
	if unreadable > 0 {
		ctx.Note("proc-location: the program file of %d processes could not be read (spoor needs root outside a container to see all processes)", unreadable)
	}
	return r.findings(), ctx.Err()
}

// add records process p under a finding, aggregating by key.
func (r *run) add(p *sysview.Process, f check.Finding) {
	it := r.items[f.Key]
	if it == nil {
		f.PID = p.PID
		it = &item{f: f}
		r.items[f.Key] = it
	}
	it.procs = append(it.procs, p)
}

// location reports a process whose executable is in a temporary or hidden
// directory. It returns true when it reported one.
func (r *run) location(p *sysview.Process) bool {
	exe := p.Exe
	k := r.place(p, exe)
	if k == placeNormal {
		return false
	}
	where := k.where()
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      "exe:" + exe,
		Path:     exe,
		Title:    fmt.Sprintf("Process %s (PID %d) runs from %s: %s", name(p), p.PID, where, exe),
		Reason:   fmt.Sprintf("The program runs from %s. Malware dropped through a break-in usually runs from such places, because any user can write there or because they are not shown by a plain ls.", where),
		Verify:   verifyCmd(p.PID) + "; sudo ls -la " + check.Quote(exe),
		Benign:   "A program you built, unpacked or are testing in a temporary directory.",
	}
	if k == placeHidden {
		f.Benign = "Rare; a few vendor programs keep helpers in a hidden directory. Check which package or installer put it there."
	}
	if k == placeHomeHidden {
		f.Severity = r.homeSeverity(p, exe)
		f.Reason = "The program runs from a hidden folder (its name starts with a dot) inside a home directory. Many tools that a user installs live in such folders, but intruders hide their programs there too, so check that you know this one."
		f.Benign = "A tool you or another user installed into the home directory (developer tools, editor or AI assistant helpers, per-user updaters)."
	}
	r.add(p, f)
	return true
}

// homeSeverity grades a program or script in a hidden folder of a home
// directory: Review, since user-installed tools commonly live there, but
// Suspicious when the command line or path also matches a strong sign of
// malware (a miner's name or options, a reverse shell).
func (r *run) homeSeverity(p *sysview.Process, file string) check.Severity {
	line := file + " " + strings.Join(p.Cmdline, " ")
	if heur.Strongest(heur.Scan(line)) == heur.Strong {
		return check.Suspicious
	}
	return check.Review
}

// place classifies path p of process pr. For processes in containers the
// container's accounts are not read; /root and /home count as homes.
func (r *run) place(pr *sysview.Process, p string) placeKind {
	if r.foreign(pr) {
		return classify(p, containerHomes)
	}
	return classify(p, r.homes)
}

// script reports an interpreter running a script from a temporary or hidden
// directory ("python3 /tmp/x.py").
func (r *run) script(p *sysview.Process) {
	interp := interpreter(p)
	var s string
	if interp == "" {
		// Any program can run a script through a "#!" line, not only
		// the well-known interpreters.
		if interp, s = r.shebang(p); s == "" {
			return
		}
	} else {
		s = scriptArg(interp, p.Cmdline)
	}
	if s == "" {
		return
	}
	if !strings.HasPrefix(s, "/") {
		if p.Cwd == "" {
			return
		}
		s = path.Join(p.Cwd, s)
		// A relative argument is only taken as a script when the file
		// exists, so option values ("-W ignore") are not mistaken for one.
		if !r.isFile(p, s) {
			return
		}
	}
	s = path.Clean(s)
	k := r.place(p, s)
	if k == placeNormal {
		return
	}
	where := k.where()
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      "script:" + p.Exe + " " + s,
		Path:     s,
		Title:    fmt.Sprintf("%s (PID %d) runs a script from %s: %s", interp, p.PID, where, s),
		Reason:   fmt.Sprintf("An interpreter (%s) runs a script stored in %s. Attackers drop their scripts (bots, miners, backdoors) in such places.", interp, where),
		Verify:   fmt.Sprintf("sudo cat /proc/%d/cmdline | tr '\\0' ' '; echo; sudo ls -la %s; sudo head -50 %s", p.PID, check.Quote(s), check.Quote(s)),
		Benign:   scriptBenign(k),
	}
	if k == placeHomeHidden {
		f.Severity = r.homeSeverity(p, s)
		f.Reason = fmt.Sprintf("An interpreter (%s) runs a script stored in a hidden folder (its name starts with a dot) inside a home directory. Many tools that a user installs keep their scripts in such folders, but attackers hide bots and backdoors there too, so check that you know this one.", interp)
	}
	switch {
	case rpmTmpRe.MatchString(s):
		if pp := r.byPID[p.PPID]; pp != nil && rpmParents[pp.Comm] {
			return // an rpm scriptlet during a package install
		}
		f.Severity = check.Review
		f.Key = "script:" + p.Exe + " /var/tmp/rpm-tmp.*"
		f.Reason = "A shell runs a file named like an rpm package script, but its parent is not a package manager. Check what started it."
		f.Benign = "A package manager front end that runs rpm scriptlets through another program."
	case ansibleRe.MatchString(s):
		f.Severity = check.Review
		f.Key = "script:" + p.Exe + " " + ansibleRe.ReplaceAllString(s, "/ansible-tmp-*/")
		f.Reason = "An interpreter runs a script from an Ansible temporary directory. This is normal while Ansible manages this server, but an attacker could imitate it."
		f.Benign = "An Ansible run against this server (AnsiballZ modules are copied to ~/.ansible/tmp and executed there)."
	}
	r.add(p, f)
}

// maxShebang bounds how much of a file is read to find its "#!" line.
const maxShebang = 256

// shebang finds a script that the kernel started through its "#!" line
// with an interpreter spoor does not know by name (for example
// "#!/usr/bin/coreutils --coreutils-prog-shebang=sleep", awk, expect). The
// kernel then runs the interpreter with argv = [interpreter, optional
// argument, script, ...]; the script must be in a temporary or hidden place
// and its first line must name exactly argv[0] (and argv[1]), so a program
// that merely has such a file open or as an argument (an editor, cat) is
// not taken for it. Processes in containers are skipped; a sandboxed
// service's script is read through /proc/PID/root, so a private /tmp does
// not hide it.
func (r *run) shebang(p *sysview.Process) (interp, script string) {
	if len(p.Cmdline) < 2 || r.foreign(p) {
		return "", ""
	}
	for i := 1; i <= 2 && i < len(p.Cmdline); i++ {
		s := p.Cmdline[i]
		if !strings.HasPrefix(s, "/") || r.place(p, path.Clean(s)) == placeNormal {
			continue
		}
		if line, ok := r.firstLine(p, path.Clean(s)); ok && shebangRun(line, p.Cmdline, i) {
			return path.Base(p.Exe), s
		}
	}
	return "", ""
}

// shebangRun reports whether argv is what the kernel builds when it runs a
// script whose first line is line and whose path is argv[i]:
// [interpreter, script, ...] or, for "#!interpreter arg",
// [interpreter, arg, script, ...] (everything after the interpreter is
// passed as one argument).
func shebangRun(line string, argv []string, i int) bool {
	if !strings.HasPrefix(line, "#!") || i >= len(argv) {
		return false
	}
	f := strings.Fields(line[2:])
	if len(f) == 0 || f[0] != argv[0] {
		return false
	}
	want := 1
	if rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[2:]), f[0])); rest != "" {
		if len(argv) < 3 || argv[1] != rest {
			return false
		}
		want = 2
	}
	return i == want
}

// firstLine reads the first line of guest file p (at most maxShebang
// bytes) as process pr sees it.
func (r *run) firstLine(pr *sysview.Process, p string) (string, bool) {
	var f *os.File
	var err error
	if r.cont.OwnMounts(pr.PID) {
		f, err = r.ctx.Proc.OpenInRoot(pr.PID, p)
	} else {
		f, err = r.ctx.Root.Open(p)
	}
	if err != nil {
		return "", false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	b := make([]byte, maxShebang)
	n, _ := io.ReadFull(f, b)
	line, _, _ := strings.Cut(string(b[:n]), "\n")
	return strings.TrimSuffix(line, "\r"), true
}

// scriptBenign is the common harmless cause for a script in place k.
func scriptBenign(k placeKind) string {
	if k == placeHomeHidden {
		return "A tool you or another user installed into the home directory (developer tools, editor or AI assistant helpers) that runs its scripts from there."
	}
	if k == placeHidden {
		return "Rare outside home directories; a few vendor tools keep scripts in a hidden directory. Check which package or installer put it there."
	}
	return "An installer or maintenance script that an administrator or a configuration tool started from a temporary directory."
}

// scriptArg returns the script file an interpreter command line runs, or
// "" when it runs inline code (sh -c, python -c/-m, perl -e, node -e,
// php -r) or reads standard input. interp is the interpreter's base name.
func scriptArg(interp string, argv []string) string {
	if len(argv) < 2 {
		return ""
	}
	g := grammarOf(interp)
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-":
			return "" // standard input
		case a == "--":
			if i+1 < len(argv) {
				return argv[i+1]
			}
			return ""
		case strings.HasPrefix(a, "--"):
			name, _, hasValue := strings.Cut(a, "=")
			if g.longInline[name] {
				return ""
			}
			if g.longValue[name] && !hasValue {
				i++
			}
			continue
		case len(a) > 1 && (a[0] == '-' || (g.plus && a[0] == '+')):
			// Short options, possibly combined ("-xc", "-ue") or with an
			// attached value ("-Wignore").
			for j := 1; j < len(a); j++ {
				if strings.IndexByte(g.inline, a[j]) >= 0 {
					return ""
				}
				if strings.IndexByte(g.value, a[j]) >= 0 {
					if j == len(a)-1 {
						i++ // the value is the next argument
					}
					break
				}
			}
			continue
		}
		return a
	}
	return ""
}

// grammar describes the options of an interpreter that matter for finding
// its script argument.
type grammar struct {
	inline     string          // short options that run inline code or read stdin
	value      string          // short options that take a value
	longInline map[string]bool // long options that run inline code
	longValue  map[string]bool // long options that take a separate value
	plus       bool            // "+x" style options (shells)
}

// grammarOf returns the option grammar of an interpreter base name.
func grammarOf(interp string) grammar {
	switch {
	case strings.HasPrefix(interp, "python"):
		return grammar{inline: "cm", value: "WXQ", longValue: map[string]bool{"--check-hash-based-pycs": true}}
	case strings.HasPrefix(interp, "perl"):
		return grammar{inline: "eE"}
	case strings.HasPrefix(interp, "ruby"):
		return grammar{inline: "e", value: "IrC"}
	case strings.HasPrefix(interp, "node"):
		return grammar{inline: "ep",
			value:      "r",
			longInline: map[string]bool{"--eval": true, "--print": true},
			longValue:  map[string]bool{"--require": true, "--import": true, "--loader": true, "--experimental-loader": true, "--input-type": true}}
	case strings.HasPrefix(interp, "php"):
		return grammar{inline: "rRBE", value: "cdz"}
	case strings.HasPrefix(interp, "lua"):
		return grammar{inline: "e", value: "l"}
	}
	// Shells: -c runs a command string, -s reads standard input.
	return grammar{inline: "cs", value: "oO", plus: true,
		longInline: map[string]bool{"--command": true},
		longValue:  map[string]bool{"--rcfile": true, "--init-file": true}}
}

// interpreter returns the base name of the script interpreter p runs, or ""
// when p is not an interpreter. BusyBox shells are recognized by argv[0].
func interpreter(p *sysview.Process) string {
	b := path.Base(p.Exe)
	if interpRe.MatchString(b) {
		return b
	}
	if b == "busybox" && len(p.Cmdline) > 0 {
		if a := path.Base(strings.TrimPrefix(p.Cmdline[0], "-")); shellRe.MatchString(a) {
			return a
		}
	}
	return ""
}

// isFile reports whether guest path p is a regular file, as seen by process
// pr (through /proc/PID/root when it has its own mount namespace: a
// container, or a service with a private /tmp).
func (r *run) isFile(pr *sysview.Process, p string) bool {
	if r.cont.OwnMounts(pr.PID) {
		st, err := os.Stat(r.ctx.Proc.File(strconv.Itoa(pr.PID) + "/root" + p))
		return err == nil && st.Mode().IsRegular()
	}
	st, err := r.ctx.Root.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// masquerade reports a user process that names itself like a kernel thread.
func (r *run) masquerade(p *sysview.Process) {
	// Real kernel threads have no command line at all, so a bracketed
	// argv[0] (arguments may follow) is always an imitation.
	var shown string
	if len(p.Cmdline) > 0 && bracketRe.MatchString(strings.TrimSpace(p.Cmdline[0])) {
		shown = strings.TrimSpace(p.Cmdline[0])
	} else if kthreadRe.MatchString(p.Comm) || bracketRe.MatchString(p.Comm) {
		shown = p.Comm
	} else if b := path.Base(p.Exe); p.Exe != "" && kthreadRe.MatchString(b) {
		// A program file named like a kernel thread ("kswapd0", Outlaw),
		// even when the process renamed itself afterwards.
		shown = b
	}
	if shown == "" {
		return
	}
	exe := p.Exe
	if exe == "" {
		exe = "(unreadable)"
	} else if p.ExeDeleted {
		exe += " (deleted)"
	}
	ev := "is an ordinary program started by PID " + strconv.Itoa(p.PPID)
	r.add(p, check.Finding{
		Severity: check.Suspicious,
		Key:      "masquerade:" + exe + "|" + strings.Trim(shown, "[]"),
		Path:     p.Exe,
		Title:    fmt.Sprintf("Process %d pretends to be the kernel thread %s", p.PID, shown),
		Reason:   fmt.Sprintf("The process calls itself %s like a kernel thread, but it %s (program: %s). Malware such as cryptocurrency miners disguises itself this way.", shown, ev, exe),
		Verify:   verifyCmd(p.PID),
		Benign:   "Very rarely legitimate; a few programs rename their processes in brackets.",
	})
}

// shadowed reports a process on the scanned root, in its own mount
// namespace, that sees another file at its program's path than the
// scanned root has: something was mounted over the path (or it exists only
// there). Its path and package then describe a file it does not run, which
// is how a program can hide behind an ordinary packaged name (unshare -m;
// mount --bind /tmp/m /usr/sbin/cron).
func (r *run) shadowed(p *sysview.Process) {
	if !strings.HasPrefix(p.Exe, "/") || !r.cont.Shadowed(p.PID, p.Exe) {
		return
	}
	r.add(p, check.Finding{
		Severity: check.Suspicious,
		Key:      "shadowed:" + p.Exe,
		Path:     p.Exe,
		Title:    fmt.Sprintf("Process %s (PID %d) runs %s, but not the system's file at that path", name(p), p.PID, p.Exe),
		Reason:   "The process has its own mount namespace, and in it another file was mounted over this path (or the path exists only there). The program it runs is therefore not the file that the system, its package database and file scanners see at " + p.Exe + ". Hiding a program behind an ordinary packaged name this way requires deliberate effort.",
		Verify:   verifyCmd(p.PID) + "; sudo ls -liL " + check.Quote(fmt.Sprintf("/proc/%d/root%s", p.PID, p.Exe)) + " " + check.Quote(p.Exe),
		Benign:   "Very rare: a service whose unit mounts another program over a system path (BindReadOnlyPaths=, BindPaths=, ExtensionImages=), or a sandbox such as firejail --private-bin.",
	})
}

// unowned reports a program in a system program directory that no package
// installed. It is graded Review: hand-installed tools are common.
func (r *run) unowned(p *sysview.Process) {
	if !r.ctx.Pkg.Known() || r.foreign(p) || !inSystemDir(p.Exe) {
		return
	}
	if r.ctx.Pkg.Owned(p.Exe) {
		return
	}
	// The file must exist in the scanned root; otherwise the process view
	// and the root do not match (--root with another --proc).
	if st, err := r.ctx.Root.Stat(p.Exe); err != nil || !st.Mode().IsRegular() {
		return
	}
	cmd := "dpkg -S " + check.Quote(p.Exe)
	if r.ctx.Pkg.Kind() == "rpm" {
		cmd = "rpm -qf " + check.Quote(p.Exe)
	}
	r.add(p, check.Finding{
		Severity: check.Review,
		Key:      "unowned:" + p.Exe,
		Path:     p.Exe,
		Title:    fmt.Sprintf("Process %s (PID %d) runs %s, which no package installed", name(p), p.PID, p.Exe),
		Reason:   "The program lives in a system directory, where normally every file comes from a package, but no installed package owns it. Intruders hide tools there under ordinary names.",
		Verify:   verifyCmd(p.PID) + "; " + cmd,
		Benign:   "Software installed by hand or by a vendor script (for example a binary copied to /usr/bin), not through the package manager.",
	})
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

// findings turns the collected items into findings with PID evidence.
func (r *run) findings() []check.Finding {
	keys := make([]string, 0, len(r.items))
	for k := range r.items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]check.Finding, 0, len(keys))
	for _, k := range keys {
		it := r.items[k]
		f := it.f
		f.Evidence = evidence(it.procs)
		if r.foreign(it.procs[0]) {
			f.Evidence["container"] = "yes (path inside the container's file system)"
		}
		if f.Path != "" {
			f.Fingerprint = r.fileFingerprint(it.procs[0], f.Path)
		}
		out = append(out, f)
	}
	return out
}

// fileFingerprint describes the file's size and modification time, so a
// replaced program is reported again after it was accepted.
func (r *run) fileFingerprint(pr *sysview.Process, p string) string {
	var st os.FileInfo
	var err error
	if r.cont.OwnMounts(pr.PID) {
		st, err = os.Stat(r.ctx.Proc.File(strconv.Itoa(pr.PID) + "/root" + p))
	} else {
		st, err = r.ctx.Root.Stat(p)
	}
	if err != nil {
		return ""
	}
	return check.HashString(strconv.FormatInt(st.Size(), 10), st.ModTime().UTC().String())
}

// evidence lists PIDs, users and the command line.
func evidence(procs []*sysview.Process) map[string]string {
	var pids, uids []string
	seen := map[int]bool{}
	for i, p := range procs {
		if i < maxPIDs {
			pids = append(pids, strconv.Itoa(p.PID))
		}
		if !seen[p.UID] && len(uids) < maxPIDs {
			seen[p.UID] = true
			uids = append(uids, strconv.Itoa(p.UID))
		}
	}
	s := strings.Join(pids, ", ")
	if len(procs) > maxPIDs {
		s += fmt.Sprintf(" … (%d processes)", len(procs))
	}
	ev := map[string]string{"pids": s, "uid": strings.Join(uids, ", ")}
	if c := commandEvidence(procs[0].Cmdline); c != "" {
		ev["command"] = c
	}
	if procs[0].Cwd != "" {
		ev["cwd"] = procs[0].Cwd
	}
	return ev
}

func name(p *sysview.Process) string {
	if p.Comm != "" {
		return strconv.Quote(p.Comm)
	}
	return strconv.Quote(path.Base(p.Exe))
}

func verifyCmd(pid int) string {
	return fmt.Sprintf("sudo ls -l /proc/%d/exe; sudo cat /proc/%d/cmdline | tr '\\0' ' '; echo", pid, pid)
}

// foreign reports whether pr runs in a container (another root file
// system), so its paths are not paths of the scanned root. A service in its
// own mount namespace with the host's root (systemd sandboxing) is not
// foreign; see sysview.Containers.
func (r *run) foreign(pr *sysview.Process) bool { return r.cont.Foreign(pr.PID) }
