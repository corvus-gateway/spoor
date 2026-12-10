// Package ldpreload implements the "ld-preload" check: libraries forced
// into every program through the dynamic linker (/etc/ld.so.preload,
// LD_PRELOAD/LD_AUDIT in global environment files or in running processes)
// and library search paths that point to temporary, hidden or home
// directories.
//
// User-space rootkits (Azazel, Jynx, libprocesshider, the Kinsing and
// TeamTNT preloaders) hide files, processes and connections by being
// preloaded into every program. spoor itself is a static Go binary that does
// not use the C library, so such a library cannot hide anything from it.
package ldpreload

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
)

func init() { check.Register(Check{}) }

// Check is the "ld-preload" check.
type Check struct{}

// Meta describes the check. It reads processes when a process view is
// available, but NeedsProc stays false so the file part also runs on an
// offline disk.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "ld-preload",
		Title:  "Dynamic linker preload (ld.so.preload, LD_PRELOAD)",
		Attack: []string{"T1574.006"},
		Tier:   check.TierFile,
		Watch: []string{"/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/environment",
			"/etc/environment.d", "/etc/security/pam_env.conf", "/etc/systemd/system.conf", "/etc/systemd/system.conf.d",
			"/etc/systemd/user.conf", "/etc/systemd/user.conf.d"},
		NeedsProc: false,
	}
}

const (
	// maxConf caps how much of a configuration file is read. The files are
	// tiny; a larger one is reported (and its start still checked), so
	// padding cannot push an entry out of sight: the dynamic linker and
	// pam_env read the whole file.
	maxConf = 1 << 20
	// maxEnviron caps how much of /proc/PID/environ is read.
	maxEnviron = 64 << 10
	// maxLibHash caps the size of a library that is hashed.
	maxLibHash = 256 << 20
	// maxFiles caps the files read from one .d directory.
	maxFiles = 1000
	// maxIncludeDepth stops include loops in ld.so.conf.
	maxIncludeDepth = 8
)

// Run looks at every preload mechanism.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, libs: map[string]*lib{}, confSeen: map[string]bool{}}
	r.preloadFile()
	r.ldConf()
	r.envFiles()
	if ctx.Proc != nil && ctx.Err() == nil {
		r.processes()
	}
	return r.out, ctx.Err()
}

// run collects the findings of one Run.
type run struct {
	ctx      *check.Context
	out      []check.Finding
	libs     map[string]*lib // judged libraries by path as written
	confSeen map[string]bool // ld.so.conf files already read
}

// lib is what is known about a preloaded library.
type lib struct {
	name     string // as written
	path     string // guest path found ("" when not found)
	unknown  bool   // contains a variable that cannot be resolved
	owned    bool
	pkg      string
	mismatch bool // owned, but differs from the package
	temp     bool
	hidden   bool
	hash     string // sha256 of the file, "" if not read
}

// suspicious reports whether a preloaded library is more than an odd but
// legitimate setting: not installed by a package, missing, changed, or in
// a temporary or hidden directory.
func (l *lib) suspicious(ctx *check.Context) bool {
	if l.temp || l.hidden || l.mismatch {
		return true
	}
	if l.unknown {
		return false
	}
	if l.path == "" {
		return true
	}
	return ctx.Pkg.Known() && !l.owned
}

// problems describes in words what is wrong with a library.
func (l *lib) problems(ctx *check.Context) string {
	var p []string
	switch {
	case l.temp:
		p = append(p, "It is in a temporary directory that anyone can write to.")
	case l.hidden:
		p = append(p, "It is in a hidden location.")
	}
	switch {
	case l.unknown:
	case l.path == "":
		p = append(p, "The library file does not exist, which may mean it was removed to cover tracks.")
	case l.mismatch:
		p = append(p, "It differs from what package "+l.pkg+" installed.")
	case ctx.Pkg.Known() && !l.owned:
		p = append(p, "No package installed it.")
	}
	return strings.Join(p, " ")
}

// libDirs are searched for library names written without a directory.
func (r *run) libDirs() []string {
	dirs := []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib"}
	for _, pat := range []string{"/usr/lib/*-linux-*", "/lib/*-linux-*"} {
		m, _ := r.ctx.Root.Glob(pat)
		dirs = append(dirs, m...)
	}
	return dirs
}

// judge returns (and caches) what is known about library name.
func (r *run) judge(name string) *lib {
	if l, ok := r.libs[name]; ok {
		return l
	}
	l := &lib{name: name, temp: heur.IsTempPath(name), hidden: hasHidden(name)}
	r.libs[name] = l
	var cands []string
	switch {
	case strings.Contains(name, "$"):
		if strings.Contains(name, "$LIB") || strings.Contains(name, "${LIB}") {
			for _, d := range []string{"lib", "lib64", "usr/lib", "usr/lib64"} {
				c := strings.NewReplacer("${LIB}", d, "$LIB", d).Replace(name)
				if !strings.Contains(c, "$") {
					cands = append(cands, c)
				}
			}
		}
		if len(cands) == 0 {
			l.unknown = true
		}
	case strings.HasPrefix(name, "/"):
		cands = []string{name}
	default:
		for _, d := range r.libDirs() {
			cands = append(cands, path.Join(d, name))
		}
	}
	for _, c := range cands {
		st, err := r.ctx.Root.Stat(c)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		l.path = c
		break
	}
	if l.path == "" {
		if len(cands) > 0 && strings.Contains(name, "$") {
			l.unknown = true
		}
		return l
	}
	if canon, err := r.ctx.Root.Resolve(l.path); err == nil {
		l.temp = l.temp || heur.IsTempPath(canon)
		l.hidden = l.hidden || hasHidden(canon)
	}
	if r.ctx.Pkg.Known() {
		res := r.ctx.Pkg.Verify(l.path)
		switch res.Status {
		case pkgdb.NotOwned:
		case pkgdb.Mismatch:
			l.owned, l.pkg, l.mismatch = true, res.File.Pkg, true
		default:
			l.owned, l.pkg = true, res.File.Pkg
		}
	}
	if f, err := r.ctx.Root.Open(l.path); err == nil {
		if st, err := f.Stat(); err == nil && st.Size() <= maxLibHash {
			l.hash, _ = digest.Reader("sha256", f)
		}
		f.Close()
	}
	return l
}

// fingerprint changes when the library changes.
func (l *lib) fingerprint() string {
	switch {
	case l.hash != "":
		return l.hash
	case l.path == "":
		return "missing"
	}
	return ""
}

// evidence returns the facts about a library.
func (l *lib) evidence() map[string]string {
	ev := map[string]string{"library": l.name}
	if l.path != "" && l.path != l.name {
		ev["found_at"] = l.path
	}
	if l.path == "" && !l.unknown {
		ev["exists"] = "no"
	}
	if l.pkg != "" {
		ev["package"] = l.pkg
	}
	if l.mismatch {
		ev["package_check"] = "differs from package"
	}
	if l.hash != "" {
		ev["sha256"] = l.hash
	}
	return ev
}

// preloadFile reports every library listed in /etc/ld.so.preload.
func (r *run) preloadFile() {
	const p = "/etc/ld.so.preload"
	b, truncated, err := r.read(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.ctx.Note("ld-preload: cannot read %s: %v", p, err)
		}
		return
	}
	if truncated {
		r.large(p)
	}
	for _, name := range parsePreload(b) {
		l := r.judge(name)
		f := check.Finding{
			Severity: check.Suspicious,
			Key:      "preload:" + name,
			Path:     p,
			Title:    "Library " + name + " is forced into every program by " + p,
			Reason: "Every program on this server loads this library first, so it can change what programs see and do; user-space rootkits hide files and processes this way. " +
				l.problems(r.ctx),
			Verify:      "cat " + check.Quote(p) + "; " + r.libVerify(l),
			Benign:      "Very rare on servers: a security or monitoring agent that hooks programs this way.",
			Evidence:    l.evidence(),
			Fingerprint: l.fingerprint(),
		}
		if l.owned && !l.suspicious(r.ctx) {
			f.Severity = check.Review
			f.Reason = "Every program on this server loads this library first, so it can change what programs see and do. It was installed by package " + l.pkg + ", which makes it less likely to be a rootkit, but preloading is rarely set up on purpose."
			f.Benign = "A memory allocator (jemalloc, tcmalloc) or libeatmydata that an administrator preloads on purpose."
		}
		f.Reason = strings.TrimSpace(f.Reason)
		r.out = append(r.out, f)
	}
}

// parsePreload returns the library names in an ld.so.preload file: they
// are separated by white space or colons; # starts a comment.
func parsePreload(b []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, ln := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(ln, '#'); i >= 0 {
			ln = ln[:i]
		}
		for _, w := range strings.FieldsFunc(ln, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' || r == '\r' }) {
			if !seen[w] {
				seen[w] = true
				out = append(out, w)
			}
		}
	}
	return out
}

// libVerify is a shell command showing a library and its owner.
func (r *run) libVerify(l *lib) string {
	p := l.path
	if p == "" {
		p = l.name
	}
	return "ls -la " + check.Quote(p) + "; " + ownerCmd(r.ctx, p)
}

// ownerCmd is the package manager command that names a file's owner.
func ownerCmd(ctx *check.Context, p string) string {
	switch ctx.Pkg.Kind() {
	case "rpm":
		return "rpm -qf " + check.Quote(p)
	case "apk":
		return "apk info --who-owns " + check.Quote(p)
	}
	return "dpkg -S " + check.Quote(p)
}

// ldConf reads /etc/ld.so.conf with its includes and every file in
// /etc/ld.so.conf.d.
func (r *run) ldConf() {
	r.confFile("/etc/ld.so.conf", 0)
	ents, err := r.ctx.Root.ReadDir("/etc/ld.so.conf.d")
	if err != nil {
		return
	}
	for i, e := range ents {
		if i >= maxFiles {
			r.ctx.Note("ld-preload: /etc/ld.so.conf.d has more than %d entries; the rest were skipped", maxFiles)
			break
		}
		if !e.IsDir() {
			r.confFile(path.Join("/etc/ld.so.conf.d", e.Name()), 0)
		}
	}
}

// confFile judges the directories listed in one ld.so.conf file.
func (r *run) confFile(p string, depth int) {
	if depth > maxIncludeDepth || r.ctx.Err() != nil {
		return
	}
	canon, err := r.ctx.Root.Resolve(p)
	if err != nil || r.confSeen[canon] {
		return
	}
	r.confSeen[canon] = true
	st, err := r.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	b, truncated, err := r.read(p)
	if err != nil {
		r.ctx.Note("ld-preload: cannot read %s: %v", p, err)
		return
	}
	bad := truncated
	if truncated {
		r.large(p)
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(ln, '#'); i >= 0 {
			ln = ln[:i]
		}
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(ln, "include"); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			for _, pat := range strings.Fields(rest) {
				if !strings.HasPrefix(pat, "/") {
					pat = path.Join(path.Dir(p), pat)
				}
				m, _ := r.ctx.Root.Glob(pat)
				if len(m) > maxFiles {
					r.ctx.Note("ld-preload: %s includes more than %d files; the rest were skipped", p, maxFiles)
					m = m[:maxFiles]
				}
				for _, inc := range m {
					r.confFile(inc, depth+1)
				}
			}
			continue
		}
		if strings.HasPrefix(ln, "hwcap") {
			continue
		}
		for _, d := range strings.FieldsFunc(ln, func(c rune) bool { return c == ' ' || c == '\t' || c == ',' || c == ':' }) {
			d, _, _ = strings.Cut(d, "=") // legacy "dir=libtype"
			if where := badDir(d); where != "" {
				bad = true
				r.out = append(r.out, check.Finding{
					Severity: check.Suspicious,
					Key:      "libdir:" + p + ":" + d,
					Path:     p,
					Title:    "Library search path in " + p + " includes " + where + " " + d,
					Reason:   "Every program looks for shared libraries in the directories listed here, so a library placed in " + d + " can replace a system library in programs run as root.",
					Verify:   "cat " + check.Quote(p) + "; ls -la " + check.Quote(d),
					Benign:   "A self-built program installed in a home directory that registered its libraries this way.",
					Evidence: map[string]string{"directory": d},
				})
			}
		}
	}
	if bad || p == "/etc/ld.so.conf" || !r.ctx.Pkg.Known() || r.ctx.Pkg.Owned(p) || r.ctx.Pkg.Owned(canon) {
		// A link to a packaged file (fakeroot's alternatives link in
		// /etc/ld.so.conf.d) holds what the package installed.
		return
	}
	r.out = append(r.out, check.Finding{
		Severity:    check.Info,
		Key:         p,
		Path:        p,
		Title:       "Library search path file " + p + " was not installed by a package",
		Reason:      "Listed so that new or changed library search paths are noticed.",
		Verify:      "cat " + check.Quote(p),
		Benign:      "Software installed outside the package manager (in /opt or /usr/local) registering its libraries.",
		Evidence:    map[string]string{"content": heur.Truncate(strings.Join(strings.Fields(string(b)), " "), 200)},
		Fingerprint: check.HashString(string(b)),
	})
}

// badDir describes why a library directory is a risky place ("" if it is
// not).
func badDir(d string) string {
	switch {
	case heur.IsTempPath(d + "/"):
		return "the temporary directory"
	case hasHidden(d):
		return "the hidden directory"
	case d == "/root" || strings.HasPrefix(d, "/root/") || strings.HasPrefix(d, "/home/"):
		return "the home directory"
	}
	return ""
}

// envFiles looks for LD_PRELOAD and LD_AUDIT in files that set the
// environment of every login or every service.
func (r *run) envFiles() {
	r.envFile("/etc/environment", parseEnvironment)
	r.envFile("/etc/security/pam_env.conf", parsePamEnv)
	// systemd's environment.d sets the environment of every user's
	// services (Debian links 99-environment.conf to /etc/environment).
	for _, d := range []string{"/etc/environment.d", "/usr/lib/environment.d", "/usr/local/lib/environment.d"} {
		m, _ := r.ctx.Root.Glob(d + "/*.conf")
		if len(m) > maxFiles {
			m = m[:maxFiles]
		}
		for _, p := range m {
			r.envFile(p, parseEnvironment)
		}
	}
	for _, base := range []string{"system", "user"} {
		r.envFile("/etc/systemd/"+base+".conf", parseSystemd)
		for _, d := range []string{"/etc/systemd/" + base + ".conf.d", "/usr/lib/systemd/" + base + ".conf.d", "/lib/systemd/" + base + ".conf.d"} {
			m, _ := r.ctx.Root.Glob(d + "/*.conf")
			if len(m) > maxFiles {
				m = m[:maxFiles]
			}
			for _, p := range m {
				r.envFile(p, parseSystemd)
			}
		}
	}
}

// envSetting is one LD_PRELOAD or LD_AUDIT setting found in a file.
type envSetting struct {
	name  string // LD_PRELOAD or LD_AUDIT
	value string
	line  int
}

// envFile reports the preload settings in one environment file.
func (r *run) envFile(p string, parse func([]byte) []envSetting) {
	canon, err := r.ctx.Root.Resolve(p)
	if err != nil || r.confSeen["env:"+canon] {
		return
	}
	r.confSeen["env:"+canon] = true
	b, truncated, err := r.read(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.ctx.Note("ld-preload: cannot read %s: %v", p, err)
		}
		return
	}
	if truncated {
		r.large(p)
	}
	for _, s := range parse(b) {
		var probs []string
		var names, fps []string
		for _, n := range splitLibs(s.value) {
			l := r.judge(n)
			names = append(names, n)
			fps = append(fps, l.fingerprint())
			if pr := l.problems(r.ctx); pr != "" {
				probs = append(probs, n+": "+pr)
			}
		}
		if len(names) == 0 {
			continue
		}
		reason := "This file sets the environment of every login or every service, so " + s.name + " makes the library load into almost every program; user-space rootkits use this to hide."
		if len(probs) > 0 {
			reason += " " + strings.Join(probs, " ")
		}
		r.out = append(r.out, check.Finding{
			Severity:    check.Suspicious,
			Key:         "env:" + p + ":" + s.name + "=" + s.value,
			Path:        p,
			Title:       s.name + " is set for everyone in " + p,
			Reason:      reason,
			Verify:      fmt.Sprintf("sudo grep -n %s %s", check.Quote(s.name), check.Quote(p)),
			Benign:      "Rare: a memory allocator or debugging library preloaded on purpose.",
			Evidence:    map[string]string{"variable": s.name, "value": heur.Truncate(s.value, 200), "line_number": strconv.Itoa(s.line)},
			Fingerprint: check.HashString(fps...),
		})
	}
}

// splitLibs splits an LD_PRELOAD value (space or colon separated).
func splitLibs(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' })
}

var envLineRe = regexp.MustCompile(`^\s*(?:export\s+)?(LD_PRELOAD|LD_AUDIT)\s*=\s*(.*)$`)

// parseEnvironment parses /etc/environment (KEY=VALUE lines read by
// pam_env).
func parseEnvironment(b []byte) []envSetting {
	var out []envSetting
	for i, ln := range strings.Split(string(b), "\n") {
		m := envLineRe.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		v := strings.Trim(strings.TrimSpace(m[2]), `"'`)
		if v != "" {
			out = append(out, envSetting{name: m[1], value: v, line: i + 1})
		}
	}
	return out
}

var pamEnvRe = regexp.MustCompile(`^\s*(LD_PRELOAD|LD_AUDIT)\s+(.*)$`)
var pamEnvValRe = regexp.MustCompile(`(DEFAULT|OVERRIDE)=("[^"]*"|\S*)`)

// parsePamEnv parses /etc/security/pam_env.conf
// ("VAR [DEFAULT=value] [OVERRIDE=value]").
func parsePamEnv(b []byte) []envSetting {
	var out []envSetting
	for i, ln := range strings.Split(string(b), "\n") {
		m := pamEnvRe.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		for _, v := range pamEnvValRe.FindAllStringSubmatch(m[2], -1) {
			if val := strings.Trim(v[2], `"`); val != "" {
				out = append(out, envSetting{name: m[1], value: val, line: i + 1})
			}
		}
	}
	return out
}

// parseSystemd finds LD_PRELOAD and LD_AUDIT in DefaultEnvironment= and
// ManagerEnvironment= of systemd's system.conf or user.conf.
func parseSystemd(b []byte) []envSetting {
	var out []envSetting
	for i, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		k, v, ok := strings.Cut(ln, "=")
		if !ok || (k != "DefaultEnvironment" && k != "ManagerEnvironment") {
			continue
		}
		for _, w := range unitWords(v) {
			name, val, ok := strings.Cut(w, "=")
			if ok && (name == "LD_PRELOAD" || name == "LD_AUDIT") && val != "" {
				out = append(out, envSetting{name: name, value: val, line: i + 1})
			}
		}
	}
	return out
}

// unitWords splits a systemd value into words, honoring double and single
// quotes.
func unitWords(s string) []string {
	var out []string
	var cur strings.Builder
	var q rune
	in := false
	for _, c := range s {
		switch {
		case q != 0:
			if c == q {
				q = 0
			} else {
				cur.WriteRune(c)
			}
		case c == '"' || c == '\'':
			q, in = c, true
		case c == ' ' || c == '\t':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(c)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// procUse aggregates the processes started with one preload setting.
type procUse struct {
	name  string // LD_PRELOAD or LD_AUDIT
	lib   string
	pids  []int
	comms []string
	other bool // some process runs in a container (another root file system)
	host  bool // some process runs on the scanned system (possibly sandboxed)
	// shadowedPID, when not 0, is a process on the scanned system with its
	// own mount namespace that sees another file at lib than the scanned
	// root has (something was mounted over it there).
	shadowedPID int
}

// processes reads the environment of every running process.
func (r *run) processes() {
	pids, err := r.ctx.Proc.PIDs()
	if err != nil {
		r.ctx.Note("ld-preload: cannot list processes: %v", err)
		return
	}
	cont := r.ctx.Proc.Containers(r.ctx.Root)
	uses := map[string]*procUse{}
	denied := 0
	for _, pid := range pids {
		if r.ctx.Err() != nil {
			return
		}
		b, err := readEnviron(r.ctx.Proc.File(strconv.Itoa(pid) + "/environ"))
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied++
			}
			continue
		}
		foreign, nsRead := false, false
		for _, kv := range bytes.Split(b, []byte{0}) {
			name, val, ok := strings.Cut(string(kv), "=")
			if !ok || (name != "LD_PRELOAD" && name != "LD_AUDIT") {
				continue
			}
			if !nsRead {
				foreign = cont.Foreign(pid)
				nsRead = true
			}
			for _, l := range splitLibs(val) {
				k := name + "=" + l
				u := uses[k]
				if u == nil {
					u = &procUse{name: name, lib: l}
					uses[k] = u
				}
				if len(u.pids) == 0 || u.pids[len(u.pids)-1] != pid {
					u.pids = append(u.pids, pid)
					if pr, err := r.ctx.Proc.Process(pid); err == nil && len(u.comms) < 5 && !contains(u.comms, pr.Comm) {
						u.comms = append(u.comms, pr.Comm)
					}
				}
				if foreign {
					u.other = true
				} else {
					u.host = true
					if u.shadowedPID == 0 && strings.HasPrefix(l, "/") && !strings.Contains(l, "$") && cont.Shadowed(pid, l) {
						u.shadowedPID = pid
					}
				}
			}
		}
	}
	if denied > 0 {
		r.ctx.Note("ld-preload: could not read the environment of %d processes (run as root to see all)", denied)
	}
	keys := make([]string, 0, len(uses))
	for k := range uses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r.out = append(r.out, r.procFinding(uses[k]))
	}
}

// procFinding reports the processes started with one preload setting.
func (r *run) procFinding(u *procUse) check.Finding {
	ev := map[string]string{
		"variable":      u.name,
		"library":       u.lib,
		"process_count": strconv.Itoa(len(u.pids)),
		"pids":          joinPIDs(u.pids, 10),
		"commands":      strings.Join(u.comms, ","),
	}
	f := check.Finding{
		Key:      "proc-env:" + u.name + "=" + u.lib,
		PID:      u.pids[0],
		Title:    fmt.Sprintf("%d running program(s) were started with %s=%s", len(u.pids), u.name, u.lib),
		Verify:   "sudo grep -lz " + check.Quote("^"+u.name+"=") + " /proc/[0-9]*/environ 2>/dev/null",
		Benign:   "Some programs are started with a helper library on purpose (jemalloc, libeatmydata, faketime, a profiler); the PIDs show which ones.",
		Evidence: ev,
	}
	if !u.host && !heur.IsTempPath(u.lib) && !hasHidden(u.lib) {
		// Only processes in containers: their files are not the scanned
		// root's, so ownership cannot be judged. A temporary or hidden
		// library path is suspicious wherever it is, and starting a
		// program in its own mount namespace must not hide it.
		ev["container"] = "yes"
		f.Severity = check.Review
		f.Reason = u.name + " forces a library into these programs. They run in a container whose files spoor does not check, so look at the container image."
		f.Benign = "A container image that preloads a memory allocator or a helper library on purpose."
		return f
	}
	if !u.host {
		ev["container"] = "yes"
	}
	if u.shadowedPID != 0 {
		// The scanned root's file (and its package) says nothing about
		// the library these programs load, so its evidence is not shown.
		ev["shadowed"] = "yes (PID " + strconv.Itoa(u.shadowedPID) + " sees another file at this path than the system has)"
		f.Severity = check.Suspicious
		f.Reason = u.name + " forces this library into the listed programs, and the file they load is not the system's file at that path: it was mounted over the path (or exists only) in the programs' own mount namespace, which hides it from checks of the system's files."
		f.Benign = "Very rare: a service whose unit mounts another library over a system path (BindReadOnlyPaths=) and preloads it."
		f.Verify += "; sudo ls -liL " + check.Quote(fmt.Sprintf("/proc/%d/root%s", u.shadowedPID, u.lib)) + " " + check.Quote(u.lib)
		return f
	}
	l := r.judge(u.lib)
	for k, v := range l.evidence() {
		if _, ok := ev[k]; !ok {
			ev[k] = v
		}
	}
	f.Fingerprint = l.fingerprint()
	if l.suspicious(r.ctx) {
		f.Severity = check.Suspicious
		f.Reason = strings.TrimSpace(u.name + " forces this library into the listed programs, so it can change what they see and do; user-space rootkits work this way. " + l.problems(r.ctx))
		return f
	}
	f.Severity = check.Review
	f.Reason = u.name + " forces this library into the listed programs, so it can change what they see and do. It is rarely used on servers; check that it was set on purpose."
	return f
}

// read reads at most maxConf bytes of a configuration file; truncated is
// true when it is longer.
func (r *run) read(p string) (b []byte, truncated bool, err error) {
	f, err := r.ctx.Root.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, maxConf+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > maxConf {
		return b[:maxConf], true, nil
	}
	return b, false, nil
}

// large reports a configuration file too large to be read in full.
func (r *run) large(p string) {
	size := ""
	if st, err := r.ctx.Root.Stat(p); err == nil {
		size = strconv.FormatInt(st.Size(), 10)
	}
	r.out = append(r.out, check.Finding{
		Severity: check.Suspicious,
		Key:      "large:" + p,
		Path:     p,
		Title:    "Setting file " + p + " is unusually large",
		Reason:   "This file normally holds a few lines; this one is " + size + " bytes, so only its first part was checked. Padding a file is a way to hide an entry from tools that read only the start.",
		Verify:   "ls -la " + check.Quote(p) + "; sudo grep -v '^[[:space:]]*#' " + check.Quote(p) + " | grep -v '^[[:space:]]*$' | head -50",
		Benign:   "Very rare; a file that was accidentally filled with data.",
		Evidence: map[string]string{"size": size},
	})
}

// readEnviron reads at most maxEnviron bytes of a /proc environ file.
func readEnviron(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxEnviron))
}

func joinPIDs(pids []int, max int) string {
	var s []string
	for i, p := range pids {
		if i >= max {
			s = append(s, "...")
			break
		}
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ",")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// hasHidden reports whether any component of p starts with ".". Unlike
// heur.IsHiddenPath it makes no exception for tool directories such as
// ~/.local or ~/.cache: system-wide libraries never live there.
func hasHidden(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return true
		}
	}
	return false
}
