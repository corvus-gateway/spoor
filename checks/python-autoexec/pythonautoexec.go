// Package pythonautoexec implements the "python-autoexec" check: code that
// Python runs by itself every time an interpreter starts.
//
// Two places do that. Every line of a ".pth" file in a package directory
// that begins with "import" is executed, and a module named sitecustomize
// or usercustomize is imported when one can be found. Neither needs an
// entry in cron, systemd or a shell start file, and both run in every
// Python program on the server, also root's: package tools, cloud-init,
// unattended-upgrades, fail2ban, certbot, ansible. pip, setuptools and
// virtualenv use the same places, so the check reads what the code does
// instead of listing who may have written it.
package pythonautoexec

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "python-autoexec" check.
type Check struct {
	// rootUID is the uid that counts as root when a directory's owner is
	// judged (tests only: a test cannot create files owned by root).
	rootUID int
}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "python-autoexec",
		Title:  "Code Python runs at every start (.pth files, sitecustomize)",
		Attack: []string{"T1546.018", "T1546"},
		Tier:   check.TierFile,
		// The directories themselves are watched for new entries (a .pth
		// file, a sitecustomize module); virtual environments are found
		// in full scans only.
		Watch: []string{
			"/usr/lib/python3/dist-packages", "/usr/lib/python3*/site-packages", "/usr/lib64/python3*/site-packages",
			"/usr/local/lib/python3*/dist-packages", "/usr/local/lib/python3*/site-packages", "/usr/local/lib64/python3*/site-packages",
			"/usr/lib/python3*", "/usr/lib64/python3*", "/etc/python3*",
			"~/.local/lib/python3*/site-packages",
		},
		NeedsProc: false,
	}
}

const (
	// maxStart caps a .pth file or customize module. Real ones are a few
	// hundred bytes; a larger one is reported, not skipped.
	maxStart = 1 << 20
	// maxModule caps a module that start-up code imports.
	maxModule = 2 << 20
	// maxFollow is how many imported files are read per start-up file.
	maxFollow = 8
	// maxLines caps the lines of one .pth file that are judged.
	maxLines = 5000
	// Walk limits for finding virtual environments.
	maxWalkDirs  = 20000
	maxWalkDepth = 6
	maxPrefixes  = 500
)

// Kinds of directory.
const (
	kindSystem = iota // the distribution's and /usr/local's package directories
	kindUser          // ~/.local/lib/pythonX.Y/site-packages
	kindEnv           // a virtual environment or another Python installation
	kindPath          // on sys.path, but .pth files are not read there
)

// siteDir is a directory Python looks in at start.
type siteDir struct {
	dir   string // canonical guest path
	kind  int
	site  bool   // .pth files are processed here
	minor int    // Python 3 minor version from the path, -1 unknown
	group string // directories of one installation resolve each other's modules
}

type run struct {
	ctx   *check.Context
	dirs  []*siteDir
	byDir map[string]*siteDir
	seen  map[string]bool // canonical start-up files already read
	names map[string][]string
	out   []check.Finding
	// Counters for notes.
	unreadable int
	walked     int
	capped     bool
	prefixes   int
	rootUID    int
}

// Run reads every .pth file and customize module Python would load.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, rootUID: c.rootUID, byDir: map[string]*siteDir{}, seen: map[string]bool{}, names: map[string][]string{}}
	if !ctx.Pkg.Known() {
		ctx.Note("python-autoexec: no package database found; every Python start-up file is read, also those a package installed")
	}
	r.system()
	for _, h := range ctx.Root.Homes() {
		r.glob(path.Join(h.Dir, ".local/lib/python[23]*/site-packages"), kindUser, true, h.Dir)
	}
	if ctx.Full {
		r.discover()
	}
	// The list grows while it is read: a path line of a .pth file adds
	// the directory it names.
	for i := 0; i < len(r.dirs); i++ {
		if ctx.Err() != nil {
			return r.out, ctx.Err()
		}
		r.readDir(r.dirs[i])
	}
	if r.unreadable > 0 {
		ctx.Note("python-autoexec: could not read %d Python package directories or start-up files, so they were not checked (run as root to see all of them)", r.unreadable)
	}
	if r.capped {
		ctx.Note("python-autoexec: stopped looking for Python environments after %d directories; environments beyond that were not checked", maxWalkDirs)
	}
	sort.SliceStable(r.out, func(i, j int) bool {
		if r.out[i].Severity != r.out[j].Severity {
			return r.out[i].Severity > r.out[j].Severity
		}
		return r.out[i].Key < r.out[j].Key
	})
	return r.out, ctx.Err()
}

var minorRe = regexp.MustCompile(`/python3\.(\d+)(?:/|$)`)

// addDir records a directory once, by its canonical path.
func (r *run) addDir(d string, kind int, site bool, group string) *siteDir {
	c, err := r.ctx.Root.Resolve(d)
	if err != nil {
		return nil
	}
	if s, ok := r.byDir[c]; ok {
		// A directory reached twice keeps the wider reading.
		s.site = s.site || site
		return s
	}
	st, err := r.ctx.Root.Stat(c)
	if err != nil || !st.IsDir() {
		return nil
	}
	s := &siteDir{dir: c, kind: kind, site: site, minor: -1, group: group}
	if m := minorRe.FindStringSubmatch(c + "/"); m != nil {
		s.minor, _ = strconv.Atoi(m[1])
	}
	r.byDir[c] = s
	r.dirs = append(r.dirs, s)
	return s
}

func (r *run) glob(pattern string, kind int, site bool, group string) {
	ms, err := r.ctx.Root.Glob(pattern)
	if err != nil {
		return
	}
	sort.Strings(ms)
	for _, m := range ms {
		r.addDir(m, kind, site, group)
	}
}

// system adds the package directories of the distribution's Python and of
// /usr/local, and the library directories next to site.py, where a
// sitecustomize module is found too.
func (r *run) system() {
	for _, lib := range []string{"/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64"} {
		r.glob(lib+"/python[23]*/site-packages", kindSystem, true, "system")
		r.glob(lib+"/python[23]*/dist-packages", kindSystem, true, "system")
		r.glob(lib+"/python[23].*", kindPath, false, "system")
		r.glob(lib+"/python[23].*/lib-dynload", kindPath, false, "system")
	}
	r.glob("/etc/python[23]*", kindPath, false, "system")
}

// prefix adds the package directories of a Python installation rooted at
// d (a virtual environment, a conda environment, a build in /opt).
func (r *run) prefix(d string) {
	if r.prefixes >= maxPrefixes {
		r.capped = true
		return
	}
	before := len(r.dirs)
	for _, lib := range []string{"lib", "lib64"} {
		r.glob(path.Join(d, lib, "python[23]*/site-packages"), kindEnv, true, d)
		r.glob(path.Join(d, lib, "python[23]*/dist-packages"), kindEnv, true, d)
		r.glob(path.Join(d, lib, "python[23].*"), kindPath, false, d)
	}
	if len(r.dirs) > before {
		r.prefixes++
	}
}

// walkSkip are directory names never entered while looking for
// environments, and walkSkipPaths whole trees: other systems' files
// (containers) and data stores.
var (
	walkSkip = map[string]bool{"node_modules": true, ".git": true, "site-packages": true, "dist-packages": true, "__pycache__": true,
		".cache": true, ".npm": true, ".cargo": true, ".rustup": true, "proc": true, "sys": true, "dev": true}
	walkSkipPaths = map[string]bool{"/var/lib/docker": true, "/var/lib/containers": true, "/var/lib/containerd": true, "/var/lib/kubelet": true,
		"/var/lib/lxc": true, "/var/lib/lxd": true, "/var/lib/snapd": true, "/var/lib/flatpak": true, "/var/lib/dpkg": true, "/var/lib/apt": true,
		"/var/lib/rpm": true, "/var/lib/mysql": true, "/var/lib/postgresql": true, "/var/lib/machines": true, "/var/lib/rancher": true,
		"/var/snap": true}
)

// discover looks for Python installations where services and people keep
// them: a directory with pyvenv.cfg or conda-meta, or with bin and lib
// holding a pythonX.Y package directory.
func (r *run) discover() {
	roots := []string{"/opt", "/srv", "/var/www", "/var/lib", "/usr/local"}
	for _, h := range r.ctx.Root.Homes() {
		roots = append(roots, h.Dir)
	}
	done := map[string]bool{}
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if r.ctx.Err() != nil || r.capped {
			return
		}
		if r.walked >= maxWalkDirs {
			r.capped = true
			return
		}
		r.walked++
		ents, err := r.ctx.Root.ReadDir(dir)
		if err != nil {
			return
		}
		has := map[string]bool{}
		for _, e := range ents {
			switch n := e.Name(); n {
			case "pyvenv.cfg", "conda-meta", "lib", "bin":
				has[n] = true
			}
		}
		if has["pyvenv.cfg"] || has["conda-meta"] {
			r.prefix(dir)
			return
		}
		if has["lib"] && has["bin"] {
			r.prefix(dir)
		}
		if depth >= maxWalkDepth {
			return
		}
		for _, e := range ents {
			if !e.IsDir() || walkSkip[e.Name()] {
				continue
			}
			p := path.Join(dir, e.Name())
			if walkSkipPaths[p] || done[p] {
				continue
			}
			done[p] = true
			walk(p, depth+1)
		}
	}
	for _, d := range roots {
		c, err := r.ctx.Root.Resolve(d)
		if err != nil || done[c] || c == "/" {
			continue
		}
		done[c] = true
		walk(c, 0)
	}
}

// list returns the entry names of a directory, cached.
func (r *run) list(dir string) []string {
	if n, ok := r.names[dir]; ok {
		return n
	}
	var out []string
	ents, err := r.ctx.Root.ReadDir(dir)
	if err == nil {
		for _, e := range ents {
			out = append(out, e.Name())
		}
		sort.Strings(out)
	} else if errors.Is(err, fs.ErrPermission) {
		r.unreadable++
	}
	r.names[dir] = out
	return out
}

// customizeName reports whether a directory entry is a form of the
// sitecustomize or usercustomize module, and which form.
func customizeName(n string) (mod, form string, ok bool) {
	for _, m := range []string{"sitecustomize", "usercustomize"} {
		switch {
		case n == m+".py":
			return m, "py", true
		case n == m:
			return m, "pkg", true
		case n == m+".pyc":
			return m, "pyc", true
		case strings.HasPrefix(n, m+".") && strings.HasSuffix(n, ".so"):
			return m, "so", true
		}
	}
	return "", "", false
}

// readDir reads the start-up files of one directory.
func (r *run) readDir(s *siteDir) {
	for _, n := range r.list(s.dir) {
		if r.ctx.Err() != nil {
			return
		}
		p := path.Join(s.dir, n)
		if s.site && strings.HasSuffix(n, ".pth") {
			r.pth(s, p)
			continue
		}
		if mod, form, ok := customizeName(n); ok {
			r.customize(s, p, mod, form)
		}
	}
}

// item collects what is said about one start-up file.
type item struct {
	p        string
	sev      check.Severity
	reasons  []string
	seenWhy  map[string]bool
	ev       map[string]string
	fp       []string
	verify   []string
	hasCode  bool
	followed int
}

func newItem(p string) *item {
	return &item{p: p, seenWhy: map[string]bool{}, ev: map[string]string{}}
}

func (it *item) add(sev check.Severity, why string) {
	if sev > it.sev {
		it.sev = sev
	}
	if !it.seenWhy[why] {
		it.seenWhy[why] = true
		it.reasons = append(it.reasons, why)
	}
}

func (it *item) evidence(k, v string) {
	if _, ok := it.ev[k]; !ok && v != "" {
		it.ev[k] = systemdunits.Evidence(v)
	}
}

// claim marks a start-up file as read; false when it was read before
// under another name.
func (r *run) claim(p string) bool {
	c, err := r.ctx.Root.Resolve(p)
	if err != nil {
		c = p
	}
	if r.seen[c] {
		return false
	}
	r.seen[c] = true
	return true
}

// read returns a file's content, or reports why not: too large is a
// finding, unreadable a note.
func (r *run) read(p, what string) ([]byte, bool) {
	b, err := r.ctx.Root.ReadFileLimit(p, maxStart)
	if errors.Is(err, sysview.ErrTooLarge) {
		f := systemdunits.TooLarge(p, p, what, "")
		f.Reason = "The file is too large to be checked fully. Files like this are normally a few hundred bytes; padding a file is a way to hide code from scanners. Python runs it at every start."
		r.out = append(r.out, f)
		return nil, false
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			r.unreadable++
		}
		return nil, false
	}
	return b, true
}

// apply adds the reasons found in a piece of code to an item.
func (it *item) apply(s *signs, direct bool, prefix string) {
	for _, why := range s.judge(direct) {
		sev := check.Review
		if why.strong {
			sev = check.Suspicious
		}
		it.add(sev, prefix+why.text)
		k := "code"
		if !direct {
			k = "module_code"
		}
		if why.strong || it.ev[k] == "" {
			if frag := s.class[why.class]; frag != "" && (it.ev[k] == "" || why.strong && it.ev[k+"_strong"] == "") {
				it.ev[k] = systemdunits.Evidence(frag)
				if why.strong {
					it.ev[k+"_strong"] = "1"
				}
			}
		}
	}
}

// follow reads the modules and files a piece of start-up code names, one
// level deep.
func (r *run) follow(it *item, s *siteDir, sg *signs) {
	for _, f := range sg.runFiles {
		if !strings.HasPrefix(f, "/") {
			continue
		}
		f = path.Clean(f)
		if systemdunits.BadLocation(f) {
			it.add(check.Suspicious, "it runs the text of "+f+", a file in a temporary or hidden place, as code")
			it.evidence("runs_file", f)
			continue
		}
		r.module(it, f, "the file it runs ("+f+")", true)
	}
	done := map[string]bool{}
	for _, m := range sg.imports {
		if done[m] {
			continue
		}
		done[m] = true
		for _, f := range r.resolve(s, m) {
			if it.followed >= maxFollow {
				return
			}
			r.module(it, f, "the module it imports ("+f+")", false)
		}
	}
}

// resolve finds the files Python would run for "import name": the
// __init__ of every package on the way and the module itself. Only the
// package directories are searched, never the standard library, so "os"
// and "sys" resolve to nothing.
func (r *run) resolve(s *siteDir, name string) []string {
	parts := strings.Split(name, ".")
	for _, p := range parts {
		if p == "" {
			return nil
		}
	}
	// Only package directories: the library directory next to site.py
	// holds the standard library, which is not judged here.
	var dirs []string
	dirs = append(dirs, s.dir)
	for _, o := range r.dirs {
		if o != s && o.group == s.group && o.site {
			dirs = append(dirs, o.dir)
		}
	}
	if s.group != "system" {
		for _, o := range r.dirs {
			if o.group == "system" && o.site {
				dirs = append(dirs, o.dir)
			}
		}
	}
	for _, d := range dirs {
		var out []string
		cur := d
		for i, part := range parts {
			names := r.list(cur)
			has := func(n string) bool {
				k := sort.SearchStrings(names, n)
				return k < len(names) && names[k] == n
			}
			last := i == len(parts)-1
			if has(part) {
				// A package: its __init__ runs.
				sub := path.Join(cur, part)
				for _, n := range r.list(sub) {
					if n == "__init__.py" || strings.HasPrefix(n, "__init__.") && strings.HasSuffix(n, ".so") {
						out = append(out, path.Join(sub, n))
						break
					}
				}
				if st, err := r.ctx.Root.Stat(sub); err == nil && st.IsDir() {
					cur = sub
					continue
				}
			}
			if last {
				for _, n := range names {
					if n == part+".py" || n == part+".pyc" || strings.HasPrefix(n, part+".") && strings.HasSuffix(n, ".so") {
						out = append(out, path.Join(cur, n))
						break
					}
				}
			}
			break
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// module judges one file that start-up code imports or runs.
func (r *run) module(it *item, f, what string, direct bool) {
	st, err := r.ctx.Root.Stat(f)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	own, pkg := systemdunits.Own(r.ctx, f)
	if own == systemdunits.OwnSame {
		return
	}
	it.followed++
	it.evidence("module", f)
	it.verify = append(it.verify, "ls -l "+check.Quote(f))
	if st.Mode().Perm()&0o002 != 0 {
		it.add(check.Suspicious, what+" can be overwritten by every user of this server")
	}
	if systemdunits.BadLocation(f) {
		it.add(check.Suspicious, what+" is kept in a temporary or hidden place")
	}
	if own == systemdunits.OwnChanged {
		it.add(check.Review, what+" differs from what package "+pkg+" installed")
	}
	if !strings.HasSuffix(f, ".py") {
		if own != systemdunits.OwnUnknown {
			it.add(check.Review, what+" is compiled and no package installed it, so what it does cannot be read")
		}
		it.fp = append(it.fp, f, strconv.FormatInt(st.Size(), 10), st.ModTime().UTC().String())
		return
	}
	b, err := r.ctx.Root.ReadFileLimit(f, maxModule)
	if errors.Is(err, sysview.ErrTooLarge) {
		it.add(check.Review, what+" is too large to be checked (more than 2 MB of Python source)")
		return
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			r.unreadable++
		}
		return
	}
	it.fp = append(it.fp, check.HashString(string(b)))
	sg := newSigns()
	sg.scan(string(b), direct, 0)
	it.apply(sg, direct, what+": ")
}

// ownership looks up who installed a start-up file. skip is true when a
// package did and the file is unchanged.
func (r *run) ownership(it *item, p string) (skip bool) {
	own, pkg := systemdunits.Own(r.ctx, p)
	switch own {
	case systemdunits.OwnSame:
		return true
	case systemdunits.OwnChanged:
		it.add(check.Review, "the file differs from what package "+pkg+" installed")
		it.evidence("package", pkg+" (file changed)")
		it.verify = append(it.verify, systemdunits.VerifyPkgCmd(r.ctx, p, pkg))
	case systemdunits.OwnConfEdit:
		it.evidence("package", pkg+" (configuration file, edited)")
	case systemdunits.OwnNone:
		it.evidence("package", "none")
	}
	return false
}

// pth reads one .pth file.
func (r *run) pth(s *siteDir, p string) {
	if !r.claim(p) {
		return
	}
	it := newItem(p)
	if r.ownership(it, p) {
		return
	}
	b, ok := r.read(p, "Python path file")
	if !ok {
		return
	}
	it.fp = append(it.fp, check.HashString(string(b)))
	text := strings.TrimPrefix(string(b), "\ufeff") // site.py reads with utf-8-sig
	lines := strings.FieldsFunc(text, func(c rune) bool { return c == '\n' || c == '\r' })
	no := 0
	// Python opens the file in text mode: "\r", "\n" and "\r\n" all end a
	// line. FieldsFunc drops empty lines, so count them back in.
	lineNo := lineNumbers(text)
	for i, line := range lines {
		if i < len(lineNo) {
			no = lineNo[i]
		}
		if i >= maxLines {
			it.add(check.Review, fmt.Sprintf("the file has more than %d lines; the rest were not read", maxLines))
			break
		}
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "import\t") {
			it.hasCode = true
			sg := newSigns()
			sg.scan(line, true, 0)
			before := it.sev
			it.apply(sg, true, "")
			r.follow(it, s, sg)
			if it.sev > before || it.ev["line"] == "" {
				it.ev["line"] = strconv.Itoa(no) + ": " + systemdunits.Evidence(strings.Join(strings.Fields(line), " "))
			}
			continue
		}
		r.pathLine(it, s, line, no)
	}

	hidden := strings.HasPrefix(path.Base(p), ".")
	switch {
	case hidden && s.minor >= 13:
		it.ev["runs"] = "no (Python 3.13 and later skip .pth files whose name starts with a dot)"
	case hidden && it.hasCode:
		it.add(check.Review, "its name starts with a dot, so a plain directory listing does not show it")
	}
	if it.sev == check.Info && !(it.hasCode && s.kind != kindEnv) {
		// Path lines with nothing against them, and code lines in a
		// virtual environment that do nothing unusual, are not listed.
		return
	}
	r.report(it, "Python path file", "Python runs every line of a .pth file that begins with \"import\", each time any Python program starts, also root's (package tools, cloud-init, fail2ban, certbot, ansible).",
		"pip, setuptools, virtualenv and coverage tools write such files: one line that imports a module of the same package and calls one function of it.")
}

// lineNumbers returns, for every non-empty line of text in order, its
// 1-based number as Python counts lines.
func lineNumbers(text string) []int {
	var out []int
	n := 1
	start := 0
	emit := func(end int) {
		if end > start {
			out = append(out, n)
		}
	}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\r':
			emit(i)
			if i+1 < len(text) && text[i+1] == '\n' {
				i++
			}
			n++
			start = i + 1
		case '\n':
			emit(i)
			n++
			start = i + 1
		}
	}
	emit(len(text))
	return out
}

// pathLine judges a line of a .pth file that names a directory to add to
// the module search path.
func (r *run) pathLine(it *item, s *siteDir, line string, no int) {
	d := strings.TrimRight(line, " \t")
	if d == "" || strings.ContainsRune(d, 0) {
		return
	}
	if !strings.HasPrefix(d, "/") {
		d = path.Join(s.dir, d)
	}
	d = path.Clean(d)
	mark := func(sev check.Severity, why string) {
		before := it.sev
		it.add(sev, why)
		if it.sev > before || it.ev["path_line"] == "" {
			it.ev["path_line"] = strconv.Itoa(no) + ": " + systemdunits.Evidence(line)
		}
	}
	// In the system's and an account's own directories this reaches every
	// Python program (root's too); in a virtual environment it reaches
	// the programs of that environment, whoever runs them.
	open := check.Suspicious
	reach := "every Python program that imports it"
	if s.kind == kindEnv {
		open = check.Review
		reach = "the programs of this Python environment"
	}
	if heur.IsTempPath(d) {
		mark(open, "it adds "+d+" to the places Python loads modules from; every user can put a file there, and a module there replaces the real one in "+reach)
		return
	}
	st, err := r.ctx.Root.Stat(d)
	if err != nil || !st.IsDir() {
		// Python adds only directories that exist; a hidden one that is
		// not there yet is still worth a look.
		if systemdunits.BadLocation(d) {
			mark(check.Review, "it adds the hidden directory "+d+" (which does not exist now) to the places Python loads modules from")
		}
		return
	}
	switch {
	case st.Mode().Perm()&0o002 != 0:
		mark(open, "it adds "+d+" to the places Python loads modules from, and every user of this server can write to that directory: a module put there replaces the real one in "+reach)
	case systemdunits.BadLocation(d):
		mark(check.Review, "it adds the hidden directory "+d+" to the places Python loads modules from")
	case s.kind == kindSystem:
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != r.rootUID {
			mark(check.Review, fmt.Sprintf("it adds %s to the places every Python program on this server loads modules from, and that directory belongs to uid %d, not root: that account can make root's Python programs run its code", d, sys.Uid))
		}
	}
	// A sitecustomize module is found in any directory on the search
	// path, so look there too.
	r.addDir(d, kindPath, false, s.group)
}

// customize reads one sitecustomize or usercustomize module.
func (r *run) customize(s *siteDir, p, mod, form string) {
	if form == "pkg" {
		init := ""
		for _, n := range r.list(p) {
			if n == "__init__.py" || strings.HasPrefix(n, "__init__.") && strings.HasSuffix(n, ".so") || n == "__init__.pyc" {
				init = n
				break
			}
		}
		if init == "" {
			return
		}
		p = path.Join(p, init)
		form = strings.TrimPrefix(path.Ext(init), ".")
	}
	st, err := r.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() || !r.claim(p) {
		return
	}
	it := newItem(p)
	if r.ownership(it, p) {
		return
	}
	it.hasCode = true
	what := "Python start-up module"
	about := "Python imports a module named " + mod + " each time an interpreter starts, when one is found in its module directories; it then runs in every Python program on the server, also root's."
	benign := "A hosting or monitoring tool that sets itself up for every Python program (an error reporter, a tracing agent), or an administrator's own tweak of the module search path."
	if form != "py" {
		if _, known := it.ev["package"]; known || !r.ctx.Pkg.Known() {
			sev := check.Suspicious
			if !r.ctx.Pkg.Known() {
				sev = check.Review
			}
			it.add(sev, "it is compiled, so what it does cannot be read; nothing that ships a "+mod+" module ships it without its source")
		}
		it.fp = append(it.fp, strconv.FormatInt(st.Size(), 10), st.ModTime().UTC().String())
		r.report(it, what, about, benign)
		return
	}
	b, ok := r.read(p, what)
	if !ok {
		return
	}
	it.fp = append(it.fp, check.HashString(string(b)))
	sg := newSigns()
	sg.scan(string(b), true, 0)
	it.apply(sg, true, "")
	r.follow(it, s, sg)
	if st.Mode().Perm()&0o002 != 0 {
		it.add(check.Suspicious, "every user of this server can overwrite it")
	}
	r.report(it, what, about, benign)
}

// report turns an item into a finding.
func (r *run) report(it *item, what, about, benign string) {
	delete(it.ev, "code_strong")
	delete(it.ev, "module_code_strong")
	f := check.Finding{
		Severity:    it.sev,
		Key:         it.p,
		Path:        it.p,
		Evidence:    it.ev,
		Benign:      benign,
		Fingerprint: check.HashString(append(it.fp, it.reasons...)...),
	}
	q := check.Quote(it.p)
	f.Verify = "ls -l " + q + "; tr -s ' \\t' ' ' < " + q + " | cut -c1-600"
	for _, v := range it.verify {
		if !strings.Contains(f.Verify, v) {
			f.Verify += "; " + v
		}
	}
	why := ""
	if len(it.reasons) > 0 {
		rs := append([]string(nil), it.reasons...)
		rs[0] = strings.ToUpper(rs[0][:1]) + rs[0][1:]
		why = " " + strings.Join(rs, "; ") + "."
	}
	owner := ""
	if it.ev["package"] == "none" {
		owner = " No package installed this file."
	}
	switch it.sev {
	case check.Suspicious:
		f.Title = "Suspicious " + what + " " + it.p
		f.Reason = about + why + owner + " Intruders put code here because it comes back in every Python program without an entry in cron, systemd or a shell start file."
		f.Benign = "Rarely legitimate; a developer's debugging hook left on a server."
	case check.Review:
		f.Title = what + " " + it.p + " needs a look"
		f.Reason = about + why + owner + " Check that you know what installed it."
	default:
		f.Title = what + " " + it.p + " runs code at every Python start"
		f.Reason = about + owner + " Nothing unusual was found in it; it is listed so that a new one is noticed."
	}
	r.out = append(r.out, f)
}
