// Package tempfiles implements the "temp-files" check: programs, attack
// scripts and miner configuration lying in temporary and device directories.
//
// Droppers put miners, bots and scanners where every account can write:
// /tmp, /var/tmp, /dev/shm, the lock and per-user runtime directories, and
// as ordinary files among the device nodes in /dev. The proc-location check
// sees such a program while it runs and known-malware when its hash is on a
// list; this check sees it when it is stopped, has crashed or has not been
// started yet.
//
// What is reported is decided by properties of the file itself (its ELF
// header, owner, mode bits, age, content) and by where exactly it lies.
// No directory or file name makes a file look harmless: names only ever
// raise a grade. See README.md for the rules and the measurements behind
// them.
package tempfiles

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "temp-files" check.
type Check struct {
	// h replaces facts the tests cannot create without root (file owners,
	// inode change times). Nil outside tests.
	h *hooks
}

type hooks struct {
	uid     map[string]int       // guest path -> owner uid
	changed map[string]time.Time // guest path -> inode change time
	limits  *limits
	// dev, when set, gives the file system of a guest path (tests cannot
	// mount); memFS then lists the mount points that are memory file
	// systems.
	dev   func(guest string) uint64
	memFS map[string]bool
}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "temp-files",
		Title:  "Programs in temporary and device directories",
		Attack: []string{"T1036.005", "T1564.001", "T1105"},
		// A walk of /tmp is too heavy for every minute and too noisy for
		// inotify (temporary directories change all the time).
		Tier:      check.TierDaily,
		NeedsProc: false,
	}
}

// limits are the hard bounds of one directory tree.
type limits struct {
	depth      int           // levels below the tree's root that are looked at
	entries    int           // directory entries per tree
	dirEntries int           // directory entries per single directory
	time       time.Duration // wall time per tree
}

var defaultLimits = limits{depth: 4, entries: 20000, dirEntries: 5000, time: 2 * time.Second}

const (
	// dormantAfter is how long a plain program must have been lying in a
	// temporary directory before it is reported. Build tools (go, cargo,
	// pip, initramfs generators) create and delete programs there within
	// minutes; an implant stays. The age is taken from the inode change
	// time, which cannot be set back the way a modification time can.
	dormantAfter = 30 * time.Minute
	headSize     = 4096
	// maxText is the largest file whose text is examined.
	maxText = 256 << 10
	// maxHash is the largest file hashed for evidence.
	maxHash = 256 << 20
	// markedDepthFactor: hidden and disguised trees are followed this many
	// times deeper than limits.depth.
	markedDepthFactor = 3
	// maxSkimmed bounds the entries of overlong directories that are
	// listed without being examined, per tree.
	maxSkimmed = 500000
	// maxPerTop caps the individual Suspicious findings under one
	// top-level entry; the rest are summed up in one finding.
	maxPerTop = 5
	// maxFindings caps the findings of the whole check.
	maxFindings = 150
)

type zoneKind int

const (
	// zoneTemp: /tmp, /var/tmp, /run/user/N. Software does unpack and
	// build things here, so plain programs are Review at most.
	zoneTemp zoneKind = iota
	// zoneStrict: /dev/shm and the lock directory. Nothing keeps programs
	// here.
	zoneStrict
	// zoneDev: /dev itself, where every regular file is out of place.
	zoneDev
)

type zone struct {
	root string // resolved guest path
	kind zoneKind
	noun string // "a temporary directory"
}

// why is one reason a file is graded up: short for the title, long for the
// explanation.
type why struct {
	short string
	long  string
	// benign, when set, says when this is normal; the first one of a file
	// wins.
	benign string
}

type itemKind int

const (
	kindProgram itemKind = iota
	kindLibrary
	kindScript
	kindMiner
	kindDevFile
)

// item is one file to report.
type item struct {
	path    string
	top     string // the entry directly below the tree's root that holds it
	zone    *zone
	st      fs.FileInfo
	uid     int
	kind    itemKind
	typ     string // file type for evidence
	sev     check.Severity
	whys    []why
	age     time.Duration
	detail  map[string]string // extra evidence (rule, line, matched)
	benign  string
	service bool
}

type run struct {
	ctx    *check.Context
	h      *hooks
	lim    limits
	users  map[int]sysview.User
	uidMin int
	self   fs.FileInfo
	// selfSum is the SHA-256 of spoor's own program file ("" until needed,
	// "-" when it cannot be read).
	selfSum string
	roots   map[string]bool
	items   []*item
	use     *procUse
}

// Run walks the temporary and device directories and reports what does not
// belong there.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, h: c.h, lim: defaultLimits, users: map[int]sysview.User{}, uidMin: 1000, roots: map[string]bool{}}
	if c.h != nil && c.h.limits != nil {
		r.lim = *c.h.limits
	}
	if us, err := ctx.Root.Users(); err == nil {
		for _, u := range us {
			if _, dup := r.users[u.UID]; !dup {
				r.users[u.UID] = u
			}
		}
	}
	r.uidMin = uidMin(ctx.Root)
	if ctx.Root.IsLive() {
		// spoor itself may run from a temporary directory (the one-command
		// installer unpacks it there): the scanner's own file is skipped,
		// identified by device and inode, not by name.
		r.self, _ = os.Stat("/proc/self/exe")
	}
	zones := r.zones()
	for _, z := range zones {
		r.roots[z.root] = true
	}
	for _, z := range zones {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r.walk(z)
	}
	return r.findings(), nil
}

// zones lists the trees to walk, resolved and without duplicates
// (/var/lock is usually a link to /run/lock).
func (r *run) zones() []*zone {
	type cand struct {
		p    string
		kind zoneKind
		noun string
	}
	cands := []cand{
		{"/tmp", zoneTemp, "a temporary directory"},
		{"/var/tmp", zoneTemp, "a temporary directory"},
		{"/dev/shm", zoneStrict, "shared memory (/dev/shm)"},
		{"/run/shm", zoneStrict, "shared memory (/dev/shm)"},
		{"/run/lock", zoneStrict, "the lock directory"},
		{"/var/lock", zoneStrict, "the lock directory"},
	}
	if ents, err := r.ctx.Root.ReadDir("/run/user"); err == nil {
		for i, e := range ents {
			if i >= 200 {
				r.ctx.Note("temp-files: more than 200 directories in /run/user; the rest were not checked")
				break
			}
			if e.IsDir() {
				cands = append(cands, cand{path.Join("/run/user", e.Name()), zoneTemp, "a user's runtime directory"})
			}
		}
	}
	cands = append(cands, cand{"/dev", zoneDev, "the device directory /dev"})
	var out []*zone
	seen := map[string]bool{}
	for _, c := range cands {
		g, err := r.ctx.Root.Resolve(c.p)
		if err != nil || seen[g] {
			continue
		}
		st, err := r.ctx.Root.Lstat(g)
		if err != nil || !st.IsDir() {
			continue
		}
		seen[g] = true
		out = append(out, &zone{root: g, kind: c.kind, noun: c.noun})
	}
	return out
}

// uidMin reads UID_MIN from /etc/login.defs: accounts below it are system
// accounts.
func uidMin(root *sysview.Root) int {
	b, err := root.ReadFileLimit("/etc/login.defs", 1<<20)
	if err != nil {
		return 1000
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "UID_MIN" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 && n <= 65000 {
				return n
			}
		}
	}
	return 1000
}

func (r *run) uidOf(guest string, st fs.FileInfo) int {
	if r.h != nil {
		if u, ok := r.h.uid[guest]; ok {
			return u
		}
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid)
	}
	return -1
}

// ageOf returns how long ago the inode last changed (created, renamed,
// chmod-ed, written). ok is false when the time is unknown.
func (r *run) ageOf(guest string, st fs.FileInfo) (time.Duration, bool) {
	if r.h != nil {
		if t, ok := r.h.changed[guest]; ok {
			return r.ctx.Now.Sub(t), true
		}
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	//nolint:unconvert // Ctim fields are int32 on some architectures
	return r.ctx.Now.Sub(time.Unix(int64(s.Ctim.Sec), int64(s.Ctim.Nsec))), true
}

// ownerName renders a uid for evidence and texts.
func (r *run) ownerName(uid int) string {
	if u, ok := r.users[uid]; ok {
		return u.Name
	}
	if uid < 0 {
		return "unknown"
	}
	return fmt.Sprintf("uid %d (no such account)", uid)
}

// serviceAccount reports whether uid is an account that runs a service
// rather than a person's or root's: a system account (below UID_MIN),
// "nobody", or one of systemd's dynamic users.
func (r *run) serviceAccount(uid int) bool {
	switch {
	case uid <= 0:
		return false
	case uid < r.uidMin, uid == 65534, uid >= 61184 && uid <= 65519:
		return true
	}
	if u, ok := r.users[uid]; ok && u.Name == "nobody" {
		return true
	}
	return false
}

// --- findings ----------------------------------------------------------------------

func (r *run) findings() []check.Finding {
	byTop := map[string][]*item{}
	var tops []string
	for _, it := range r.items {
		if _, ok := byTop[it.top]; !ok {
			tops = append(tops, it.top)
		}
		byTop[it.top] = append(byTop[it.top], it)
	}
	sort.Strings(tops)
	var out []check.Finding
	for _, top := range tops {
		var susp, rev []*item
		for _, it := range byTop[top] {
			if it.sev >= check.Suspicious {
				susp = append(susp, it)
			} else {
				rev = append(rev, it)
			}
		}
		byPath := func(s []*item) {
			sort.Slice(s, func(i, j int) bool { return s[i].path < s[j].path })
		}
		byPath(susp)
		byPath(rev)
		for i, it := range susp {
			if i == maxPerTop {
				out = append(out, r.summary(top, susp[i:], check.Suspicious))
				break
			}
			out = append(out, r.single(it))
		}
		switch {
		case len(rev) == 1:
			out = append(out, r.single(rev[0]))
		case len(rev) > 1:
			out = append(out, r.summary(top, rev, check.Review))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > maxFindings {
		r.ctx.Note("temp-files: %d findings, only the first %d are reported", len(out), maxFindings)
		out = out[:maxFindings]
	}
	return out
}

// shown renders a path for titles and texts; names with spaces, control or
// invisible characters are quoted so they can be seen.
func shown(p string) string {
	if strings.TrimFunc(p, func(c rune) bool { return c > ' ' && c != 0x7f && c < 0x80 }) == "" {
		return p
	}
	return strconv.QuoteToASCII(p)
}

func kindWord(k itemKind) string {
	switch k {
	case kindLibrary:
		return "Shared library"
	case kindScript:
		return "Script"
	case kindMiner:
		return "Cryptocurrency miner configuration"
	case kindDevFile:
		return "Regular file"
	}
	return "Program"
}

func humanAge(d time.Duration) string {
	switch {
	case d < 0:
		return ""
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// quote returns a path quoted for the shell. A name with control or
// invisible characters is written with escapes in the $'...' form of bash,
// zsh and ksh: pasted raw into a report, such a name could rewrite what the
// terminal shows, and nobody could type it anyway.
func quote(p string) string {
	plain := utf8.ValidString(p)
	for _, c := range p {
		if !unicode.IsPrint(c) {
			plain = false
		}
	}
	if plain {
		return check.Quote(p)
	}
	var b strings.Builder
	b.WriteString("$'")
	for len(p) > 0 {
		c, n := utf8.DecodeRuneInString(p)
		switch {
		case c == '\\' || c == '\'':
			b.WriteByte('\\')
			b.WriteRune(c)
		case c == utf8.RuneError && n <= 1, !unicode.IsPrint(c):
			for i := 0; i < n; i++ {
				fmt.Fprintf(&b, "\\x%02x", p[i])
			}
		default:
			b.WriteRune(c)
		}
		p = p[n:]
	}
	b.WriteString("'")
	return b.String()
}

func verifyCmd(p string) string {
	q := quote(p)
	return "ls -la " + q + "; file " + q + "; sha256sum " + q
}

// single builds the finding for one file.
func (r *run) single(it *item) check.Finding {
	ev := map[string]string{
		"path":     it.path,
		"owner":    r.ownerName(it.uid),
		"mode":     it.st.Mode().String(),
		"size":     strconv.FormatInt(it.st.Size(), 10),
		"modified": it.st.ModTime().UTC().Format(time.RFC3339),
		"type":     it.typ,
	}
	if a := humanAge(it.age); a != "" {
		ev["unchanged_for"] = a
	}
	for k, v := range it.detail {
		ev[k] = v
	}
	sum := r.hash(it)
	if sum != "" {
		ev["sha256"] = sum
	}
	used, useText := r.inUse(it)
	ev["in_use"] = useText

	f := check.Finding{
		Severity:    it.sev,
		Key:         it.path,
		Path:        it.path,
		Verify:      verifyCmd(it.path),
		Evidence:    ev,
		Benign:      it.benign,
		Fingerprint: check.HashString(sum, strconv.FormatInt(it.st.Size(), 10), it.st.Mode().String(), strconv.Itoa(it.uid), it.detail["rule"], it.detail["matched"]),
	}
	var shorts, longs []string
	for _, w := range it.whys {
		if w.short != "" {
			shorts = append(shorts, w.short)
		}
		if w.long != "" {
			longs = append(longs, w.long)
		}
	}
	word := kindWord(it.kind)
	if it.kind == kindDevFile {
		switch {
		case strings.HasPrefix(it.typ, "ELF"):
			word = "Program"
		case strings.HasPrefix(it.typ, "script"):
			word = "Script"
		}
	}
	f.Title = word + " " + shown(it.path) + " in " + it.zone.noun
	if len(shorts) > 0 {
		f.Title += ": " + strings.Join(shorts, ", ")
	}
	var lead string
	switch it.kind {
	case kindProgram, kindLibrary:
		what := "a program"
		if it.kind == kindLibrary {
			what = "a shared library (code that programs load)"
		}
		if it.sev >= check.Suspicious {
			lead = fmt.Sprintf("%s is %s in %s. Every account can write to such directories, so this is where intruders drop miners, bots and scanners before starting them.", shown(it.path), what, it.zone.noun)
		} else {
			lead = fmt.Sprintf("%s is %s that has been lying in %s", shown(it.path), what, it.zone.noun)
			if a := humanAge(it.age); a != "" {
				lead += " for " + a
			}
			lead += ". Nothing else is known against it, but installed software does not live here and tools brought in by an intruder do."
		}
	case kindScript:
		lead = fmt.Sprintf("The script %s in %s %s. Scripts like this are the first stage of an intrusion: they fetch and start the real malware.", shown(it.path), it.zone.noun, lowerFirst(it.detail["does"]))
	case kindMiner:
		lead = fmt.Sprintf("%s in %s %s. Mining cryptocurrency with someone else's processor is the most common use of a hacked server.", shown(it.path), it.zone.noun, it.detail["does"])
	case kindDevFile:
		lead = fmt.Sprintf("%s is an ordinary file among the device files. /dev holds devices created by the kernel, not files; rootkits and intruders keep programs, settings and captured passwords here because nobody looks and names like .udevdb pass for system files.", shown(it.path))
	}
	delete(ev, "does")
	f.Reason = strings.TrimSpace(lead + " " + strings.Join(longs, " "))
	if used {
		f.Reason += " A running process is using it right now (" + useText + ")."
	}
	if sum != "" {
		if h, ok := r.ctx.IOC.LookupHash(sum); ok {
			f.Severity = check.Malicious
			f.Title = fmt.Sprintf("Known malware (%s) at %s", h.Family, shown(it.path))
			f.Reason = "The file's hash is on a list of known malicious files (" + h.Source + "). " + f.Reason
			f.Benign = "None known: a match on a malware hash list is not a normal state."
			ev["malware"] = h.Family
		}
	}
	return f
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// summary builds one finding for several files under the same top-level
// entry: the Review programs of an unpacked or built tree, or the
// Suspicious files beyond the per-entry cap.
func (r *run) summary(top string, items []*item, sev check.Severity) check.Finding {
	var paths, fp []string
	for _, it := range items {
		paths = append(paths, it.path)
		fp = append(fp, it.path, strconv.FormatInt(it.st.Size(), 10), it.st.ModTime().UTC().Format(time.RFC3339))
	}
	examples := paths
	if len(examples) > 5 {
		examples = examples[:5]
	}
	owners := map[string]bool{}
	for _, it := range items {
		owners[r.ownerName(it.uid)] = true
	}
	var ol []string
	for o := range owners {
		ol = append(ol, o)
	}
	sort.Strings(ol)
	if len(ol) > 5 {
		ol = append(ol[:5], "...")
	}
	z := items[0].zone
	q := quote(top)
	f := check.Finding{
		Severity: sev,
		Path:     top,
		Verify:   "ls -la " + q + "; find " + q + " -xdev -maxdepth " + strconv.Itoa(r.lim.depth) + " -type f -exec file {} + | grep -E 'ELF|script'",
		Evidence: map[string]string{
			"path":     top,
			"count":    strconv.Itoa(len(items)),
			"examples": heur.Truncate(strings.Join(examples, ", "), 600),
			"owners":   strings.Join(ol, ", "),
		},
		Fingerprint: check.HashString(fp...),
	}
	if sev >= check.Suspicious {
		f.Key = top + "|more"
		f.Title = fmt.Sprintf("%d more suspicious files under %s in %s", len(items), shown(top), z.noun)
		f.Reason = fmt.Sprintf("Besides the files reported one by one, %d more programs, libraries or scripts under %s have the same marks of a dropped tool kit (%s).", len(items), shown(top), heur.Truncate(whySummary(items), 200))
		f.Benign = items[0].benign
		return f
	}
	oldest := time.Duration(0)
	for _, it := range items {
		if it.age > oldest {
			oldest = it.age
		}
	}
	f.Key = top + "|programs"
	f.Title = fmt.Sprintf("%d programs under %s in %s", len(items), shown(top), z.noun)
	f.Reason = fmt.Sprintf("%s holds %d programs that have been lying in %s", shown(top), len(items), z.noun)
	if a := humanAge(oldest); a != "" {
		f.Reason += " for up to " + a
	}
	f.Reason += ". Nothing else is known against them, but installed software does not live here and tool kits brought in by an intruder do."
	f.Benign = items[0].benign
	return f
}

func whySummary(items []*item) string {
	seen := map[string]bool{}
	var out []string
	for _, it := range items {
		for _, w := range it.whys {
			if w.short != "" && !seen[w.short] {
				seen[w.short] = true
				out = append(out, w.short)
			}
		}
	}
	if len(out) == 0 {
		return "same place"
	}
	return strings.Join(out, ", ")
}
