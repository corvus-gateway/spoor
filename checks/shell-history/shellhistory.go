// Package shellhistory implements the "shell-history" check: the files in
// which shells keep the commands people typed.
//
// It looks for two things. A history that was made to disappear (linked to
// /dev/null, replaced by a directory, overwritten with zeros): the first
// thing many intruders do after getting a shell. And what the history
// still holds: a reverse shell, a wiped login record, a second root
// account, a miner, typed by whoever had that account's shell. A history
// at all, for an account that cannot log in, means somebody had a shell
// as that service.
package shellhistory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "shell-history" check.
type Check struct {
	// uid overrides the owner of history files by path (tests only: a test
	// cannot create files owned by other accounts).
	uid map[string]int
}

// shellFiles are the history files of command shells, relative to a home.
var shellFiles = []string{".bash_history", ".zsh_history", ".zhistory", ".ash_history", ".sh_history", ".history", ".local/share/fish/fish_history"}

// toolFiles are histories of other programs. Hardening guides tell
// administrators to link these to /dev/null (they hold SQL with
// passwords), so they are never a finding of their own; they are named in
// the evidence when the shell history of the same home is gone too.
var toolFiles = []string{".python_history", ".mysql_history", ".psql_history", ".rediscli_history", ".lesshst", ".viminfo", ".node_repl_history", ".sqlite_history"}

// Meta describes the check.
func (Check) Meta() check.Meta {
	w := []string{"/.bash_history", "/.ash_history"}
	for _, f := range shellFiles {
		w = append(w, "~/"+f)
	}
	return check.Meta{
		ID:     "shell-history",
		Title:  "Shell history files (wiped, or holding an intruder's commands)",
		Attack: []string{"T1070.003", "T1059.004"},
		// File tier: the watcher sees a history being linked to /dev/null,
		// or appearing for a service account, when it happens. A history
		// changes at every logout, but a re-run reads a few small files,
		// and a finding's fingerprint is the set of lines that matched,
		// so a history that only grew does not alert again.
		Tier:      check.TierFile,
		Watch:     w,
		NeedsProc: false,
	}
}

const (
	// maxRead is how much of the end of a history file is read. bash keeps
	// 500 to a few thousand lines; 2 MiB is tens of thousands.
	maxRead = 2 << 20
	// window is how many commands before and after an unusual one count
	// as "typed together with it".
	window = 40
	// maxLines caps the matching lines shown in one finding.
	maxLines = 5
)

type run struct {
	ctx    *check.Context
	uid    map[string]int
	users  map[int]sysview.User
	uidMin int
	seen   map[string]bool // canonical paths already read
	out    []check.Finding
	denied int
	capped []string
}

// who is the kind of account a history belongs to.
type who int

const (
	person who = iota
	rootUser
	// service: an account that runs a service and has no login shell
	// (www-data, nobody, mysql). Nobody types commands as it.
	service
)

// Run reads the history files of every home directory.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, uid: c.uid, users: map[int]sysview.User{}, seen: map[string]bool{}}
	r.uidMin = ctx.Root.UIDMin()
	us, _ := ctx.Root.Users()
	for _, u := range us {
		if _, dup := r.users[u.UID]; !dup {
			r.users[u.UID] = u
		}
	}
	homes := ctx.Root.Homes()
	// Accounts whose home is "/" (many daemons on the RHEL family) or does
	// not exist leave their history in "/": a shell started as such an
	// account writes /.bash_history.
	homes = append(homes, sysview.Home{Dir: "/"})
	for _, d := range []string{"/nonexistent", "/var/empty"} {
		if st, err := ctx.Root.Stat(d); err == nil && st.IsDir() {
			homes = append(homes, sysview.Home{Dir: d})
		}
	}
	for _, h := range homes {
		if ctx.Err() != nil {
			break
		}
		r.home(h)
	}
	if r.denied > 0 {
		ctx.Note("shell-history: could not read %d history files of other accounts (run as root to read them)", r.denied)
	}
	if len(r.capped) > 0 {
		sort.Strings(r.capped)
		ctx.Note("shell-history: only the newest %d MiB of %s were read", maxRead>>20, strings.Join(r.capped, ", "))
	}
	sort.SliceStable(r.out, func(i, j int) bool { return r.out[i].Severity > r.out[j].Severity })
	return r.out, ctx.Err()
}

// homeKind says whose home a directory is, for a history that is gone
// (there is no file whose owner could be asked).
func (r *run) homeKind(h sysview.Home) (who, string) {
	if h.Dir == "/root" || h.Dir == "/" {
		return rootUser, "root"
	}
	if len(h.Users) == 0 {
		return person, "the owner of " + h.Dir
	}
	k, name := service, ""
	for _, u := range h.Users {
		switch r.kindOf(u.UID) {
		case rootUser:
			return rootUser, "user " + u.Name
		case person:
			if k != person {
				k, name = person, "user "+u.Name
			}
		default:
			if name == "" {
				name = "user " + u.Name
			}
		}
	}
	return k, name
}

func (r *run) kindOf(uid int) who {
	if uid == 0 {
		return rootUser
	}
	if !sysview.ServiceUID(uid, r.uidMin) {
		return person
	}
	if u, ok := r.users[uid]; ok && u.CanLogin() {
		// A system account with a login shell (postgres, git, oracle):
		// administrators do "su - postgres" and type there.
		return person
	}
	return service
}

func (r *run) nameOf(uid int) string {
	if u, ok := r.users[uid]; ok {
		return "user " + u.Name
	}
	return fmt.Sprintf("uid %d", uid)
}

func (r *run) home(h sysview.Home) {
	for _, rel := range shellFiles {
		p := path.Join(h.Dir, rel)
		lst, err := r.ctx.Root.Lstat(p)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				r.denied++
			}
			continue
		}
		mode := lst.Mode()
		switch {
		case mode&fs.ModeSymlink != 0:
			r.link(h, p)
		case mode.IsRegular():
			r.file(h, p, p, lst)
		default:
			r.gone(h, p, notFile(mode), "")
		}
	}
}

func notFile(m fs.FileMode) string {
	switch {
	case m.IsDir():
		return "a directory"
	case m&fs.ModeCharDevice != 0, m&fs.ModeDevice != 0:
		return "a device node"
	case m&fs.ModeNamedPipe != 0:
		return "a named pipe"
	case m&fs.ModeSocket != 0:
		return "a socket"
	}
	return "not a regular file"
}

// link handles a history file that is a symbolic link.
func (r *run) link(h sysview.Home, p string) {
	target, err := r.ctx.Root.Readlink(p)
	if err != nil {
		return
	}
	abs := target
	if !strings.HasPrefix(abs, "/") {
		abs = path.Join(path.Dir(p), abs)
	}
	abs = path.Clean(abs)
	if abs == "/dev/null" || strings.HasPrefix(abs, "/dev/") && !strings.HasPrefix(abs, "/dev/shm/") {
		// Decided by the name: on a detached disk /dev is empty and the
		// link would look dangling.
		r.gone(h, p, "a link to "+abs, target)
		return
	}
	c, err := r.ctx.Root.Resolve(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return // a dangling link: the shell creates the file it names
		}
		if errors.Is(err, fs.ErrPermission) {
			r.denied++
			return
		}
		// A loop, or a path through something that is not a directory:
		// the shell cannot write there.
		r.gone(h, p, "a link that leads nowhere ("+target+")", target)
		return
	}
	st, err := r.ctx.Root.Stat(c)
	if err != nil {
		return
	}
	switch {
	case c == "/dev/null" || !st.Mode().IsRegular() && !st.IsDir():
		r.gone(h, p, "a link to "+abs, target)
	case st.IsDir():
		r.gone(h, p, "a link to a directory ("+abs+")", target)
	default:
		// A link to a real file (a dotfile manager, a central log
		// directory): the history is kept, so read it where it is.
		r.file(h, p, c, st)
	}
}

// gone reports a history file that cannot hold anything.
func (r *run) gone(h sysview.Home, p, what, target string) {
	if !r.claim("gone:" + p) {
		return
	}
	k, name := r.homeKind(h)
	f := check.Finding{
		Key:         "gone:" + p,
		Path:        p,
		Attack:      []string{"T1070.003"},
		Verify:      "ls -ld " + check.Quote(p),
		Evidence:    map[string]string{"account": name, "is": what},
		Fingerprint: check.HashString(what, target),
	}
	if target != "" {
		f.Evidence["link_target"] = shown(target)
	}
	var also []string
	for _, rel := range toolFiles {
		q := path.Join(h.Dir, rel)
		if lst, err := r.ctx.Root.Lstat(q); err == nil && lst.Mode()&fs.ModeSymlink != 0 {
			if t, err := r.ctx.Root.Readlink(q); err == nil && path.Clean(t) == "/dev/null" {
				also = append(also, rel)
			}
		}
	}
	if len(also) > 0 {
		f.Evidence["also_linked_to_dev_null"] = strings.Join(also, ", ")
	}
	base := "The shell history of " + name + " (" + p + ") is " + what + ", so nothing typed in that account's shell is kept."
	if k == person {
		f.Severity = check.Review
		f.Title = "Shell history of " + name + " is switched off: " + p + " is " + what
		f.Reason = base + " Some people do this for privacy; intruders do it so that their commands leave no trace."
		f.Benign = "The owner of the account set this up on purpose."
	} else {
		f.Severity = check.Suspicious
		f.Title = "Shell history of " + name + " is switched off: " + p + " is " + what
		f.Reason = base + " Making root's history vanish is one of the first things intruders and their install scripts do; administrators normally want this record, and audit rules ask for it."
		if k == service {
			f.Reason = base + " The account runs a service and nobody logs in as it, so someone both had a shell as this account and took care to leave no commands behind."
		}
		f.Benign = "An administrator who decided that root's commands must not be stored (uncommon; say so with `spoor accept`)."
	}
	r.add(f)
}

func (r *run) claim(k string) bool {
	if r.seen[k] {
		return false
	}
	r.seen[k] = true
	return true
}

func (r *run) add(f check.Finding) { r.out = append(r.out, f) }

// tail reads at most maxRead bytes from the end of a file.
func (r *run) tail(p string) (b []byte, capped bool, err error) {
	f, err := r.ctx.Root.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if st.Size() > maxRead {
		if _, err := f.Seek(st.Size()-maxRead, io.SeekStart); err != nil {
			return nil, false, err
		}
		capped = true
	}
	b, err = io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		return nil, false, err
	}
	if capped {
		// Drop the line the cut went through.
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return b, capped, nil
}

// found is a command the rules matched.
type found struct {
	e    entry
	idx  int // position among the commands
	hits []hit
	top  level
}

// file reads one history file. shownPath is the path in the home, p the
// file it really is (the same unless the history is a link).
func (r *run) file(h sysview.Home, shownPath, p string, st fs.FileInfo) {
	if !r.claim("file:" + p) {
		return // two accounts with one home, or two links to one file
	}
	b, capped, err := r.tail(p)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			r.denied++
		} else if !errors.Is(err, fs.ErrNotExist) {
			r.ctx.Note("shell-history: cannot read %s: %v", p, err)
		}
		return
	}
	if capped {
		r.capped = append(r.capped, p)
	}
	uid := -1
	if u, ok := r.uid[shownPath]; ok {
		uid = u
	} else if s, ok := st.Sys().(*syscall.Stat_t); ok {
		uid = int(s.Uid)
	}
	k, name := r.homeKind(h)
	if uid >= 0 {
		// The owner of the file says who typed: a shell writes its history
		// as the account it runs as.
		k, name = r.kindOf(uid), r.nameOf(uid)
		if uid == 0 {
			name = "root"
		}
	}

	// A history overwritten with zeros: what a wiping tool, or "dd", leaves.
	if n := bytes.Count(b, []byte{0}); n > 0 {
		if n == len(b) || longZeroRun(b) {
			r.add(check.Finding{
				Severity:    check.Review,
				Key:         "zeros:" + shownPath,
				Path:        shownPath,
				Attack:      []string{"T1070.003"},
				Title:       "Shell history of " + name + " was overwritten with zeros: " + shownPath,
				Reason:      fmt.Sprintf("%d of the %d bytes read are zero bytes. A shell never writes those; a tool that wipes a file in place without changing its size does, and so does a disk that lost power while the file was being written.", n, len(b)),
				Verify:      "sudo od -c " + check.Quote(shownPath) + " | head",
				Benign:      "A crash or power loss while the shell was saving its history (XFS and ext4 can leave zero-filled blocks).",
				Evidence:    map[string]string{"account": name, "zero_bytes": strconv.Itoa(n), "bytes_read": strconv.Itoa(len(b))},
				Fingerprint: check.HashString("zeros", strconv.Itoa(n)),
			})
		}
		b = bytes.ReplaceAll(b, []byte{0}, nil)
	}

	ents := parse(path.Base(p), b)
	if len(ents) == 0 {
		return
	}
	o := owner{home: h.Dir, root: k == rootUser}
	var fds []found
	for i, e := range ents {
		if i%512 == 0 && r.ctx.Err() != nil {
			return
		}
		hs := scanLine(e.cmd, o, r.ctx.IOC)
		if len(hs) == 0 {
			continue
		}
		fd := found{e: e, idx: i, hits: hs}
		for _, x := range hs {
			if x.lvl > fd.top {
				fd.top = x.lvl
			}
		}
		fds = append(fds, fd)
	}
	sev, together := grade(fds)
	if k == service && sev < check.Review {
		sev = check.Review
	}
	if k == service && sev == check.Review && hasLevel(fds, medium) {
		sev = check.Suspicious
	}
	if sev < check.Review {
		return
	}
	r.report(shownPath, p, name, k, sev, together, ents, fds, capped)
}

func longZeroRun(b []byte) bool {
	return bytes.Contains(b, make([]byte, 256))
}

func hasLevel(fs []found, l level) bool {
	for _, f := range fs {
		if f.top >= l {
			return true
		}
	}
	return false
}

// grade turns the matched commands of one history into a severity.
//
//   - one strong command: Suspicious;
//   - unusual commands typed together (within `window` commands of each
//     other): two different medium rules, or one medium rule and three
//     different minor ones: Suspicious;
//   - a medium command alone: Review;
//   - only minor commands: nothing.
//
// together is true when the grade comes from the second rule.
func grade(fs []found) (sev check.Severity, together bool) {
	sev = check.Info
	for _, f := range fs {
		if f.top == strong {
			return check.Suspicious, false
		}
		if f.top == medium {
			sev = check.Review
		}
	}
	if sev < check.Review {
		return sev, false
	}
	for _, f := range fs {
		if f.top != medium {
			continue
		}
		score := map[string]int{}
		for j := range fs {
			if d := fs[j].idx - f.idx; d < -window || d > window {
				continue
			}
			for _, x := range fs[j].hits {
				switch x.lvl {
				case medium:
					score[x.rule] = 5
				case minor:
					score[x.rule] = 2
				}
			}
		}
		total := 0
		for _, v := range score {
			total += v
		}
		if total >= 10 {
			return check.Suspicious, true
		}
	}
	return sev, false
}

// report builds the finding for the commands of one history file.
func (r *run) report(shownPath, p, name string, k who, sev check.Severity, together bool, ents []entry, fs []found, capped bool) {
	// Strongest first, then newest first.
	order := append([]found(nil), fs...)
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].top != order[j].top {
			return order[i].top > order[j].top
		}
		return order[i].idx > order[j].idx
	})
	f := check.Finding{
		Severity: sev,
		Key:      "typed:" + shownPath,
		Path:     shownPath,
		Attack:   []string{"T1059.004"},
		Evidence: map[string]string{"account": name, "commands_read": strconv.Itoa(len(ents))},
	}
	if p != shownPath {
		f.Evidence["link_target"] = p
	}
	var descs, fp []string
	seenDesc := map[string]bool{}
	lines := 0
	first := 0
	for _, fd := range order {
		// Minor lines are shown only when they are part of the grade.
		if fd.top == minor && !(together || k == service) {
			continue
		}
		for _, x := range fd.hits {
			if !seenDesc[x.rule] && !(x.lvl == minor && !(together || k == service)) {
				seenDesc[x.rule] = true
				descs = append(descs, x.desc)
				if x.rule == "history-off" || x.rule == "log-wipe" || x.rule == "log-truncate" {
					f.Attack = appendOnce(f.Attack, "T1070.003")
				}
			}
			fp = append(fp, x.rule)
		}
		fp = append(fp, fd.e.cmd)
		if lines < maxLines {
			lines++
			text := shown(fd.e.cmd)
			if !fd.e.when.IsZero() {
				text = "[" + fd.e.when.Format("2006-01-02 15:04 UTC") + "] " + text
			}
			f.Evidence["line_"+strconv.Itoa(lines)] = text
			if first == 0 {
				first = fd.e.line
			}
		}
	}
	matched := 0
	for _, fd := range fs {
		if fd.top > minor || together || k == service {
			matched++
		}
	}
	if matched > lines {
		f.Evidence["more_lines"] = strconv.Itoa(matched - lines)
	}
	sort.Strings(fp)
	f.Fingerprint = check.HashString(append([]string{fmt.Sprint(k == service)}, fp...)...)

	f.Verify = "sudo less " + check.Quote(shownPath)
	if first > 0 && !capped {
		from := first - 5
		if from < 1 {
			from = 1
		}
		f.Verify = fmt.Sprintf("sudo sed -n '%d,%dp' %s", from, first+5, check.Quote(shownPath))
	}

	what := strings.Join(descs, "; ")
	var reason []string
	if k == service {
		reason = append(reason, fmt.Sprintf("%s holds %d commands typed as %s. That account runs a service and has no login shell, so nobody types commands as it: someone got a shell through the service (a web shell, an exploited daemon).", shownPath, len(ents), name))
		f.Attack = appendOnce(f.Attack, "T1505.003")
	}
	if what != "" {
		reason = append(reason, "The history of "+name+" holds a command that "+what+".")
	}
	switch {
	case sev == check.Suspicious && together:
		reason = append(reason, "These were typed within a few commands of each other. One of them alone can be an administrator's doing; together they are what a break-in looks like.")
	case sev == check.Suspicious:
		reason = append(reason, "Whoever typed this had this account's shell. If it was not you or a colleague, treat the account and the server as broken into.")
	case what != "":
		reason = append(reason, "This is unusual; check that you know who typed it and why.")
	}
	f.Reason = strings.Join(reason, " ")
	switch {
	case k == service && what == "":
		f.Title = "Commands were typed as " + name + ", an account nobody logs in to (" + shownPath + ")"
		f.Benign = "An administrator who opened a shell as the service account on purpose (sudo -u " + strings.TrimPrefix(name, "user ") + " -s)."
	case sev == check.Suspicious:
		f.Title = "Shell history of " + name + " holds an intruder's kind of command: " + firstDesc(descs)
		f.Benign = "Your own security test, or a cleanup you did after an earlier incident."
	default:
		f.Title = "Unusual command in the shell history of " + name + ": " + firstDesc(descs)
		f.Benign = "Something you or a colleague typed on purpose."
	}
	r.add(f)
}

func firstDesc(d []string) string {
	if len(d) == 0 {
		return ""
	}
	s := d[0]
	if len(d) > 1 {
		s += fmt.Sprintf(" (and %d more)", len(d)-1)
	}
	return s
}

func appendOnce(a []string, s string) []string {
	for _, x := range a {
		if x == s {
			return a
		}
	}
	return append(a, s)
}
