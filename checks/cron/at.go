package cron

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// Queued at(1) and batch(1) jobs.
//
// at writes one shell script per job into its spool directory and atd runs
// it once, as the file's owner, when its time comes. Nothing lists these
// jobs except `atq`, and a job that queues itself again at the end is as
// permanent as a cron job (PANIX --at).

// atDirs are the job directories of Thomas Koenig's at, the implementation
// every Linux distribution ships: Debian/Ubuntu, RHEL family, SUSE.
// "/var/spool/cron/atspool" and "/var/spool/at/spool" hold job output, not
// jobs.
var atDirs = []string{"/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs"}

// atAttack: Scheduled Task/Job: At.
var atAttack = []string{"T1053.002"}

// atJobs reads every at job directory.
func (r *run) atJobs() {
	for _, d := range atDirs {
		if r.ctx.Err() != nil {
			return
		}
		r.atDir(d)
	}
}

func (r *run) atDir(dir string) {
	c, err := r.ctx.Root.Resolve(dir)
	if err != nil {
		c = dir
	}
	if r.files["dir:"+c] {
		return // the same directory under another name
	}
	r.files["dir:"+c] = true
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			if _, serr := r.ctx.Root.Stat(dir); serr == nil {
				r.ctx.Note("cron: cannot read the at job directory %s (run as root to see queued at jobs)", dir)
			}
		}
		return
	}
	for i, e := range ents {
		if i >= maxFiles {
			r.ctx.Note("cron: %s has more than %d entries; the rest were skipped", dir, maxFiles)
			break
		}
		if r.ctx.Err() != nil {
			return
		}
		n := e.Name()
		// at's own bookkeeping: the job counter and its lock.
		if n == ".SEQ" || n == ".lockfile" {
			continue
		}
		p := path.Join(dir, n)
		lst, err := r.ctx.Root.Lstat(p)
		if err != nil || lst.IsDir() {
			continue
		}
		link := lst.Mode()&fs.ModeSymlink != 0
		st := lst
		if link {
			if st, err = r.ctx.Root.Stat(p); err != nil || !st.Mode().IsRegular() {
				continue
			}
		} else if !lst.Mode().IsRegular() {
			continue
		}
		r.atJob(p, st, link)
	}
}

// atName decodes a job file name the way atd does
// (sscanf "%c%5lx%8lx"): one queue character, up to five hex digits of job
// number, up to eight hex digits of minutes since 1970. Whatever follows is
// ignored by atd, so "a0000101c93cb3.bak" is still a job. A "=" in front
// marks a job that is running.
func atName(name string) (queue byte, job int64, due time.Time, running, ok bool) {
	if strings.HasPrefix(name, "=") {
		running = true
		name = name[1:]
	}
	if len(name) < 3 {
		return 0, 0, time.Time{}, running, false
	}
	queue = name[0]
	hexRun := func(s string, max int) int {
		n := 0
		for n < len(s) && n < max && strings.IndexByte("0123456789abcdefABCDEF", s[n]) >= 0 {
			n++
		}
		return n
	}
	rest := name[1:]
	a := hexRun(rest, 5)
	if a == 0 {
		return 0, 0, time.Time{}, running, false
	}
	b := hexRun(rest[a:], 8)
	if b == 0 {
		return 0, 0, time.Time{}, running, false
	}
	job, _ = strconv.ParseInt(rest[:a], 16, 64)
	min, _ := strconv.ParseInt(rest[a:a+b], 16, 64)
	return queue, job, time.Unix(min*60, 0).UTC(), running, true
}

var (
	// atHeaderRe is the head at writes and atd insists on.
	atHeaderRe = regexp.MustCompile(`^#!/bin/sh\r?\n# atrun uid=(-?\d+) gid=(-?\d+)\r?\n`)
	// atEnvRe is one line of the environment block: "NAME=value; export NAME".
	atEnvRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=(.*); export ([A-Za-z_][A-Za-z0-9_]*)$`)
	// atCdRe is the line that returns to the directory at was called from.
	atCdRe = regexp.MustCompile(`^cd (.*) \|\| \{$`)
	// atHereRe and atHereEndRe are the wrapper newer versions of at put
	// around the commands.
	atHereRe    = regexp.MustCompile(`^\$\{SHELL:-/bin/sh\} << 'marcinDELIMITER[0-9a-f]{8}'$`)
	atHereEndRe = regexp.MustCompile(`^marcinDELIMITER[0-9a-f]{8}$`)
	atUmaskRe   = regexp.MustCompile(`^umask [0-7]+$`)
)

// atPlain undoes at's quoting of a value (a backslash before every
// character that is not a letter, a digit or one of "%/=:@+-_.,") and says
// whether the text is nothing but such a quoted value: no unquoted
// character a shell would act on. Only then is the line something at
// itself wrote; "X=$(curl ...|sh); export X" is not, and is read as a
// command.
func atPlain(v string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '\\':
			i++
			if i >= len(v) {
				return "", false
			}
			b.WriteByte(v[i])
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("%/=:@+-_.,", c) >= 0, c >= 0x80:
			b.WriteByte(c)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// atEnvVar is one variable of a job's environment block.
type atEnvVar struct{ name, value string }

// atSplit separates what at generated from what the job runs. Position is
// never trusted: a line counts as at's own only when it has exactly the
// shape at writes, wherever it stands, and every other line is returned as
// a command. cwd is the directory the job changes to.
func atSplit(b []byte) (env []atEnvVar, cwd string, cmds []byte) {
	var out strings.Builder
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSuffix(lines[i], "\r")
		if m := atEnvRe.FindStringSubmatch(t); m != nil && m[1] == m[3] {
			if v, ok := atPlain(m[2]); ok {
				env = append(env, atEnvVar{m[1], v})
				continue
			}
		}
		if m := atCdRe.FindStringSubmatch(t); m != nil && i+3 < len(lines) {
			d, ok := atPlain(m[1])
			l1 := strings.TrimSpace(strings.TrimSuffix(lines[i+1], "\r"))
			l2 := strings.TrimSpace(strings.TrimSuffix(lines[i+2], "\r"))
			l3 := strings.TrimSuffix(lines[i+3], "\r")
			if ok && l1 == "echo 'Execution directory inaccessible' >&2" && l2 == "exit 1" && l3 == "}" {
				cwd = d
				i += 3
				continue
			}
		}
		if atHereRe.MatchString(t) || atHereEndRe.MatchString(t) || atUmaskRe.MatchString(t) {
			continue
		}
		out.WriteString(lines[i])
		out.WriteByte('\n')
	}
	return env, cwd, []byte(out.String())
}

// atEnvRisk grades a variable of the environment block. at copies the
// caller's whole environment into the job, so a variable alone says
// little; one that makes the job load code from a temporary or hidden
// place says a lot.
func atEnvRisk(v atEnvVar) (check.Severity, string, bool) {
	odd := ""
	for _, el := range strings.FieldsFunc(v.value, func(c rune) bool { return c == ':' || c == ' ' }) {
		if heur.IsTempPath(el) || heur.IsHiddenPath(el) || systemdunits.BadLocation(el) {
			odd = el
			break
		}
	}
	switch strings.ToUpper(v.name) {
	case "LD_PRELOAD", "LD_AUDIT":
		if odd != "" {
			return check.Suspicious, v.name + " makes every program the job starts load " + odd + ", a file in a temporary or hidden directory", true
		}
		if v.value != "" {
			return check.Review, v.name + " makes every program the job starts load " + heur.Truncate(v.value, 80), true
		}
	case "SHELL":
		if odd != "" {
			return check.Suspicious, "SHELL names " + odd + ", a program in a temporary or hidden directory; at hands the job's commands to that program", true
		}
	case "LD_LIBRARY_PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND":
		if odd != "" {
			return check.Review, v.name + " points the job at " + odd + ", in a temporary or hidden directory", true
		}
	}
	return check.Info, "", false
}

// atJob grades one file of an at job directory.
func (r *run) atJob(p string, st fs.FileInfo, link bool) {
	if !r.claim(p) {
		return
	}
	name := path.Base(p)
	queue, jobNo, due, running, named := atName(name)
	verify := "sudo cat " + systemdunits.ShellQuote(p)
	if named && !link {
		verify = "sudo atq; sudo at -c " + strconv.FormatInt(jobNo, 10)
	}
	b, err := r.ctx.Root.ReadFileLimit(p, maxScript)
	if errors.Is(err, sysview.ErrTooLarge) {
		f := systemdunits.TooLarge(p, p, "at job", "")
		f.Key, f.Attack = "at:"+p, atAttack
		r.add(f)
		return
	}
	if err != nil {
		r.ctx.Note("cron: cannot read at job %s: %v", p, err)
		return
	}

	uid := r.atUID(p, st)
	owner := r.atOwnerName(uid)
	fd := check.Finding{
		Key:         "at:" + p,
		Path:        p,
		Attack:      atAttack,
		Verify:      verify,
		Evidence:    map[string]string{"owner": owner},
		Fingerprint: check.HashString(string(b)),
	}
	when := ""
	if named {
		fd.Evidence["queue"] = string(queue)
		fd.Evidence["job"] = strconv.FormatInt(jobNo, 10)
		fd.Evidence["due"] = due.Format("2006-01-02 15:04 UTC")
		when = ", due " + fd.Evidence["due"]
		if queue == 'b' {
			fd.Evidence["queue"] = "b (batch: runs when the load is low)"
		}
		if running {
			fd.Evidence["state"] = "running"
			when = ", running now"
		}
	}
	runs := named && !link && st.Mode()&0o100 != 0

	header := atHeaderRe.FindSubmatch(b)
	headerUID := -1
	if header != nil {
		headerUID, _ = strconv.Atoi(string(header[1]))
	}
	env, cwd, cmds := atSplit(b)
	if cwd != "" {
		fd.Evidence["directory"] = systemdunits.Evidence(cwd)
	}

	// The commands, by the rules cron jobs get.
	sev := check.Info
	var reasons []string
	firstCmd, hitLine := "", ""
	scanned, complete := 0, true
	var hits []heur.Hit
	loc := ""
	for _, l := range systemdunits.ScriptLines(cmds) {
		if firstCmd == "" {
			firstCmd = l
		}
		if scanned += len(l); scanned > systemdunits.MaxScanText {
			complete = false
			break
		}
		h := heur.Scan(l)
		hits = append(hits, h...)
		lv := heur.Strongest(h)
		if lv == heur.Strong && heur.Strongest(hits[:len(hits)-len(h)]) != heur.Strong {
			hitLine = l
		}
		if lv != 0 && hitLine == "" {
			hitLine = l
		}
		if loc == "" {
			if loc = strongLocation(l); loc != "" && heur.Strongest(hits) != heur.Strong {
				hitLine = l
			}
		}
	}
	level := heur.Strongest(hits)
	switch {
	case level == heur.Strong:
		sev = check.Suspicious
		reasons = append(reasons, heur.Describe(hits)+". Intruders queue jobs like this so their program is started later, when nobody is logged in, or queues itself again each time it runs.")
	case loc != "":
		sev = check.Suspicious
		reasons = append(reasons, "The job starts a program kept in "+loc+". Installed software and administrators' scripts are not kept there; intruders put their programs there because the place is writable by anyone and easy to overlook.")
	case level == heur.Weak:
		sev = check.Review
		reasons = append(reasons, heur.Describe(hits)+". This is unusual for a queued job; check that you know what it is.")
	}
	if !complete && sev < check.Suspicious {
		f := systemdunits.TooLarge(p, p, "at job", "")
		f.Key, f.Attack = "at:"+p, atAttack
		r.add(f)
		return
	}
	if hitLine != "" {
		fd.Evidence["line"] = systemdunits.Evidence(hitLine)
	} else if firstCmd != "" {
		fd.Evidence["line"] = systemdunits.Evidence(firstCmd)
	}

	raise := func(s check.Severity, why string) {
		if s > sev {
			sev = s
		}
		reasons = append(reasons, why)
	}
	for _, v := range env {
		if s, why, ok := atEnvRisk(v); ok {
			raise(s, "In the job's environment, "+why+".")
			fd.Evidence["env_"+v.name] = systemdunits.Evidence(v.value)
		}
	}
	// Who the job belongs to. atd runs a job as the owner of its file.
	switch {
	case uid < 0:
	case r.atUnknown(uid):
		raise(check.Review, "The job file belongs to uid "+strconv.Itoa(uid)+", which is no account in /etc/passwd. Jobs are queued by accounts that exist.")
	case r.atService(uid):
		raise(check.Review, "The job was queued by "+owner+", an account that runs a service. Services do not queue at jobs; a job of such an account usually means someone got to run commands through the service (a web shell, an exploited daemon) and wants a program started later.")
	}
	if header == nil {
		if named || sev > check.Info {
			raise(check.Review, "The file does not start with the header at writes (\"#!/bin/sh\", \"# atrun uid=... gid=...\"), so it was put into the job directory by something other than at.")
		}
	} else if uid >= 0 && headerUID != uid {
		fd.Evidence["header_uid"] = strconv.Itoa(headerUID)
		raise(check.Review, fmt.Sprintf("The header says uid %d, but the file belongs to %s. at never writes such a file (atd is written to refuse it): it was made or changed by hand.", headerUID, owner))
	}
	if link {
		fd.Evidence["link"] = "yes"
		raise(check.Review, "The entry is a symbolic link. at does not create links in its job directory.")
	}
	switch {
	case !named:
		fd.Evidence["runs"] = "no (atd does not take this file name for a job)"
	case link:
		fd.Evidence["runs"] = "no (atd skips links)"
	case !runs:
		fd.Evidence["runs"] = "no (not executable: atd skips it until it is)"
	}

	// A stray file with nothing against it is not a job and not listed.
	if !named && sev == check.Info {
		return
	}

	who := "at job of " + owner
	if named && queue == 'b' {
		who = "batch job of " + owner
	}
	if !named {
		who = "file " + name + " in the at job directory (owner " + owner + ")"
	}
	fd.Severity = sev
	short := systemdunits.Redact(heur.Truncate(firstCmd, 80))
	switch sev {
	case check.Suspicious:
		fd.Title = "Suspicious " + who + when
		fd.Benign = "Rarely legitimate; a test someone queued by hand."
	case check.Review:
		fd.Title = "Unusual " + who + when
		fd.Benign = "An administrator's own one-off job; a job queued with sudo -u for a service account."
	default:
		fd.Title = upperFirst(who) + when + ": " + short
		reasons = []string{"Listed so that new at jobs are noticed."}
		fd.Benign = "A one-off task someone scheduled with at or batch (a delayed restart, a reminder, a long job run at night)."
	}
	if sev > check.Info && short != "" && len(fd.Title)+len(short) < 150 {
		fd.Title += ": " + short
	}
	fd.Reason = strings.Join(reasons, " ")
	r.add(fd)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// atUID returns the owner of a job file, -1 when unknown.
func (r *run) atUID(p string, st fs.FileInfo) int {
	if u, ok := r.uidHook[p]; ok {
		return u
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid)
	}
	return -1
}

// loadUsers reads the account list once.
func (r *run) loadUsers() {
	if r.users != nil {
		return
	}
	r.users = map[int]sysview.User{}
	r.uidMin = 1000
	us, err := r.ctx.Root.Users()
	if err != nil {
		r.usersErr = true
		return
	}
	for _, u := range us {
		if _, dup := r.users[u.UID]; !dup {
			r.users[u.UID] = u
		}
	}
	if b, err := r.ctx.Root.ReadFileLimit("/etc/login.defs", 1<<20); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "UID_MIN" {
				if n, err := strconv.Atoi(f[1]); err == nil && n > 0 && n <= 65000 {
					r.uidMin = n
				}
			}
		}
	}
}

func (r *run) atOwnerName(uid int) string {
	r.loadUsers()
	if u, ok := r.users[uid]; ok {
		return "user " + u.Name
	}
	if uid < 0 {
		return "an unknown user"
	}
	return fmt.Sprintf("uid %d", uid)
}

// atUnknown reports whether uid has no account (only when the account list
// could be read).
func (r *run) atUnknown(uid int) bool {
	r.loadUsers()
	_, ok := r.users[uid]
	return !ok && !r.usersErr && uid != 0
}

// atService reports whether uid is an account that runs a service rather
// than a person's or root's: a system account (below UID_MIN), "nobody",
// or one of systemd's dynamic users. Same rule as the temp-files check.
func (r *run) atService(uid int) bool {
	r.loadUsers()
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
