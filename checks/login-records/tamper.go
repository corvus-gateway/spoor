package loginrecords

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// utmp opens and parses a utmp-style file; nil when it is absent, empty
// or unreadable (noted).
func (r *run) utmp(p string) *utFile {
	st, err := r.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	f, err := r.ctx.Root.Open(p)
	if err != nil {
		if isDenied(err) {
			r.ctx.Note("login-records: could not read %s (permission denied); run as root to check it", p)
		}
		return nil
	}
	defer f.Close()
	u, err := parseUtmp(f, st.Size(), r.ctx.Now)
	if err != nil {
		r.ctx.Note("login-records: %s: %v", p, err)
		return nil
	}
	if u.skipped > 0 {
		r.ctx.Note("login-records: %s is larger than %d MB; only its newest records were read", p, maxUtmpRead>>20)
	}
	return u
}

// tamper looks for login records that were damaged on purpose.
func (r *run) tamper() {
	r.nullLinks()
	r.utmpDamage("/var/log/wtmp", r.wtmp, true)
	r.utmpDamage("/var/log/btmp", r.btmp, false)
	for _, p := range []string{"/var/log/wtmp.1", "/var/log/btmp.1"} {
		if u := r.utmp(p); u != nil {
			r.utmpDamage(p, u, false)
		}
	}
	r.emptied()
	r.unlogged()
	r.heldDeleted()
}

// loggers are the programs that write the text logs.
var loggers = map[string]bool{"rsyslogd": true, "syslog-ng": true, "syslogd": true}

// heldDeleted reports a system logger that still writes to a login log
// which no longer exists under its name (only with a process view: a
// live system). The logger
// opens /var/log/auth.log once and keeps it open; when the file is deleted
// or replaced by a new one ("rm", "sed -i", an editor that writes a new
// file), the logger goes on writing into the old, now nameless file, and
// /proc shows the open file as "/var/log/auth.log (deleted)". Log rotation
// renames the file and tells the logger to reopen it, which never leaves
// this.
func (r *run) heldDeleted() {
	proc := r.ctx.Proc
	if proc == nil {
		return // a detached disk: no processes to look at
	}
	procs, err := proc.Processes()
	if err != nil {
		return
	}
	self, err := os.Readlink(proc.File("self/ns/mnt"))
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, p := range procs {
		if !loggers[p.Comm] || len(seen) >= 4 {
			continue
		}
		pid := strconv.Itoa(p.PID)
		// A logger inside a container has its own /var/log.
		if ns, err := os.Readlink(proc.File(pid + "/ns/mnt")); err != nil || ns != self {
			continue
		}
		fds, err := os.ReadDir(proc.File(pid + "/fd"))
		if err != nil {
			continue
		}
		for i, fd := range fds {
			if i >= 1024 {
				break
			}
			dst, err := os.Readlink(proc.File(pid + "/fd/" + fd.Name()))
			if err != nil {
				continue
			}
			name, ok := strings.CutSuffix(dst, " (deleted)")
			if !ok || name != "/var/log/auth.log" && name != "/var/log/secure" || seen[name] {
				continue
			}
			seen[name] = true
			state := "does not exist any more"
			if st, err := r.ctx.Root.Lstat(name); err == nil {
				state = "is a new file, last written " + stamp16(st.ModTime())
			}
			r.out = append(r.out, check.Finding{
				Key:      "tamper:replaced:" + name,
				Attack:   []string{"T1070.002"},
				Path:     name,
				Severity: check.Review,
				Title:    fmt.Sprintf("Login log %s was deleted or replaced while the logger (%s) had it open", name, p.Comm),
				Reason: fmt.Sprintf("The system logger %s (process %d) is still writing to a file that was %s and has since been deleted; the file of that name now %s. Log rotation never leaves this (it renames the file and has the logger reopen it). Deleting the log, or removing lines from it with a tool that writes a new file (\"sed -i\"), does, and since then no login is written to the log that can be read.",
					p.Comm, p.PID, name, state),
				Verify: "ls -l /proc/" + pid + "/fd | grep -F '(deleted)'; ls -l " + name + "*",
				Benign: "You deleted the log to free disk space, or edited it with sed -i or an editor. Either way logins are not being recorded where you can read them: restart the logger (systemctl restart rsyslog).",
				Evidence: map[string]string{
					"logger": p.Comm,
					"pid":    pid,
					"open":   dst,
					"now":    state,
				},
				// Accepted, logger restarted, and then it happens again.
				Fingerprint: check.HashString(pid, strconv.FormatUint(p.StartTicks, 10)),
			})
		}
	}
}

// nullLinks reports login records replaced by a link to /dev/null (or by
// a device node): everything written to them is thrown away.
func (r *run) nullLinks() {
	type target struct {
		path string
		sev  check.Severity
		what string
	}
	for _, t := range []target{
		{"/var/log/wtmp", check.Suspicious, "the record of logins (what \"last\" shows)"},
		{"/var/log/auth.log", check.Suspicious, "the log of logins and sudo"},
		{"/var/log/secure", check.Suspicious, "the log of logins and sudo"},
		// Some administrators do this to btmp and lastlog on purpose:
		// btmp grows without limit on an attacked server, and lastlog
		// is a huge sparse file with large UIDs.
		{"/var/log/btmp", check.Review, "the record of failed logins (what \"lastb\" shows)"},
		{"/var/log/lastlog", check.Review, "the record of each account's last login"},
	} {
		st, err := r.ctx.Root.Lstat(t.path)
		if err != nil {
			continue
		}
		how := ""
		switch {
		case st.Mode()&fs.ModeSymlink != 0:
			dst, err := r.ctx.Root.Readlink(t.path)
			if err != nil {
				continue
			}
			if !path.IsAbs(dst) {
				dst = path.Join(path.Dir(t.path), dst)
			}
			if path.Clean(dst) != "/dev/null" {
				continue
			}
			how = "is a link to /dev/null"
		case st.Mode()&fs.ModeDevice != 0:
			how = "is a device node, not a file"
		default:
			continue
		}
		f := check.Finding{
			Key:      "tamper:null:" + t.path,
			Attack:   []string{"T1070.002"},
			Path:     t.path,
			Severity: t.sev,
			Title:    fmt.Sprintf("Login record %s %s", t.path, how),
			Reason:   fmt.Sprintf("%s is %s. Here it %s, so nothing is recorded any more. Intruders do this so that their logins leave no trace.", t.path, t.what, how),
			Verify:   "ls -l " + check.Quote(t.path),
			Benign:   "An administrator who turned this record off on purpose.",
			Evidence: map[string]string{"state": how},
		}
		if t.sev == check.Review {
			f.Benign = "Done on purpose on some systems: btmp grows without limit under password guessing, and lastlog becomes a huge sparse file when accounts have very large UIDs."
		}
		r.out = append(r.out, f)
	}
}

// utmpDamage reports what log cleaners leave in a utmp-style file.
func (r *run) utmpDamage(p string, u *utFile, steps bool) {
	if u == nil || u.size == 0 {
		return
	}
	now := r.ctx.Now
	plaus := 0
	for _, rec := range u.recs {
		if rec.plausible(now) {
			plaus++
		}
	}
	if nz := len(u.recs) - countZero(u.recs); nz > 0 && plaus*2 < nz {
		// Not a utmp file of a layout spoor knows (another C library or
		// architecture): say so instead of guessing.
		r.ctx.Note("login-records: %s is not in a record layout spoor knows (384 or 400 bytes per record); it was not checked", p)
		return
	}
	dump := "utmpdump " + check.Quote(p) + " | tail -n 40"
	if u.trailing > 0 {
		r.out = append(r.out, check.Finding{
			Key:      "tamper:size:" + p,
			Attack:   []string{"T1070.002"},
			Path:     p,
			Severity: check.Review,
			Title:    fmt.Sprintf("Login record %s has a damaged end (%d bytes that are not a whole record)", p, u.trailing),
			Reason:   fmt.Sprintf("%s is a sequence of records of %d bytes each, always written whole. Its size, %d bytes, leaves %d bytes over: the file was cut or edited by something other than the login programs.", p, u.layout.size, u.size, u.trailing),
			Verify:   "ls -l " + check.Quote(p) + "; " + dump,
			Benign:   "A full disk or a crash while a record was being written.",
			Evidence: map[string]string{"size": strconv.FormatInt(u.size, 10), "record_size": strconv.Itoa(u.layout.size), "records": strconv.Itoa(len(u.recs))},
		})
	}
	if runs := u.zeroRuns(now); len(runs) > 0 {
		total, sev := 0, check.Review
		var where []string
		crash := true
		for i, z := range runs {
			total += z.n
			// After a power loss a file system can leave zeros where data
			// had not reached the disk; the next thing written is then the
			// record of the boot. Zeros followed by anything else, or (on
			// a running system) by nothing, were written on purpose.
			afterCrash := !z.atEnd && z.next.typ == utBootTime || z.atEnd && !r.ctx.Root.IsLive()
			if !afterCrash {
				crash = false
				sev = check.Suspicious
			}
			if i < 5 {
				s := fmt.Sprintf("%d zeroed at record %d", z.n, z.first+1+int(u.skipped/int64(u.layout.size)))
				if !z.atEnd && !z.next.zero {
					s += " (before " + stamp16(z.next.t) + ")"
				} else if z.atEnd {
					s += " (at the end)"
				}
				where = append(where, s)
			}
		}
		if len(runs) > 5 {
			where = append(where, fmt.Sprintf("and %d more places", len(runs)-5))
		}
		f := check.Finding{
			Key:      "tamper:zeroed:" + p,
			Attack:   []string{"T1070.002"},
			Path:     p,
			Severity: sev,
			Title:    fmt.Sprintf("Login record %s has %d blanked-out %s between real ones", p, total, plural(total, "record", "records")),
			Reason:   fmt.Sprintf("%d %s in %s are filled with zeros. Login programs never write empty records; log-cleaning tools do, to hide the logins of one account or address from \"last\" and \"who\" without changing the file's size.", total, plural(total, "record", "records"), p),
			Verify:   dump,
			Benign:   "Very rarely a power loss on a file system that left zeros where data had not been written yet. Then the zeros are followed by the record of the boot.",
			Evidence: map[string]string{"zeroed_records": strconv.Itoa(total), "where": strings.Join(where, "; "), "records": strconv.Itoa(len(u.recs))},
			// Changes when more records are blanked.
			Fingerprint: check.HashString(strconv.Itoa(total), strconv.Itoa(len(runs))),
		}
		if crash {
			f.Reason += " Here every blank run is followed by a boot record (or the disk is not running), which also fits a crash."
		}
		r.out = append(r.out, f)
	}
	if !steps {
		return
	}
	if bs := u.backSteps(); len(bs) > 0 {
		var where []string
		for i, b := range bs {
			if i >= 5 {
				where = append(where, fmt.Sprintf("and %d more", len(bs)-5))
				break
			}
			where = append(where, fmt.Sprintf("record %d: %s after %s", b.index+1, stamp16(b.to), stamp16(b.from)))
		}
		r.out = append(r.out, check.Finding{
			Key:      "tamper:order:" + p,
			Attack:   []string{"T1070.002", "T1070.006"},
			Path:     p,
			Severity: check.Review,
			Title:    fmt.Sprintf("Login record %s has %d %s out of time order", p, len(bs), plural(len(bs), "record", "records")),
			Reason:   fmt.Sprintf("%s is only ever added to, so its records are in time order. Here a record is more than %d minutes older than the one before it, outside of a boot. Tools that rewrite single records (to replace a login with a harmless-looking one) leave this.", p, int(backTolerance/time.Minute)),
			Verify:   dump,
			Benign:   "The system clock was set back by hand or by a large correction while the system was running (a virtual machine restored from a snapshot, a wrong hardware clock).",
			Evidence: map[string]string{"where": strings.Join(where, "; ")},
			// An accepted finding comes back when a new step appears.
			Fingerprint: check.HashString(strconv.Itoa(len(bs)), strconv.FormatInt(bs[len(bs)-1].to.Unix(), 10)),
		})
	}
}

func countZero(recs []utRecord) int {
	n := 0
	for _, r := range recs {
		if r.zero {
			n++
		}
	}
	return n
}

// emptied reports a wtmp or btmp that was emptied by something other than
// log rotation: the file is empty, there is no rotated copy next to it,
// and the log shows logins (or failed logins) from before the moment it
// was emptied. A fresh image or container has an empty file too, but one
// that is older than every login.
func (r *run) emptied() {
	if r.source != "text" && r.source != "journal" {
		return
	}
	for _, t := range []struct {
		path   string
		failed bool
	}{{"/var/log/wtmp", false}, {"/var/log/btmp", true}} {
		st, err := r.ctx.Root.Lstat(t.path)
		if err != nil || !st.Mode().IsRegular() || st.Size() != 0 {
			continue
		}
		if sib, _ := r.ctx.Root.Glob(t.path + "?*"); len(sib) > 0 {
			continue // rotated: an empty new file is what rotation leaves
		}
		emptiedAt := st.ModTime()
		before, first := 0, time.Time{}
		if t.failed {
			for _, s := range r.an.addrs {
				if s.fails > 0 && s.firstFail.Before(emptiedAt.Add(-time.Hour)) {
					before++
					if first.IsZero() || s.firstFail.Before(first) {
						first = s.firstFail
					}
				}
			}
		} else {
			for _, ts := range r.an.firstSeen {
				if ts.Before(emptiedAt.Add(-time.Hour)) {
					before++
					if first.IsZero() || ts.Before(first) {
						first = ts
					}
				}
			}
		}
		if before == 0 {
			continue
		}
		what, cmd := "logins", "last"
		if t.failed {
			what, cmd = "failed logins", "lastb"
		}
		r.out = append(r.out, check.Finding{
			Key:      "tamper:emptied:" + t.path,
			Attack:   []string{"T1070.002"},
			Path:     t.path,
			Severity: check.Review,
			Title:    fmt.Sprintf("Login record %s was emptied on %s", t.path, stamp16(emptiedAt)),
			Reason: fmt.Sprintf("%s is empty and was last changed on %s, but %s has %s from before that (the earliest on %s), and there is no rotated copy (%s.1) as log rotation would leave. Someone or something emptied the record; intruders do that so that \"%s\" shows nothing.",
				t.path, stamp16(emptiedAt), r.sourceName(), what, stamp16(first), t.path, cmd),
			Verify: "ls -l --time-style=long-iso " + t.path + "*",
			Benign: "You emptied it yourself to free space, or a log rotation rule that keeps no old copy (\"rotate 0\").",
			Evidence: map[string]string{
				"emptied":         stamp16(emptiedAt),
				"earliest_before": stamp16(first),
				"source":          r.sourceName(),
			},
			// Emptied again later: an accepted finding comes back.
			Fingerprint: check.HashString(strconv.FormatInt(emptiedAt.Unix(), 10)),
		})
	}
}

// Tolerances for matching a session in wtmp with its "Accepted" log line.
const (
	// One connection can open terminals long after it logged in (SSH
	// connection sharing, ControlMaster): sessions are only expected to
	// have a line when the log reaches back a day further.
	sessionLead = 24 * time.Hour
	// The line is written a moment before the wtmp record.
	matchZoned = 10 * time.Minute
	// Traditional syslog stamps have no zone and no year: allow a day for
	// a time zone that was changed since.
	matchZoneless = 26 * time.Hour
)

// unlogged compares the two records of an interactive SSH login: sshd
// writes a line "Accepted ... for USER from ADDRESS" to the log and a
// record with the same user and address to wtmp. A wtmp session whose
// user and address never appear in an "Accepted" line, at a time the log
// covers, means lines are missing from the log: deleted one by one, or the
// log was emptied or replaced.
func (r *run) unlogged() {
	if r.wtmp == nil || r.an.weak || r.an.accepts == 0 {
		return
	}
	var oldest time.Time
	tol := matchZoned
	switch r.source {
	case "text":
		oldest = r.text.oldest
		if r.text.zoneless {
			tol = matchZoneless
		}
	case "journal":
		oldest = r.journal.oldest
	default:
		return
	}
	if oldest.IsZero() {
		return
	}
	var missing []utRecord
	for _, rec := range r.wtmp.recs {
		if rec.typ != utUser || !rec.addr.IsValid() || rec.user == "" || !strings.HasPrefix(rec.line, "pts/") {
			continue
		}
		if rec.t.Before(oldest.Add(sessionLead)) || rec.t.After(r.ctx.Now) {
			continue
		}
		first, ok := r.an.firstSeen[acceptKey{rec.user, rec.addr}]
		if ok && !first.After(rec.t.Add(tol)) {
			continue
		}
		missing = append(missing, rec)
	}
	if len(missing) == 0 {
		return
	}
	var shown []string
	for i := len(missing) - 1; i >= 0 && len(shown) < 5; i-- {
		m := missing[i]
		shown = append(shown, fmt.Sprintf("%s from %s at %s", show(m.user), m.addr, stamp16(m.t)))
	}
	if len(missing) > 5 {
		shown = append(shown, fmt.Sprintf("and %d more", len(missing)-5))
	}
	last := missing[len(missing)-1]
	r.out = append(r.out, check.Finding{
		Key:      "tamper:unlogged",
		Attack:   []string{"T1070.002"},
		Path:     "/var/log/wtmp",
		Severity: check.Review,
		Title:    fmt.Sprintf("%d SSH %s in the login record (wtmp) %s no login line in %s", len(missing), plural(len(missing), "session", "sessions"), plural(len(missing), "has", "have"), r.sourceName()),
		Reason: fmt.Sprintf("For every SSH login with a terminal the server writes a record to /var/log/wtmp and a line \"Accepted ... for USER from ADDRESS\" to the log. For %s (latest: %s from %s at %s) the record exists but no such line does, although the log covers that time. Lines were removed from the log, or it was emptied or replaced after those logins.",
			plural(len(missing), "this session", "these sessions"), show(last.user), last.addr, stamp16(last.t)),
		Verify: "last -i -F | head -n 30; " + r.grepUser(last.user, last.t),
		Benign: "The system logger was stopped or broken at the time (a full disk, a logger restarted after rotation, messages dropped under a flood), or the session came through a connection that had logged in more than a day earlier.",
		Evidence: map[string]string{
			"sessions":     strings.Join(shown, "; "),
			"log_covers":   "from " + stamp16(oldest),
			"source":       r.sourceName(),
			"wtmp_records": strconv.Itoa(len(r.wtmp.recs)),
		},
		// A newer session without a line brings an accepted finding back.
		Fingerprint: check.HashString(last.user, last.addr.String(), strconv.FormatInt(last.sec, 10)),
	})
}
