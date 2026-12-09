package cron

import (
	"regexp"
	"strings"
)

// format is the layout of a crontab file.
type format int

const (
	// fmtSystem: /etc/crontab and /etc/cron.d: schedule, user, command.
	fmtSystem format = iota
	// fmtUser: per-user crontabs: schedule, command.
	fmtUser
	// fmtAnacron: /etc/anacrontab: period, delay, job id, command.
	fmtAnacron
)

// entry is one effective line of a crontab.
type entry struct {
	Line int    // 1-based line number
	Raw  string // the line, trimmed
	// Env is set for "NAME=value" lines; Name and Value hold the parts.
	Env   bool
	Name  string
	Value string
	// For jobs:
	Schedule string // "*/5 * * * *", "@reboot", "1 5 cron.daily"
	User     string // run-as user (system crontabs only)
	Cmd      string
}

// envRe matches "NAME=value"; cron also accepts a quoted name.
var envRe = regexp.MustCompile(`^["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*=\s*(.*)$`)

// parse splits a crontab into environment assignments and jobs. Comments,
// blank lines and lines that are too short are skipped.
func parse(b []byte, f format) []entry {
	var out []entry
	for i, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(l, "\r"))
		if t == "" || t[0] == '#' {
			continue
		}
		e := entry{Line: i + 1, Raw: t}
		// cronie accepts a "-" before the schedule to keep the job out of
		// syslog; an intruder may use it to stay quiet.
		if len(t) > 1 && t[0] == '-' && isScheduleStart(t[1]) {
			t = t[1:]
		}
		// Cron treats a line as a job when it starts with a schedule; an
		// assignment never starts with a digit, "*" or "@".
		if !isScheduleStart(t[0]) {
			if m := envRe.FindStringSubmatch(t); m != nil {
				e.Env, e.Name, e.Value = true, m[1], strings.Trim(strings.TrimSpace(m[2]), `"'`)
				out = append(out, e)
			}
			continue
		}
		n := 5 // minute hour day month weekday
		switch {
		case f == fmtAnacron:
			n = 3 // period delay job-id
		case t[0] == '@':
			n = 1
		}
		if f == fmtSystem {
			n++
		}
		fields, rest := splitN(t, n)
		if len(fields) < n || rest == "" {
			continue
		}
		if f == fmtSystem {
			e.User = fields[n-1]
			fields = fields[:n-1]
		}
		e.Schedule = strings.Join(fields, " ")
		e.Cmd = rest
		out = append(out, e)
	}
	return out
}

// isScheduleStart reports whether c can start a schedule: a digit, "*" or
// "@" (an assignment never starts with one of these).
func isScheduleStart(c byte) bool { return (c >= '0' && c <= '9') || c == '*' || c == '@' }

// splitN returns the first n whitespace-separated fields of s and the rest
// of the line (with its inner spacing kept).
func splitN(s string, n int) ([]string, string) {
	var fields []string
	for len(fields) < n {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return fields, ""
		}
		end := strings.IndexAny(s, " \t")
		if end < 0 {
			fields = append(fields, s)
			return fields, ""
		}
		fields = append(fields, s[:end])
		s = s[end:]
	}
	return fields, strings.TrimSpace(s)
}

// normalize collapses whitespace so that re-indenting a line does not make
// it a new finding.
func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }
