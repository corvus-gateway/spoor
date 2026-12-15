package cron

// Format is the layout of a crontab file, for Parse.
type Format int

const (
	// System crontabs (/etc/crontab, /etc/cron.d): schedule, user, command.
	System Format = iota
	// User crontabs (/var/spool/cron/...): schedule, command.
	User
	// Anacron is /etc/anacrontab: period, delay, job id, command.
	Anacron
)

// Job is one command line of a crontab.
type Job struct {
	Line     int    // 1-based line number
	Schedule string // "*/5 * * * *", "@reboot"
	User     string // run-as user (system crontabs only)
	Cmd      string
}

// Var is a "NAME=value" line of a crontab.
type Var struct {
	Line        int
	Name, Value string
}

// Parse returns the jobs and variable assignments of a crontab, for other
// checks that need to know what cron runs.
func Parse(b []byte, f Format) ([]Job, []Var) {
	ff := fmtSystem
	switch f {
	case User:
		ff = fmtUser
	case Anacron:
		ff = fmtAnacron
	}
	var jobs []Job
	var vars []Var
	for _, e := range parse(b, ff) {
		if e.Env {
			vars = append(vars, Var{Line: e.Line, Name: e.Name, Value: e.Value})
			continue
		}
		jobs = append(jobs, Job{Line: e.Line, Schedule: e.Schedule, User: e.User, Cmd: e.Cmd})
	}
	return jobs, vars
}

// ScriptDirs are the directories run-parts (or anacron) runs on a schedule.
func ScriptDirs() []string { return append([]string(nil), scriptDirs...) }

// UserDirs are the directories holding per-user crontabs (Debian, RHEL,
// SUSE).
func UserDirs() []string { return append([]string(nil), userDirs...) }
