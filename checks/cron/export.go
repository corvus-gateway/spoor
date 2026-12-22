package cron

import (
	"path"
	"syscall"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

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

// AtJob is one queued at or batch job that atd will run.
type AtJob struct {
	Path string // the job file
	UID  int    // owner of the file, whom atd runs the job as (-1 when unknown)
	Dir  string // the directory the job changes to ("" when the file names none)
	Vars []Var  // the environment at copied into the job (Line is 0)
	// Commands is the job's own shell text, without the lines at writes
	// around it.
	Commands []byte
}

// AtDirs are the directories at keeps queued jobs in (Debian, RHEL, SUSE).
func AtDirs() []string { return append([]string(nil), atDirs...) }

// AtJobs returns the queued at jobs of the scanned system, for other
// checks that need to know what atd runs: regular, executable files with a
// job name, which is what atd takes for a job.
func AtJobs(root *sysview.Root) []AtJob {
	var out []AtJob
	seen := map[string]bool{}
	for _, d := range atDirs {
		c, err := root.Resolve(d)
		if err != nil {
			c = d
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		ents, err := root.ReadDir(d)
		if err != nil {
			continue
		}
		for i, e := range ents {
			if i >= maxFiles {
				break
			}
			if _, _, _, _, named := atName(e.Name()); !named {
				continue
			}
			p := path.Join(d, e.Name())
			st, err := root.Lstat(p)
			if err != nil || !st.Mode().IsRegular() || st.Mode()&0o100 == 0 {
				continue
			}
			b, err := root.ReadFileLimit(p, maxScript)
			if err != nil {
				continue
			}
			j := AtJob{Path: p, UID: -1}
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				j.UID = int(s.Uid)
			}
			env, cwd, cmds := atSplit(b)
			j.Dir, j.Commands = cwd, cmds
			for _, v := range env {
				j.Vars = append(j.Vars, Var{Name: v.name, Value: v.value})
			}
			out = append(out, j)
		}
	}
	return out
}
