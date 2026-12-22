// Package scan prepares the environment checks read from and runs checks.
package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
	"github.com/corvus-gateway/spoor/ioc"
)

// Options selects what to scan.
type Options struct {
	// Root is the host path of the file system to scan ("/" by default).
	Root string
	// Proc is the procfs path for process checks. "" means "/proc" when Root
	// is "/", and no process view otherwise. "-" disables process checks.
	Proc string
	// Sys is the sysfs path ("" means "/sys" when a process view is used).
	Sys string
	// IOCDir holds extra indicator lists ("" = none).
	IOCDir string
	// Workers bounds parallelism inside checks (0 = number of CPUs).
	Workers int
}

// Env is what checks read from. Build it once and reuse it for many runs.
type Env struct {
	Root     *sysview.Root
	Proc     *sysview.Proc
	Pkg      pkgdb.DB
	IOC      *ioc.DB
	Workers  int
	Host     string
	OS       string
	Warnings []string
}

// NewEnv opens the root, the package database, the process view and the
// indicator lists. Problems that only limit the scan become Warnings.
func NewEnv(opt Options) (*Env, error) {
	if opt.Root == "" {
		opt.Root = "/"
	}
	root, err := sysview.NewRoot(opt.Root)
	if err != nil {
		return nil, fmt.Errorf("root %s: %w", opt.Root, err)
	}
	env := &Env{Root: root, Workers: opt.Workers}
	if env.Workers <= 0 {
		env.Workers = runtime.NumCPU()
		if env.Workers > 8 {
			env.Workers = 8
		}
	}
	procPath := opt.Proc
	if procPath == "" && root.IsLive() {
		procPath = "/proc"
	}
	if procPath != "" && procPath != "-" {
		sys := opt.Sys
		if sys == "" {
			sys = filepath.Join(filepath.Dir(filepath.Clean(procPath)), "sys")
			if _, err := os.Stat(filepath.Join(sys, "module")); err != nil {
				sys = ""
			}
		}
		p, err := sysview.NewProc(procPath, sys)
		if err != nil {
			env.Warnings = append(env.Warnings, fmt.Sprintf("process checks disabled: %v", err))
		} else {
			env.Proc = p
		}
	}
	db, err := pkgdb.Open(root)
	env.Pkg = db
	if err != nil {
		env.Warnings = append(env.Warnings, fmt.Sprintf("package database: %v (checks that compare with packages are limited)", err))
	}
	for _, w := range db.Warnings() {
		env.Warnings = append(env.Warnings, w)
	}
	env.IOC, err = ioc.Load(opt.IOCDir)
	if err != nil {
		env.Warnings = append(env.Warnings, fmt.Sprintf("indicator lists: %v", err))
		env.IOC = ioc.Empty()
	}
	env.Host = root.Hostname()
	osr := root.OSRelease()
	env.OS = osr["PRETTY_NAME"]
	if env.OS == "" {
		env.OS = strings.TrimSpace(osr["NAME"] + " " + osr["VERSION_ID"])
	}
	if env.OS == "" {
		env.OS = "unknown"
	}
	return env, nil
}

// CheckStatus says how a check run ended.
type CheckStatus string

const (
	StatusOK      CheckStatus = "ok"
	StatusError   CheckStatus = "error"
	StatusSkipped CheckStatus = "skipped"
)

// CheckRun is the record of one check in a scan.
type CheckRun struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Attack   []string      `json:"attack"`
	Status   CheckStatus   `json:"status"`
	Error    string        `json:"error,omitempty"`
	Duration time.Duration `json:"duration_ns"`
	Findings int           `json:"findings"`
	Notes    []string      `json:"notes,omitempty"`
}

// Result is the outcome of a scan.
type Result struct {
	Tool     string          `json:"tool"`
	Version  string          `json:"version"`
	Host     string          `json:"host"`
	OS       string          `json:"os"`
	Root     string          `json:"root"`
	Live     bool            `json:"live"`
	Packages string          `json:"package_manager"`
	Started  time.Time       `json:"started"`
	Duration time.Duration   `json:"duration_ns"`
	Checks   []CheckRun      `json:"checks"`
	Findings []check.Finding `json:"findings"`
	Accepted []check.Finding `json:"accepted,omitempty"`
	Warnings []string        `json:"warnings,omitempty"`
	Counts   map[string]int  `json:"counts"`
}

// Version is set by main (ldflags).
var Version = "dev"

// Select returns the registered checks filtered by IDs (only, skip) and
// tiers (empty = all). Unknown IDs are an error.
func Select(only, skip []string, tiers ...check.Tier) ([]check.Check, error) {
	all := check.All()
	known := map[string]bool{}
	for _, c := range all {
		known[c.Meta().ID] = true
	}
	for _, id := range append(append([]string(nil), only...), skip...) {
		if !known[id] {
			return nil, fmt.Errorf("unknown check %q (see `spoor checks`)", id)
		}
	}
	in := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	var out []check.Check
	for _, c := range all {
		m := c.Meta()
		if len(only) > 0 && !in(only, m.ID) {
			continue
		}
		if in(skip, m.ID) {
			continue
		}
		if len(tiers) > 0 {
			ok := false
			for _, t := range tiers {
				if m.Tier == t {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// RunOptions tunes Run.
type RunOptions struct {
	// Full marks a full scan (passed to checks as Context.Full).
	Full bool
	// Timeout bounds each check (0 = 10 minutes).
	Timeout time.Duration
	// Parallel is how many checks run at once (0 = 4).
	Parallel int
	// Now overrides the scan time (tests).
	Now time.Time
}

// Run executes checks against env. Findings are normalized, de-duplicated
// by ID and sorted by severity (worst first), then check, then key; then
// findings of different checks about the same object are linked (Relate).
func Run(ctx context.Context, env *Env, checks []check.Check, ro RunOptions) *Result {
	if ro.Timeout == 0 {
		ro.Timeout = 10 * time.Minute
	}
	if ro.Parallel <= 0 {
		ro.Parallel = 4
	}
	now := ro.Now
	if now.IsZero() {
		now = time.Now()
	}
	res := &Result{
		Tool: "spoor", Version: Version, Host: env.Host, OS: env.OS,
		Root: env.Root.Path(), Live: env.Root.IsLive(), Packages: env.Pkg.Kind(),
		Started: now, Warnings: append([]string(nil), env.Warnings...),
	}
	runs := make([]CheckRun, len(checks))
	found := make([][]check.Finding, len(checks))
	sem := make(chan struct{}, ro.Parallel)
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func(i int, c check.Check) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			runs[i], found[i] = runOne(ctx, env, c, ro, now)
		}(i, c)
	}
	wg.Wait()
	seen := map[string]bool{}
	for i := range checks {
		res.Checks = append(res.Checks, runs[i])
		for _, f := range found[i] {
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			res.Findings = append(res.Findings, f)
		}
	}
	SortFindings(res.Findings)
	res.Relate()
	res.Duration = time.Since(now)
	if !ro.Now.IsZero() {
		res.Duration = 0
	}
	res.Recount()
	return res
}

func runOne(ctx context.Context, env *Env, c check.Check, ro RunOptions, now time.Time) (run CheckRun, out []check.Finding) {
	m := c.Meta()
	run = CheckRun{ID: m.ID, Title: m.Title, Attack: m.Attack, Status: StatusOK}
	if m.NeedsProc && env.Proc == nil {
		run.Status = StatusSkipped
		run.Error = "no process view (offline scan; use --proc to enable)"
		return run, nil
	}
	cctx, cancel := context.WithTimeout(ctx, ro.Timeout)
	defer cancel()
	cc := &check.Context{Context: cctx, Root: env.Root, Proc: env.Proc, Pkg: env.Pkg, IOC: env.IOC, Now: now, Full: ro.Full, Workers: env.Workers}
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			run.Status = StatusError
			run.Error = fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
			out = nil
		}
		run.Duration = time.Since(start)
		run.Notes = uniqueNotes(cc.Notes())
	}()
	fs, err := c.Run(cc)
	if err != nil {
		run.Status = StatusError
		run.Error = err.Error()
	}
	if cctx.Err() != nil && err == nil {
		run.Status = StatusError
		run.Error = "timed out; results may be incomplete"
	}
	for i := range fs {
		fs[i].Normalize(m)
	}
	run.Findings = len(fs)
	return run, fs
}

// uniqueNotes drops repeats of a note a check recorded more than once (the
// same unreadable directory met on two ways), keeping the first.
func uniqueNotes(notes []string) []string {
	seen := map[string]bool{}
	out := notes[:0]
	for _, n := range notes {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// SortFindings orders findings worst first, then by check and key.
func SortFindings(fs []check.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		if fs[i].Check != fs[j].Check {
			return fs[i].Check < fs[j].Check
		}
		return fs[i].Key < fs[j].Key
	})
}

// Recount fills Counts from Findings.
func (r *Result) Recount() {
	r.Counts = map[string]int{"malicious": 0, "suspicious": 0, "review": 0, "info": 0, "accepted": len(r.Accepted)}
	for _, f := range r.Findings {
		r.Counts[f.Severity.String()]++
	}
}

// Worst returns the highest severity among findings, and false if there are
// none.
func (r *Result) Worst() (check.Severity, bool) {
	worst, any := check.Info, false
	for _, f := range r.Findings {
		if !any || f.Severity > worst {
			worst, any = f.Severity, true
		}
	}
	return worst, any
}

// ExitCode is 0 when nothing needs attention (info only), 1 when something
// needs review, 2 when something is suspicious or malicious.
func (r *Result) ExitCode() int {
	w, any := r.Worst()
	switch {
	case !any || w == check.Info:
		return 0
	case w == check.Review:
		return 1
	}
	return 2
}
