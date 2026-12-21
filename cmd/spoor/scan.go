package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/report"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
)

// scanFlags are the options shared by scan-like commands.
type scanFlags struct {
	root    string
	proc    string
	only    listFlag
	skip    listFlag
	workers int
	timeout time.Duration
}

func (s *scanFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&s.root, "root", "/", "scan the file system mounted here instead of / (offline disk, snapshot)")
	fs.StringVar(&s.proc, "proc", "", "procfs to read processes from (default /proc when --root is /; \"-\" to skip process checks)")
	fs.Var(&s.only, "check", "run only these checks (repeatable, comma separated)")
	fs.Var(&s.skip, "skip", "skip these checks (repeatable, comma separated)")
	fs.IntVar(&s.workers, "workers", 0, "parallel file hashing workers (default: CPUs, max 8)")
	fs.DurationVar(&s.timeout, "timeout", 10*time.Minute, "time limit per check")
}

// runScan builds the environment and runs the selected checks.
func runScan(g *globals, sf *scanFlags, full bool, tiers ...check.Tier) (*scan.Result, *scan.Env, error) {
	env, err := scan.NewEnv(scan.Options{Root: sf.root, Proc: sf.proc, IOCDir: g.dirs.IOCDir(), Workers: sf.workers})
	if err != nil {
		return nil, nil, err
	}
	checks, err := scan.Select(sf.only, sf.skip, tiers...)
	if err != nil {
		return nil, nil, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res := scan.Run(ctx, env, checks, scan.RunOptions{Full: full, Timeout: sf.timeout})
	return res, env, nil
}

// applyBaseline hides accepted findings. A tampered baseline is reported as
// a suspicious finding of its own and nothing is hidden.
func applyBaseline(g *globals, res *scan.Result) {
	bl, err := state.LoadBaseline(g.dirs)
	if errors.Is(err, state.ErrTampered) {
		res.Findings = append(res.Findings, tamperFinding(g))
		scan.SortFindings(res.Findings)
		res.Relate()
		res.Recount()
		return
	}
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("baseline: %v", err))
		return
	}
	if bl == nil {
		return
	}
	res.Findings, res.Accepted = bl.Split(res.Findings)
	// accepted findings are hidden: nothing shown may point at them
	res.Relate()
	res.Recount()
}

func tamperFinding(g *globals) check.Finding {
	f := check.Finding{
		Check:    "spoor-baseline",
		Key:      g.dirs.BaselinePath(),
		Severity: check.Suspicious,
		Title:    "spoor's baseline was changed outside spoor",
		Reason:   "The list of accepted findings no longer matches its signature. An intruder may have edited it to hide traces. Accepted findings are shown again.",
		Verify:   "sudo ls -l " + g.dirs.BaselinePath() + " " + g.dirs.SigPath() + "; sudo spoor accept --reset",
		Benign:   "The file was edited by hand or restored from a backup.",
		Path:     g.dirs.BaselinePath(),
		Attack:   []string{"T1562.001"},
	}
	f.Normalize(check.Meta{ID: "spoor-baseline"})
	return f
}

func cmdScan(g *globals, args []string) int {
	fs := newFlagSet(g, "scan")
	var sf scanFlags
	sf.register(fs)
	jsonOut := fs.Bool("json", false, "print JSON (for automation)")
	sarifOut := fs.Bool("sarif", false, "print SARIF 2.1.0 (for code scanning dashboards)")
	all := fs.Bool("all", false, "also show info items (open ports, login accounts)")
	verbose := fs.Bool("v", false, "verbose: notes, skipped checks, timings")
	noBaseline := fs.Bool("no-baseline", false, "show accepted findings too")
	noSave := fs.Bool("no-save", false, "do not save the result used by spoor accept")
	ascii := fs.Bool("ascii", false, "draw the report with ASCII characters only (default when the locale is not UTF-8)")
	var summary bool
	fs.BoolVar(&summary, "summary", false, "print only the header and the summary box (for cron mails); the exit code does not change")
	fs.BoolVar(&summary, "q", false, "short for --summary")
	minGrade := check.Review
	fs.Func("min-grade", "list only findings of this grade and worse in the text report: review (default), suspicious or malicious; info is the same as --all. Counts and the exit code do not change", func(s string) error {
		v, err := check.ParseSeverity(s)
		minGrade = v
		return err
	})
	if _, err := parse(fs, args); err != nil {
		return flagErr(err)
	}
	if minGrade == check.Info {
		*all = true
	}
	res, _, err := runScan(g, &sf, true)
	if err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	// Save the full result before hiding accepted findings, so `accept` can
	// refer to any ID from this scan.
	if !*noSave && res.Live {
		if err := state.SaveJSON(g.dirs.LastScanPath(), res); err != nil && os.Geteuid() == 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("could not save last scan: %v", err))
		}
	}
	if !*noBaseline {
		applyBaseline(g, res)
	}
	if *sarifOut {
		if err := report.SARIF(g.stdout, res); err != nil {
			return exitError
		}
	} else if *jsonOut {
		if err := report.JSON(g.stdout, res); err != nil {
			return exitError
		}
	} else {
		color := !g.noColor && report.IsTerminal(os.Stdout)
		opts := report.TextOptions{
			Color: color, ShowAll: *all, Verbose: *verbose, Lang: g.lang, NotRoot: os.Geteuid() != 0,
			Width: report.TermWidth(os.Stdout), Unicode: !*ascii && report.UTF8Locale(),
			Summary: summary, MinGrade: minGrade,
		}
		if err := report.Text(g.stdout, res, opts); err != nil {
			return exitError
		}
	}
	return res.ExitCode()
}

func cmdChecks(g *globals, args []string) int {
	fs := newFlagSet(g, "checks")
	if _, err := parse(fs, args); err != nil {
		return flagErr(err)
	}
	for _, c := range check.All() {
		m := c.Meta()
		proc := ""
		if m.NeedsProc {
			proc = " (live only)"
		}
		fmt.Fprintf(g.stdout, "%-16s %-6s %-22v %s%s\n", m.ID, m.Tier, m.Attack, m.Title, proc)
	}
	return exitOK
}
