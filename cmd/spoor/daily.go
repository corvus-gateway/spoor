package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/alerts"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/notify"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
	"github.com/corvus-gateway/spoor/internal/watch"
)

// cmdDaily is run by spoor-daily.timer (or cron): a full scan, saved for
// `spoor accept`, with alerts for new findings, a check that the watcher
// still runs, and the optional weekly summary. Nothing is sent when nothing
// is new.
func cmdDaily(g *globals, args []string) int {
	fset := newFlagSet(g, "daily")
	var sf scanFlags
	sf.register(fset)
	logMode := fset.String("log", watch.LogAuto, "where to log: auto (stderr; the journal under systemd), stderr or syslog")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}
	lg, err := watch.NewLogger(*logMode, g.stderr)
	if err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	watch.LowerPriority()
	start := time.Now()

	res, env, err := runScan(g, &sf, true)
	if err != nil {
		lg.Errorf("spoor daily: %v", err)
		return exitError
	}
	if res.Live {
		if err := state.SaveJSON(g.dirs.LastScanPath(), res); err != nil {
			lg.Warnf("could not save the scan for `spoor accept`: %v", err)
		}
	}
	for _, c := range res.Checks {
		if c.Status == scan.StatusError {
			lg.Warnf("check %s: %s", c.ID, firstLine(c.Error))
		}
	}
	c, n := daemonSetup(g, lg, env.Host)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := unsafeDirs(g); err != nil {
		reportUnsafe(ctx, lg, n, env.Host, err)
		return exitError
	}
	al := &watch.Alerter{Dirs: g.dirs, Sender: n, Host: env.Host, Log: lg, Version: version}
	h, err := al.Handle(ctx, res, true)
	if err != nil {
		lg.Errorf("%v", err)
	}

	watcher := ""
	if c.Watch.Enabled && c.Watch.Realtime {
		pid, running, err := watch.Running(g.dirs)
		switch {
		case err != nil:
			lg.Warnf("cannot tell whether the watcher runs: %v", err)
		case running:
			watcher = fmt.Sprintf("running (pid %d)", pid)
		default:
			watcher = "NOT running"
			lg.Errorf("watching is enabled but the watcher is not running")
			al.Send(ctx, &notify.Message{Kind: notify.KindWatcherDown, Host: env.Host, Time: time.Now(),
				Note: "The daily scan found no running watcher. Start it again with `sudo spoor enable`."})
			_ = alerts.Update(g.dirs.AlertsPath(), time.Now(), func(s *alerts.Store, _ bool) error {
				s.WatcherDownAlertedAt = time.Now().UTC()
				return nil
			})
		}
	}

	if c.Watch.WeeklySummary {
		due, recent := false, 0
		now := time.Now()
		_ = alerts.Update(g.dirs.AlertsPath(), now, func(s *alerts.Store, _ bool) error {
			if due = s.SummaryDue(now); due {
				s.LastSummary = now.UTC()
				for _, e := range s.Alerted {
					if !e.AlertedAt.IsZero() && now.Sub(e.AlertedAt) < 7*24*time.Hour {
						recent++
					}
				}
			}
			return nil
		})
		if due {
			shown := *res
			shown.Findings = append([]check.Finding(nil), res.Findings...)
			applyBaseline(g, &shown)
			al.Send(ctx, &notify.Message{Kind: notify.KindSummary, Host: env.Host, Time: now, Note: watch.SummaryNote(&shown, recent, watcher)})
		}
	}
	al.Wait()
	lg.Infof("daily scan done in %s: %d checks, %d findings, %d new alerted",
		time.Since(start).Round(time.Second), len(res.Checks), len(res.Findings), h.New+h.Started)
	return exitOK
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			return s[:i]
		}
	}
	return s
}
