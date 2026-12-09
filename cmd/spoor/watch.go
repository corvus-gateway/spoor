package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/config"
	"github.com/corvus-gateway/spoor/internal/notify"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
	"github.com/corvus-gateway/spoor/internal/watch"
)

// watchMemoryLimit is the watcher's soft Go heap limit: the garbage
// collector works harder before the process grows past it. It is a target,
// not a cap (the unit's MemoryMax is the cap).
const watchMemoryLimit = 48 << 20

// unsafeDirs reports (as root) whether the state or config directory can
// be changed by another user (see state.CheckDir).
func unsafeDirs(g *globals) error {
	return errors.Join(state.CheckDir(g.dirs.State), state.CheckDir(g.dirs.Config))
}

// reportUnsafe logs and alerts that spoor's directories are not private.
func reportUnsafe(ctx context.Context, lg *watch.Logger, n *notify.Notifier, host string, err error) {
	lg.Errorf("%v", err)
	if n == nil {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, watch.SendTimeout)
	defer cancel()
	n.Send(sctx, &notify.Message{Kind: notify.KindUnsafe, Host: host, Time: time.Now(), Note: err.Error()})
}

// daemonSetup loads the settings and builds the notifier for the watcher
// and the daily scan. Problems are logged and replaced by safe defaults:
// a typo in config.toml must not switch watching off.
func daemonSetup(g *globals, lg *watch.Logger, host string) (*config.Config, *notify.Notifier) {
	c, err := loadConfig(g)
	if err != nil {
		lg.Errorf("settings: %v; using defaults and the system log only", err)
		c = config.Default()
	} else if err := c.Validate(); err != nil {
		lg.Errorf("settings %s have problems: %v", g.dirs.ConfigPath(), err)
	}
	n, err := notify.New(c.Notify.Channels, c.NotifyOptions(host, version))
	if err != nil {
		lg.Errorf("alert channels: %v; alerts go to the system log only until this is fixed", err)
		n, _ = notify.New(nil, c.NotifyOptions(host, version))
	}
	return c, n
}

func cmdWatch(g *globals, args []string) int {
	fset := newFlagSet(g, "watch")
	root := fset.String("root", "/", "watch the file system mounted here (tests)")
	proc := fset.String("proc", "", "procfs for quick checks (default /proc when --root is /; \"-\" for none)")
	once := fset.Bool("once", false, "run one cycle (every file and quick check), send alerts and exit")
	logMode := fset.String("log", watch.LogAuto, "where the watcher logs: auto (stderr; the journal under systemd), stderr or syslog")
	ifNotRunning := fset.Bool("if-not-running", false, "exit quietly when a watcher is already running (used by cron)")
	verbose := fset.Bool("v", false, "log every change and re-run")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}
	lg, err := watch.NewLogger(*logMode, g.stderr)
	if err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	lg.Debug = *verbose
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// spoor's directories must be private before anything is written
	// there (the lock included).
	if err := unsafeDirs(g); err != nil {
		if *once || *ifNotRunning {
			// cron starts the watcher every 5 minutes: only log here;
			// the daily run sends the alert once a day.
			lg.Errorf("%v", err)
			return exitError
		}
		// Under systemd do not exit: it would restart the watcher every
		// few seconds and alert each time. Alert once, wait for the fix.
		host, _ := os.Hostname()
		_, n := daemonSetup(g, lg, host)
		reportUnsafe(ctx, lg, n, host, err)
		for unsafeDirs(g) != nil {
			select {
			case <-ctx.Done():
				return exitOK
			case <-time.After(time.Minute):
			}
		}
		lg.Infof("spoor's directories are private again; watching starts")
	}

	if !*once {
		release, err := watch.Lock(g.dirs)
		if errors.Is(err, watch.ErrRunning) {
			if *ifNotRunning {
				return exitOK
			}
			fmt.Fprintf(g.stderr, "spoor: %v\n", err)
			return exitError
		}
		if err != nil {
			fmt.Fprintf(g.stderr, "spoor: watcher lock: %v\n", err)
			return exitError
		}
		defer release()
	}
	// The watcher lives for days with a small, stable heap (mostly the
	// package index): collect more often and stay well under the target.
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(watchMemoryLimit)
	watch.LowerPriority()

	env, err := scan.NewEnv(scan.Options{Root: *root, Proc: *proc, IOCDir: g.dirs.IOCDir(), Workers: 1})
	if err != nil {
		lg.Errorf("spoor watch: %v", err)
		return exitError
	}
	for _, w := range env.Warnings {
		lg.Warnf("%s", w)
	}
	c, n := daemonSetup(g, lg, env.Host)
	quick, err := c.QuickEvery()
	if err != nil {
		lg.Errorf("%v; using %s", err, watch.DefaultQuickEvery)
		quick = watch.DefaultQuickEvery
	}
	al := &watch.Alerter{Dirs: g.dirs, Sender: n, Host: env.Host, Log: lg, Version: version}
	err = watch.Run(ctx, watch.Options{Dirs: g.dirs, Env: env, Alerter: al, Log: lg, QuickEvery: quick, Once: *once})
	if err != nil {
		lg.Errorf("spoor watch: %v", err)
		return exitError
	}
	return exitOK
}
