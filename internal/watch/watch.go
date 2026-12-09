// Package watch is the background watcher run by `spoor watch` (the
// systemd service): it re-runs file checks within seconds when one of
// their places changes (inotify), runs quick checks every minute, and
// alerts new findings through the configured channels.
//
// Noise control:
//
//   - Alerts are about findings, not file changes: a changed file only
//     re-runs the checks that watch it, and only findings that are new
//     (see package alerts) are sent.
//   - Package updates: while a package manager runs, or within Settle of a
//     change to the package database, checks wait; the database is then
//     reloaded and the checks run once, so updated files verify fine.
//
// Resource use: one scan.Env is built at start and reused; the package
// index is reloaded only when the package database changed. The process
// sets a soft memory limit and lowers its CPU and I/O priority.
package watch

import (
	"context"
	"errors"
	"path"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
)

// Defaults.
const (
	DefaultDebounce   = 2 * time.Second
	DefaultMaxDelay   = 15 * time.Second
	DefaultSettle     = 30 * time.Second
	DefaultQuickEvery = 60 * time.Second
	// MaxDefer is how long checks wait for a package manager at most. A
	// package manager daemon that never exits (packagekitd on some
	// systems) must not switch watching off.
	MaxDefer = 10 * time.Minute
	// QuickCPUShare bounds the share of time one quick check may keep a
	// CPU busy on average: a check that takes longer than
	// QuickEvery*QuickCPUShare (hidden-process detection probes every
	// possible PID, about a second) runs less often, at most every
	// MaxQuickEvery. Watching should stay well under 1% CPU.
	QuickCPUShare = 0.002
	// MaxQuickEvery is the longest a quick check waits between runs.
	MaxQuickEvery = 15 * time.Minute
	// PollEvery is how often file checks run when inotify cannot cover
	// every place (no inotify instance, watch limit reached).
	PollEvery = 5 * time.Minute
	// StopGrace is how long a stopping watcher waits for alerts in flight.
	StopGrace = 45 * time.Second
	// retryBusy is how often a deferred run looks again.
	retryBusy = 5 * time.Second
)

// Options configures Run.
type Options struct {
	Dirs state.Dirs
	// Env is the scan environment, built once by the caller.
	Env *scan.Env
	// Checks are the checks to use (default: every registered check).
	// TierFile checks with Watch paths are watched, TierQuick checks run
	// every QuickEvery; TierDaily checks are left to the daily scan.
	Checks []check.Check
	// Alerter sends alerts.
	Alerter *Alerter
	Log     *Logger

	QuickEvery time.Duration
	// Debounce is the quiet time after the last change before checks run.
	Debounce time.Duration
	// MaxDelay bounds the wait while changes keep coming.
	MaxDelay time.Duration
	// Settle is how long after a package database change checks wait.
	Settle time.Duration
	// CheckTimeout bounds one check run (default 2 minutes).
	CheckTimeout time.Duration
	// Once runs the start cycle and returns (tests, --once).
	Once bool
	// PkgBusy overrides package manager detection (tests). It returns the
	// reason checks must wait, "" if they need not.
	PkgBusy func() string
	// Ready is called once the watches are in place.
	Ready func()
}

// Replaced by tests.
var (
	newFSWatcher = fsnotify.NewWatcher
	pollEvery    = PollEvery
)

type watcher struct {
	o       Options
	env     *scan.Env
	log     *Logger
	file    []check.Check
	quick   []check.Check
	byID    map[string]check.Check
	plan    *plan
	fsw     *fsnotify.Watcher
	pkg     pkgState
	addErrs map[string]bool

	pending     map[string]bool
	triggers    []string
	rearm       bool
	firstChange time.Time
	busySince   time.Time
	lastErr     map[string]string
	// quickNext is when a costly quick check is due again (see
	// QuickCPUShare); cheap ones run every QuickEvery.
	quickNext map[string]time.Time
	// degraded is set when some places are not watched by inotify; file
	// checks then also run every PollEvery.
	degraded bool
	lastPoll time.Time
}

// Run watches until ctx is cancelled (SIGTERM). It returns nil on a clean
// stop.
func Run(ctx context.Context, o Options) error {
	if o.Env == nil || o.Alerter == nil {
		return errors.New("watch: Env and Alerter are required")
	}
	if o.Checks == nil {
		o.Checks = check.All()
	}
	if o.QuickEvery <= 0 {
		o.QuickEvery = DefaultQuickEvery
	}
	if o.Debounce <= 0 {
		o.Debounce = DefaultDebounce
	}
	if o.MaxDelay <= 0 {
		o.MaxDelay = DefaultMaxDelay
	}
	if o.Settle <= 0 {
		o.Settle = DefaultSettle
	}
	if o.CheckTimeout <= 0 {
		o.CheckTimeout = 2 * time.Minute
	}
	w := &watcher{
		o: o, env: o.Env, log: o.Log, byID: map[string]check.Check{},
		pending: map[string]bool{}, addErrs: map[string]bool{}, lastErr: map[string]string{},
		quickNext: map[string]time.Time{},
	}
	for _, c := range o.Checks {
		m := c.Meta()
		switch m.Tier {
		case check.TierFile:
			w.file = append(w.file, c)
		case check.TierQuick:
			if m.NeedsProc && o.Env.Proc == nil {
				continue
			}
			w.quick = append(w.quick, c)
		default:
			continue
		}
		w.byID[m.ID] = c
	}
	w.pkg = readPkgState(o.Env.Root)

	fsw, err := newFSWatcher()
	if err != nil {
		// Out of inotify instances (fs.inotify.max_user_instances) or
		// no inotify: keep watching by polling rather than exiting into
		// a restart loop.
		w.log.Warnf("inotify is not available (%v); file checks run every %s instead (raise fs.inotify.max_user_instances)", err, PollEvery)
		w.degraded = true
	} else {
		w.fsw = fsw
		defer w.fsw.Close()
	}
	w.lastPoll = time.Now()
	w.arm()

	// Start cycle: every file and quick check once.
	for id := range w.byID {
		w.pending[id] = true
	}
	w.triggers = append(w.triggers, "start")
	if !o.Once {
		w.log.Infof("spoor watcher started: %d file checks on %d directories, %d quick checks every %s",
			len(w.file), w.watchCount(), len(w.quick), o.QuickEvery)
	}
	if o.Once {
		// Wait out a running package manager (bounded) so a one-shot run
		// gives the same answer as the daemon would.
		for !w.flush(ctx) {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(retryBusy):
			}
		}
		o.Alerter.Wait()
		return nil
	}
	quick := time.NewTicker(o.QuickEvery)
	defer quick.Stop()
	debounce := time.NewTimer(time.Hour)
	debounce.Stop()
	armed := false
	reset := func(d time.Duration) {
		if armed && !debounce.Stop() {
			select {
			case <-debounce.C:
			default:
			}
		}
		debounce.Reset(d)
		armed = true
	}
	if !w.flush(ctx) {
		reset(retryBusy)
	}
	// Loading the package index and the first run of every check leave
	// garbage behind; give it back to the system now instead of keeping
	// it mapped until the runtime's background scavenger gets to it.
	debug.FreeOSMemory()
	w.logMem()
	if o.Ready != nil {
		o.Ready()
	}

	var events chan fsnotify.Event
	var errs chan error
	if w.fsw != nil {
		events, errs = w.fsw.Events, w.fsw.Errors
	}
	for {
		select {
		case <-ctx.Done():
			w.log.Infof("spoor watcher stopping")
			// Let alerts in flight go out, but stay within systemd's
			// stop timeout (90s by default).
			if !o.Alerter.WaitFor(StopGrace) {
				w.log.Warnf("stopping with alerts still being sent; they are in the system log")
			}
			return nil

		case ev, ok := <-events:
			if !ok {
				return errors.New("inotify closed")
			}
			// While checks wait for a package manager, changes only
			// accumulate: the retry timer is already set, and looking at
			// /proc for every file dpkg writes would waste CPU.
			if w.event(ev) && w.busySince.IsZero() {
				wait := o.Debounce
				if left := time.Until(w.firstChange.Add(o.MaxDelay)); left < wait {
					wait = max(left, 0)
				}
				reset(wait)
			}

		case err, ok := <-errs:
			if !ok {
				return errors.New("inotify closed")
			}
			if errors.Is(err, fsnotify.ErrEventOverflow) {
				// Too many changes at once: look at everything.
				w.log.Warnf("inotify queue overflow; re-checking all file checks")
				for _, c := range w.file {
					w.pending[c.Meta().ID] = true
				}
				w.rearm = true
				w.triggers = append(w.triggers, "overflow")
				reset(o.Debounce)
			} else {
				w.log.Warnf("inotify: %v", err)
			}

		case <-debounce.C:
			armed = false
			if !w.flush(ctx) {
				reset(retryBusy)
			}

		case <-quick.C:
			now := time.Now()
			for _, c := range w.quick {
				id := c.Meta().ID
				if !now.Before(w.quickNext[id]) {
					w.pending[id] = true
				}
			}
			// Look at the baseline signature every interval, even when
			// no quick check is due.
			w.pending[""] = true
			if w.degraded && time.Since(w.lastPoll) >= pollEvery {
				w.lastPoll = time.Now()
				for _, c := range w.file {
					w.pending[c.Meta().ID] = true
				}
				// The limit may have been raised, or a watch freed.
				w.rearm = true
			}
			if !w.flush(ctx) {
				reset(retryBusy)
			}
			o.Alerter.RetryFailed(ctx)
			w.logMem()
		}
	}
}

func (w *watcher) watchCount() int {
	if w.fsw == nil {
		return 0
	}
	return len(w.fsw.WatchList())
}

// nextQuick returns when a quick check that took d is due again: next
// tick for a cheap check, later for a costly one.
func nextQuick(now time.Time, d, every time.Duration) time.Time {
	wait := time.Duration(float64(d) / QuickCPUShare)
	if wait <= every {
		return time.Time{}
	}
	wait = min(wait, MaxQuickEvery)
	// Due at the tick at or after now+wait (ticks come every "every").
	return now.Add(wait - every/2)
}

// guest converts an event's host path to a guest path.
func (w *watcher) guest(h string) string {
	r := w.env.Root
	if r.IsLive() {
		return path.Clean(h)
	}
	g := strings.TrimPrefix(h, r.Path())
	if g == "" {
		return "/"
	}
	return path.Clean(g)
}

// event records a change. It reports whether something needs a run.
func (w *watcher) event(ev fsnotify.Event) bool {
	p := w.guest(ev.Name)
	ids := w.plan.match(p)
	structural := ev.Has(fsnotify.Create) || ev.Has(fsnotify.Remove) || ev.Has(fsnotify.Rename)
	rearm := rearmNeeded(p, structural && len(ids) > 0)
	if len(ids) == 0 && !rearm {
		return false
	}
	if len(w.pending) == 0 && !w.rearm {
		w.firstChange = time.Now()
	}
	for _, id := range ids {
		w.pending[id] = true
	}
	if rearm {
		w.rearm = true
	}
	if len(w.triggers) < 5 && !slices.Contains(w.triggers, p) {
		w.triggers = append(w.triggers, p)
	}
	w.log.Debugf("change %s %s -> %v", ev.Op, p, ids)
	return true
}

// arm computes the watch plan and brings the inotify watches in line. It
// returns the checks that gained targets (to run them now).
func (w *watcher) arm() []string {
	old := w.plan
	pl := buildPlan(w.env.Root, w.file)
	if w.fsw == nil {
		w.plan = pl
		if old == nil {
			return nil
		}
		return newTargets(old, pl)
	}
	degraded := false
	if pl.truncated > 0 {
		degraded = true
		if !w.addErrs["#truncated"] {
			w.addErrs["#truncated"] = true
			w.log.Warnf("%d directories are not watched (more than %d); file checks also run every %s", pl.truncated, maxDirs, PollEvery)
		}
	}
	want := map[string]bool{}
	for _, d := range pl.dirs {
		want[w.env.Root.Lexical(d)] = true
	}
	have := map[string]bool{}
	for _, h := range w.fsw.WatchList() {
		have[h] = true
		if !want[h] {
			_ = w.fsw.Remove(h)
		}
	}
	for h := range want {
		if have[h] {
			continue
		}
		if err := w.fsw.Add(h); err != nil {
			if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENOMEM) {
				degraded = true
			}
			if !w.addErrs[h] {
				w.addErrs[h] = true
				if errors.Is(err, syscall.ENOSPC) {
					w.log.Warnf("cannot watch %s: inotify watch limit reached (raise fs.inotify.max_user_watches); file checks also run every %s", h, PollEvery)
				} else {
					w.log.Debugf("cannot watch %s: %v", h, err)
				}
			}
			continue
		}
		delete(w.addErrs, h)
	}
	w.degraded = degraded
	w.plan = pl
	if old == nil {
		return nil
	}
	return newTargets(old, pl)
}

// busy returns why checks must wait now ("" if they need not).
func (w *watcher) busy() string {
	if w.o.PkgBusy != nil {
		return w.o.PkgBusy()
	}
	if w.env.Proc != nil {
		if name := runningPkgManager(w.env.Proc.Path()); name != "" {
			return "package manager " + name + " is running"
		}
	}
	if lock := heldPkgLock(w.env.Root); lock != "" {
		return "package database is locked (" + lock + ")"
	}
	st := readPkgState(w.env.Root)
	if since := time.Since(st.newest); !st.newest.IsZero() && since < w.o.Settle && since > -time.Minute {
		return "the package database changed moments ago"
	}
	return ""
}

// reloadPkg reloads the package index when the database changed.
func (w *watcher) reloadPkg() {
	st := readPkgState(w.env.Root)
	if st.sig == w.pkg.sig {
		return
	}
	w.pkg = st
	// Drop the old index before loading the new one, so both are never
	// in memory at once.
	w.env.Pkg = pkgdb.None(w.env.Root)
	runtime.GC()
	db, err := pkgdb.Open(w.env.Root)
	w.env.Pkg = db
	if err != nil {
		w.log.Warnf("package database: %v", err)
	}
	debug.FreeOSMemory()
	w.log.Infof("package database changed; reloaded (%d packages)", db.Packages())
}

// flush runs the pending checks unless a package manager is busy. It
// reports false when it had to wait.
func (w *watcher) flush(ctx context.Context) bool {
	if len(w.pending) == 0 && !w.rearm {
		return true
	}
	if why := w.busy(); why != "" {
		if w.busySince.IsZero() {
			w.busySince = time.Now()
			w.log.Infof("%s; checks wait until it is done", why)
		}
		if time.Since(w.busySince) < MaxDefer {
			return false
		}
		w.log.Warnf("%s for more than %s; checking anyway", why, MaxDefer)
	}
	if !w.busySince.IsZero() {
		w.log.Infof("package activity is over; running the waiting checks")
		w.busySince = time.Time{}
	}
	w.reloadPkg()
	if w.rearm {
		w.rearm = false
		for _, id := range w.arm() {
			w.pending[id] = true
		}
	}
	var checks []check.Check
	var ids []string
	for id := range w.pending {
		if c, ok := w.byID[id]; ok {
			checks = append(checks, c)
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	sort.Slice(checks, func(i, j int) bool { return checks[i].Meta().ID < checks[j].Meta().ID })
	triggers := w.triggers
	w.pending = map[string]bool{}
	w.triggers = nil

	res := scan.Run(ctx, w.env, checks, scan.RunOptions{Timeout: w.o.CheckTimeout})
	if ctx.Err() != nil {
		return true
	}
	for _, c := range res.Checks {
		if q, ok := w.byID[c.ID]; ok && q.Meta().Tier == check.TierQuick {
			w.quickNext[c.ID] = nextQuick(time.Now(), c.Duration, w.o.QuickEvery)
		}
		if c.Status == scan.StatusError {
			if w.lastErr[c.ID] != c.Error {
				w.log.Warnf("check %s: %s", c.ID, firstLine(c.Error))
			}
			w.lastErr[c.ID] = c.Error
		} else {
			delete(w.lastErr, c.ID)
		}
	}
	h, _ := w.o.Alerter.Handle(ctx, res, false)
	fileRun := len(triggers) > 0 && triggers[0] != "start"
	if h.New > 0 || h.Started > 0 || fileRun {
		w.log.Infof("checked %s (changes: %s): %d new findings", strings.Join(ids, ", "), strings.Join(triggers, ", "), h.New+h.Started)
	}
	return true
}

// logMem logs the Go memory statistics (with -v).
func (w *watcher) logMem() {
	if w.log == nil || !w.log.Debug {
		return
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	w.log.Debugf("memory: heap %.1f MB in use, %.1f MB idle (%.1f MB returned), stacks %.1f MB, runtime %.1f MB, %d goroutines",
		float64(m.HeapInuse)/(1<<20), float64(m.HeapIdle)/(1<<20), float64(m.HeapReleased)/(1<<20),
		float64(m.StackSys)/(1<<20), float64(m.Sys-m.HeapSys-m.StackSys)/(1<<20), runtime.NumGoroutine())
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}
