package watch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"

	"github.com/corvus-gateway/spoor/internal/alerts"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/notify"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
)

// Sender delivers a message to the alert channels. *notify.Notifier is
// the real one.
type Sender interface {
	Send(ctx context.Context, m *notify.Message) []notify.Result
}

// StartedNote is the note on findings present when watching started.
const StartedNote = "present when watching started"

// Alerter turns scan results into alerts: it applies the baseline, keeps
// alerts.json and sends one message per batch of new findings. The watcher
// and the daily scan both use it.
type Alerter struct {
	Dirs   state.Dirs
	Sender Sender
	Host   string
	Log    *Logger
	// Version is the running spoor version; when it differs from the
	// one that wrote alerts.json, checks are seeded again (see
	// alerts.Store.Upgraded).
	Version string
	// Now overrides the clock (tests).
	Now func() time.Time

	// lastGood is the last baseline that verified, used while the file
	// on disk fails verification, so an edited baseline hides nothing.
	lastGood *state.Baseline
	// failed holds messages no channel accepted, retried later.
	mu     sync.Mutex
	failed []failedMsg
	sendMu sync.Mutex
	wg     sync.WaitGroup
}

type failedMsg struct {
	m     *notify.Message
	first time.Time
}

func (a *Alerter) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Handled is the outcome of one Handle call.
type Handled struct {
	New, Started int
	Tampered     bool
	// FirstStart is true when alerts.json did not exist yet.
	FirstStart bool
}

// baseline loads the baseline. A baseline that fails verification (or
// vanished after it was seen) is reported as tampered; the last good one
// is used instead when known.
func (a *Alerter) baseline() (*state.Baseline, bool, error) {
	bl, err := state.LoadBaseline(a.Dirs)
	switch {
	case errors.Is(err, state.ErrTampered):
		if a.lastGood != nil {
			return a.lastGood, true, nil
		}
		// No verified baseline seen in this process: the edited file is
		// still used so accepted items do not all alert again; the tamper
		// alert tells the person to check it.
		return bl, true, nil
	case err != nil && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrNotExist):
		// Unreadable as JSON (garbage written over it): as good as
		// tampered with.
		return a.lastGood, true, err
	case err != nil:
		return a.lastGood, false, err
	case bl == nil && a.lastGood != nil:
		return a.lastGood, true, nil
	}
	if bl != nil {
		a.lastGood = bl
	}
	return bl, false, nil
}

// Handle records the result of a scan run and sends alerts for new
// findings. res may hold only some checks (a watcher re-run); full is true
// for a full scan (daily).
func (a *Alerter) Handle(ctx context.Context, res *scan.Result, full bool) (Handled, error) {
	var h Handled
	now := a.now()
	bl, tampered, blErr := a.baseline()
	if blErr != nil {
		a.Log.Warnf("baseline: %v", blErr)
	}
	h.Tampered = tampered
	var ran []string
	var findings []check.Finding
	if res != nil {
		for _, c := range res.Checks {
			if c.Status == scan.StatusOK {
				ran = append(ran, c.ID)
			}
		}
		findings = res.Findings
	}
	var out alerts.Outcome
	sendTamper, upgraded := false, false
	err := alerts.Update(a.Dirs.AlertsPath(), now, func(s *alerts.Store, existed bool) error {
		h.FirstStart = !existed
		if s.Upgraded(a.Version) {
			upgraded = true
		}
		if tampered {
			sendTamper = s.Tampered(now)
		} else {
			s.BaselineOK()
		}
		out = s.Diff(ran, findings, bl, full, now)
		return nil
	})
	if err != nil {
		a.Log.Errorf("alert record %s: %v", a.Dirs.AlertsPath(), err)
	}
	if upgraded {
		a.Log.Infof("spoor was upgraded to %s: current info and review findings are recorded as known once more, suspicious or malicious ones not alerted before are alerted", a.Version)
	}
	if h.FirstStart && len(ran) > 0 {
		a.Log.Infof("first start: recorded the current findings as known; info and review items are not alerted, %d suspicious or malicious alerted once", len(out.Started))
	}
	if sendTamper {
		a.Log.Errorf("baseline %s does not match its signature", a.Dirs.BaselinePath())
		note := "File: " + a.Dirs.BaselinePath() + "."
		if a.lastGood != nil {
			note += " Until it is reset, spoor keeps using the last baseline that verified."
		}
		a.send(ctx, &notify.Message{Kind: notify.KindTamper, Host: a.Host, Time: now, Note: note})
	}
	if len(out.New) > 0 {
		a.send(ctx, &notify.Message{Kind: notify.KindAlert, Host: a.Host, Time: now, Findings: notify.FromCheck(out.New)})
	}
	if len(out.Started) > 0 {
		a.send(ctx, &notify.Message{Kind: notify.KindStarted, Host: a.Host, Time: now, Note: StartedNote, Findings: notify.FromCheck(out.Started)})
	}
	h.New, h.Started = len(out.New), len(out.Started)
	return h, err
}

// Send delivers a message in the background (see Wait).
func (a *Alerter) Send(ctx context.Context, m *notify.Message) { a.send(ctx, m) }

// SendTimeout bounds the delivery of one message to all channels,
// retries included. Deliveries are not cancelled when the watcher is
// told to stop: the finding is already recorded as alerted, so an alert
// cut off by `systemctl stop spoor` right after a trace was planted would
// otherwise be lost.
const SendTimeout = 2 * time.Minute

// send delivers m in the background so a slow channel never holds up
// watching. Messages go out one at a time, in order.
func (a *Alerter) send(ctx context.Context, m *notify.Message) {
	if a.Sender == nil {
		return
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.sendMu.Lock()
		defer a.sendMu.Unlock()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), SendTimeout)
		defer cancel()
		res := a.Sender.Send(sctx, m)
		a.noteResult(m, res)
	}()
}

func (a *Alerter) noteResult(m *notify.Message, res []notify.Result) {
	failed := notify.Failed(res)
	if failed > 0 && failed == len(res) {
		a.mu.Lock()
		if len(a.failed) < 50 {
			a.failed = append(a.failed, failedMsg{m: m, first: a.now()})
		}
		a.mu.Unlock()
		a.Log.Warnf("alert %q reached no channel; will retry", m.Subject())
	}
}

// Wait blocks until queued messages are sent.
func (a *Alerter) Wait() { a.wg.Wait() }

// WaitFor waits like Wait, but at most d. It reports whether everything
// was sent.
func (a *Alerter) WaitFor(d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(done)
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// RetryFailed resends messages that reached no channel, for up to a day.
// The system log already has them, so it is not written again.
func (a *Alerter) RetryFailed(ctx context.Context) {
	a.mu.Lock()
	pending := a.failed
	a.failed = nil
	a.mu.Unlock()
	if len(pending) == 0 || a.Sender == nil {
		return
	}
	sender := a.Sender
	if n, ok := a.Sender.(*notify.Notifier); ok {
		c := *n
		c.Log = nil
		sender = &c
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		a.sendMu.Lock()
		defer a.sendMu.Unlock()
		var keep []failedMsg
		for i, f := range pending {
			if a.now().Sub(f.first) >= 24*time.Hour {
				continue
			}
			res := sender.Send(ctx, f.m)
			if fl := notify.Failed(res); fl > 0 && fl == len(res) {
				// Still unreachable: keep this and the rest for the
				// next round instead of waiting out every timeout,
				// which would hold up new alerts for a long time.
				keep = append(keep, pending[i:]...)
				break
			}
		}
		a.mu.Lock()
		a.failed = append(keep, a.failed...)
		a.mu.Unlock()
	}()
}

// SummaryNote describes the state for the weekly summary.
func SummaryNote(res *scan.Result, alertedLastWeek int, watcher string) string {
	c := res.Counts
	var b strings.Builder
	fmt.Fprintf(&b, "Alerts sent in the last 7 days: %d. ", alertedLastWeek)
	fmt.Fprintf(&b, "Today's full scan: %d malicious, %d suspicious, %d needs review, %d info not accepted; %d accepted. ",
		c["malicious"], c["suspicious"], c["review"], c["info"], c["accepted"])
	if watcher != "" {
		b.WriteString("Watcher: " + watcher + ".")
	}
	return strings.TrimSpace(b.String())
}
