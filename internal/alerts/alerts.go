// Package alerts remembers which findings spoor has already alerted, so the
// watcher and the daily scan alert each new trace once
// (/var/lib/spoor/alerts.json).
//
// Rules:
//
//   - A finding is alerted when it is not accepted in the baseline and not
//     alerted before, whatever its severity: a new SSH key or cron line is
//     listed as info or review, and that is exactly what a person wants to
//     hear about.
//   - The same finding ID is alerted once. It is alerted again only when it
//     disappears and comes back, when it is accepted and later changes
//     (the baseline reports it again), or when its severity goes up.
//   - Seeding: the first time a check's results are processed (first start
//     of the watcher, first daily scan for daily checks, a check added by an
//     upgrade), its current findings are recorded without alerting info and
//     review items (the person saw them in `spoor scan`). Suspicious and
//     malicious items are returned separately so they can be alerted once
//     with the note "present when watching started".
//
// The watcher and the daily scan are separate processes; Update holds an
// exclusive lock on a lock file next to the store while it reads, changes and
// writes it.
package alerts

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/state"
)

// Entry is one alerted (or silently seeded) finding.
type Entry struct {
	Check       string         `json:"check"`
	Severity    check.Severity `json:"severity"`
	Title       string         `json:"title"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	// FirstSeen is when spoor first saw the finding.
	FirstSeen time.Time `json:"first_seen"`
	// AlertedAt is when it was alerted; zero when it was seeded silently.
	AlertedAt time.Time `json:"alerted_at,omitzero"`
	// Seeded is true when the finding was present when watching started.
	Seeded bool `json:"seeded,omitempty"`
	// Partial is true when a partial run (the watcher, Context.Full
	// false) reported the finding. Only then may a partial run that no
	// longer reports it forget it; findings only full scans report are
	// forgotten only by a full scan.
	Partial bool `json:"partial,omitempty"`
	// GoneAt is when a finding of a volatile check (processes, sockets:
	// see Volatile) was first missing. It is forgotten only after
	// VolatileGrace, so a process that comes and goes (a cron job running
	// from /tmp every few minutes) is alerted once, not on every run.
	GoneAt time.Time `json:"gone_at,omitzero"`
}

// VolatileGrace is how long a finding of a volatile check must stay away
// before it is forgotten (and alerted again if it comes back).
const VolatileGrace = 24 * time.Hour

// Volatile reports whether a check's findings come and go on their own
// (quick checks look at processes, sockets and modules, which exist only
// while something runs). Tests replace it.
var Volatile = func(checkID string) bool {
	c, ok := check.Get(checkID)
	return ok && c.Meta().Tier == check.TierQuick
}

// Store is the content of alerts.json.
type Store struct {
	Version int       `json:"version"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
	// Checks records when each check's results were first processed
	// (seeding is per check).
	Checks map[string]time.Time `json:"checks"`
	// Alerted holds the findings already alerted or seeded, by ID.
	Alerted map[string]Entry `json:"alerted"`
	// TamperAlertedAt is set when a "baseline modified" alert was sent;
	// cleared when the baseline verifies again.
	TamperAlertedAt time.Time `json:"tamper_alerted_at,omitzero"`
	// WatcherDownAlertedAt is the last "watcher not running" alert.
	WatcherDownAlertedAt time.Time `json:"watcher_down_alerted_at,omitzero"`
	// SpoorVersion is the spoor version that last updated the store. When
	// it changes, every check is seeded again (see Upgraded).
	SpoorVersion string `json:"spoor_version,omitempty"`
	// LastSummary is when the last weekly summary was sent.
	LastSummary time.Time `json:"last_summary,omitzero"`
}

// New returns an empty store.
func New(now time.Time) *Store {
	now = now.UTC()
	return &Store{Version: 1, Created: now, Updated: now, Checks: map[string]time.Time{}, Alerted: map[string]Entry{}}
}

// Load reads the store. A missing file returns an empty store and
// existed=false.
func Load(path string) (s *Store, existed bool, err error) {
	b, err := state.ReadFileNoFollow(path)
	if errors.Is(err, fs.ErrNotExist) {
		return New(time.Now()), false, nil
	}
	if err != nil {
		return nil, false, err
	}
	s = &Store{}
	if err := json.Unmarshal(b, s); err != nil {
		// A corrupt store must not stop alerting. Start over; seeding
		// rules then keep it from flooding.
		return New(time.Now()), false, fmt.Errorf("%s: %v (starting a new alert record)", path, err)
	}
	if s.Checks == nil {
		s.Checks = map[string]time.Time{}
	}
	if s.Alerted == nil {
		s.Alerted = map[string]Entry{}
	}
	return s, true, nil
}

// Save writes the store atomically (0600).
func (s *Store) Save(path string, now time.Time) error {
	s.Updated = now.UTC()
	return state.SaveJSON(path, s)
}

// LockPath returns the lock file used by Update for the store at path.
func LockPath(path string) string {
	return filepath.Join(filepath.Dir(path), ".alerts.lock")
}

// Update locks the store at path, loads it, calls fn and saves it when fn
// returns nil. The error of a corrupt store is passed on after fn ran on a
// fresh store, so the caller can log it.
func Update(path string, now time.Time, fn func(s *Store, existed bool) error) error {
	lf, err := state.OpenLock(LockPath(path))
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	s, existed, loadErr := Load(path)
	if s == nil {
		return loadErr
	}
	before, _ := json.Marshal(s)
	if err := fn(s, existed); err != nil {
		return err
	}
	// Write only when something changed: the watcher calls this every
	// minute and should not wear the disk or bump mtimes for nothing.
	after, _ := json.Marshal(s)
	if !existed || string(before) != string(after) {
		if err := s.Save(path, now); err != nil {
			return err
		}
	}
	return loadErr
}

// Outcome is what Diff found.
type Outcome struct {
	// New findings to alert now.
	New []check.Finding
	// Started are suspicious or malicious findings present when a check was
	// processed for the first time; alert them with the note "present when
	// watching started".
	Started []check.Finding
	// Forgotten counts entries removed because their finding disappeared
	// or was accepted.
	Forgotten int
}

// Empty reports whether nothing needs to be sent.
func (o Outcome) Empty() bool { return len(o.New) == 0 && len(o.Started) == 0 }

// Diff compares the findings of the checks in ran with the store and the
// baseline, records the result in the store and returns what to alert.
//
// ran lists the checks that completed (status ok); only their entries are
// forgotten when their findings are gone, so the watcher re-running one
// check, or a failed check, never causes re-alerts. findings are all
// findings of those checks (before the baseline is applied); bl may be nil.
// full is true for a full scan (the daily scan) and false for the
// watcher's runs.
func (s *Store) Diff(ran []string, findings []check.Finding, bl *state.Baseline, full bool, now time.Time) Outcome {
	now = now.UTC()
	active, accepted := bl.Split(findings)
	return s.apply(ran, active, accepted, full, now)
}

func (s *Store) apply(ran []string, active, accepted []check.Finding, full bool, now time.Time) Outcome {
	var out Outcome
	ranSet := make(map[string]bool, len(ran))
	firstRun := map[string]bool{}
	for _, id := range ran {
		ranSet[id] = true
		if _, ok := s.Checks[id]; !ok {
			firstRun[id] = true
		}
	}
	present := make(map[string]bool, len(active))
	for _, f := range active {
		if !ranSet[f.Check] {
			continue
		}
		present[f.ID] = true
		old, had := s.Alerted[f.ID]
		switch {
		case had && f.Severity <= old.Severity:
			// Already alerted (or seeded): keep the record current
			// without alerting again.
			old.Fingerprint, old.Title, old.Severity = f.Fingerprint, f.Title, max(old.Severity, f.Severity)
			old.Partial = old.Partial || !full
			old.GoneAt = time.Time{}
			s.Alerted[f.ID] = old
			continue
		case firstRun[f.Check] && f.Severity < check.Suspicious:
			s.Alerted[f.ID] = entry(f, now, time.Time{}, true, full)
			continue
		case firstRun[f.Check]:
			s.Alerted[f.ID] = entry(f, now, now, true, full)
			out.Started = append(out.Started, f)
			continue
		}
		e := entry(f, now, now, false, full)
		if had {
			e.FirstSeen = old.FirstSeen // severity went up
			e.Partial = e.Partial || old.Partial
		}
		s.Alerted[f.ID] = e
		out.New = append(out.New, f)
	}
	// Accepted findings leave the record: if one changes later, the
	// baseline reports it again and it is alerted as new.
	for _, f := range accepted {
		if _, ok := s.Alerted[f.ID]; ok && ranSet[f.Check] {
			delete(s.Alerted, f.ID)
			out.Forgotten++
		}
	}
	for id, e := range s.Alerted {
		if !ranSet[e.Check] || present[id] || !(full || e.Partial) {
			continue
		}
		if Volatile(e.Check) {
			if e.GoneAt.IsZero() {
				e.GoneAt = now
				s.Alerted[id] = e
				continue
			}
			if now.Sub(e.GoneAt) < VolatileGrace {
				continue
			}
		}
		delete(s.Alerted, id)
		out.Forgotten++
	}
	for id := range ranSet {
		if _, ok := s.Checks[id]; !ok {
			s.Checks[id] = now
		}
	}
	return out
}

func entry(f check.Finding, seen, alerted time.Time, seeded, full bool) Entry {
	return Entry{Check: f.Check, Severity: f.Severity, Title: f.Title, Fingerprint: f.Fingerprint, FirstSeen: seen, AlertedAt: alerted, Seeded: seeded, Partial: !full}
}

// Upgraded records the running spoor version. When the store was written
// by another version, the per-check seeding starts over and it returns
// true: a newer spoor may report more (or differently worded) findings
// for what was already on the server, and an upgrade must not cause a
// burst of info alerts. Findings already recorded stay recorded; new
// suspicious and malicious ones are still alerted (as "present when
// watching started"). An empty version (development builds) changes
// nothing.
func (s *Store) Upgraded(version string) bool {
	if version == "" || s.SpoorVersion == version {
		return false
	}
	old := s.SpoorVersion
	s.SpoorVersion = version
	if old == "" {
		return false
	}
	s.Checks = map[string]time.Time{}
	return true
}

// IDs returns the recorded IDs, sorted.
func (s *Store) IDs() []string {
	out := make([]string, 0, len(s.Alerted))
	for id := range s.Alerted {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// AlertedCount counts the findings that were actually alerted (not seeded
// silently).
func (s *Store) AlertedCount() int {
	n := 0
	for _, e := range s.Alerted {
		if !e.AlertedAt.IsZero() {
			n++
		}
	}
	return n
}

// Tampered records a tamper observation and reports whether an alert
// should be sent (once until the baseline verifies again).
func (s *Store) Tampered(now time.Time) bool {
	if !s.TamperAlertedAt.IsZero() {
		return false
	}
	s.TamperAlertedAt = now.UTC()
	return true
}

// BaselineOK clears the tamper record once the baseline verifies again.
func (s *Store) BaselineOK() { s.TamperAlertedAt = time.Time{} }

// SummaryDue reports whether a weekly summary is due. The first summary
// comes a week after the store was created.
func (s *Store) SummaryDue(now time.Time) bool {
	last := s.LastSummary
	if last.IsZero() {
		last = s.Created
	}
	// A little slack so a timer firing a few minutes early still counts.
	return now.Sub(last) >= 7*24*time.Hour-2*time.Hour
}
