package alerts

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/state"
)

func f(chk, key string, sev check.Severity) check.Finding {
	x := check.Finding{Check: chk, Key: key, Severity: sev, Title: key, Fingerprint: "fp-" + key}
	x.Normalize(check.Meta{ID: chk})
	return x
}

func ids(fs []check.Finding) []string {
	var out []string
	for _, x := range fs {
		out = append(out, x.Key)
	}
	return out
}

var t0 = time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)

func TestSeedThenAlertOnce(t *testing.T) {
	s := New(t0)
	cur := []check.Finding{
		f("cron", "info1", check.Info),
		f("cron", "rev1", check.Review),
		f("cron", "sus1", check.Suspicious),
		f("ssh-keys", "mal1", check.Malicious),
	}
	o := s.Diff([]string{"cron", "ssh-keys"}, cur, nil, false, t0)
	if len(o.New) != 0 {
		t.Fatalf("seeding alerted %v as new", ids(o.New))
	}
	if got := ids(o.Started); len(got) != 2 {
		t.Fatalf("started %v, want sus1 and mal1", got)
	}
	if len(s.Alerted) != 4 || s.AlertedCount() != 2 {
		t.Fatalf("store %d entries, %d alerted", len(s.Alerted), s.AlertedCount())
	}

	// Same findings again: nothing.
	o = s.Diff([]string{"cron", "ssh-keys"}, cur, nil, false, t0.Add(time.Minute))
	if !o.Empty() {
		t.Fatalf("repeat alerted %v %v", ids(o.New), ids(o.Started))
	}

	// A new info finding after seeding is alerted (any severity).
	cur = append(cur, f("cron", "info2", check.Info))
	o = s.Diff([]string{"cron"}, cur, nil, false, t0.Add(2*time.Minute))
	if got := ids(o.New); len(got) != 1 || got[0] != "info2" {
		t.Fatalf("new %v, want info2", got)
	}
	o = s.Diff([]string{"cron"}, cur, nil, false, t0.Add(3*time.Minute))
	if !o.Empty() {
		t.Fatal("info2 alerted twice")
	}
}

func TestPartialRunKeepsOtherChecks(t *testing.T) {
	s := New(t0)
	s.Diff([]string{"cron", "ssh-keys"}, []check.Finding{f("cron", "a", check.Review), f("ssh-keys", "k", check.Review)}, nil, false, t0)
	// Only cron ran this time; ssh-keys' entry must survive.
	s.Diff([]string{"cron"}, []check.Finding{f("cron", "a", check.Review)}, nil, false, t0)
	if len(s.Alerted) != 2 {
		t.Fatalf("partial run forgot entries: %v", s.IDs())
	}
	// A failed check (not in ran) with no findings forgets nothing.
	s.Diff(nil, nil, nil, false, t0)
	if len(s.Alerted) != 2 {
		t.Fatalf("failed run forgot entries: %v", s.IDs())
	}
}

func TestDisappearAndComeBack(t *testing.T) {
	s := New(t0)
	s.Diff([]string{"cron"}, nil, nil, false, t0) // seed: nothing present
	x := f("cron", "x", check.Review)
	if o := s.Diff([]string{"cron"}, []check.Finding{x}, nil, false, t0); len(o.New) != 1 {
		t.Fatal("x not alerted")
	}
	o := s.Diff([]string{"cron"}, nil, nil, false, t0)
	if o.Forgotten != 1 || len(s.Alerted) != 0 {
		t.Fatalf("x not forgotten: %+v", o)
	}
	if o := s.Diff([]string{"cron"}, []check.Finding{x}, nil, false, t0); len(o.New) != 1 {
		t.Fatal("re-appearing x not alerted again")
	}
}

func TestBaselineAndChangeAfterAccept(t *testing.T) {
	s := New(t0)
	s.Diff([]string{"cron"}, nil, nil, false, t0)
	x := f("cron", "x", check.Review)
	bl := state.NewBaseline("h", t0)
	bl.Accept([]check.Finding{x}, t0, "")
	// Accepted: never alerted.
	if o := s.Diff([]string{"cron"}, []check.Finding{x}, bl, false, t0); !o.Empty() {
		t.Fatal("accepted finding alerted")
	}
	// Alerted first, then accepted: the record is dropped.
	y := f("cron", "y", check.Review)
	if o := s.Diff([]string{"cron"}, []check.Finding{x, y}, bl, false, t0); len(o.New) != 1 {
		t.Fatal("y not alerted")
	}
	bl.Accept([]check.Finding{y}, t0, "")
	s.Diff([]string{"cron"}, []check.Finding{x, y}, bl, false, t0)
	if _, ok := s.Alerted[y.ID]; ok {
		t.Fatal("accepted y still recorded")
	}
	// y changes after it was accepted: the baseline reports it and it is
	// alerted again.
	y2 := y
	y2.Fingerprint = "changed"
	y2.Evidence = nil
	o := s.Diff([]string{"cron"}, []check.Finding{x, y2}, bl, false, t0)
	if len(o.New) != 1 || o.New[0].Evidence["changed_since_accept"] == "" {
		t.Fatalf("changed accepted finding: %+v", o.New)
	}
}

func TestSeverityIncreaseRealerts(t *testing.T) {
	s := New(t0)
	s.Diff([]string{"x"}, []check.Finding{f("x", "a", check.Info)}, nil, false, t0) // seeded silently
	if o := s.Diff([]string{"x"}, []check.Finding{f("x", "a", check.Suspicious)}, nil, false, t0); len(o.New) != 1 {
		t.Fatal("severity increase not alerted")
	}
	if o := s.Diff([]string{"x"}, []check.Finding{f("x", "a", check.Review)}, nil, false, t0); !o.Empty() {
		t.Fatal("severity decrease alerted")
	}
	if o := s.Diff([]string{"x"}, []check.Finding{f("x", "a", check.Suspicious)}, nil, false, t0); !o.Empty() {
		t.Fatal("back to the alerted severity alerted again")
	}
}

func TestNewCheckIsSeeded(t *testing.T) {
	s := New(t0)
	s.Diff([]string{"cron"}, nil, nil, false, t0)
	// A check processed for the first time later (daily tier, upgrade)
	// seeds silently too.
	o := s.Diff([]string{"suid"}, []check.Finding{f("suid", "a", check.Review), f("suid", "b", check.Suspicious)}, nil, false, t0)
	if len(o.New) != 0 || len(o.Started) != 1 {
		t.Fatalf("new check: new %v started %v", ids(o.New), ids(o.Started))
	}
}

func TestUpdateRoundTripAndLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state", "alerts.json")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := Update(p, t0, func(s *Store, existed bool) error {
				s.Diff([]string{"c"}, []check.Finding{f("c", string(rune('a'+i)), check.Review)}, nil, false, t0)
				// Keep entries of others: only "c" ran, but each call
				// sees a different finding, so earlier ones are forgotten.
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	s, existed, err := Load(p)
	if err != nil || !existed {
		t.Fatalf("load: %v %v", existed, err)
	}
	if len(s.Alerted) != 1 || len(s.Checks) != 1 {
		t.Fatalf("store after concurrent updates: %v", s.IDs())
	}
}

func TestTamperAndSummary(t *testing.T) {
	s := New(t0)
	if !s.Tampered(t0) || s.Tampered(t0) {
		t.Fatal("tamper must alert exactly once")
	}
	s.BaselineOK()
	if !s.Tampered(t0) {
		t.Fatal("tamper after recovery must alert again")
	}
	if s.SummaryDue(t0.Add(24 * time.Hour)) {
		t.Fatal("summary due after a day")
	}
	if !s.SummaryDue(t0.Add(7 * 24 * time.Hour)) {
		t.Fatal("summary not due after a week")
	}
}

func TestPartialRunKeepsFullOnlyFindings(t *testing.T) {
	s := New(t0)
	s.Diff([]string{"c"}, nil, nil, true, t0)
	x := f("c", "deep", check.Review)
	// Only a full scan reports x.
	if o := s.Diff([]string{"c"}, []check.Finding{x}, nil, true, t0); len(o.New) != 1 {
		t.Fatal("x not alerted")
	}
	// The watcher's partial run does not report it: it must stay recorded.
	s.Diff([]string{"c"}, nil, nil, false, t0)
	if _, ok := s.Alerted[x.ID]; !ok {
		t.Fatal("partial run forgot a full-scan-only finding")
	}
	if o := s.Diff([]string{"c"}, []check.Finding{x}, nil, true, t0); !o.Empty() {
		t.Fatal("full-scan-only finding re-alerted")
	}
	// A full scan without it forgets it.
	s.Diff([]string{"c"}, nil, nil, true, t0)
	if _, ok := s.Alerted[x.ID]; ok {
		t.Fatal("full run kept a vanished finding")
	}
}
