package alerts

import (
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// A process that comes and goes (a cron job running from /tmp every few
// minutes) must be alerted once, not every time it is seen again.
func TestVolatileFindingDoesNotFlap(t *testing.T) {
	old := Volatile
	Volatile = func(id string) bool { return id == "proc-location" }
	t.Cleanup(func() { Volatile = old })

	s := New(t0)
	ran := []string{"proc-location"}
	s.Diff(ran, nil, nil, false, t0) // seed: nothing running
	x := f("proc-location", "exe:/tmp/job", check.Review)
	now := t0
	alerted := 0
	for i := 0; i < 30; i++ {
		now = now.Add(time.Minute)
		var cur []check.Finding
		if i%3 == 0 {
			cur = []check.Finding{x}
		}
		alerted += len(s.Diff(ran, cur, nil, false, now).New)
	}
	if alerted != 1 {
		t.Fatalf("a flapping process was alerted %d times, want 1", alerted)
	}
	// Gone for longer than the grace period: forgotten, alerted again
	// when it comes back.
	s.Diff(ran, nil, nil, false, now.Add(time.Minute))
	s.Diff(ran, nil, nil, false, now.Add(VolatileGrace+2*time.Minute))
	if _, ok := s.Alerted[x.ID]; ok {
		t.Fatal("entry kept after the grace period")
	}
	if o := s.Diff(ran, []check.Finding{x}, nil, false, now.Add(VolatileGrace+3*time.Minute)); len(o.New) != 1 {
		t.Fatalf("not alerted again after the grace period: %+v", o)
	}

	// File checks are not volatile: a removed and re-planted file alerts
	// again at once.
	s.Diff([]string{"cron"}, nil, nil, false, t0)
	y := f("cron", "/etc/cron.d/x", check.Review)
	if o := s.Diff([]string{"cron"}, []check.Finding{y}, nil, false, t0); len(o.New) != 1 {
		t.Fatal("file finding not alerted")
	}
	s.Diff([]string{"cron"}, nil, nil, false, t0)
	if o := s.Diff([]string{"cron"}, []check.Finding{y}, nil, false, t0); len(o.New) != 1 {
		t.Fatal("re-planted file finding not alerted again")
	}
}

// A spoor upgrade that reports more about what was already there must not
// cause a burst of info alerts; suspicious items not alerted before still
// are.
func TestUpgradeReseeds(t *testing.T) {
	s := New(t0)
	if s.Upgraded("1.0.0") {
		t.Fatal("first version counted as upgrade")
	}
	ran := []string{"listening-ports"}
	s.Diff(ran, nil, nil, false, t0)
	if s.Upgraded("1.0.0") {
		t.Fatal("same version counted as upgrade")
	}
	if !s.Upgraded("1.1.0") {
		t.Fatal("upgrade not seen")
	}
	info := f("listening-ports", "tcp:8099", check.Info)
	bad := f("listening-ports", "tcp:31337", check.Suspicious)
	o := s.Diff(ran, []check.Finding{info, bad}, nil, false, t0.Add(time.Minute))
	if len(o.New) != 0 || len(o.Started) != 1 {
		t.Fatalf("after upgrade: %+v", o)
	}
	// Seeding is per check and happens once: later items alert normally.
	o = s.Diff(ran, []check.Finding{info, bad, f("listening-ports", "tcp:80", check.Info)}, nil, false, t0.Add(2*time.Minute))
	if len(o.New) != 1 {
		t.Fatalf("after reseeding: %+v", o)
	}
}
