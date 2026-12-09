package state

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

func dirs(t *testing.T) Dirs {
	return Dirs{State: t.TempDir(), Config: t.TempDir()}
}

func finding(id, fp string) check.Finding {
	return check.Finding{ID: id, Check: "c", Key: id, Title: id, Severity: check.Review, Fingerprint: fp}
}

func TestBaselineRoundTripAndTamper(t *testing.T) {
	d := dirs(t)
	if bl, err := LoadBaseline(d); bl != nil || err != nil {
		t.Fatalf("missing baseline: %v %v", bl, err)
	}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	bl := NewBaseline("h", now)
	bl.Accept([]check.Finding{finding("a", "1"), finding("b", "")}, now, "ok")
	if err := SaveBaseline(d, bl); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(d.KeyPath())
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode())
	}
	got, err := LoadBaseline(d)
	if err != nil || len(got.Accepted) != 2 {
		t.Fatalf("load: %v %v", got, err)
	}

	// Edit the baseline behind spoor's back.
	b, _ := os.ReadFile(d.BaselinePath())
	b[len(b)-3] = ' '
	os.WriteFile(d.BaselinePath(), b, 0o600)
	if _, err := LoadBaseline(d); !errors.Is(err, ErrTampered) {
		t.Errorf("want ErrTampered, got %v", err)
	}
	// Missing signature is tampering too.
	SaveBaseline(d, bl)
	os.Remove(d.SigPath())
	if _, err := LoadBaseline(d); !errors.Is(err, ErrTampered) {
		t.Errorf("missing sig: want ErrTampered, got %v", err)
	}
}

func TestSplit(t *testing.T) {
	now := time.Now()
	bl := NewBaseline("h", now)
	bl.Accept([]check.Finding{finding("a", "1"), finding("b", "")}, now, "")
	active, accepted := bl.Split([]check.Finding{finding("a", "1"), finding("b", "x"), finding("c", ""), finding("a2", "")})
	if len(accepted) != 2 || len(active) != 2 {
		t.Fatalf("active=%v accepted=%v", active, accepted)
	}
	changed, _ := bl.Split([]check.Finding{finding("a", "2")})
	if len(changed) != 1 || changed[0].Evidence["changed_since_accept"] == "" {
		t.Errorf("changed fingerprint must be re-reported: %+v", changed)
	}
	var nilBL *Baseline
	if a, _ := nilBL.Split([]check.Finding{finding("x", "")}); len(a) != 1 {
		t.Error("nil baseline must pass everything through")
	}
	if n := bl.Revoke([]string{"a", "zz"}); n != 1 || len(bl.IDs()) != 1 {
		t.Errorf("Revoke = %d, IDs = %v", n, bl.IDs())
	}
}
