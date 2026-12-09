package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

type fake struct {
	meta check.Meta
	run  func(*check.Context) ([]check.Finding, error)
}

func (f fake) Meta() check.Meta                              { return f.meta }
func (f fake) Run(c *check.Context) ([]check.Finding, error) { return f.run(c) }

func env(t *testing.T) *Env {
	t.Helper()
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "etc"), 0o755)
	os.WriteFile(filepath.Join(d, "etc", "hostname"), []byte("guest\n"), 0o644)
	os.WriteFile(filepath.Join(d, "etc", "os-release"), []byte("PRETTY_NAME=\"Test OS 1\"\n"), 0o644)
	e, err := NewEnv(Options{Root: d})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNewEnvOffline(t *testing.T) {
	e := env(t)
	if e.Root.IsLive() || e.Proc != nil {
		t.Error("offline root must have no process view by default")
	}
	if e.Host != "guest" || e.OS != "Test OS 1" {
		t.Errorf("host %q os %q", e.Host, e.OS)
	}
	if e.Pkg == nil || e.Pkg.Known() || len(e.Warnings) == 0 {
		t.Error("unknown package manager must give pkgdb.None and a warning")
	}
}

func TestRun(t *testing.T) {
	e := env(t)
	checks := []check.Check{
		fake{check.Meta{ID: "b", Attack: []string{"T1"}}, func(*check.Context) ([]check.Finding, error) {
			return []check.Finding{
				{Severity: check.Review, Key: "k1", Title: "t", Reason: "r"},
				{Severity: check.Review, Key: "k1", Title: "dup", Reason: "r"},
				{Severity: check.Info, Path: "/p", Title: "t"},
			}, nil
		}},
		fake{check.Meta{ID: "a"}, func(*check.Context) ([]check.Finding, error) {
			return []check.Finding{{Severity: check.Suspicious, Key: "x", Title: "t", Reason: "r"}}, nil
		}},
		fake{check.Meta{ID: "proc", NeedsProc: true}, func(*check.Context) ([]check.Finding, error) {
			t.Error("NeedsProc check must be skipped offline")
			return nil, nil
		}},
		fake{check.Meta{ID: "err"}, func(*check.Context) ([]check.Finding, error) { return nil, errors.New("broken") }},
		fake{check.Meta{ID: "panic"}, func(*check.Context) ([]check.Finding, error) { panic("oops") }},
		fake{check.Meta{ID: "slow"}, func(c *check.Context) ([]check.Finding, error) {
			<-c.Done()
			return nil, nil
		}},
	}
	r := Run(context.Background(), e, checks, RunOptions{Timeout: 200 * time.Millisecond, Now: time.Unix(0, 0)})
	if len(r.Findings) != 3 {
		t.Fatalf("findings = %+v", r.Findings)
	}
	if r.Findings[0].Check != "a" || r.Findings[0].Severity != check.Suspicious {
		t.Errorf("worst first: %+v", r.Findings[0])
	}
	if r.Findings[2].Key != "/p" || r.Findings[2].ID != check.MakeID("b", "/p") || r.Findings[1].Attack[0] != "T1" {
		t.Errorf("normalize: %+v", r.Findings)
	}
	st := map[string]CheckStatus{}
	for _, c := range r.Checks {
		st[c.ID] = c.Status
	}
	want := map[string]CheckStatus{"a": StatusOK, "b": StatusOK, "proc": StatusSkipped, "err": StatusError, "panic": StatusError, "slow": StatusError}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s: status %s, want %s", k, st[k], v)
		}
	}
	if r.ExitCode() != 2 || r.Counts["review"] != 1 || r.Counts["info"] != 1 {
		t.Errorf("exit %d counts %v", r.ExitCode(), r.Counts)
	}
}

func TestSelect(t *testing.T) {
	if _, err := Select([]string{"no-such-check"}, nil); err == nil {
		t.Error("unknown check must be an error")
	}
}
