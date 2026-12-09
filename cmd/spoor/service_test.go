package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/config"
	"github.com/corvus-gateway/spoor/internal/service"
	"github.com/corvus-gateway/spoor/internal/state"
)

type fakeHost struct {
	root    string // fake "/" for unit files
	cfg     string
	st      string
	calls   []string
	started []string
}

// setupFakeHost points the service hooks at temporary directories and a
// fake systemctl. withSystemd creates /run/systemd/system in the fake root.
func setupFakeHost(t *testing.T, withSystemd bool) *fakeHost {
	t.Helper()
	d := t.TempDir()
	h := &fakeHost{root: filepath.Join(d, "root"), cfg: filepath.Join(d, "etc-spoor"), st: filepath.Join(d, "var-lib-spoor")}
	os.MkdirAll(h.root, 0o755)
	if withSystemd {
		os.MkdirAll(filepath.Join(h.root, "run/systemd/system"), 0o755)
	}
	exe := filepath.Join(d, "downloads", "spoor")
	os.MkdirAll(filepath.Dir(exe), 0o755)
	os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755)

	oldEuid, oldExe, oldInstall, oldSys, oldStart, oldStdin := geteuid, executable, installPath, newSystem, startDetached, stdin
	t.Cleanup(func() {
		geteuid, executable, installPath, newSystem, startDetached, stdin = oldEuid, oldExe, oldInstall, oldSys, oldStart, oldStdin
	})
	geteuid = func() int { return 0 }
	executable = func() (string, error) { return exe, nil }
	installPath = filepath.Join(d, "usr-local-sbin", "spoor")
	newSystem = func(g *globals) *service.System {
		return &service.System{Root: h.root, Out: g.stdout, Run: func(name string, args ...string) (string, error) {
			c := name + " " + strings.Join(args, " ")
			h.calls = append(h.calls, c)
			switch {
			case strings.HasPrefix(c, "systemctl is-active"):
				return "active", nil
			case strings.HasPrefix(c, "systemctl is-enabled"):
				return "enabled", nil
			case strings.HasPrefix(c, "systemctl show"):
				return "Thu 2026-12-10 03:02:11 KST", nil
			}
			return "", nil
		}}
	}
	startDetached = func(name string, args ...string) (int, error) {
		h.started = append(h.started, name+" "+strings.Join(args, " "))
		return 4242, nil
	}
	return h
}

func (h *fakeHost) run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	args = append(args, "--state-dir", h.st, "--config-dir", h.cfg)
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestEnableNeedsRoot(t *testing.T) {
	h := setupFakeHost(t, true)
	geteuid = func() int { return 1000 }
	code, _, errs := h.run(t, "enable")
	if code != exitError || !strings.Contains(errs, "must run as root") || !strings.Contains(errs, "sudo spoor enable") {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, cmd := range []string{"disable", "uninstall"} {
		if code, _, _ := h.run(t, cmd); code != exitError {
			t.Errorf("%s without root: exit %d", cmd, code)
		}
	}
	if _, err := os.Stat(h.cfg); err == nil {
		t.Error("config written without root")
	}
}

func TestEnableDryRun(t *testing.T) {
	h := setupFakeHost(t, true)
	geteuid = func() int { return 1000 } // dry run needs no root
	code, out, errs := h.run(t, "enable", "--dry-run", "--daily", "04:15", "--notify", "telegram:123456789:AAsecrettokenvalue@42", "--weekly-summary")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"OnCalendar=*-*-* 04:15:00", "ExecStart=" + installPath + " watch --state-dir", "weekly_summary = true", "telegram:", "would be copied to " + installPath} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "AAsecrettokenvalue") {
		t.Error("dry run prints the token")
	}
	if _, err := os.Stat(h.cfg); err == nil || len(h.calls) != 0 {
		t.Errorf("dry run changed something: calls %v", h.calls)
	}
}

func TestEnableStatusDisableUninstallSystemd(t *testing.T) {
	h := setupFakeHost(t, true)
	code, out, errs := h.run(t, "enable", "--notify", "webhook:https://hooks.example.com/x/supersecretpath", "--daily", "02:30")
	if code != exitOK {
		t.Fatalf("enable exit %d: %s %s", code, out, errs)
	}
	for _, want := range []string{"Installed a copy of spoor at " + installPath, "no findings have been accepted yet", "Background watching is on (systemd)", "02:30", "webhook:https://hooks.example.com/"} {
		if !strings.Contains(out, want) {
			t.Errorf("enable output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "supersecretpath") {
		t.Error("enable output leaks the webhook secret")
	}
	st, err := os.Stat(filepath.Join(h.cfg, "config.toml"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("config: %v %v", st, err)
	}
	c, err := config.Load(filepath.Join(h.cfg, "config.toml"))
	if err != nil || !c.Watch.Enabled || c.Watch.Daily != "02:30" || c.Binary != installPath || len(c.Notify.Channels) != 1 {
		t.Fatalf("config %+v %v", c, err)
	}
	unit, err := os.ReadFile(filepath.Join(h.root, service.UnitDir, service.WatchUnit))
	if err != nil || !strings.Contains(string(unit), "ExecStart="+installPath+" watch --state-dir "+h.st+" --config-dir "+h.cfg+"\n") {
		t.Fatalf("unit: %v\n%s", err, unit)
	}
	if _, err := os.Stat(installPath); err != nil {
		t.Fatalf("binary not copied: %v", err)
	}
	if !strings.Contains(strings.Join(h.calls, "\n"), "systemctl restart spoor.service") {
		t.Errorf("calls %v", h.calls)
	}

	// Re-enable without --notify keeps the channel; --realtime=false
	// drops the watcher unit.
	if code, out, errs := h.run(t, "enable", "--realtime=false"); code != exitOK {
		t.Fatalf("re-enable: %s %s", out, errs)
	}
	c, _ = config.Load(filepath.Join(h.cfg, "config.toml"))
	if len(c.Notify.Channels) != 1 || c.Watch.Realtime || c.Watch.Daily != "02:30" {
		t.Fatalf("re-enable lost settings: %+v", c.Watch)
	}
	if _, err := os.Stat(filepath.Join(h.root, service.UnitDir, service.WatchUnit)); err == nil {
		t.Error("watcher unit kept with --realtime=false")
	}
	h.run(t, "enable", "--realtime")

	code, out, _ = h.run(t, "status")
	if code != exitOK {
		t.Fatalf("status exit %d", code)
	}
	for _, want := range []string{"Watching:    on (realtime watcher + daily scan at 02:30)", "spoor.service: active, enabled", "Next scan:   Thu 2026-12-10 03:02:11 KST", "Alerts to:   webhook:https://hooks.example.com/", "system log (always)", "Baseline:    none", "WARNING: watching is enabled but the watcher is not running"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "supersecretpath") {
		t.Error("status leaks the secret")
	}

	code, out, errs = h.run(t, "disable")
	if code != exitOK {
		t.Fatalf("disable exit %d: %s", code, errs)
	}
	if units, cron := (&service.System{Root: h.root}).Installed(); len(units) != 0 || cron {
		t.Errorf("disable left %v", units)
	}
	c, _ = config.Load(filepath.Join(h.cfg, "config.toml"))
	if c.Watch.Enabled || len(c.Notify.Channels) != 1 {
		t.Errorf("disable: config %+v", c)
	}
	if _, out, _ = h.run(t, "status"); !strings.Contains(out, "Watching:    off") {
		t.Errorf("status after disable:\n%s", out)
	}

	// Uninstall asks first.
	stdin = strings.NewReader("n\n")
	if code, out, _ := h.run(t, "uninstall"); code != exitError || !strings.Contains(out, "Nothing removed") {
		t.Fatalf("uninstall declined: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(h.cfg, "config.toml")); err != nil {
		t.Fatal("declined uninstall removed the config")
	}
	state.SaveBaseline(state.Dirs{State: h.st, Config: h.cfg}, state.NewBaseline("h", time.Now()))
	code, out, errs = h.run(t, "uninstall", "--yes")
	if code != exitOK {
		t.Fatalf("uninstall exit %d: %s %s", code, out, errs)
	}
	for _, p := range []string{h.cfg, h.st, installPath} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s still exists after uninstall:\n%s", p, out)
		}
	}
}

func TestEnableCron(t *testing.T) {
	h := setupFakeHost(t, false)
	code, out, errs := h.run(t, "enable", "--daily", "05:00")
	if code != exitOK {
		t.Fatalf("enable exit %d: %s %s", code, out, errs)
	}
	b, err := os.ReadFile(filepath.Join(h.root, service.CronPath))
	if err != nil || !strings.Contains(string(b), "0 5 * * * root "+installPath+" daily") {
		t.Fatalf("cron file: %v\n%s", err, b)
	}
	if len(h.started) != 1 || !strings.Contains(h.started[0], " watch ") || !strings.Contains(out, "started the watcher (pid 4242)") {
		t.Fatalf("watcher not started: %v\n%s", h.started, out)
	}
	if len(h.calls) != 0 {
		t.Errorf("systemctl used without systemd: %v", h.calls)
	}
	if code, _, _ := h.run(t, "disable"); code != exitOK {
		t.Fatal("disable failed")
	}
	if _, err := os.Stat(filepath.Join(h.root, service.CronPath)); err == nil {
		t.Error("cron entry kept")
	}
}

func TestEnableRejectsBadSettings(t *testing.T) {
	h := setupFakeHost(t, true)
	for _, args := range [][]string{
		{"enable", "--daily", "25:00"},
		{"enable", "--quick-interval", "1s"},
		{"enable", "--notify", "bogus:x"},
	} {
		if code, _, errs := h.run(t, args...); code != exitError || errs == "" {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if _, err := os.Stat(filepath.Join(h.cfg, "config.toml")); err == nil {
		t.Error("bad settings were saved")
	}
}

// TestWatchOnceAndDaily runs the real commands on an empty temporary root.
func TestWatchOnceAndDaily(t *testing.T) {
	var mu sync.Mutex
	var kinds []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(b, &m)
		mu.Lock()
		kinds = append(kinds, m["kind"].(string))
		mu.Unlock()
	}))
	defer srv.Close()
	d := t.TempDir()
	root := filepath.Join(d, "root")
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o644)
	cfgDir, stDir := filepath.Join(d, "cfg"), filepath.Join(d, "st")
	c := config.Default()
	c.Watch.Enabled = true
	c.Notify.Channels = []string{"webhook:" + srv.URL + "/h"}
	if err := config.Save(filepath.Join(cfgDir, "config.toml"), c, time.Now()); err != nil {
		t.Fatal(err)
	}
	dirs := []string{"--root", root, "--proc", "-", "--state-dir", stDir, "--config-dir", cfgDir, "--log", "stderr"}

	var out, errb bytes.Buffer
	if code := run(append([]string{"watch", "--once"}, dirs...), &out, &errb); code != exitOK {
		t.Fatalf("watch --once exit %d: %s", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(stDir, "alerts.json")); err != nil {
		t.Fatalf("alerts.json not written: %v\n%s", err, errb.String())
	}

	// No watcher holds the lock: the daily run alerts that it is down.
	errb.Reset()
	if code := run(append([]string{"daily"}, dirs...), &out, &errb); code != exitOK {
		t.Fatalf("daily exit %d: %s", code, errb.String())
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, k := range kinds {
		found = found || k == "watcher-down"
	}
	if !found {
		t.Fatalf("no watcher-down alert; got %v\n%s", kinds, errb.String())
	}
	if !strings.Contains(errb.String(), "daily scan done") {
		t.Errorf("daily log: %s", errb.String())
	}
}
