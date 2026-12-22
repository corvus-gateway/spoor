package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/notify"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// dirCheck reports every file in its watched directory: suspicious when
// the name starts with "evil", info otherwise.
type dirCheck struct {
	id, dir string
	extra   []string
	mu      sync.Mutex
	runs    int
}

func (c *dirCheck) Meta() check.Meta {
	return check.Meta{ID: c.id, Title: "fake " + c.id, Tier: check.TierFile, Watch: append([]string{c.dir}, c.extra...)}
}

func (c *dirCheck) Run(ctx *check.Context) ([]check.Finding, error) {
	c.mu.Lock()
	c.runs++
	c.mu.Unlock()
	ents, err := ctx.Root.ReadDir(c.dir)
	if err != nil {
		return nil, nil
	}
	var out []check.Finding
	for _, e := range ents {
		sev := check.Info
		if strings.HasPrefix(e.Name(), "evil") {
			sev = check.Suspicious
		}
		p := c.dir + "/" + e.Name()
		out = append(out, check.Finding{Severity: sev, Path: p, Title: "file " + e.Name(), Reason: "test", Verify: "ls -l " + p})
	}
	return out, nil
}

func (c *dirCheck) Runs() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runs
}

type hook struct {
	mu   sync.Mutex
	msgs []map[string]any
	srv  *httptest.Server
}

func newHook(t *testing.T) *hook {
	h := &hook{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Errorf("webhook body: %v", err)
		}
		h.mu.Lock()
		h.msgs = append(h.msgs, m)
		h.mu.Unlock()
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hook) all() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]map[string]any(nil), h.msgs...)
}

func (h *hook) waitFor(t *testing.T, n int, d time.Duration) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if m := h.all(); len(m) >= n {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("waited %s for %d webhook messages, got %d: %v", d, n, len(h.all()), h.all())
	return nil
}

type fixture struct {
	root  string
	dirs  state.Dirs
	env   *scan.Env
	hook  *hook
	alert *Alerter
	log   *syncWriter
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d := t.TempDir()
	f := &fixture{root: filepath.Join(d, "root"), dirs: state.Dirs{State: filepath.Join(d, "state"), Config: filepath.Join(d, "config")}}
	for _, p := range []string{"etc/cron.d", "home/alice", "var/spool"} {
		os.MkdirAll(filepath.Join(f.root, p), 0o755)
	}
	os.WriteFile(filepath.Join(f.root, "etc/hostname"), []byte("testhost\n"), 0o644)
	os.WriteFile(filepath.Join(f.root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"), 0o644)
	var err error
	f.env, err = scan.NewEnv(scan.Options{Root: f.root, Proc: "-"})
	if err != nil {
		t.Fatal(err)
	}
	f.hook = newHook(t)
	n, err := notify.New([]string{"webhook:" + f.hook.srv.URL + "/hook"}, notify.Options{Host: "testhost", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	n.Log = nil
	n.Backoff = 10 * time.Millisecond
	f.log = &syncWriter{w: &bytes.Buffer{}}
	lg := &Logger{w: f.log}
	f.alert = &Alerter{Dirs: f.dirs, Sender: n, Host: "testhost", Log: lg}
	return f
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.(*bytes.Buffer).String()
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

func (f *fixture) start(t *testing.T, checks ...check.Check) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			Dirs: f.dirs, Env: f.env, Checks: checks, Alerter: f.alert, Log: f.alert.Log,
			Debounce: 150 * time.Millisecond, MaxDelay: time.Second, QuickEvery: time.Hour,
			Ready: func() { close(ready) },
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("watcher ended early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("watcher not ready")
	}
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("watcher: %v", err)
		}
	}
}

func TestWatcherAlertsOnceOnNewFile(t *testing.T) {
	f := newFixture(t)
	// Present before watching started: an info item (not alerted) and a
	// suspicious one (alerted once as "present when watching started").
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/old"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/evil-old"), []byte("x"), 0o644)
	c := &dirCheck{id: "fake-cron", dir: "/etc/cron.d"}
	stop := f.start(t, c)
	defer stop()

	msgs := f.hook.waitFor(t, 1, 5*time.Second)
	if msgs[0]["kind"] != "started-with-findings" || len(msgs[0]["findings"].([]any)) != 1 {
		t.Fatalf("start message: %v", msgs[0])
	}

	// A new file: exactly one alert within seconds.
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/backdoor"), []byte("* * * * * root sh\n"), 0o644)
	msgs = f.hook.waitFor(t, 2, 5*time.Second)
	m := msgs[1]
	if m["kind"] != "alert" {
		t.Fatalf("alert: %v", m)
	}
	fs := m["findings"].([]any)
	if len(fs) != 1 || fs[0].(map[string]any)["path"] != "/etc/cron.d/backdoor" {
		t.Fatalf("alert findings: %v", fs)
	}

	// Changing the same file again re-runs the check but sends nothing.
	runs := c.Runs()
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/backdoor"), []byte("* * * * * root sh -c x\n"), 0o644)
	deadline := time.Now().Add(3 * time.Second)
	for c.Runs() == runs && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if c.Runs() == runs {
		t.Fatal("check not re-run after a change")
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(f.hook.all()); n != 2 {
		t.Fatalf("repeat change sent %d messages in total, want 2: %v", n, f.hook.all())
	}

	// A change in an unwatched place does nothing.
	runs = c.Runs()
	os.WriteFile(filepath.Join(f.root, "var/spool/other"), []byte("x"), 0o644)
	time.Sleep(500 * time.Millisecond)
	if c.Runs() != runs {
		t.Fatal("unrelated change re-ran the check")
	}

	// Removing the file forgets it; recreating it alerts again.
	os.Remove(filepath.Join(f.root, "etc/cron.d/backdoor"))
	deadline = time.Now().Add(3 * time.Second)
	for {
		s := readStore(t, f.dirs)
		if _, ok := s[check.MakeID("fake-cron", "/etc/cron.d/backdoor")]; !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("removed finding not forgotten")
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/backdoor"), []byte("x"), 0o644)
	f.hook.waitFor(t, 3, 5*time.Second)
}

func readStore(t *testing.T, d state.Dirs) map[string]any {
	var s struct {
		Alerted map[string]any `json:"alerted"`
	}
	if err := state.LoadJSON(d.AlertsPath(), &s); err != nil {
		t.Fatal(err)
	}
	return s.Alerted
}

func TestWatcherNotYetExistingPathsAndNewHomes(t *testing.T) {
	f := newFixture(t)
	// ~/.ssh does not exist yet for alice; /etc/later does not exist.
	keys := &dirCheck{id: "fake-keys", dir: "/etc/later", extra: []string{"~/.ssh"}}
	keysRun := func(ctx *check.Context) []check.Finding {
		var out []check.Finding
		for _, h := range ctx.Root.Homes() {
			ents, _ := ctx.Root.ReadDir(h.Dir + "/.ssh")
			for _, e := range ents {
				out = append(out, check.Finding{Severity: check.Info, Path: h.Dir + "/.ssh/" + e.Name(), Title: "key file"})
			}
		}
		return out
	}
	c := &funcCheck{meta: keys.Meta(), run: keysRun}
	stop := f.start(t, c)
	defer stop()
	time.Sleep(100 * time.Millisecond)
	if n := len(f.hook.all()); n != 0 {
		t.Fatalf("start sent %d messages", n)
	}

	// mkdir ~/.ssh then add a key: alerted although the directory did
	// not exist when watching started.
	os.MkdirAll(filepath.Join(f.root, "home/alice/.ssh"), 0o700)
	time.Sleep(400 * time.Millisecond) // re-arm picks up the new directory
	os.WriteFile(filepath.Join(f.root, "home/alice/.ssh/authorized_keys"), []byte("ssh-ed25519 AAAA x\n"), 0o600)
	msgs := f.hook.waitFor(t, 1, 5*time.Second)
	if fs := msgs[0]["findings"].([]any); fs[0].(map[string]any)["path"] != "/home/alice/.ssh/authorized_keys" {
		t.Fatalf("alert: %v", msgs[0])
	}

	// A new account with a home: its ~/.ssh is watched too.
	os.MkdirAll(filepath.Join(f.root, "home/bob/.ssh"), 0o700)
	appendFile(t, filepath.Join(f.root, "etc/passwd"), "bob:x:1001:1001::/home/bob:/bin/sh\n")
	time.Sleep(500 * time.Millisecond)
	os.WriteFile(filepath.Join(f.root, "home/bob/.ssh/authorized_keys"), []byte("ssh-ed25519 AAAA y\n"), 0o600)
	msgs = f.hook.waitFor(t, 2, 5*time.Second)
	if fs := msgs[1]["findings"].([]any); fs[0].(map[string]any)["path"] != "/home/bob/.ssh/authorized_keys" {
		t.Fatalf("alert: %v", msgs[1])
	}
}

type funcCheck struct {
	meta check.Meta
	run  func(*check.Context) []check.Finding
}

func (c *funcCheck) Meta() check.Meta { return c.meta }
func (c *funcCheck) Run(ctx *check.Context) ([]check.Finding, error) {
	return c.run(ctx), nil
}

func appendFile(t *testing.T, p, s string) {
	fh, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fh.WriteString(s)
	fh.Close()
}

func TestWatcherDefersDuringPackageUpdate(t *testing.T) {
	f := newFixture(t)
	c := &dirCheck{id: "fake-units", dir: "/etc/cron.d"}
	var mu sync.Mutex
	busy := ""
	busyCalls := 0
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			Dirs: f.dirs, Env: f.env, Checks: []check.Check{c}, Alerter: f.alert, Log: f.alert.Log,
			Debounce: 100 * time.Millisecond, QuickEvery: time.Hour,
			PkgBusy: func() string { mu.Lock(); defer mu.Unlock(); busyCalls++; return busy },
			Ready:   func() { close(ready) },
		})
	}()
	<-ready
	defer func() { cancel(); <-done }()

	mu.Lock()
	busy = "package manager dpkg is running"
	mu.Unlock()
	runs := c.Runs()
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/pkgfile"), []byte("x"), 0o644)
	time.Sleep(600 * time.Millisecond)
	if c.Runs() != runs {
		t.Fatal("check ran while the package manager was busy")
	}
	// Many changes while deferred must not each look for package managers.
	mu.Lock()
	calls := busyCalls
	mu.Unlock()
	for i := 0; i < 200; i++ {
		os.WriteFile(filepath.Join(f.root, "etc/cron.d", fmt.Sprintf("pkgfile%d", i)), []byte("x"), 0o644)
	}
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	if busyCalls-calls > 3 {
		t.Errorf("busy test ran %d times for 200 changes while deferred", busyCalls-calls)
	}
	mu.Unlock()
	mu.Lock()
	busy = ""
	mu.Unlock()
	// The deferred run happens after the busy retry interval.
	deadline := time.Now().Add(retryBusy + 3*time.Second)
	for c.Runs() == runs && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if c.Runs() != runs+1 {
		t.Fatalf("deferred check ran %d times, want once", c.Runs()-runs)
	}
	if !strings.Contains(f.log.String(), "checks wait") {
		t.Errorf("log: %s", f.log.String())
	}
}

func TestTamperAlertOnce(t *testing.T) {
	f := newFixture(t)
	bl := state.NewBaseline("testhost", time.Now())
	if err := state.SaveBaseline(f.dirs, bl); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res := &scan.Result{}
	if h, _ := f.alert.Handle(ctx, res, false); h.Tampered {
		t.Fatal("fresh baseline reported tampered")
	}
	// Edit the baseline outside spoor.
	b, _ := os.ReadFile(f.dirs.BaselinePath())
	os.WriteFile(f.dirs.BaselinePath(), bytes.Replace(b, []byte(`"testhost"`), []byte(`"evil"`), 1), 0o600)
	for i := 0; i < 3; i++ {
		if h, _ := f.alert.Handle(ctx, res, false); !h.Tampered {
			t.Fatal("tamper not detected")
		}
	}
	f.alert.Wait()
	msgs := f.hook.all()
	if len(msgs) != 1 || msgs[0]["kind"] != "tamper" {
		t.Fatalf("messages: %v", msgs)
	}
}

func TestOnce(t *testing.T) {
	f := newFixture(t)
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/evil"), []byte("x"), 0o644)
	c := &dirCheck{id: "fake-cron", dir: "/etc/cron.d"}
	err := Run(context.Background(), Options{Dirs: f.dirs, Env: f.env, Checks: []check.Check{c}, Alerter: f.alert, Log: f.alert.Log, Once: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.hook.all()); n != 1 {
		t.Fatalf("once sent %d messages", n)
	}
}

func TestPlan(t *testing.T) {
	d := t.TempDir()
	for _, p := range []string{"etc/systemd/system/multi-user.target.wants", "home/alice", "root"} {
		os.MkdirAll(filepath.Join(d, p), 0o755)
	}
	os.WriteFile(filepath.Join(d, "etc/passwd"), []byte("alice:x:1000:1000::/home/alice:/bin/sh\n"), 0o644)
	os.Symlink("/etc/systemd", filepath.Join(d, "etc/sd"))          // a link to a watched dir
	os.Symlink("/dev/null", filepath.Join(d, "root/.bash_history")) // a link to a device
	root, err := sysview.NewRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	c := &funcCheck{meta: check.Meta{ID: "u", Tier: check.TierFile, Watch: []string{
		"/etc/systemd/system", "/etc/sd/system/*.wants", "~/.ssh/authorized_keys", "/etc/missing/dir/file",
		"/root/.bash_history",
	}}}
	pl := buildPlan(root, []check.Check{c})
	want := []string{"/etc", "/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants", "/home", "/home/alice", "/root"}
	if strings.Join(pl.dirs, " ") != strings.Join(want, " ") {
		t.Fatalf("dirs %v\nwant %v", pl.dirs, want)
	}
	for p, wantMatch := range map[string]bool{
		"/etc/systemd/system/x.service":                    true,
		"/etc/systemd/system/new.target.wants":             true,
		"/etc/systemd/system/new.target.wants/a.service":   true,
		"/home/alice/.ssh":                                 true,
		"/home/alice/.ssh/authorized_keys":                 true,
		"/home/alice/.bashrc":                              false,
		"/etc/missing":                                     true,
		"/etc/hosts":                                       false,
		"/root/.bash_history":                              true,
		"/dev/null":                                        false,
		"/etc/systemd/system/multi-user.target.wants/x.sv": true,
	} {
		if got := len(pl.match(p)) > 0; got != wantMatch {
			t.Errorf("match(%s) = %v, want %v", p, got, wantMatch)
		}
	}
}

func TestLock(t *testing.T) {
	d := state.Dirs{State: t.TempDir()}
	if _, running, _ := Running(d); running {
		t.Fatal("running without a lock")
	}
	release, err := Lock(d)
	if err != nil {
		t.Fatal(err)
	}
	pid, running, err := Running(d)
	if err != nil || !running || pid != os.Getpid() {
		t.Fatalf("running %v pid %d err %v", running, pid, err)
	}
	if _, err := Lock(d); err == nil {
		t.Fatal("second lock succeeded")
	}
	release()
	if _, running, _ := Running(d); running {
		t.Fatal("running after release")
	}
}
