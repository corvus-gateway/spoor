package watch

import (
	"context"
	"os"
	"strings"
	"syscall"

	"github.com/fsnotify/fsnotify"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
	"path/filepath"
	"testing"
	"time"
)

// A watched directory removed and created again (rm -rf /etc/cron.d;
// mkdir /etc/cron.d) must be watched again: files planted in the new
// directory are alerted.
func TestWatcherDirRemovedAndRecreated(t *testing.T) {
	f := newFixture(t)
	c := &dirCheck{id: "fake-cron", dir: "/etc/cron.d"}
	stop := f.start(t, c)
	defer stop()

	dir := filepath.Join(f.root, "etc/cron.d")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond) // re-arm
	os.WriteFile(filepath.Join(dir, "evil-new"), []byte("x"), 0o644)
	msgs := f.hook.waitFor(t, 1, 5*time.Second)
	if msgs[0]["kind"] != "alert" {
		t.Fatalf("first message: %v", msgs[0])
	}
	// A second file written later (after the re-armed watch is in place
	// and the first run is over) is alerted too.
	time.Sleep(500 * time.Millisecond)
	os.WriteFile(filepath.Join(dir, "evil-second"), []byte("x"), 0o644)
	f.hook.waitFor(t, 2, 5*time.Second)
}

// Editors and config tools replace files by writing a temporary file and
// renaming it over the target; the rename must be seen.
func TestWatcherRenameIntoPlace(t *testing.T) {
	f := newFixture(t)
	c := &dirCheck{id: "fake-cron", dir: "/etc/cron.d"}
	stop := f.start(t, c)
	defer stop()

	tmp := filepath.Join(f.root, "var/spool/tmpfile")
	os.WriteFile(tmp, []byte("x"), 0o644)
	if err := os.Rename(tmp, filepath.Join(f.root, "etc/cron.d/evil-renamed")); err != nil {
		t.Fatal(err)
	}
	msgs := f.hook.waitFor(t, 1, 5*time.Second)
	if msgs[0]["kind"] != "alert" {
		t.Fatalf("message: %v", msgs[0])
	}
}

// mkdir -p of several missing levels and a file written right away, before
// the watcher had a chance to add watches for the new directories.
func TestWatcherDeepNewDirectoryWithFile(t *testing.T) {
	f := newFixture(t)
	c := &dirCheck{id: "fake-autostart", dir: "/home/alice/.config/autostart"}
	stop := f.start(t, c)
	defer stop()

	d := filepath.Join(f.root, "home/alice/.config/autostart")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, "evil.desktop"), []byte("x"), 0o644)
	msgs := f.hook.waitFor(t, 1, 5*time.Second)
	if msgs[0]["kind"] != "alert" {
		t.Fatalf("message: %v", msgs[0])
	}
	// And later changes in the new directory are watched.
	time.Sleep(500 * time.Millisecond)
	os.WriteFile(filepath.Join(d, "evil2.desktop"), []byte("x"), 0o644)
	f.hook.waitFor(t, 2, 5*time.Second)
}

// Without inotify (out of instances) the watcher keeps working by running
// the file checks regularly instead of exiting into a restart loop.
func TestWatcherWithoutInotifyPolls(t *testing.T) {
	oldNew, oldPoll := newFSWatcher, pollEvery
	newFSWatcher = func() (*fsnotify.Watcher, error) { return nil, syscall.EMFILE }
	pollEvery = 100 * time.Millisecond
	t.Cleanup(func() { newFSWatcher, pollEvery = oldNew, oldPoll })

	f := newFixture(t)
	c := &dirCheck{id: "fake-cron", dir: "/etc/cron.d"}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{Dirs: f.dirs, Env: f.env, Checks: []check.Check{c}, Alerter: f.alert, Log: f.alert.Log,
			Debounce: 50 * time.Millisecond, QuickEvery: 150 * time.Millisecond})
	}()
	time.Sleep(300 * time.Millisecond)
	os.WriteFile(filepath.Join(f.root, "etc/cron.d/evil"), []byte("x"), 0o644)
	f.hook.waitFor(t, 1, 5*time.Second)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.log.String(), "inotify is not available") {
		t.Fatalf("no warning logged: %s", f.log.String())
	}
}

func TestNextQuick(t *testing.T) {
	now := time.Now()
	if !nextQuick(now, 20*time.Millisecond, time.Minute).IsZero() {
		t.Error("a cheap check should run every tick")
	}
	n := nextQuick(now, time.Second, time.Minute) // 1s / 0.2% = 500s
	if d := n.Sub(now); d < 7*time.Minute || d > 9*time.Minute {
		t.Errorf("1s check due in %s", d)
	}
	if d := nextQuick(now, time.Minute, time.Minute).Sub(now); d > MaxQuickEvery {
		t.Errorf("slow check due in %s, more than %s", d, MaxQuickEvery)
	}
}

// Garbage written over the baseline is tampering too (one alert), not a
// silent "no baseline".
func TestCorruptBaselineIsTamper(t *testing.T) {
	f := newFixture(t)
	if err := state.SaveBaseline(f.dirs, state.NewBaseline("testhost", time.Now())); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res := &scan.Result{}
	f.alert.Handle(ctx, res, false)
	os.WriteFile(f.dirs.BaselinePath(), []byte("not json"), 0o600)
	for i := 0; i < 2; i++ {
		if h, _ := f.alert.Handle(ctx, res, false); !h.Tampered {
			t.Fatal("corrupt baseline not reported")
		}
	}
	f.alert.Wait()
	if msgs := f.hook.all(); len(msgs) != 1 || msgs[0]["kind"] != "tamper" {
		t.Fatalf("messages: %v", msgs)
	}
}
