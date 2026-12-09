package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/config"
)

func TestNotifyTestAndList(t *testing.T) {
	var hits atomic.Int32
	var gotBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody.Store(string(b))
		hits.Add(1)
	}))
	defer srv.Close()

	cfgDir, stateDir := t.TempDir(), t.TempDir()
	c := config.Default()
	c.Notify.Channels = []string{"webhook:" + srv.URL + "/hook/verysecrettokenvalue"}
	if err := config.Save(filepath.Join(cfgDir, "config.toml"), c, time.Now()); err != nil {
		t.Fatal(err)
	}
	dirs := []string{"--config-dir", cfgDir, "--state-dir", stateDir}

	var out, errb bytes.Buffer
	code := run(append([]string{"notify", "list"}, dirs...), &out, &errb)
	if code != exitOK {
		t.Fatalf("list exit %d: %s", code, errb.String())
	}
	if strings.Contains(out.String(), "verysecrettokenvalue") || !strings.Contains(out.String(), "webhook:http://127.0.0.1") || !strings.Contains(out.String(), "system log") {
		t.Fatalf("list output %q", out.String())
	}

	out.Reset()
	code = run(append([]string{"notify", "test"}, dirs...), &out, &errb)
	if code != exitOK {
		t.Fatalf("test exit %d: %s %s", code, out.String(), errb.String())
	}
	if hits.Load() != 1 || !strings.Contains(gotBody.Load().(string), `"kind":"test"`) {
		t.Fatalf("hits %d body %v", hits.Load(), gotBody.Load())
	}
	if strings.Contains(out.String(), "verysecrettokenvalue") {
		t.Fatalf("output leaks token: %s", out.String())
	}

	// A failing channel gives exit 3 and a redacted error.
	out.Reset()
	code = run(append([]string{"notify", "test", "--notify", "webhook:http://127.0.0.1:1/x/verysecrettokenvalue", "--timeout", "1s"}, dirs...), &out, &errb)
	if code != exitError || !strings.Contains(out.String(), "FAIL") || strings.Contains(out.String(), "verysecrettokenvalue") {
		t.Fatalf("exit %d output %q", code, out.String())
	}
}

func TestNotifyTestWithoutConfig(t *testing.T) {
	var out, errb bytes.Buffer
	dirs := []string{"--config-dir", filepath.Join(t.TempDir(), "none"), "--state-dir", t.TempDir()}
	code := run(append([]string{"notify", "test"}, dirs...), &out, &errb)
	if code != exitOK || !strings.Contains(out.String(), "No alert channels") {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errb.String())
	}
	code = run(append([]string{"notify", "test", "--notify", "bogus:x"}, dirs...), &out, &errb)
	if code != exitError {
		t.Fatalf("bad spec exit %d", code)
	}
	if code := run([]string{"notify"}, &out, &errb); code != exitError {
		t.Fatalf("no subcommand exit %d", code)
	}
	if code := run([]string{"notify", "nope"}, &out, &errb); code != exitError {
		t.Fatalf("unknown subcommand exit %d", code)
	}
}

func TestTopLevelFlags(t *testing.T) {
	for _, a := range []string{"--version", "-version", "version"} {
		var out, errb bytes.Buffer
		if code := run([]string{a}, &out, &errb); code != exitOK || !strings.HasPrefix(out.String(), "spoor ") {
			t.Errorf("%s: code %d out %q err %q", a, code, out.String(), errb.String())
		}
	}
	for _, a := range []string{"-h", "--help", "help"} {
		var out, errb bytes.Buffer
		if code := run([]string{a}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "Usage: spoor") {
			t.Errorf("%s: code %d out %q", a, code, out.String())
		}
	}
}
