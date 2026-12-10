package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/i18n"
	"github.com/corvus-gateway/spoor/internal/scan"
)

func sample() *scan.Result {
	r := &scan.Result{
		Tool: "spoor", Version: "0.1.0", Host: "web-1", OS: "Debian 12", Root: "/", Live: true, Packages: "dpkg",
		Started: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), Duration: 3 * time.Second,
		Checks: []scan.CheckRun{
			{ID: "cron", Title: "Cron jobs", Attack: []string{"T1053.003"}, Status: scan.StatusOK, Findings: 1},
			{ID: "hidden-proc", Title: "Hidden processes", Status: scan.StatusSkipped, Error: "offline"},
			{ID: "pam", Title: "PAM", Status: scan.StatusError, Error: "boom\nstack"},
		},
		Findings: []check.Finding{
			{ID: "cron-1", Check: "cron", Severity: check.Suspicious, Key: "/etc/cron.d/x", Title: "Cron job downloads and runs a script", Reason: "downloads a script and runs it", Verify: "sudo cat /etc/cron.d/x", Benign: "rarely", Path: "/etc/cron.d/x y", Attack: []string{"T1053.003"}, Evidence: map[string]string{"line": "3"}},
			{ID: "accounts-1", Check: "accounts", Severity: check.Info, Key: "user:bob", Title: "Login account bob"},
		},
	}
	r.Recount()
	return r
}

func TestTextEnglish(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, sample(), TextOptions{Lang: i18n.EN}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"Suspicious", "[cron-1]", "sudo cat /etc/cron.d/x", "1 info items hidden", "pam: boom", "does not prove the server is clean"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "stack") || strings.Contains(out, "Login account bob") {
		t.Errorf("non-verbose output shows stack or hidden info:\n%s", out)
	}
	if strings.Contains(out, "\033[") {
		t.Error("colors without Color option")
	}
	for _, bad := range []string{"no intrusion", "server is safe", "system is clean"} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("must never claim the server is clean (%q)", bad)
		}
	}
}

func TestTextKoreanAllVerbose(t *testing.T) {
	var b bytes.Buffer
	Text(&b, sample(), TextOptions{Lang: i18n.KO, ShowAll: true, Verbose: true, Color: true})
	out := b.String()
	for _, want := range []string{"의심", "Login account bob", "hidden-proc", "stack", "\033["} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

func TestNothingFound(t *testing.T) {
	r := sample()
	r.Findings = r.Findings[1:]
	r.Recount()
	var b bytes.Buffer
	Text(&b, r, TextOptions{Lang: i18n.EN})
	if !strings.Contains(b.String(), "No known intrusion traces were found") {
		t.Error(b.String())
	}
	if r.ExitCode() != 0 {
		t.Errorf("exit %d", r.ExitCode())
	}
}

func TestJSONAndSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var back scan.Result
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Findings[0].Severity != check.Suspicious || back.Counts["suspicious"] != 1 {
		t.Errorf("JSON round trip: %+v", back.Findings[0])
	}
	if !strings.Contains(b.String(), `"severity": "suspicious"`) {
		t.Error("severity must be a name in JSON")
	}
	b.Reset()
	if err := SARIF(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(b.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{`"version": "2.1.0"`, `"level": "error"`, `"level": "note"`, "file:///etc/cron.d/x%20y", `"spoorFindingId": "cron-1"`} {
		if !strings.Contains(out, want) {
			t.Errorf("SARIF lacks %s", want)
		}
	}
}

func TestPadDisplayWidth(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"why:", 6, "why:  "},
		{"이유:", 6, "이유: "},
		{"확인 필요", 12, "확인 필요   "},
		{"toolong", 3, "toolong"},
	} {
		if got := pad(tc.in, tc.n); got != tc.want {
			t.Errorf("pad(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}
