package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

func sampleMessage() *Message {
	return &Message{
		Kind: KindAlert,
		Host: "web1",
		Time: time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC),
		Findings: FromCheck([]check.Finding{
			{
				ID: "ssh-keys-1a2b3c4d", Check: "ssh-keys", Severity: check.Review,
				Title: "New SSH key for root", Path: "/root/.ssh/authorized_keys",
				Reason: "A key lets someone log in without a password.",
				Verify: "cat /root/.ssh/authorized_keys",
				Evidence: map[string]string{
					"comment":  "evil@kali",
					"password": "$6$salt$hash",
					"line":     "ssh-ed25519 AAAA...\nsecond line",
				},
			},
			{
				ID: "cron-deadbeef", Check: "cron", Severity: check.Suspicious,
				Title: "Cron job downloads and runs a script", Path: "/etc/cron.d/x",
				Verify: "cat /etc/cron.d/x",
			},
		}),
	}
}

func quiet(n *Notifier) *Notifier {
	n.Log = &StreamLogger{W: io.Discard}
	n.Backoff = time.Millisecond
	n.Timeout = 2 * time.Second
	return n
}

func mustNew(t *testing.T, specs []string, o Options) *Notifier {
	t.Helper()
	n, err := New(specs, o)
	if err != nil {
		t.Fatal(err)
	}
	return quiet(n)
}

func TestMessageText(t *testing.T) {
	m := sampleMessage()
	if m.Findings[0].Severity != check.Suspicious {
		t.Fatal("findings not sorted worst first")
	}
	txt := m.Text(0)
	for _, want := range []string{
		"web1", "SUSPICIOUS", "sudo spoor accept ssh-keys-1a2b3c4d", "sudo spoor accept cron-deadbeef",
		"/root/.ssh/authorized_keys", "cat /etc/cron.d/x", "comment=evil@kali",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("text lacks %q:\n%s", want, txt)
		}
	}
	if strings.Contains(txt, "$6$") {
		t.Error("password evidence was sent")
	}
	if strings.Contains(txt, "AAAA...\nsecond") {
		t.Error("multi-line evidence was sent")
	}
	if !m.Urgent() {
		t.Error("suspicious alert should be urgent")
	}
	if s := m.Subject(); !strings.Contains(s, "2 new findings") || !strings.Contains(s, "SUSPICIOUS") {
		t.Errorf("subject = %q", s)
	}
}

func TestMessageTextLimit(t *testing.T) {
	var fs []check.Finding
	for i := 0; i < 40; i++ {
		fs = append(fs, check.Finding{ID: check.MakeID("x", string(rune('a'+i))), Check: "x", Severity: check.Review,
			Title: strings.Repeat("long title ", 10), Reason: strings.Repeat("reason ", 20)})
	}
	m := &Message{Kind: KindAlert, Host: "h", Findings: FromCheck(fs)}
	txt := m.Text(1900)
	if len(txt) > 1900 {
		t.Fatalf("text is %d bytes", len(txt))
	}
	if !strings.Contains(txt, ". Run `sudo spoor scan`") {
		t.Fatalf("no 'more' hint:\n%s", txt)
	}
	full := m.Text(0)
	if !strings.Contains(full, "and 25 more findings") {
		t.Fatalf("MaxListed not applied:\n%s", full)
	}
}

func TestKinds(t *testing.T) {
	for _, k := range []Kind{KindAlert, KindTest, KindStarted, KindTamper, KindWatcherDown, KindSummary} {
		m := &Message{Kind: k, Host: "h", Note: "note"}
		if m.Subject() == "" || m.Intro() == "" || !strings.Contains(m.Text(0), "note") {
			t.Errorf("kind %s renders badly: %q", k, m.Text(0))
		}
	}
	if !(&Message{Kind: KindTamper}).Urgent() || (&Message{Kind: KindTest}).Urgent() {
		t.Error("urgency wrong")
	}
}

type captured struct {
	mu     sync.Mutex
	path   string
	header http.Header
	body   []byte
	n      int
}

func (c *captured) handler(status int, resp string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.path, c.header, c.body = r.URL.Path, r.Header.Clone(), b
		c.n++
		c.mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, resp)
	}
}

func TestTelegram(t *testing.T) {
	var c captured
	srv := httptest.NewServer(c.handler(200, `{"ok":true}`))
	defer srv.Close()
	n := mustNew(t, []string{"telegram:" + tgToken + "@-100123"}, Options{TelegramAPI: srv.URL})
	res := n.Send(context.Background(), sampleMessage())
	if res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	if c.path != "/bot"+tgToken+"/sendMessage" {
		t.Fatalf("path %q", c.path)
	}
	var body struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}
	if err := json.Unmarshal(c.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.ChatID != "-100123" || !strings.Contains(body.Text, "spoor accept cron-deadbeef") {
		t.Fatalf("body %s", c.body)
	}
	if strings.Contains(res[0].Channel, "AAEh") {
		t.Fatal("channel name leaks token")
	}
}

func TestTelegramErrorIsRedacted(t *testing.T) {
	var c captured
	srv := httptest.NewServer(c.handler(401, `{"ok":false,"description":"Unauthorized"}`))
	defer srv.Close()
	var log bytes.Buffer
	n := mustNew(t, []string{"telegram:" + tgToken + "@42"}, Options{TelegramAPI: srv.URL})
	n.Log = &StreamLogger{W: &log}
	res := n.Send(context.Background(), &Message{Kind: KindTest, Host: "h"})
	if res[0].Err == nil {
		t.Fatal("want error")
	}
	if c.n != 1 {
		t.Fatalf("permanent error retried %d times", c.n)
	}
	for _, s := range []string{res[0].Err.Error(), log.String()} {
		if strings.Contains(s, "AAEhBOweik6ad9r") {
			t.Fatalf("secret leaked: %s", s)
		}
	}
	if !strings.Contains(log.String(), "failed") {
		t.Fatalf("failure not logged: %s", log.String())
	}
}

func TestNetworkErrorIsRedacted(t *testing.T) {
	// A closed server: the client error contains the full URL.
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	n := mustNew(t, []string{"discord:" + u + "/api/webhooks/123/topsecretwebhooktoken"}, Options{})
	n.Attempts = 2
	res := n.Send(context.Background(), &Message{Kind: KindTest, Host: "h"})
	if res[0].Err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(res[0].Err.Error(), "topsecretwebhooktoken") {
		t.Fatalf("secret leaked: %v", res[0].Err)
	}
	if !strings.Contains(res[0].Err.Error(), "after 2 attempts") {
		t.Fatalf("no retry: %v", res[0].Err)
	}
}

func TestDiscord(t *testing.T) {
	var c captured
	srv := httptest.NewServer(c.handler(204, ""))
	defer srv.Close()
	n := mustNew(t, []string{"discord:" + srv.URL + "/api/webhooks/1/tok"}, Options{})
	m := sampleMessage()
	m.Findings[0].Title = "@everyone " + strings.Repeat("x", 3000)
	if res := n.Send(context.Background(), m); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	var body struct {
		Content         string `json:"content"`
		AllowedMentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
	}
	if err := json.Unmarshal(c.body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Content) > 2000 || body.Content == "" {
		t.Fatalf("content length %d", len(body.Content))
	}
	if body.AllowedMentions.Parse == nil || len(body.AllowedMentions.Parse) != 0 {
		t.Fatalf("mentions not disabled: %s", c.body)
	}
}

func TestSlack(t *testing.T) {
	var c captured
	srv := httptest.NewServer(c.handler(200, "ok"))
	defer srv.Close()
	n := mustNew(t, []string{"slack:" + srv.URL + "/services/T/B/X"}, Options{})
	m := sampleMessage()
	m.Findings[0].Title = "<!channel> & co"
	if res := n.Send(context.Background(), m); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	var body struct{ Text string }
	if err := json.Unmarshal(c.body, &body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body.Text, "&lt;!channel&gt; &amp; co") {
		t.Fatalf("not escaped: %s", body.Text)
	}
}

func TestNtfy(t *testing.T) {
	var c captured
	srv := httptest.NewServer(c.handler(200, "{}"))
	defer srv.Close()
	u := strings.Replace(srv.URL, "http://", "http://alice:pw-secret@", 1)
	n := mustNew(t, []string{"ntfy:" + u + "/spoor-topic"}, Options{})
	if res := n.Send(context.Background(), sampleMessage()); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	if c.path != "/spoor-topic" {
		t.Fatalf("path %q", c.path)
	}
	if c.header.Get("Priority") != "high" || c.header.Get("Tags") == "" || !strings.Contains(c.header.Get("Title"), "web1") {
		t.Fatalf("headers %v", c.header)
	}
	if !strings.HasPrefix(c.header.Get("Authorization"), "Basic ") {
		t.Fatal("no basic auth")
	}
	if !strings.Contains(string(c.body), "spoor accept") {
		t.Fatalf("body %s", c.body)
	}

	// Info-only alerts are not high priority.
	m := &Message{Kind: KindAlert, Host: "h", Findings: []Finding{{ID: "a-1", Severity: check.Info, Title: "t"}}}
	n.Send(context.Background(), m)
	if c.header.Get("Priority") != "default" {
		t.Fatalf("priority %q", c.header.Get("Priority"))
	}
}

func TestWebhook(t *testing.T) {
	var c captured
	srv := httptest.NewServer(c.handler(200, ""))
	defer srv.Close()
	n := mustNew(t, []string{"webhook:" + srv.URL + "/hook"}, Options{Version: "1.2.3"})
	m := sampleMessage()
	m.Note = "present when watching started"
	m.Kind = KindStarted
	if res := n.Send(context.Background(), m); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	if ct := c.header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	if ua := c.header.Get("User-Agent"); ua != "spoor/1.2.3" {
		t.Fatalf("user agent %q", ua)
	}
	var body map[string]any
	if err := json.Unmarshal(c.body, &body); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema", "kind", "host", "time", "spoor_version", "urgent", "worst_severity", "subject", "note", "text", "findings"} {
		if _, ok := body[k]; !ok {
			t.Errorf("missing %q in %s", k, c.body)
		}
	}
	if body["schema"] != WebhookSchema || body["kind"] != "started-with-findings" || body["worst_severity"] != "suspicious" || body["urgent"] != true {
		t.Fatalf("body %s", c.body)
	}
	fs := body["findings"].([]any)
	f0 := fs[0].(map[string]any)
	if f0["accept"] != "sudo spoor accept cron-deadbeef" || f0["severity"] != "suspicious" || f0["id"] != "cron-deadbeef" {
		t.Fatalf("finding %v", f0)
	}
	f1 := fs[1].(map[string]any)
	if ev := f1["evidence"].(map[string]any); ev["password"] != nil {
		t.Fatal("password evidence sent")
	}
}

func TestRetryThenSuccess(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	n := mustNew(t, []string{"webhook:" + srv.URL}, Options{})
	if res := n.Send(context.Background(), &Message{Kind: KindTest}); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls %d", calls.Load())
	}
}

func TestFailingChannelDoesNotBlockOthers(t *testing.T) {
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(block)
	var c captured
	fast := httptest.NewServer(c.handler(200, ""))
	defer fast.Close()

	n := mustNew(t, []string{"webhook:" + slow.URL + "/slow", "webhook:" + fast.URL + "/fast"}, Options{})
	n.Timeout = 200 * time.Millisecond
	n.Attempts = 2
	start := time.Now()
	res := n.Send(context.Background(), &Message{Kind: KindTest})
	if res[0].Err == nil || res[1].Err != nil {
		t.Fatalf("results %+v", res)
	}
	if Failed(res) != 1 {
		t.Fatal("Failed count")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestSystemLogAlways(t *testing.T) {
	var log bytes.Buffer
	n := mustNew(t, nil, Options{})
	n.Log = &StreamLogger{W: &log, Prefix: true}
	res := n.Send(context.Background(), sampleMessage())
	if len(res) != 0 {
		t.Fatal("no channels expected")
	}
	out := log.String()
	if !strings.HasPrefix(out, "<3>spoor alert:") || !strings.Contains(out, "id=cron-deadbeef") {
		t.Fatalf("log %q", out)
	}
	if strings.Count(out, "\n") != 3 {
		t.Fatalf("want 3 lines, got %q", out)
	}
}

func TestNewRejectsBadSpecs(t *testing.T) {
	if _, err := New([]string{"telegram:" + tgToken}, Options{}); err == nil {
		t.Fatal("want error")
	}
	if _, err := New([]string{"mail:a@example.com"}, Options{SMTP: "ftp://x"}); err == nil {
		t.Fatal("want error")
	}
}
