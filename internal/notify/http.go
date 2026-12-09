package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// Size limits of the chat services (bytes, kept a little below the limit).
const (
	telegramLimit = 4000
	discordLimit  = 1900
	slackLimit    = 3500
	ntfyLimit     = 3800
)

type httpClient struct {
	c  *http.Client
	ua string
}

func newHTTP(version string) *httpClient {
	if version == "" {
		version = "dev"
	}
	return &httpClient{
		c: &http.Client{
			Timeout: 30 * time.Second,
			// Webhook URLs carry tokens; never follow a redirect to
			// somewhere else with them.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		ua: "spoor/" + version,
	}
}

// post sends body and checks for a 2xx answer. 4xx answers other than 408
// and 429 are permanent.
func (h *httpClient) post(ctx context.Context, url, contentType string, body []byte, hdr map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, permanent(err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", h.ua)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return b, nil
	}
	err = fmt.Errorf("HTTP %d: %s", resp.StatusCode, OneLine(string(b), 200))
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != 408 && resp.StatusCode != 429 {
		return nil, permanent(err)
	}
	return nil, err
}

func (h *httpClient) postJSON(ctx context.Context, url string, v any, hdr map[string]string) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, permanent(err)
	}
	return h.post(ctx, url, "application/json", b, hdr)
}

// telegram sends via the Bot API sendMessage method, plain text.
type telegram struct {
	spec Spec
	api  string
	http *httpClient
}

func (t *telegram) Name() string      { return t.spec.Redacted() }
func (t *telegram) secrets() []string { return t.spec.secrets() }

func (t *telegram) Send(ctx context.Context, m *Message) error {
	body := map[string]any{
		"chat_id":                  t.spec.Chat,
		"text":                     m.Text(telegramLimit),
		"disable_web_page_preview": true,
	}
	b, err := t.http.postJSON(ctx, strings.TrimRight(t.api, "/")+"/bot"+t.spec.Token+"/sendMessage", body, nil)
	if err != nil {
		return err
	}
	var r struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(b, &r) == nil && !r.OK {
		return permanent(fmt.Errorf("telegram: %s", OneLine(r.Description, 200)))
	}
	return nil
}

// discord posts {content} to a webhook. Mentions are disabled so a finding
// title can never ping @everyone.
type discord struct {
	spec Spec
	http *httpClient
}

func (d *discord) Name() string      { return d.spec.Redacted() }
func (d *discord) secrets() []string { return d.spec.secrets() }

func (d *discord) Send(ctx context.Context, m *Message) error {
	body := map[string]any{
		"content":          m.Text(discordLimit),
		"username":         "spoor",
		"allowed_mentions": map[string]any{"parse": []string{}},
	}
	_, err := d.http.postJSON(ctx, d.spec.URL.String(), body, nil)
	return err
}

// slack posts {text} to an incoming webhook.
type slack struct {
	spec Spec
	http *httpClient
}

func (s *slack) Name() string      { return s.spec.Redacted() }
func (s *slack) secrets() []string { return s.spec.secrets() }

// slackEscape escapes the three characters Slack treats as markup.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (s *slack) Send(ctx context.Context, m *Message) error {
	body := map[string]any{"text": slackEscape.Replace(m.Text(slackLimit))}
	_, err := s.http.postJSON(ctx, s.spec.URL.String(), body, nil)
	return err
}

// ntfy publishes to a topic with Title/Priority/Tags headers.
type ntfy struct {
	spec Spec
	http *httpClient
}

func (n *ntfy) Name() string      { return n.spec.Redacted() }
func (n *ntfy) secrets() []string { return n.spec.secrets() }

// asciiHeader makes a header value safe: printable ASCII only.
func asciiHeader(s string) string {
	var b strings.Builder
	for _, r := range OneLine(s, 250) {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

func (n *ntfy) Send(ctx context.Context, m *Message) error {
	prio, tags := "default", "mag"
	switch {
	case m.Urgent():
		prio, tags = "high", "rotating_light"
	case m.Kind == KindTest:
		prio, tags = "low", "white_check_mark"
	case m.Kind == KindAlert || m.Kind == KindStarted:
		tags = "warning"
	}
	hdr := map[string]string{
		"Title":    asciiHeader(m.Subject()),
		"Priority": prio,
		"Tags":     tags,
	}
	u := *n.spec.URL
	if u.User != nil {
		pw, _ := u.User.Password()
		req := u.User.Username() + ":" + pw
		hdr["Authorization"] = "Basic " + base64Std(req)
		u.User = nil
	}
	_, err := n.http.post(ctx, u.String(), "text/plain; charset=utf-8", []byte(m.Text(ntfyLimit)), hdr)
	return err
}

// webhook posts the JSON document described in docs/notify.md.
type webhook struct {
	spec    Spec
	http    *httpClient
	version string
}

func (w *webhook) Name() string      { return w.spec.Redacted() }
func (w *webhook) secrets() []string { return w.spec.secrets() }

// WebhookSchema identifies the webhook JSON format.
const WebhookSchema = "spoor.notify/v1"

// WebhookFinding is one finding in the webhook body.
type WebhookFinding struct {
	Finding
	// Accept is the command that marks the finding as normal.
	Accept string `json:"accept"`
}

// WebhookBody is the JSON document posted to webhook channels.
type WebhookBody struct {
	Schema   string           `json:"schema"`
	Kind     Kind             `json:"kind"`
	Host     string           `json:"host"`
	Time     time.Time        `json:"time"`
	Version  string           `json:"spoor_version"`
	Urgent   bool             `json:"urgent"`
	Worst    check.Severity   `json:"worst_severity"`
	Subject  string           `json:"subject"`
	Note     string           `json:"note,omitempty"`
	Text     string           `json:"text"`
	Findings []WebhookFinding `json:"findings"`
}

// Webhook builds the webhook document for a message.
func Webhook(m *Message, version string) WebhookBody {
	if version == "" {
		version = "dev"
	}
	b := WebhookBody{
		Schema:   WebhookSchema,
		Kind:     m.Kind,
		Host:     m.Host,
		Time:     m.Time.UTC(),
		Version:  version,
		Urgent:   m.Urgent(),
		Worst:    m.Worst(),
		Subject:  m.Subject(),
		Note:     m.Note,
		Text:     m.Text(0),
		Findings: []WebhookFinding{},
	}
	for _, f := range m.Findings {
		b.Findings = append(b.Findings, WebhookFinding{Finding: f, Accept: "sudo spoor accept " + f.ID})
	}
	return b
}

func (w *webhook) Send(ctx context.Context, m *Message) error {
	_, err := w.http.postJSON(ctx, w.spec.URL.String(), Webhook(m, w.version), nil)
	return err
}
