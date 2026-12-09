package notify

import (
	"strings"
	"testing"
)

const (
	tgToken   = "123456789:AAEhBOweik6ad9r_QXMENQjcr_AbcdEFGhi"
	discordWH = "https://discord.com/api/webhooks/1122334455/Zx9y8w7v6u5t4s3r2q1p-secrettoken"
	// Built from parts so secret scanners do not mistake the fake URL for a real webhook.
	slackWH = "https://hooks.slack.com/services/" + "T0000AAAA/B0000BBBB/" + "XXXXsecretXXXXXXXXXXXXXX"
)

func TestParseSpec(t *testing.T) {
	good := []struct {
		in, typ, redacted string
		secret            string
	}{
		{"mail:ops@example.com", "mail", "mail:ops@example.com", ""},
		{"email:ops@example.com", "mail", "mail:ops@example.com", ""},
		{"telegram:" + tgToken + "@-1001234567890", "telegram", "telegram:123456789:***@-1001234567890", "AAEhBOweik6ad9r"},
		{"telegram:" + tgToken + "@@mychannel", "telegram", "telegram:123456789:***@@mychannel", "AAEhBOweik6ad9r"},
		{"discord:" + discordWH, "discord", "discord:https://discord.com/api/***", "secrettoken"},
		{"slack:" + slackWH, "slack", "slack:https://hooks.slack.com/services/***", "XXXXsecret"},
		{"ntfy:spoor-alerts-x7q2", "ntfy", "ntfy:spo***", "alerts-x7q2"},
		{"ntfy:https://ntfy.example.com/spoor-x7q2", "ntfy", "ntfy:https://ntfy.example.com/spo***", "x7q2"},
		{"ntfy:https://bob:pw123456@ntfy.example.com/spoor-x7q2", "ntfy", "ntfy:https://ntfy.example.com/spo***", "pw123456"},
		{"webhook:https://example.com/hooks/abcdef0123456789?key=s3cr3t", "webhook", "webhook:https://example.com/hooks/***?***", "s3cr3t"},
		{"webhook:http://127.0.0.1:8080/x", "webhook", "webhook:http://127.0.0.1:8080/x", ""},
		{" WEBHOOK:https://example.com ", "webhook", "webhook:https://example.com", ""},
	}
	for _, g := range good {
		s, err := ParseSpec(g.in)
		if err != nil {
			t.Errorf("ParseSpec(%q): %v", g.in, err)
			continue
		}
		if s.Type != g.typ {
			t.Errorf("ParseSpec(%q).Type = %q, want %q", g.in, s.Type, g.typ)
		}
		if r := s.Redacted(); r != g.redacted {
			t.Errorf("Redacted(%q) = %q, want %q", g.in, r, g.redacted)
		}
		if g.secret != "" && strings.Contains(RedactSpec(g.in), g.secret) {
			t.Errorf("RedactSpec(%q) leaks %q", g.in, g.secret)
		}
	}

	bad := []string{
		"",
		"mail",
		"mail:",
		"mail:not-an-address",
		"mail:Bob <bob@example.com>",
		"mail:a@example.com,b@example.com",
		"telegram:" + tgToken,
		"telegram:nonsense@123",
		"telegram:" + tgToken + "@chat name",
		"discord:http://discord.com/api/webhooks/1/x",
		"discord:https://discord.com",
		"slack:hooks.slack.com/services/x",
		"ntfy:topic with space",
		"ntfy:https://ntfy.example.com/",
		"ntfy:ftp://ntfy.example.com/t",
		"webhook:http://example.com/x",
		"pager:12345",
	}
	for _, b := range bad {
		if _, err := ParseSpec(b); err == nil {
			t.Errorf("ParseSpec(%q) accepted", b)
		}
	}
}

func TestParseSpecErrorsDoNotLeak(t *testing.T) {
	_, err := ParseSpec("telegram:" + tgToken + "@not a chat")
	if err == nil || strings.Contains(err.Error(), "AAEhBOweik6ad9r") {
		t.Fatalf("error leaks token or missing: %v", err)
	}
	_, err = ParseSpec("discord:ftp://x/" + "supersecretpath")
	if err == nil || strings.Contains(err.Error(), "supersecretpath") {
		t.Fatalf("error leaks URL or missing: %v", err)
	}
	if r := RedactSpec("unknown:secretstuff"); strings.Contains(r, "secretstuff") {
		t.Fatalf("RedactSpec leaks: %q", r)
	}
}

func TestParseSpecsJoinsErrors(t *testing.T) {
	specs, err := ParseSpecs([]string{"mail:a@example.com", "bad", "ntfy:x"})
	if err == nil {
		t.Fatal("want error")
	}
	if len(specs) != 2 {
		t.Fatalf("got %d valid specs, want 2", len(specs))
	}
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"smtp://user:p4ss@mail.example.com:587":   "smtp://user:***@mail.example.com:587",
		"smtps://mail.example.com":                "smtps://mail.example.com",
		"https://example.com/a/b/c?token=x":       "https://example.com/a/***?***",
		"https://example.com/averyveryverylongid": "https://example.com/***",
		"not a url": "***",
	}
	for in, want := range cases {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScrub(t *testing.T) {
	s, _ := ParseSpec("discord:" + discordWH)
	msg := `Post "` + discordWH + `": dial tcp: lookup discord.com: no such host`
	got := scrub(msg, s.secrets())
	if strings.Contains(got, "secrettoken") || strings.Contains(got, "1122334455") {
		t.Fatalf("scrub left secret: %q", got)
	}
}

func TestParseSMTP(t *testing.T) {
	u, err := ParseSMTP("smtp://u:p@mail.example.com")
	if err != nil || u.Host != "mail.example.com:587" {
		t.Fatalf("got %v %v", u, err)
	}
	u, err = ParseSMTP("smtps://u:p@mail.example.com")
	if err != nil || u.Host != "mail.example.com:465" {
		t.Fatalf("got %v %v", u, err)
	}
	if _, err := ParseSMTP("http://u:secretpw@mail.example.com"); err == nil || strings.Contains(err.Error(), "secretpw") {
		t.Fatalf("bad scheme: %v", err)
	}
}
