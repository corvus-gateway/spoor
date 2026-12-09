package notify

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
)

// Channel types accepted in --notify specs.
const (
	TypeMail     = "mail"
	TypeTelegram = "telegram"
	TypeDiscord  = "discord"
	TypeSlack    = "slack"
	TypeNtfy     = "ntfy"
	TypeWebhook  = "webhook"
)

// Types lists the channel types in documentation order.
var Types = []string{TypeMail, TypeTelegram, TypeDiscord, TypeSlack, TypeNtfy, TypeWebhook}

// DefaultNtfyServer is used for "ntfy:<topic>".
const DefaultNtfyServer = "https://ntfy.sh"

// Spec is a parsed channel spec ("telegram:<token>@<chat-id>").
type Spec struct {
	// Type is one of the Type constants.
	Type string
	// Raw is the spec as given.
	Raw string

	// Addr is the mail recipient (mail).
	Addr string
	// Token and Chat are the bot token and chat ID (telegram).
	Token, Chat string
	// URL is the endpoint (discord, slack, ntfy, webhook).
	URL *url.URL
}

var (
	telegramToken = regexp.MustCompile(`^[0-9]{3,}:[A-Za-z0-9_-]{10,}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{3,})$`)
	ntfyTopic     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// ParseSpec parses one channel spec:
//
//	mail:ops@example.com
//	telegram:<bot-token>@<chat-id>
//	discord:https://discord.com/api/webhooks/...
//	slack:https://hooks.slack.com/services/...
//	ntfy:<topic>  or  ntfy:https://ntfy.example.com/<topic>
//	webhook:https://example.com/hook
func ParseSpec(raw string) (Spec, error) {
	raw = strings.TrimSpace(raw)
	typ, rest, ok := strings.Cut(raw, ":")
	typ = strings.ToLower(strings.TrimSpace(typ))
	s := Spec{Type: typ, Raw: raw}
	if !ok || rest == "" {
		return s, fmt.Errorf("channel %q: expected TYPE:TARGET (types: %s)", redactRaw(raw), strings.Join(Types, ", "))
	}
	switch typ {
	case TypeMail, "email":
		s.Type = TypeMail
		a, err := mail.ParseAddress(rest)
		if err != nil || a.Name != "" || strings.ContainsAny(rest, "\r\n<>,; ") {
			return s, fmt.Errorf("channel mail:%s: not a plain mail address", rest)
		}
		s.Addr = a.Address
	case TypeTelegram:
		tok, chat, ok := strings.Cut(rest, "@")
		if !ok {
			return s, errors.New("channel telegram: expected telegram:<bot-token>@<chat-id>")
		}
		if !telegramToken.MatchString(tok) {
			return s, errors.New("channel telegram: the bot token should look like 123456789:AAE... (from @BotFather)")
		}
		if !telegramChat.MatchString(chat) {
			return s, fmt.Errorf("channel telegram: chat id %q should be a number (like 123456789 or -1001234567890) or @channelname", chat)
		}
		s.Token, s.Chat = tok, chat
	case TypeDiscord, TypeSlack, TypeWebhook:
		u, err := parseEndpoint(rest)
		if err != nil {
			return s, fmt.Errorf("channel %s: %v", typ, err)
		}
		if typ != TypeWebhook && (u.Path == "" || u.Path == "/") {
			return s, fmt.Errorf("channel %s: the webhook URL has no path; copy the full URL", typ)
		}
		s.URL = u
	case TypeNtfy:
		if ntfyTopic.MatchString(rest) {
			u, _ := url.Parse(DefaultNtfyServer + "/" + rest)
			s.URL = u
			break
		}
		u, err := parseEndpoint(rest)
		if err != nil {
			return s, fmt.Errorf("channel ntfy: expected a topic name (letters, digits, - and _) or https://server/topic: %v", err)
		}
		topic := strings.Trim(u.Path, "/")
		if !ntfyTopic.MatchString(topic) {
			return s, errors.New("channel ntfy: the URL must end in /<topic> (letters, digits, - and _)")
		}
		s.URL = u
	default:
		return s, fmt.Errorf("unknown channel type %q (types: %s)", typ, strings.Join(Types, ", "))
	}
	return s, nil
}

// ParseSpecs parses several specs and joins the errors.
func ParseSpecs(raws []string) ([]Spec, error) {
	var out []Spec
	var errs []error
	for _, r := range raws {
		s, err := ParseSpec(r)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, s)
	}
	return out, errors.Join(errs...)
}

// parseEndpoint accepts https URLs, and http only for loopback hosts (a
// local relay or tests): tokens must not cross the network in clear text.
func parseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("not a valid URL")
	}
	if u.Host == "" || u.Opaque != "" {
		return nil, errors.New("not an absolute URL (https://...)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, errors.New("use https:// (http is only allowed for localhost)")
		}
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q (use https://)", u.Scheme)
	}
	u.Fragment = ""
	return u, nil
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Redacted returns the spec with secrets hidden, for display and logs.
func (s Spec) Redacted() string {
	switch s.Type {
	case TypeMail:
		return "mail:" + s.Addr
	case TypeTelegram:
		id, _, _ := strings.Cut(s.Token, ":")
		return "telegram:" + id + ":***@" + s.Chat
	case TypeNtfy:
		topic := strings.Trim(s.URL.Path, "/")
		show := topic
		if len(show) > 3 {
			show = show[:3]
		}
		show += "***"
		if s.URL.Scheme+"://"+s.URL.Host == DefaultNtfyServer && s.URL.User == nil {
			return "ntfy:" + show
		}
		return "ntfy:" + s.URL.Scheme + "://" + s.URL.Host + "/" + show
	case TypeDiscord, TypeSlack, TypeWebhook:
		return s.Type + ":" + RedactURL(s.URL.String())
	}
	return RedactSpec(s.Raw)
}

// RedactSpec hides the secret part of any spec string, also of one that
// does not parse.
func RedactSpec(raw string) string {
	s, err := ParseSpec(raw)
	if err == nil {
		return s.Redacted()
	}
	return redactRaw(raw)
}

// redactRaw keeps only the type of a spec.
func redactRaw(raw string) string {
	typ, _, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok {
		return "***"
	}
	return typ + ":***"
}

// RedactURL keeps the scheme, host and first path segment of a URL and
// hides the rest, the password and the query. It works for webhook URLs
// (the token is in the path) and smtp://user:pass@host URLs.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "***"
	}
	out := u.Scheme + "://"
	if u.User != nil {
		out += u.User.Username()
		if _, ok := u.User.Password(); ok {
			out += ":***"
		}
		out += "@"
	}
	out += u.Host
	path := strings.Trim(u.EscapedPath(), "/")
	if path != "" {
		first, _, _ := strings.Cut(path, "/")
		if first == path && len(first) > 12 {
			out += "/***"
		} else if first == path {
			out += "/" + first
		} else {
			out += "/" + first + "/***"
		}
	}
	if u.RawQuery != "" {
		out += "?***"
	}
	return out
}

// secrets returns the strings that must never appear in logs or errors.
func (s Spec) secrets() []string {
	var out []string
	add := func(v string) {
		if len(v) >= 4 {
			out = append(out, v)
		}
	}
	switch s.Type {
	case TypeTelegram:
		add(s.Token)
		if _, t, ok := strings.Cut(s.Token, ":"); ok {
			add(t)
		}
	case TypeDiscord, TypeSlack, TypeWebhook, TypeNtfy:
		add(s.URL.String())
		add(s.URL.EscapedPath())
		for _, seg := range strings.Split(s.URL.EscapedPath(), "/") {
			if len(seg) >= 8 || s.Type == TypeNtfy {
				add(seg)
			}
		}
		if p, ok := s.URL.User.Password(); ok {
			add(p)
			add(url.QueryEscape(p))
		}
		add(s.URL.RawQuery)
	}
	return out
}

// urlSecrets returns secrets of an smtp:// URL.
func urlSecrets(u *url.URL) []string {
	if u == nil || u.User == nil {
		return nil
	}
	var out []string
	if p, ok := u.User.Password(); ok && p != "" {
		out = append(out, p, url.QueryEscape(p), url.PathEscape(p))
	}
	return out
}

// scrub replaces every secret in s by "***", longest first.
func scrub(s string, secrets []string) string {
	// Longest first so a URL is replaced before its parts.
	sorted := append([]string(nil), secrets...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && len(sorted[j]) > len(sorted[j-1]); j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	for _, sec := range sorted {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return s
}
