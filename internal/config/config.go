// Package config reads and writes /etc/spoor/config.toml, the settings
// `spoor enable` stores. Every option is also a command-line flag; the file
// exists so people can read and edit the settings by hand.
//
// The file is written with mode 0600 because alert channels may contain
// tokens and the SMTP URL may contain a password.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/corvus-gateway/spoor/internal/notify"
	"github.com/corvus-gateway/spoor/internal/state"
)

// Defaults.
const (
	DefaultQuickInterval = "60s"
	DefaultDaily         = "03:00"
	// MinQuickInterval keeps the watcher's CPU use low.
	MinQuickInterval = 10 * time.Second
)

// Config is the content of config.toml.
type Config struct {
	// Binary is the spoor executable the service and timer run.
	Binary string `toml:"binary"`
	// Created and Updated are set by Save.
	Created time.Time `toml:"created"`
	Updated time.Time `toml:"updated"`

	Watch  Watch  `toml:"watch"`
	Notify Notify `toml:"notify"`
}

// Watch holds the background watching settings.
type Watch struct {
	// Enabled is true between `spoor enable` and `spoor disable`.
	Enabled bool `toml:"enabled"`
	// Realtime turns on the inotify watcher (spoor watch). With false,
	// only the daily scan runs.
	Realtime bool `toml:"realtime"`
	// QuickInterval is how often quick checks (processes, sockets,
	// kernel modules) run, as a Go duration ("60s", "5m").
	QuickInterval string `toml:"quick_interval"`
	// Daily is the local time of the daily full scan, "HH:MM".
	Daily string `toml:"daily"`
	// WeeklySummary sends a short summary once a week even when nothing
	// new was found.
	WeeklySummary bool `toml:"weekly_summary"`
}

// Notify holds the alert channels.
type Notify struct {
	// Channels are channel specs ("mail:ops@example.com",
	// "telegram:<token>@<chat-id>", "ntfy:<topic>", ...).
	Channels []string `toml:"channels"`
	// SMTP is the mail server for mail channels
	// (smtp://user:pass@host:587 or smtps://user:pass@host:465). Empty
	// means the local /usr/sbin/sendmail.
	SMTP string `toml:"smtp"`
	// MailFrom is the sender address (default spoor@<hostname>).
	MailFrom string `toml:"mail_from"`
}

// Default returns the settings used when there is no config file.
func Default() *Config {
	return &Config{
		Watch: Watch{
			Realtime:      true,
			QuickInterval: DefaultQuickInterval,
			Daily:         DefaultDaily,
		},
	}
}

// Path returns the config file location for d.
func Path(d state.Dirs) string { return d.ConfigPath() }

// Load reads the config file. A missing file returns the defaults (and no
// error). Fields missing from the file keep their defaults.
func Load(path string) (*Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	md, err := toml.Decode(string(b), c)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, redactTOMLError(err))
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("%s: unknown settings: %s", path, strings.Join(keys, ", "))
	}
	if c.Watch.QuickInterval == "" {
		c.Watch.QuickInterval = DefaultQuickInterval
	}
	if c.Watch.Daily == "" {
		c.Watch.Daily = DefaultDaily
	}
	return c, nil
}

// redactTOMLError keeps parse errors from echoing a line that may hold a
// token: only the position and the general message are kept.
func redactTOMLError(err error) error {
	var pe toml.ParseError
	if errors.As(err, &pe) {
		// The message may quote what was found ("expected value but
		// found \"<unquoted token>\" instead"): hide it.
		return fmt.Errorf("line %d: %s", pe.Position.Line, quotedText.ReplaceAllString(pe.Message, `"…"`))
	}
	return err
}

// quotedText matches a double-quoted part of a parser message.
var quotedText = regexp.MustCompile(`"[^"]*"`)

const header = `# spoor settings, written by "spoor enable". You may edit this file by hand;
# run "sudo spoor enable" again (or restart the spoor service) afterwards.
# Keep it private (mode 0600): alert channels can contain tokens.
#
# [watch]
#   realtime       = watch files with inotify and run quick checks often
#   quick_interval = how often process/socket/module checks run ("60s")
#   daily          = local time of the daily full scan ("HH:MM")
#   weekly_summary = send a short summary weekly even when nothing is new
# [notify]
#   channels  = ["mail:ops@example.com", "telegram:<bot-token>@<chat-id>",
#                "discord:<webhook-url>", "slack:<webhook-url>",
#                "ntfy:<topic>", "webhook:https://..."]
#   smtp      = "smtp://user:pass@host:587" or "smtps://user:pass@host:465"
#               (empty: use the local /usr/sbin/sendmail)
#   mail_from = sender address (default spoor@<hostname>)
# See docs/notify.md for every channel.

`

// Save writes the config atomically with mode 0600, setting Created (if
// unset) and Updated.
func Save(path string, c *Config, now time.Time) error {
	now = now.UTC().Truncate(time.Second)
	if c.Created.IsZero() {
		c.Created = now
	}
	c.Updated = now
	var buf bytes.Buffer
	buf.WriteString(header)
	enc := toml.NewEncoder(&buf)
	enc.Indent = ""
	if err := enc.Encode(c); err != nil {
		return err
	}
	return state.WriteFileAtomic(path, buf.Bytes(), 0o600)
}

// QuickEvery returns the quick-check interval.
func (c *Config) QuickEvery() (time.Duration, error) {
	s := strings.TrimSpace(c.Watch.QuickInterval)
	if s == "" {
		s = DefaultQuickInterval
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		// Allow a bare number of seconds ("60").
		n, nerr := strconv.Atoi(s)
		if nerr != nil {
			return 0, fmt.Errorf("quick_interval %q: expected a duration like 60s or 5m", c.Watch.QuickInterval)
		}
		d = time.Duration(n) * time.Second
	}
	if d < MinQuickInterval {
		return 0, fmt.Errorf("quick_interval %q: must be at least %s", c.Watch.QuickInterval, MinQuickInterval)
	}
	return d, nil
}

// ParseDaily parses "HH:MM" (24-hour clock).
func ParseDaily(s string) (hour, minute int, err error) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	bad := fmt.Errorf("daily time %q: expected HH:MM, 24-hour clock (like 03:00)", s)
	if !ok || len(h) < 1 || len(h) > 2 || len(m) != 2 {
		return 0, 0, bad
	}
	hour, err1 := strconv.Atoi(h)
	minute, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hour < 0 || hour > 23 || minute < 0 || minute > 59 || strings.ContainsAny(h+m, "+-") {
		return 0, 0, bad
	}
	return hour, minute, nil
}

// DailyTime returns the daily scan time.
func (c *Config) DailyTime() (hour, minute int, err error) {
	d := c.Watch.Daily
	if d == "" {
		d = DefaultDaily
	}
	return ParseDaily(d)
}

// Validate checks every setting and returns all problems at once. Error
// messages never contain tokens or passwords.
func (c *Config) Validate() error {
	var errs []error
	if _, _, err := c.DailyTime(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.QuickEvery(); err != nil {
		errs = append(errs, err)
	}
	if _, err := notify.ParseSpecs(c.Notify.Channels); err != nil {
		errs = append(errs, err)
	}
	if c.Notify.SMTP != "" {
		if _, err := notify.ParseSMTP(c.Notify.SMTP); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Notify.MailFrom != "" {
		if _, err := notify.ParseSpec("mail:" + c.Notify.MailFrom); err != nil {
			errs = append(errs, fmt.Errorf("mail_from %q: not a plain mail address", c.Notify.MailFrom))
		}
	}
	if c.Binary != "" && !strings.HasPrefix(c.Binary, "/") {
		errs = append(errs, fmt.Errorf("binary %q: must be an absolute path", c.Binary))
	}
	return errors.Join(errs...)
}

// RedactedChannels returns the channel specs with secrets hidden.
func (c *Config) RedactedChannels() []string {
	out := make([]string, len(c.Notify.Channels))
	for i, s := range c.Notify.Channels {
		out[i] = notify.RedactSpec(s)
	}
	return out
}

// RedactedSMTP returns the SMTP URL with the password hidden ("" if none).
func (c *Config) RedactedSMTP() string {
	if c.Notify.SMTP == "" {
		return ""
	}
	return notify.RedactURL(c.Notify.SMTP)
}

// Redacted returns a copy safe to print: channel tokens and the SMTP
// password are replaced by "***".
func (c *Config) Redacted() *Config {
	r := *c
	r.Notify.Channels = c.RedactedChannels()
	r.Notify.SMTP = c.RedactedSMTP()
	return &r
}

// NotifyOptions returns the notifier options for these settings.
func (c *Config) NotifyOptions(host, version string) notify.Options {
	return notify.Options{SMTP: c.Notify.SMTP, MailFrom: c.Notify.MailFrom, Host: host, Version: version}
}

// AddChannels appends specs that are not present yet; it returns how many
// were added.
func (c *Config) AddChannels(specs []string) int {
	n := 0
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		dup := false
		for _, have := range c.Notify.Channels {
			if have == s {
				dup = true
				break
			}
		}
		if !dup {
			c.Notify.Channels = append(c.Notify.Channels, s)
			n++
		}
	}
	return n
}
