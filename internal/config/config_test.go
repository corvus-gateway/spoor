package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const tgToken = "123456789:AAEhBOweik6ad9r_QXMENQjcr_AbcdEFGhi"

func TestLoadMissingGivesDefaults(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Watch.Realtime || c.Watch.Daily != "03:00" || c.Watch.QuickInterval != "60s" || c.Watch.Enabled {
		t.Fatalf("defaults %+v", c.Watch)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if d, _ := c.QuickEvery(); d != time.Minute {
		t.Fatalf("quick %v", d)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "etc", "config.toml")
	c := Default()
	c.Binary = "/usr/local/bin/spoor"
	c.Watch.Enabled = true
	c.Watch.Daily = "04:30"
	c.Watch.WeeklySummary = true
	c.Notify.Channels = []string{"mail:ops@example.com", "telegram:" + tgToken + "@42"}
	c.Notify.SMTP = "smtps://bob:hunter2@mail.example.com:465"
	c.Notify.MailFrom = "spoor@example.com"
	t0 := time.Date(2026, 12, 9, 1, 2, 3, 0, time.UTC)
	if err := Save(p, c, t0); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	raw, _ := os.ReadFile(p)
	for _, want := range []string{"[watch]", "daily = \"04:30\"", "[notify]", "smtp = ", "binary = \"/usr/local/bin/spoor\"", "# spoor settings"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("file lacks %q:\n%s", want, raw)
		}
	}

	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Created.Equal(t0) || !got.Updated.Equal(t0) || got.Watch != c.Watch || got.Notify.SMTP != c.Notify.SMTP ||
		len(got.Notify.Channels) != 2 || got.Notify.Channels[1] != c.Notify.Channels[1] {
		t.Fatalf("round trip: %+v", got)
	}

	// Saving again keeps Created and moves Updated.
	t1 := t0.Add(time.Hour)
	if err := Save(p, got, t1); err != nil {
		t.Fatal(err)
	}
	got2, _ := Load(p)
	if !got2.Created.Equal(t0) || !got2.Updated.Equal(t1) {
		t.Fatalf("timestamps %v %v", got2.Created, got2.Updated)
	}
}

func TestLoadPartialFileKeepsDefaults(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	os.WriteFile(p, []byte("[notify]\nchannels = [\"ntfy:my-topic\"]\n"), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Watch.Realtime || c.Watch.Daily != DefaultDaily || c.Notify.Channels[0] != "ntfy:my-topic" {
		t.Fatalf("%+v", c)
	}
	os.WriteFile(p, []byte("[watch]\nrealtime = false\n"), 0o600)
	c, _ = Load(p)
	if c.Watch.Realtime {
		t.Fatal("realtime=false ignored")
	}
}

func TestLoadErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	os.WriteFile(p, []byte("[watch]\ndayly = \"03:00\"\n"), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "watch.dayly") {
		t.Fatalf("unknown key: %v", err)
	}
	os.WriteFile(p, []byte("[notify]\nchannels = [\"telegram:"+tgToken+"@1\"\nsmtp = \n"), 0o600)
	_, err := Load(p)
	if err == nil || strings.Contains(err.Error(), "AAEhBOweik6ad9r") {
		t.Fatalf("syntax error leaks or missing: %v", err)
	}
}

func TestValidate(t *testing.T) {
	c := Default()
	c.Watch.Daily = "25:00"
	c.Watch.QuickInterval = "1s"
	c.Notify.Channels = []string{"telegram:" + tgToken, "mail:ok@example.com"}
	c.Notify.SMTP = "http://u:pw-secret@host"
	c.Notify.MailFrom = "not an address"
	c.Binary = "spoor"
	err := c.Validate()
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	for _, want := range []string{"daily time", "quick_interval", "telegram", "smtp", "mail_from", "binary"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q: %s", want, msg)
		}
	}
	for _, secret := range []string{"AAEhBOweik6ad9r", "pw-secret"} {
		if strings.Contains(msg, secret) {
			t.Errorf("error leaks %q: %s", secret, msg)
		}
	}
}

func TestParseDaily(t *testing.T) {
	ok := map[string][2]int{"03:00": {3, 0}, "3:05": {3, 5}, "23:59": {23, 59}, "00:00": {0, 0}}
	for in, want := range ok {
		h, m, err := ParseDaily(in)
		if err != nil || h != want[0] || m != want[1] {
			t.Errorf("ParseDaily(%q) = %d %d %v", in, h, m, err)
		}
	}
	for _, in := range []string{"", "3", "24:00", "12:60", "12:5", "-1:00", "ab:cd", "12:00:00", "+1:00"} {
		if _, _, err := ParseDaily(in); err == nil {
			t.Errorf("ParseDaily(%q) accepted", in)
		}
	}
}

func TestQuickEvery(t *testing.T) {
	c := Default()
	c.Watch.QuickInterval = "5m"
	if d, err := c.QuickEvery(); err != nil || d != 5*time.Minute {
		t.Fatal(d, err)
	}
	c.Watch.QuickInterval = "90"
	if d, err := c.QuickEvery(); err != nil || d != 90*time.Second {
		t.Fatal(d, err)
	}
}

func TestRedacted(t *testing.T) {
	c := Default()
	c.Notify.Channels = []string{"telegram:" + tgToken + "@42", "discord:https://discord.com/api/webhooks/1/abcdefsecrettoken", "broken:zzsecretzz"}
	c.Notify.SMTP = "smtp://bob:hunter2@mail.example.com:587"
	r := c.Redacted()
	all := strings.Join(r.Notify.Channels, " ") + " " + r.Notify.SMTP
	for _, s := range []string{"AAEhBOweik6ad9r", "abcdefsecrettoken", "zzsecretzz", "hunter2"} {
		if strings.Contains(all, s) {
			t.Errorf("redacted output leaks %q: %s", s, all)
		}
	}
	if r.Notify.SMTP != "smtp://bob:***@mail.example.com:587" {
		t.Errorf("smtp %q", r.Notify.SMTP)
	}
	// The original is untouched.
	if c.Notify.Channels[0] != "telegram:"+tgToken+"@42" || c.Notify.SMTP == r.Notify.SMTP {
		t.Error("Redacted modified the config")
	}
}

func TestAddChannels(t *testing.T) {
	c := Default()
	if n := c.AddChannels([]string{"ntfy:a", "ntfy:a", " ", "mail:x@example.com"}); n != 2 {
		t.Fatalf("added %d", n)
	}
}

// A token written without quotes must not be echoed by the parse error.
func TestParseErrorHidesUnquotedValue(t *testing.T) {
	for _, body := range []string{
		"[notify]\nsmtp = SUPERSECRETPW\n",
		"[notify]\nchannels = [SUPERSECRETPW]\n",
	} {
		p := filepath.Join(t.TempDir(), "c.toml")
		os.WriteFile(p, []byte(body), 0o600)
		_, err := Load(p)
		if err == nil || strings.Contains(err.Error(), "SUPERSECRETPW") {
			t.Errorf("error %v", err)
		}
	}
}
