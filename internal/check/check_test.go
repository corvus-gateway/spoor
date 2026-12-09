package check

import "testing"

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"/etc/cron.d/x":   "/etc/cron.d/x",
		"/tmp/a b":        "'/tmp/a b'",
		"/tmp/x;rm -rf /": "'/tmp/x;rm -rf /'",
		"it's":            `'it'"'"'s'`,
		"":                "''",
		"$(id)":           "'$(id)'",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSeverityText(t *testing.T) {
	for _, s := range []Severity{Info, Review, Suspicious, Malicious} {
		var back Severity
		b, _ := s.MarshalText()
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("%v round trip: %v %v", s, back, err)
		}
	}
	if MakeID("cron", "k") != MakeID("cron", "k") || MakeID("cron", "k") == MakeID("cron", "k2") {
		t.Error("MakeID must be stable and key-dependent")
	}
}
