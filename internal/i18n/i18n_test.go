package i18n

import (
	"regexp"
	"strings"
	"testing"
)

// Every string of spoor's own interface has a Korean text with the same
// placeholders, so --lang ko never falls back to English in the frame of
// the report.
func TestKoreanComplete(t *testing.T) {
	verbs := regexp.MustCompile(`%[a-z]`)
	for k, e := range en {
		v, ok := ko[k]
		if !ok || strings.TrimSpace(v) == "" {
			t.Errorf("no Korean text for %q", k)
			continue
		}
		if a, b := verbs.FindAllString(e, -1), verbs.FindAllString(v, -1); strings.Join(a, "") != strings.Join(b, "") {
			t.Errorf("%q: placeholders differ: en %v, ko %v", k, a, b)
		}
		if k != "also" && v == e {
			t.Errorf("%q is not translated", k)
		}
	}
	// keys that are their own English text
	for _, k := range []string{"checks", "offline"} {
		if _, ok := ko[k]; !ok {
			t.Errorf("no Korean text for %q", k)
		}
	}
}

func TestT(t *testing.T) {
	if got := T(KO, "objects", 10, 5); !strings.Contains(got, "10건") || !strings.Contains(got, "5개") {
		t.Errorf("T(ko, objects) = %q", got)
	}
	if got := T(EN, "also more", 2); got != "and 2 not listed here" {
		t.Errorf("T(en, also more) = %q", got)
	}
	if got := T(KO, "no such key"); got != "no such key" {
		t.Errorf("unknown key = %q", got)
	}
	if Detect("ko_KR.UTF-8") != KO || Detect("de") != EN {
		t.Error("Detect")
	}
}
