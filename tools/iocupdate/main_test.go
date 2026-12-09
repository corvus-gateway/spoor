package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFamily(t *testing.T) {
	for _, tt := range []struct{ sig, tag, want string }{
		{"Kinsing", "kdevtmpfsi", "Kinsing"},
		{"", "XMRig", "XMRig"},
		{"null", "Mirai", "Mirai"},
		{"Evil\tName\nwith\x1b[31mcolor # x", "t", "Evil Name with [31mcolor x"},
		{strings.Repeat("A", 100), "t", strings.Repeat("A", maxFamily)},
		{"\x00\x01", "", "known malware"},
	} {
		if got := family(entry{Signature: tt.sig}, tt.tag); got != tt.want {
			t.Errorf("family(%q, %q) = %q, want %q", tt.sig, tt.tag, got, tt.want)
		}
	}
}

func TestValidHash(t *testing.T) {
	good := strings.Repeat("ab", 32)
	for h, want := range map[string]bool{good: true, strings.ToUpper(good): false, good[:63] + "g": false, good[:62]: false} {
		if validHash(h) != want {
			t.Errorf("validHash(%q) = %v", h, !want)
		}
	}
}

func TestWriteHeader(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hashes-malwarebazaar.sha256")
	if err := write(p, map[string]string{strings.Repeat("ab", 32): "Kinsing"}, []string{"Kinsing"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "# Source: ") || !strings.Contains(s, "# License: CC0") || !strings.Contains(s, strings.Repeat("ab", 32)+"\tKinsing\n") {
		t.Errorf("output:\n%s", s)
	}
}
