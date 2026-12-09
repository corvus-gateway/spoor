package checktest

import (
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
)

func TestUnquoted(t *testing.T) {
	v := "/tmp/a b;id"
	cases := []struct {
		cmd  string
		want bool
	}{
		{"ls -la " + check.Quote(v), false},
		{"ls -la " + v, true},
		{`ls -la "` + v + `"`, true}, // double quotes still expand $() and backticks
		{"cat " + check.Quote(v) + "; ls " + v, true},
		{"ls 'x'\\''" + v + "'", false},
		{"ls", false},
	}
	for _, c := range cases {
		if got := Unquoted(c.cmd, v); got != c.want {
			t.Errorf("Unquoted(%q) = %v, want %v", c.cmd, got, c.want)
		}
	}
}
