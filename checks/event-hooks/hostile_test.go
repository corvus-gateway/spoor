package eventhooks

import (
	"math/rand"
	"strings"
	"testing"
	"time"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// Hook files are written by whoever broke in. Text built to make the
// parsers slow, deep or confused must be handled in bounded time and
// without a panic.
func TestHostileText(t *testing.T) {
	n := systemdunits.MaxScanText
	texts := map[string]string{
		"open parens":      strings.Repeat("((", n/2),
		"arith opens":      strings.Repeat("$((", n/3),
		"subst opens":      strings.Repeat("$(", n/2),
		"param opens":      strings.Repeat("${", n/2),
		"backticks":        strings.Repeat("`", n),
		"case opens":       strings.Repeat("case x in ", n/10),
		"heredocs":         strings.Repeat("<<E ", n/4) + "\n",
		"heredoc lines":    strings.Repeat("cat <<E\n", n/8),
		"quotes":           strings.Repeat("\"'", n/2),
		"dollar quotes":    strings.Repeat("$'\\", n/3),
		"redirections":     strings.Repeat(">&", n/2),
		"semicolons":       strings.Repeat(";;", n/2),
		"function opens":   strings.Repeat("f() { ", n/6),
		"long word":        strings.Repeat("a", n),
		"arith commands":   strings.Repeat("(( x << 1 ))\n", n/13),
		"esac":             strings.Repeat("esac ", n/5),
		"closing parens":   strings.Repeat(")", n),
		"sed scripts":      strings.Repeat("sed 's/a/b/' x\n", n/15),
		"variables":        "A=/x\n" + strings.Repeat("$A", n/2),
		"nul bytes":        strings.Repeat("\x00", n),
		"pattern substs":   "case x in " + strings.Repeat("$(", n/2),
		"brace in pattern": "case x in " + strings.Repeat("${", n/2),
	}
	fs := checktest.NewFS(t)
	stdPrograms(fs)
	a := newAnalyzer(fs.Context())
	for name, text := range texts {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			parseShell(text)
			// The analyzer adds the shared line heuristics, which are
			// slow on long lines; a part of the text is enough for it.
			a.shell(text[:len(text)/16], 0)
			a.script([]byte("#!/usr/bin/python3\n" + text[:len(text)/16]))
			parseApt([]byte(text))
			parseLogrotate([]byte(text))
			parseXinetd([]byte(text))
			parseInetd([]byte(text))
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

// Random mixes of the characters the parsers give meaning to.
func TestRandomText(t *testing.T) {
	pieces := []string{"$(", ")", "((", "))", "`", "'", "\"", "\\", "\n", ";", ";;", "&", "|", "<<", "<<-", "<", ">", ">>", "&>", "{", "}", "${", "$'", "#", " ", "\t", "\r", "case", "in", "esac", "function", "f()", "E", "EOF", "x", "=", "/tmp/x", "echo", "if", "then", "fi", "do", "done", "*/", "/*", "//", "::", "postrotate", "endscript", "service", "\x00", "\xff", "$((", "<(", "@P}"}
	rng := rand.New(rand.NewSource(1))
	fs := checktest.NewFS(t)
	stdPrograms(fs)
	a := newAnalyzer(fs.Context())
	deadline := time.Now().Add(20 * time.Second)
	for i := 0; i < 20000; i++ {
		var b strings.Builder
		for k, n := 0, rng.Intn(60); k < n; k++ {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		text := b.String()
		a.shell(text, 0)
		parseApt([]byte(text))
		parseLogrotate([]byte(text))
		parseXinetd([]byte(text))
		parseInetd([]byte(text))
		if time.Now().After(deadline) {
			t.Fatalf("too slow: %d texts in 20s; last %q", i, text)
		}
	}
}
