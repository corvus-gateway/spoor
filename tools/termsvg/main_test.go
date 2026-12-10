package main

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestParseColors(t *testing.T) {
	lines := parse("\x1b[31m\x1b[1mSUSPICIOUS\x1b[0m ok\r\n\x1b[2mdim\x1b[0m")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if c := lines[0][0]; c.r != 'S' || c.s.fg != 1 || !c.s.bold {
		t.Errorf("first cell = %+v", c)
	}
	if c := lines[0][len(lines[0])-1]; c.r != 'k' || c.s != (style{fg: -1}) {
		t.Errorf("last cell = %+v", c)
	}
	if !lines[1][0].s.dim {
		t.Errorf("dim not set: %+v", lines[1][0])
	}
}

func TestWideRunes(t *testing.T) {
	l := parse("의심 a")[0]
	if w := l.width(); w != 6 {
		t.Errorf("width = %d, want 6", w)
	}
}

// spoor's report rules: box-drawing characters and the em dash take one
// cell, so a rule as wide as the report is not wrapped.
func TestBoxDrawingIsNarrow(t *testing.T) {
	rule := strings.Repeat("═", 80)
	l := parse(rule + "\n── 의심 (1) ─")
	if w := l[0].width(); w != 80 {
		t.Errorf("rule width = %d, want 80", w)
	}
	if w := l[1].width(); w != 2+1+4+1+3+1+1 {
		t.Errorf("section width = %d", w)
	}
	if out := wrap(l, 80); len(out) != 2 {
		t.Errorf("rule was wrapped into %d lines", len(out))
	}
	if svg := render(l, "t", 14); !strings.Contains(svg, rule) {
		t.Error("rule missing from SVG")
	}
}

func TestWrapHangingIndent(t *testing.T) {
	in := parse("      why:      one two three four five six seven eight nine ten")
	out := wrap(in, 40)
	if len(out) < 2 {
		t.Fatalf("not wrapped: %d lines", len(out))
	}
	for _, l := range out {
		if l.width() > 40 {
			t.Errorf("line too wide: %d", l.width())
		}
	}
	if got := hangIndent(in[0]); got != 16 {
		t.Errorf("hang indent = %d, want 16", got)
	}
	cont := out[1]
	for k := 0; k < 16; k++ {
		if cont[k].r != ' ' {
			t.Fatalf("continuation not indented: %q", string(runes(cont)))
		}
	}
}

func TestHangIndentLabelWithSpace(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"      normal if: Very rare: some old appliances", 17},
		{"      정상인 경우: x y", 19}, // 6 + 12 cells for the label + 1 space
		{"  Accept items you have checked: later", 2},
		{"  no label here", 2},
	} {
		if got := hangIndent(parse(tc.in)[0]); got != tc.want {
			t.Errorf("hangIndent(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestWrapLongWord(t *testing.T) {
	out := wrap(parse(strings.Repeat("x", 25)), 10)
	if len(out) != 3 {
		t.Errorf("lines = %d, want 3", len(out))
	}
}

func TestRenderIsWellFormedXML(t *testing.T) {
	svg := render(parse("a <b> & \"c\" 'd' \x1b[36mawk '$3 == 0' /etc/passwd\x1b[0m\n정상인 경우: x"), `t<i>&"`, 14)
	d := xml.NewDecoder(strings.NewReader(svg))
	for {
		_, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("invalid XML: %v\n%s", err, svg)
		}
	}
	if !strings.Contains(svg, "&lt;b&gt; &amp; &quot;c&quot; &apos;d&apos;") {
		t.Errorf("text not escaped:\n%s", svg)
	}
}

func runes(l line) []rune {
	var r []rune
	for _, c := range l {
		r = append(r, c.r)
	}
	return r
}

// A gap of two or more spaces starts a new positioned tspan, so the value
// column stays aligned even where a renderer collapses runs of spaces.
func TestRenderSplitsAtGaps(t *testing.T) {
	svg := render(parse("    why:       Any account  x"), "", 14)
	for _, want := range []string{">why:</tspan>", ">Any account</tspan>", ">x</tspan>"} {
		if !strings.Contains(svg, want) {
			t.Errorf("SVG lacks %s:\n%s", want, svg)
		}
	}
}
