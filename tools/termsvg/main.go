// Command termsvg turns ANSI-colored terminal output into an SVG image with a
// dark terminal window frame. It renders the README demo images in
// assets/demo/ from a real spoor run; see tools/termsvg/README.md.
//
//	termsvg -title "root@web-01" -cols 100 < scan.ansi > assets/demo/spoor-scan.svg
//
// Only SGR sequences (colors, bold, dim) are interpreted; other escape
// sequences are dropped. Long lines are wrapped at -cols with a hanging
// indent so "why:" / "check:" values stay aligned. East Asian wide
// characters take two cells, as in a terminal.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
)

// style is the SGR state of one cell.
type style struct {
	fg   int // -1 default, 0-7 normal, 8-15 bright
	bold bool
	dim  bool
}

type cell struct {
	r rune
	s style
	w int // 1 or 2 cells
}

type line []cell

func (l line) width() int {
	n := 0
	for _, c := range l {
		n += c.w
	}
	return n
}

// palette: dark terminal colors (GitHub dark theme).
var palette = [16]string{
	"#484f58", "#ff7b72", "#3fb950", "#d29922", "#58a6ff", "#bc8cff", "#39c5cf", "#b1bac4",
	"#6e7681", "#ffa198", "#56d364", "#e3b341", "#79c0ff", "#d2a8ff", "#56d4dd", "#ffffff",
}

const (
	fgDefault = "#e6edf3"
	fgDim     = "#8b949e"
	bgColor   = "#0d1117"
	barColor  = "#161b22"
	border    = "#30363d"
)

func main() {
	in := flag.String("in", "-", "ANSI input file (- for stdin)")
	out := flag.String("out", "-", "SVG output file (- for stdout)")
	cols := flag.Int("cols", 100, "wrap lines longer than this many cells (0: no wrapping)")
	title := flag.String("title", "", "window title")
	fontSize := flag.Float64("font-size", 14, "font size in px")
	flag.Parse()

	var r io.Reader = os.Stdin
	if *in != "-" {
		f, err := os.Open(*in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "termsvg:", err)
			os.Exit(1)
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "termsvg:", err)
		os.Exit(1)
	}
	lines := parse(string(data))
	if *cols > 0 {
		lines = wrap(lines, *cols)
	}
	svg := render(lines, *title, *fontSize)

	var w io.Writer = os.Stdout
	if *out != "-" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(os.Stderr, "termsvg:", err)
			os.Exit(1)
		}
		defer f.Close()
		w = f
	}
	bw := bufio.NewWriter(w)
	bw.WriteString(svg)
	if err := bw.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "termsvg:", err)
		os.Exit(1)
	}
}

// parse splits ANSI text into lines of styled cells.
func parse(s string) []line {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.TrimRight(s, "\n")
	cur := style{fg: -1}
	var lines []line
	var l line
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '\x1b':
			if i+1 < len(rs) && rs[i+1] == '[' {
				j := i + 2
				for j < len(rs) && !(rs[j] >= 0x40 && rs[j] <= 0x7e) {
					j++
				}
				if j < len(rs) && rs[j] == 'm' {
					cur = sgr(cur, string(rs[i+2:j]))
				}
				i = j
			} else {
				i++ // two-character escape
			}
		case r == '\n':
			lines = append(lines, l)
			l = nil
		case r == '\t':
			for n := 8 - l.width()%8; n > 0; n-- {
				l = append(l, cell{' ', cur, 1})
			}
		case unicode.IsControl(r):
			// dropped
		default:
			l = append(l, cell{r, cur, runeWidth(r)})
		}
	}
	return append(lines, l)
}

// sgr applies "Select Graphic Rendition" parameters.
func sgr(s style, params string) style {
	if params == "" {
		params = "0"
	}
	for _, p := range strings.Split(params, ";") {
		n, err := strconv.Atoi(p)
		if err != nil {
			continue
		}
		switch {
		case n == 0:
			s = style{fg: -1}
		case n == 1:
			s.bold = true
		case n == 2:
			s.dim = true
		case n == 22:
			s.bold, s.dim = false, false
		case n >= 30 && n <= 37:
			s.fg = n - 30
		case n == 39:
			s.fg = -1
		case n >= 90 && n <= 97:
			s.fg = n - 90 + 8
		}
	}
	return s
}

// runeWidth returns 2 for East Asian wide and fullwidth characters.
func runeWidth(r rune) int {
	switch {
	case r >= 0x1100 && r <= 0x115f,
		r >= 0x2e80 && r <= 0x303e,
		r >= 0x3041 && r <= 0x33ff,
		r >= 0x3400 && r <= 0x4dbf,
		r >= 0x4e00 && r <= 0x9fff,
		r >= 0xa000 && r <= 0xa4cf,
		r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff,
		r >= 0xfe30 && r <= 0xfe4f,
		r >= 0xff00 && r <= 0xff60,
		r >= 0xffe0 && r <= 0xffe6,
		r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}

// hangIndent returns the column continuation lines start at: the column of
// the value after a "label:   " prefix, or the line's own indentation.
func hangIndent(l line) int {
	col, i := 0, 0
	for i < len(l) && l[i].r == ' ' {
		col += l[i].w
		i++
	}
	lead := col
	// label: a short run of cells (it may hold single spaces, as in
	// "normal if:" or "정상인 경우:") ending in ':' and followed by a space
	const maxLabel = 16
	j, c := i, col
	for j < len(l) && c-col < maxLabel {
		if l[j].r == ':' && j > i && j+1 < len(l) && l[j+1].r == ' ' {
			c += l[j].w
			j++
			for j < len(l) && l[j].r == ' ' {
				c += l[j].w
				j++
			}
			if j < len(l) {
				return c
			}
			return lead
		}
		if l[j].r == ' ' && j+1 < len(l) && l[j+1].r == ' ' {
			break // two spaces: not a label
		}
		c += l[j].w
		j++
	}
	return lead
}

// wrap breaks lines wider than cols at spaces, with a hanging indent.
func wrap(lines []line, cols int) []line {
	var out []line
	for _, l := range lines {
		if l.width() <= cols {
			out = append(out, l)
			continue
		}
		indent := hangIndent(l)
		if indent > cols/2 {
			indent = 0
		}
		rest := l
		first := true
		for {
			avail := cols
			var prefix line
			if !first {
				for k := 0; k < indent; k++ {
					prefix = append(prefix, cell{' ', style{fg: -1}, 1})
				}
				avail -= indent
			}
			if rest.width() <= avail {
				out = append(out, append(prefix, rest...))
				break
			}
			// find the last space that keeps the piece within avail
			w, cut := 0, -1
			for k, c := range rest {
				if w+c.w > avail {
					break
				}
				w += c.w
				if c.r == ' ' {
					cut = k
				}
			}
			end, next := cut, cut+1
			if cut <= 0 { // no space: hard break
				w, end = 0, 0
				for end < len(rest) && w+rest[end].w <= avail {
					w += rest[end].w
					end++
				}
				if end == 0 {
					end = 1
				}
				next = end
			}
			piece := append(prefix, rest[:end]...)
			out = append(out, trimRight(piece))
			rest = rest[next:]
			for len(rest) > 0 && rest[0].r == ' ' {
				rest = rest[1:]
			}
			if len(rest) == 0 {
				break
			}
			first = false
		}
	}
	return out
}

func trimRight(l line) line {
	for len(l) > 0 && l[len(l)-1].r == ' ' {
		l = l[:len(l)-1]
	}
	return l
}

// escape makes s safe as XML character data or attribute value.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			if r < 0x20 && r != '\t' && r != '\n' || r == 0xfffe || r == 0xffff {
				continue // not allowed in XML 1.0
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func color(s style) string {
	switch {
	case s.fg >= 0 && s.bold && s.fg < 8:
		return palette[s.fg+8] // bold brightens, as most terminals do
	case s.fg >= 0:
		return palette[s.fg]
	case s.dim:
		return fgDim
	}
	return fgDefault
}

func f1(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }

// render draws the lines in a terminal window.
func render(lines []line, title string, fs float64) string {
	cw := fs * 0.6  // cell width
	lh := fs * 1.45 // line height
	pad := fs * 1.4
	bar := fs * 2.4
	maxw := 0
	for _, l := range lines {
		if w := l.width(); w > maxw {
			maxw = w
		}
	}
	if maxw < 40 {
		maxw = 40
	}
	width := float64(maxw)*cw + 2*pad
	height := bar + pad + float64(len(lines))*lh + pad*0.6

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%s" height="%s" viewBox="0 0 %s %s" role="img" aria-label="%s">`+"\n",
		f1(width), f1(height), f1(width), f1(height), escape(title))
	b.WriteString("<!-- Generated by tools/termsvg from a real spoor run; see tools/termsvg/README.md. -->\n")
	fmt.Fprintf(&b, "<title>%s</title>\n", escape(title))
	b.WriteString("<style>text{font-family:ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,'DejaVu Sans Mono','Liberation Mono','D2Coding','Noto Sans Mono CJK KR',monospace;white-space:pre}.b{font-weight:700}</style>\n")
	fmt.Fprintf(&b, `<rect x="0.5" y="0.5" width="%s" height="%s" rx="10" fill="%s" stroke="%s"/>`+"\n", f1(width-1), f1(height-1), bgColor, border)
	fmt.Fprintf(&b, `<path d="M0.5 %s V10.5 A10 10 0 0 1 10.5 0.5 H%s A10 10 0 0 1 %s 10.5 V%s Z" fill="%s"/>`+"\n",
		f1(bar), f1(width-10.5), f1(width-0.5), f1(bar), barColor)
	fmt.Fprintf(&b, `<line x1="0.5" y1="%s" x2="%s" y2="%s" stroke="%s"/>`+"\n", f1(bar), f1(width-0.5), f1(bar), border)
	for i, c := range []string{"#ff5f57", "#febc2e", "#28c840"} {
		fmt.Fprintf(&b, `<circle cx="%s" cy="%s" r="6" fill="%s"/>`+"\n", f1(pad+float64(i)*20), f1(bar/2), c)
	}
	if title != "" {
		fmt.Fprintf(&b, `<text x="%s" y="%s" text-anchor="middle" font-size="%s" fill="%s">%s</text>`+"\n",
			f1(width/2), f1(bar/2+fs*0.35), f1(fs*0.9), fgDim, escape(title))
	}
	fmt.Fprintf(&b, `<g font-size="%s" xml:space="preserve">`+"\n", f1(fs))
	for i, l := range lines {
		y := bar + pad + float64(i)*lh + fs*0.3
		var runs strings.Builder
		col := 0
		for k := 0; k < len(l); {
			s := l[k].s
			start := col
			var text strings.Builder
			wide := false
			cw2 := l[k].w
			// a run holds cells of one style and one width class, so wide
			// glyphs (whose font advance varies) never shift narrow ones;
			// it also ends at a gap of two spaces, so column alignment
			// ("why:       value") does not depend on the renderer keeping
			// runs of spaces
			for k < len(l) && l[k].s == s && l[k].w == cw2 &&
				!(text.Len() > 0 && strings.TrimSpace(text.String()) != "" && l[k].r == ' ' && k+1 < len(l) && l[k+1].r == ' ') {
				text.WriteRune(l[k].r)
				col += l[k].w
				wide = wide || l[k].w == 2
				k++
			}
			t := text.String()
			if strings.TrimSpace(t) == "" {
				continue // spacing comes from absolute x positions
			}
			lead := len(t) - len(strings.TrimLeft(t, " "))
			t = strings.TrimRight(t[lead:], " ")
			start += lead
			n := 0
			for _, r := range t {
				n += runeWidth(r)
			}
			attrs := fmt.Sprintf(` x="%s" fill="%s"`, f1(pad+float64(start)*cw), color(s))
			if s.bold {
				attrs += ` class="b"`
			}
			// Pin the run to its cells so fonts with other advance widths
			// keep columns aligned. Wide glyphs (Hangul, CJK), usually 1em
			// in the fallback font, are scaled to their two cells.
			if wide || n > 1 {
				attrs += fmt.Sprintf(` textLength="%s" lengthAdjust="spacingAndGlyphs"`, f1(float64(n)*cw))
			}
			fmt.Fprintf(&runs, "<tspan%s>%s</tspan>", attrs, escape(t))
		}
		if runs.Len() == 0 {
			continue
		}
		fmt.Fprintf(&b, `<text y="%s">%s</text>`+"\n", f1(y), runs.String())
	}
	b.WriteString("</g>\n</svg>\n")
	return b.String()
}
