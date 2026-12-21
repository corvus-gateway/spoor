// Package report renders scan results for people (terminal) and machines
// (JSON).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/i18n"
	"github.com/corvus-gateway/spoor/internal/scan"
)

// TextOptions controls the terminal report.
type TextOptions struct {
	Color   bool
	ShowAll bool // include info findings
	Verbose bool // notes, skipped checks, timings
	Lang    i18n.Lang
	NotRoot bool
	// Width is the line width the report is laid out for (see TermWidth);
	// 0 means DefaultWidth.
	Width int
	// Unicode draws rules with box-drawing characters (═ ─) and separates
	// header fields with "·"; otherwise spoor's own decoration is ASCII
	// (= - |). Finding texts are printed as they are.
	Unicode bool
	// Summary prints only the header and the summary box (cron mails, a
	// quick look). Counts, verdict and exit code are those of the full
	// report.
	Summary bool
	// MinGrade hides the findings below this grade from the list (they
	// still count in the summary). The zero value shows Needs review and
	// above; Info items are listed only with ShowAll.
	MinGrade check.Severity
}

// maxAlso bounds the related findings listed under one finding, and
// maxNotes the lines of the notes block.
const (
	maxAlso  = 8
	maxNotes = 5
)

// DefaultWidth is the report width when stdout is not a terminal.
const DefaultWidth = 80

const (
	minWidth = 60
	maxWidth = 100
)

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	red    = "\033[31m"
	yellow = "\033[33m"
	cyan   = "\033[36m"
	green  = "\033[32m"
)

func sevColor(s check.Severity) string {
	switch s {
	case check.Malicious, check.Suspicious:
		return red
	case check.Review:
		return yellow
	}
	return cyan
}

// seg is a run of text in one color. Wrapping breaks it at spaces unless
// keep is set, in which case it is printed exactly as given and never broken
// (check commands, header fields); gap is the number of spaces before it when
// it does not start a line.
type seg struct {
	text, code string
	gap        int
	keep       bool
}

// printer lays the report out line by line at a fixed width.
type printer struct {
	b       strings.Builder
	o       TextOptions
	w       int
	dbl, sg string // rule characters
	dash    string // " — " in the header
	dot     string // " · " in the header
	also    bool   // an "also:" line was printed
}

func (p *printer) c(code, s string) string {
	if !p.o.Color || code == "" || s == "" {
		return s
	}
	return code + s + reset
}

func (p *printer) L(k string, a ...any) string {
	s := i18n.T(p.o.Lang, k, a...)
	if !p.o.Unicode {
		s = strings.ReplaceAll(s, "—", "-")
	}
	return s
}

func (p *printer) nl() { p.b.WriteString("\n") }

// rule draws a full-width double (header, summary) rule.
func (p *printer) rule() { p.b.WriteString(strings.Repeat(p.dbl, p.w) + "\n") }

// section draws "── TITLE (n) ─────" across the width.
func (p *printer) section(title, code string) {
	lead := strings.Repeat(p.sg, 2) + " "
	used := width(lead) + width(title) + 1
	p.b.WriteString(lead + p.c(code, title) + " " + strings.Repeat(p.sg, max(3, p.w-used)) + "\n")
}

// wrap writes prefix (already formatted, display width pw) followed by segs,
// breaking at spaces so no line exceeds the width; continuation lines start
// at column hang. A single word or kept segment wider than the room left (a
// long path, a URL, a long check command) is never broken: it runs past the
// width, and the terminal wraps it softly, so copying it still gives the
// whole text.
func (p *printer) wrap(prefix string, pw, hang int, segs ...seg) {
	type piece struct{ text, code string }
	var line []piece
	// empty: no word on this line yet (never wrap before the first one);
	// cont: on a continuation line, where the first word takes no gap
	col, empty, cont := pw, true, false
	flush := func() {
		// merge neighbours of one color so each line has few escapes
		var out strings.Builder
		for i := 0; i < len(line); {
			j, t := i, ""
			for j < len(line) && line[j].code == line[i].code {
				t += line[j].text
				j++
			}
			lead := len(t) - len(strings.TrimLeft(t, " "))
			out.WriteString(t[:lead] + p.c(line[i].code, t[lead:]))
			i = j
		}
		p.b.WriteString(strings.TrimRight(out.String(), " ") + "\n")
		line = nil
	}
	p.b.WriteString(prefix)
	for _, s := range segs {
		words := strings.Fields(s.text)
		if s.keep {
			words = []string{s.text}
		}
		for i, word := range words {
			gap := 1
			if i == 0 {
				gap = s.gap
			}
			ww := width(word)
			if !empty && col+gap+ww > p.w {
				flush()
				p.b.WriteString(strings.Repeat(" ", hang))
				col, empty, cont = hang, true, true
			}
			if empty && (cont || pw == 0) {
				gap = 0
			}
			line = append(line, piece{strings.Repeat(" ", gap), s.code}, piece{word, s.code})
			col += gap + ww
			empty = false
		}
	}
	flush()
}

// commandLines splits a shell command into lines of at most room columns
// without changing what it does when pasted: it breaks only after a "; "
// that is outside quotes and $(...), so every line is a complete command
// and pasting all lines runs the same commands in the same order. A part
// that is longer than room on its own is kept whole and runs long; it is
// never broken inside a word, quote or pipe. A command that is not a plain
// list of simple commands (a loop, an if, a { } group, backquotes, a here
// document, a comment, a line continuation, unbalanced quotes) is never split
// at all, since one of its lines would not be a complete command or would
// mean something else.
func commandLines(cmd string, room int) []string {
	if width(cmd) <= room {
		return []string{cmd}
	}
	whole := []string{cmd}
	if strings.ContainsAny(cmd, "`\n") || strings.Contains(cmd, "<<") || strings.HasSuffix(cmd, "\\") {
		return whole
	}
	var parts []string
	var q rune
	depth, start := 0, 0
	rs := []rune(cmd)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case q != 0:
			if r == q {
				q = 0
			} else if r == '\\' && q == '"' {
				i++
			}
		case r == '\\':
			i++
		case r == '#' && (i == 0 || rs[i-1] == ' ' || rs[i-1] == '\t' || rs[i-1] == ';'):
			return whole // a comment: what follows a split would run
		case r == '\'' || r == '"':
			q = r
		case r == '(':
			depth++
		case r == ')':
			if depth--; depth < 0 {
				return whole
			}
		case r == ';' && depth == 0 && i+1 < len(rs) && rs[i+1] == ' ':
			parts = append(parts, string(rs[start:i+1]))
			start = i + 2
		}
	}
	parts = append(parts, string(rs[start:]))
	if q != 0 || depth != 0 || len(parts) == 1 {
		return whole
	}
	for _, part := range parts {
		switch first, _, _ := strings.Cut(strings.TrimSpace(part), " "); strings.TrimSuffix(first, ";") {
		case "if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done",
			"case", "esac", "select", "function", "{", "}", "!", "[[", "]]", "((", "time":
			return whole
		}
	}
	var lines []string
	for _, part := range parts {
		if n := len(lines); n > 0 && width(lines[n-1])+1+width(part) <= room {
			lines[n-1] += " " + part
		} else {
			lines = append(lines, part)
		}
	}
	return lines
}

// TermWidth returns the width to lay the report out for on f: the terminal
// width (COLUMNS if set, else the window size) clamped to [60, 100] when f
// is a terminal, DefaultWidth otherwise.
func TermWidth(f *os.File) int {
	if !IsTerminal(f) {
		return DefaultWidth
	}
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS")))
	if err != nil || n <= 0 {
		n = winCols(f)
	}
	if n <= 0 {
		return DefaultWidth
	}
	return min(max(n, minWidth), maxWidth)
}

// UTF8Locale reports whether the locale (the first of LC_ALL, LC_CTYPE,
// LANG that is set) uses UTF-8, so box-drawing characters can be shown.
func UTF8Locale() bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(k); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}

// Text writes the human report: a header, the findings grouped by grade
// (worst first, numbered; findings about the same object next to each other
// and pointing at each other with an "also:" line), notes about hidden
// items, failed checks and what the scan could not look at, and last a
// summary box with the counts, a one-line verdict and next steps, so the
// verdict is on screen when the scan ends.
func Text(w io.Writer, r *scan.Result, o TextOptions) error {
	p := &printer{o: o, w: o.Width, dbl: "=", sg: "-", dash: " - ", dot: " | "}
	if p.w <= 0 {
		p.w = DefaultWidth
	}
	if o.Unicode {
		p.dbl, p.sg, p.dash, p.dot = "═", "─", " — ", " · "
	}
	L := p.L
	r = plainResult(r)

	// header
	where := r.Host
	if !r.Live {
		where += " (" + L("offline") + " " + r.Root + ")"
	}
	ran := 0
	for _, cr := range r.Checks {
		if cr.Status != scan.StatusSkipped {
			ran++
		}
	}
	// each field is kept whole, so a narrow terminal breaks between fields
	dash, dot := strings.TrimSpace(p.dash), strings.TrimSpace(p.dot)
	p.rule()
	p.wrap(" "+p.c(bold, "spoor"), 6, 1,
		seg{text: r.Version + " " + dash, gap: 1, keep: true},
		seg{text: where + " " + dot, gap: 1, keep: true},
		seg{text: r.OS + " " + dot, gap: 1, keep: true},
		seg{text: L("packages") + " " + r.Packages, gap: 1, keep: true})
	p.wrap(" ", 1, 1, seg{text: fmt.Sprintf("%d %s%s%s", ran, L("checks"), p.dot, r.Duration.Round(100*time.Millisecond)), code: dim})
	p.rule()

	if o.NotRoot && !o.Summary {
		p.nl()
		p.wrap(p.c(yellow, "!"), 1, 2, seg{text: L("run as root"), code: yellow, gap: 1})
	}

	// findings, numbered across the report
	order := []check.Severity{check.Malicious, check.Suspicious, check.Review, check.Info}
	var shown []check.Finding
	for _, s := range order {
		if o.Summary || (s == check.Info && !o.ShowAll) || (s != check.Info && s < o.MinGrade) {
			continue
		}
		var sec []check.Finding
		for _, f := range r.Findings {
			if f.Severity == s {
				sec = append(sec, f)
			}
		}
		// findings about one object stand together, at the place of the
		// first of them; everything else keeps its order (check, key)
		group, _ := scan.Objects(sec)
		idx := make([]int, len(sec))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, b int) bool { return group[idx[a]] < group[idx[b]] })
		for _, i := range idx {
			shown = append(shown, sec[i])
		}
	}
	numOf := make(map[string]int, len(shown)) // finding ID -> its number in the report
	for i, f := range shown {
		numOf[f.ID] = i + 1
	}
	numW := width(fmt.Sprintf("[%d]", len(shown)))
	indent := numW + 1
	lw := 0
	for _, k := range []string{"why", "check", "normal", "also"} {
		lw = max(lw, width(L(k)+":"))
	}
	valCol := indent + lw + 1
	label := func(k string) string { return strings.Repeat(" ", indent) + pad(L(k)+":", lw) + " " }
	n := 0
	for i, f := range shown {
		if i == 0 || f.Severity != shown[i-1].Severity {
			p.nl()
			p.section(fmt.Sprintf("%s (%d)", strings.ToUpper(L(f.Severity.String())), r.Counts[f.Severity.String()]), sevColor(f.Severity)+bold)
		}
		n++
		p.nl()
		num := fmt.Sprintf("[%d]", n)
		p.wrap(p.c(dim, num)+strings.Repeat(" ", indent-width(num)), indent, indent,
			seg{text: f.ID, code: bold}, seg{text: f.Title, gap: 2}, seg{text: strings.Join(f.Attack, ","), code: dim, gap: 2})
		if f.Reason != "" {
			p.wrap(label("why"), valCol, valCol, seg{text: f.Reason})
		}
		if f.Verify != "" {
			for j, cl := range commandLines(f.Verify, p.w-valCol) {
				if j == 0 {
					p.b.WriteString(label("check"))
				} else {
					p.b.WriteString(strings.Repeat(" ", valCol))
				}
				p.b.WriteString(p.c(cyan, cl) + "\n")
			}
		}
		if f.Benign != "" {
			p.wrap(label("normal"), valCol, valCol, seg{text: f.Benign, code: dim})
		}
		// the other findings about the same file or process, by number
		var also []string
		hidden := 0
		for _, id := range f.Related {
			k, ok := numOf[id]
			switch {
			case !ok || len(also) == maxAlso:
				hidden++
			default:
				g := shown[k-1]
				also = append(also, fmt.Sprintf("[%d] %s (%s)", k, g.Check, strings.ToLower(L(g.Severity.String()))))
			}
		}
		if len(also) > 0 {
			p.also = true
			segs := make([]seg, 0, len(also)+1)
			for j, a := range also {
				if j < len(also)-1 || hidden > 0 {
					a += ","
				}
				segs = append(segs, seg{text: a, code: dim, gap: 1, keep: true})
			}
			if hidden > 0 {
				segs = append(segs, seg{text: L("also more", hidden), code: dim, gap: 1, keep: true})
			}
			segs[0].gap = 0
			p.wrap(label("also"), valCol, valCol, segs...)
		}
	}

	// notes
	var notes bool
	note := func() {
		if !notes {
			p.nl()
			notes = true
		}
	}
	if n := len(r.Accepted); n > 0 && !o.Summary {
		note()
		p.wrap("", 0, 0, seg{text: L("hidden accepted", n), code: dim})
	}
	if !o.Summary && o.MinGrade > check.Review {
		below := 0
		for _, f := range r.Findings {
			if f.Severity != check.Info && f.Severity < o.MinGrade {
				below++
			}
		}
		if below > 0 {
			note()
			p.wrap("", 0, 0, seg{text: L("hidden below", below), code: dim})
		}
	}

	var failed, skipped []scan.CheckRun
	for _, cr := range r.Checks {
		switch cr.Status {
		case scan.StatusError:
			failed = append(failed, cr)
		case scan.StatusSkipped:
			skipped = append(skipped, cr)
		}
	}
	if len(failed) > 0 {
		note()
		p.b.WriteString(p.c(yellow, L("errors")+":") + "\n")
		for _, cr := range failed {
			msg := cr.Error
			if !o.Verbose {
				msg, _, _ = strings.Cut(msg, "\n")
			}
			fmt.Fprintf(&p.b, "  %s: %s\n", cr.ID, msg)
		}
	}
	if o.Verbose && !o.Summary {
		if len(skipped) > 0 {
			p.nl()
			p.b.WriteString(L("skipped") + ":\n")
			for _, cr := range skipped {
				fmt.Fprintf(&p.b, "  %s: %s\n", cr.ID, cr.Error)
			}
		}
		if len(r.Warnings) > 0 {
			p.nl()
			p.b.WriteString(L("warnings") + ":\n")
			for _, wmsg := range r.Warnings {
				fmt.Fprintf(&p.b, "  %s\n", wmsg)
			}
		}
		p.nl()
		for _, cr := range r.Checks {
			fmt.Fprintf(&p.b, "  %-20s %-8s %3d  %s\n", cr.ID, cr.Status, cr.Findings, cr.Duration.Round(time.Millisecond))
			for _, n := range cr.Notes {
				fmt.Fprintf(&p.b, "      %s\n", p.c(dim, n))
			}
		}
	} else if len(r.Warnings) > 0 && !o.Summary {
		note()
		p.b.WriteString(p.c(dim, fmt.Sprintf("%d %s (-v)", len(r.Warnings), L("warnings"))) + "\n")
	}
	// what the scan could not look at: with -v every note is listed above
	limits := limitNotes(r.Checks)
	if len(limits) > 0 && !o.Verbose && !o.Summary {
		p.nl()
		p.wrap("", 0, 0, seg{text: L("notes"), code: yellow})
		for i, n := range limits {
			if i == maxNotes {
				p.b.WriteString("  " + p.c(dim, L("notes more", len(limits)-maxNotes)) + "\n")
				break
			}
			p.b.WriteString("  " + p.c(dim, p.cut(n, p.w-2)) + "\n")
		}
	}

	partial := 0
	if o.Summary {
		partial = len(limits)
	}
	p.summary(r, len(failed), partial)
	_, err := io.WriteString(w, p.b.String())
	return err
}

// limitWords mark a check's note as saying that something was not looked
// at, as opposed to a note about what was done ("compared 4716 files").
// Notes are free text, so this is by wording; a note that is missed here is
// still shown with -v and is in the JSON output.
var limitWords = []string{
	"could not", "cannot", "can not", "not readable", "unreadable", "permission denied",
	"not checked", "not looked at", "not hashed", "not entered", "not verified", "not compared",
	"not graded", "not reported", "not examined", "only the first", "are reported", "stopped after",
	"stopped at", "skipped", "left out", "of the rest", "unavailable", "timed out", "time limit",
	"no package database", "no malware hashes", "run as root", "without root",
	// wording of the login-records and packet-sniffers checks
	"only the newest", "only its newest", "not followed", "not searched", "were not read",
	"are listed", "run spoor on the host",
}

// limitNotes returns the notes of checks that say the scan was partial, one
// line each, in check order. The same remark made by several checks (two
// checks met the same unreadable directory) is given once, with the names
// of all of them in front.
func limitNotes(checks []scan.CheckRun) []string {
	type entry struct {
		ids  []string
		body string
	}
	var list []*entry
	at := map[string]*entry{}
	for _, cr := range checks {
		for _, n := range cr.Notes {
			low := strings.ToLower(n)
			hit := false
			for _, w := range limitWords {
				if strings.Contains(low, w) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
			body := strings.Join(strings.Fields(strings.TrimPrefix(n, cr.ID+": ")), " ")
			e := at[body]
			if e == nil {
				e = &entry{body: body}
				at[body] = e
				list = append(list, e)
			}
			if len(e.ids) == 0 || e.ids[len(e.ids)-1] != cr.ID {
				e.ids = append(e.ids, cr.ID)
			}
		}
	}
	out := make([]string, len(list))
	for i, e := range list {
		out[i] = strings.Join(e.ids, ", ") + ": " + e.body
	}
	return out
}

// cut shortens s to at most room columns, ending in an ellipsis when
// something was left out.
func (p *printer) cut(s string, room int) string {
	if width(s) <= room {
		return s
	}
	end := "..."
	if p.o.Unicode {
		end = "…"
	}
	room -= width(end)
	w := 0
	for i, r := range s {
		rw := 1
		if wide(r) {
			rw = 2
		}
		if w+rw > room {
			return strings.TrimRight(s[:i], " ") + end
		}
		w += rw
	}
	return s
}

// summary writes the closing box: counts, how many separate objects the
// findings are about, verdict, caveats, next steps. partial is the number
// of notes about things the scan could not look at when they were not
// listed above the box (--summary).
func (p *printer) summary(r *scan.Result, failed, partial int) {
	L := p.L
	p.nl()
	p.rule()
	p.b.WriteString(" " + p.c(bold, strings.ToUpper(L("summary"))) + "\n")
	for _, s := range []check.Severity{check.Malicious, check.Suspicious, check.Review, check.Info} {
		n := r.Counts[s.String()]
		row := fmt.Sprintf("   %s %3d", pad(L(s.String()), 16), n)
		if n > 0 && s != check.Info {
			row = p.c(sevColor(s)+bold, row)
		}
		p.b.WriteString(row + "\n")
	}
	// several checks reporting one file make the counts look worse than
	// the server is: say how many separate things there are to look at
	var graded []check.Finding
	for _, f := range r.Findings {
		if f.Severity > check.Info {
			graded = append(graded, f)
		}
	}
	if _, objects := scan.Objects(graded); objects < len(graded) {
		text := L("objects", len(graded), objects)
		if objects == 1 {
			text = L("objects 1", len(graded))
		}
		// point at the "also:" lines only when the list above has one
		if p.also {
			text += " " + L("objects also", L("also"))
		}
		p.wrap("   ", 3, 3, seg{text: text, code: dim})
	}

	p.nl()
	var verdict, code string
	switch c := r.Counts; {
	case c["malicious"] > 0:
		verdict, code = L("verdict malicious", c["malicious"]), red+bold
	case c["suspicious"] == 1:
		verdict, code = L("verdict suspicious 1"), red+bold
	case c["suspicious"] > 0:
		verdict, code = L("verdict suspicious", c["suspicious"]), red+bold
	case c["review"] == 1:
		verdict, code = L("verdict review 1"), yellow+bold
	case c["review"] > 0:
		verdict, code = L("verdict review", c["review"]), yellow+bold
	default:
		verdict, code = L("verdict none"), green+bold
	}
	p.wrap(" ", 1, 1, seg{text: verdict, code: code})
	switch {
	case failed == 1:
		p.wrap(" ", 1, 1, seg{text: L("failed 1"), code: yellow})
	case failed > 1:
		p.wrap(" ", 1, 1, seg{text: L("failed n", failed), code: yellow})
	}
	switch {
	case partial == 1:
		p.wrap(" ", 1, 1, seg{text: L("partial 1"), code: yellow})
	case partial > 1:
		p.wrap(" ", 1, 1, seg{text: L("partial n", partial), code: yellow})
	}
	worst, any := r.Worst()
	if !any || worst < check.Suspicious {
		// finding nothing serious is not proof of a clean server
		p.wrap(" ", 1, 1, seg{text: L("not clean"), code: dim})
	}

	type hint struct{ cmd, text string }
	var hints []hint
	// an offline scan is not saved for accept, and scanning again needs the
	// same --root
	scanCmd := "sudo spoor scan"
	if !r.Live {
		scanCmd += " --root " + r.Root
	}
	if r.Live && any && worst >= check.Review {
		hints = append(hints, hint{"sudo spoor accept <ID>", L("hint accept")})
	}
	if n := r.Counts["info"]; n > 0 && !p.o.ShowAll {
		hints = append(hints, hint{scanCmd + " --all", L("hint all", n)})
	}
	if p.o.NotRoot {
		hints = append(hints, hint{scanCmd, L("hint sudo")})
	}
	if r.Live {
		hints = append(hints, hint{"sudo spoor scan --root <dir>", L("hint root")})
	}
	if len(hints) > 0 {
		p.nl()
		p.b.WriteString(" " + L("next steps") + "\n")
		cw := 0
		for _, h := range hints {
			cw = max(cw, width(h.cmd))
		}
		col := 3 + cw + 2
		for _, h := range hints {
			p.wrap("   "+p.c(cyan, h.cmd)+strings.Repeat(" ", cw-width(h.cmd)+2), col, col, seg{text: h.text})
		}
	}
	p.rule()
}

// JSON writes the result as indented JSON.
func JSON(w io.Writer, r *scan.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// IsTerminal reports whether f is a character device (a terminal).
func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// width returns the terminal display width of s: East Asian wide
// characters (Hangul, CJK) take two columns.
func width(s string) int {
	w := 0
	for _, r := range s {
		w++
		if wide(r) {
			w++
		}
	}
	return w
}

func wide(r rune) bool {
	return r >= 0x1100 && r <= 0x115F ||
		r >= 0x2E80 && r <= 0xA4CF ||
		r >= 0xAC00 && r <= 0xD7A3 ||
		r >= 0xF900 && r <= 0xFAFF ||
		r >= 0xFE30 && r <= 0xFE4F ||
		r >= 0xFF00 && r <= 0xFF60 ||
		r >= 0xFFE0 && r <= 0xFFE6
}

// pad right-pads s with spaces to display width n.
func pad(s string, n int) string {
	if w := width(s); w < n {
		return s + strings.Repeat(" ", n-w)
	}
	return s
}

// plain makes text that comes from the scanned system safe to print on a
// terminal. File names, command lines and unit descriptions are chosen by
// whoever wrote them, and an escape sequence in one of them could clear the
// screen, move the cursor over the report or change the window title when the
// report is read. Control characters (C0 except newline, DEL, C1) and the
// Unicode controls that reorder text become "?"; a tab becomes a space.
// JSON and SARIF output escape such characters themselves.
func plain(s string) string {
	clean := true
	for _, c := range s {
		if c == utf8.RuneError || (c < 0x20 && c != '\n') || (c >= 0x7f && c <= 0x9f) || bidi(c) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '\t':
			b.WriteByte(' ')
		case c == utf8.RuneError, c < 0x20 && c != '\n', c >= 0x7f && c <= 0x9f, bidi(c):
			b.WriteByte('?')
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func bidi(c rune) bool {
	return (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) || c == 0x200e || c == 0x200f
}

// plainResult returns a copy of r whose printed texts went through plain.
// r itself is not changed: the same result is saved and sent as JSON.
func plainResult(r *scan.Result) *scan.Result {
	c := *r
	c.Host, c.OS, c.Root, c.Packages, c.Version = plain(r.Host), plain(r.OS), plain(r.Root), plain(r.Packages), plain(r.Version)
	c.Findings = make([]check.Finding, len(r.Findings))
	for i, f := range r.Findings {
		f.ID, f.Title, f.Reason, f.Verify, f.Benign = plain(f.ID), plain(f.Title), plain(f.Reason), plain(f.Verify), plain(f.Benign)
		f.Attack, f.Related = plainAll(f.Attack), plainAll(f.Related)
		c.Findings[i] = f
	}
	c.Checks = make([]scan.CheckRun, len(r.Checks))
	for i, cr := range r.Checks {
		cr.Error, cr.Notes = plain(cr.Error), plainAll(cr.Notes)
		c.Checks[i] = cr
	}
	c.Warnings = plainAll(r.Warnings)
	return &c
}

func plainAll(v []string) []string {
	if v == nil {
		return nil
	}
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = plain(s)
	}
	return out
}
