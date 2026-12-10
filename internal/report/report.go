// Package report renders scan results for people (terminal) and machines
// (JSON).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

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
}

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

// Text writes the human report.
func Text(w io.Writer, r *scan.Result, o TextOptions) error {
	L := func(k string, a ...any) string { return i18n.T(o.Lang, k, a...) }
	c := func(code, s string) string {
		if !o.Color {
			return s
		}
		return code + s + reset
	}
	var b strings.Builder
	where := r.Host
	if !r.Live {
		where += " (" + L("offline") + " " + r.Root + ")"
	}
	fmt.Fprintf(&b, "%s %s — %s · %s · %s %s\n", c(bold, "spoor"), r.Version, where, r.OS, L("packages"), r.Packages)
	ran := 0
	for _, cr := range r.Checks {
		if cr.Status != scan.StatusSkipped {
			ran++
		}
	}
	fmt.Fprintf(&b, "%s\n\n", c(dim, fmt.Sprintf("%d %s · %s", ran, L("checks"), r.Duration.Round(100*time.Millisecond))))

	if o.NotRoot {
		fmt.Fprintf(&b, "%s\n\n", c(yellow, "! "+L("run as root")))
	}

	order := []check.Severity{check.Malicious, check.Suspicious, check.Review, check.Info}
	for _, s := range order {
		n := r.Counts[s.String()]
		label := fmt.Sprintf("  %s %3d", pad(L(s.String()), 16), n)
		if n > 0 && s != check.Info {
			label = c(sevColor(s)+bold, label)
		}
		b.WriteString(label + "\n")
	}
	b.WriteString("\n")

	for _, s := range order {
		if s == check.Info && !o.ShowAll {
			continue
		}
		var group []check.Finding
		for _, f := range r.Findings {
			if f.Severity == s {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		b.WriteString(c(sevColor(s)+bold, strings.ToUpper(L(s.String()))) + "\n")
		lw := 0
		for _, k := range []string{"why", "check", "normal"} {
			lw = max(lw, width(L(k)+":"))
		}
		for _, f := range group {
			fmt.Fprintf(&b, "  %s %s  %s\n", c(dim, "["+f.ID+"]"), f.Title, c(dim, strings.Join(f.Attack, ",")))
			if f.Reason != "" {
				fmt.Fprintf(&b, "      %s %s\n", pad(L("why")+":", lw), f.Reason)
			}
			if f.Verify != "" {
				fmt.Fprintf(&b, "      %s %s\n", pad(L("check")+":", lw), c(cyan, f.Verify))
			}
			if f.Benign != "" {
				fmt.Fprintf(&b, "      %s %s\n", pad(L("normal")+":", lw), c(dim, f.Benign))
			}
		}
		b.WriteString("\n")
	}

	if n := r.Counts["info"]; n > 0 && !o.ShowAll {
		b.WriteString(c(dim, L("hidden info", n)) + "\n")
	}
	if n := len(r.Accepted); n > 0 {
		b.WriteString(c(dim, L("hidden accepted", n)) + "\n")
	}

	var failed []scan.CheckRun
	var skipped []scan.CheckRun
	for _, cr := range r.Checks {
		switch cr.Status {
		case scan.StatusError:
			failed = append(failed, cr)
		case scan.StatusSkipped:
			skipped = append(skipped, cr)
		}
	}
	if len(failed) > 0 {
		b.WriteString("\n" + c(yellow, L("errors")+":") + "\n")
		for _, cr := range failed {
			msg := cr.Error
			if !o.Verbose {
				msg, _, _ = strings.Cut(msg, "\n")
			}
			fmt.Fprintf(&b, "  %s: %s\n", cr.ID, msg)
		}
	}
	if o.Verbose {
		if len(skipped) > 0 {
			b.WriteString("\n" + L("skipped") + ":\n")
			for _, cr := range skipped {
				fmt.Fprintf(&b, "  %s: %s\n", cr.ID, cr.Error)
			}
		}
		if len(r.Warnings) > 0 {
			b.WriteString("\n" + L("warnings") + ":\n")
			for _, wmsg := range r.Warnings {
				fmt.Fprintf(&b, "  %s\n", wmsg)
			}
		}
		b.WriteString("\n")
		for _, cr := range r.Checks {
			fmt.Fprintf(&b, "  %-20s %-8s %3d  %s\n", cr.ID, cr.Status, cr.Findings, cr.Duration.Round(time.Millisecond))
			for _, n := range cr.Notes {
				fmt.Fprintf(&b, "      %s\n", c(dim, n))
			}
		}
	} else if len(r.Warnings) > 0 {
		b.WriteString("\n" + c(dim, fmt.Sprintf("%d %s (-v)", len(r.Warnings), L("warnings"))) + "\n")
	}

	b.WriteString("\n")
	worst, any := r.Worst()
	if !any || worst == check.Info {
		b.WriteString(c(green, L("none found")) + "\n")
	} else if worst >= check.Review {
		b.WriteString(L("next accept") + "\n")
	}
	b.WriteString(c(dim, L("not clean")) + "\n")
	_, err := io.WriteString(w, b.String())
	return err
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
