package shellhistory

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// entry is one command of a history file.
type entry struct {
	cmd  string
	when time.Time // zero when the file keeps no times
	line int       // 1-based line in the part of the file that was read
}

const (
	// maxCmd caps one command (joined continuation lines included), so a
	// file of only backslashes cannot build a huge line.
	maxCmd = 16 << 10
)

var (
	// zshExt is zsh's extended format: ": 1700000000:0;command".
	zshExt = regexp.MustCompile(`^: ?(\d{9,10}):\d+;(.*)$`)
	// bashStamp is the line bash writes before a command when
	// HISTTIMEFORMAT is set: "#1700000000".
	bashStamp = regexp.MustCompile(`^#(\d{9,10})$`)
)

func stamp(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 946684800 { // before 2000: not a time
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

// unmetafy undoes zsh's encoding of bytes it uses internally: the marker
// 0x83 followed by the byte XOR 32. Without this a command with non-ASCII
// characters (or one written to dodge a text search) reads as garbage.
func unmetafy(b []byte) []byte {
	if bytes.IndexByte(b, 0x83) < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == 0x83 && i+1 < len(b) {
			i++
			out = append(out, b[i]^32)
			continue
		}
		out = append(out, b[i])
	}
	return out
}

// continued reports whether a line ends in an unescaped backslash.
func continued(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// parse splits a history file into commands. It knows bash (plain lines,
// optional "#time" lines), zsh (plain or extended, metafied bytes, lines
// continued with a backslash), ash/ksh-style plain files and fish.
func parse(name string, b []byte) []entry {
	if name == "fish_history" {
		return parseFish(b)
	}
	zsh := strings.Contains(name, "zsh") || name == ".zhistory" || bytes.HasPrefix(b, []byte(": 1")) || bytes.Contains(b, []byte("\n: 1"))
	if zsh {
		b = unmetafy(b)
	}
	var out []entry
	var cur strings.Builder
	var when, next time.Time
	start := 0
	flush := func() {
		if c := strings.TrimSpace(cur.String()); c != "" {
			out = append(out, entry{cmd: c, when: when, line: start})
		}
		cur.Reset()
	}
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSuffix(l, "\r")
		if cur.Len() == 0 {
			if m := bashStamp.FindStringSubmatch(l); m != nil {
				next = stamp(m[1])
				continue
			}
			when, next = next, time.Time{}
			if m := zshExt.FindStringSubmatch(l); m != nil {
				when, l = stamp(m[1]), m[2]
			}
			start = i + 1
		}
		if continued(l) && cur.Len() < maxCmd {
			// A backslash at the end of a line joins it with the next, as
			// the shell did when the command was typed.
			cur.WriteString(strings.TrimSuffix(l, "\\"))
			continue
		}
		if cur.Len() < maxCmd {
			cur.WriteString(l)
		}
		flush()
	}
	flush()
	return out
}

// parseFish reads fish's history: "- cmd: text" lines, each followed by
// "  when: time" and optional "  paths:" lists.
func parseFish(b []byte) []entry {
	var out []entry
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSuffix(l, "\r")
		switch {
		case strings.HasPrefix(l, "- cmd: "):
			c := l[len("- cmd: "):]
			if len(c) > maxCmd {
				c = c[:maxCmd]
			}
			// fish writes a newline as \n and a backslash as \\.
			c = strings.NewReplacer(`\\`, `\`, `\n`, "\n").Replace(c)
			if c = strings.TrimSpace(c); c != "" {
				out = append(out, entry{cmd: c, line: i + 1})
			}
		case strings.HasPrefix(l, "  when: ") && len(out) > 0 && out[len(out)-1].when.IsZero():
			out[len(out)-1].when = stamp(strings.TrimSpace(l[len("  when: "):]))
		}
	}
	return out
}
