package githooks

import "strings"

// entry is one variable of a git configuration file.
type entry struct {
	// sec is the section name in lower case ("core"); sub is the
	// subsection as written (`[diff "pdf"]` -> "pdf"); key is the variable
	// name in lower case.
	sec, sub, key string
	val           string
	// line is the line the variable starts on.
	line int
}

// name returns the variable's full name the way `git config --list` shows
// it: "core.pager", "diff.pdf.textconv".
func (e entry) name() string {
	if e.sub != "" {
		return e.sec + "." + e.sub + "." + e.key
	}
	return e.sec + "." + e.key
}

func isKeyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

// parseConfig reads git's configuration syntax: "[section]" and
// `[section "subsection"]` headers (and the old "[section.subsection]"),
// "key = value" lines, values continued with a backslash at the end of the
// line, double-quoted parts with \" \\ \n \t \b, and comments starting with
// "#" or ";". Section and key names are case-insensitive. A header and a
// variable may share a line. What git would refuse is skipped up to the end
// of its line; the rest is still read.
func parseConfig(b []byte) []entry {
	var out []entry
	n := len(b)
	if n >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		b, n = b[3:], n-3
	}
	i, line := 0, 1
	sec, sub := "", ""
	eol := func() {
		for i < n && b[i] != '\n' {
			i++
		}
	}
	for i < n {
		c := b[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#' || c == ';':
			eol()
		case c == '[':
			i++
			start := i
			for i < n && (isKeyChar(b[i]) || b[i] == '.') {
				i++
			}
			head := string(b[start:i])
			s := ""
			for i < n && (b[i] == ' ' || b[i] == '\t') {
				i++
			}
			if i < n && b[i] == '"' {
				i++
				var sb strings.Builder
				for i < n && b[i] != '"' && b[i] != '\n' {
					if b[i] == '\\' && i+1 < n && b[i+1] != '\n' {
						i++
					}
					sb.WriteByte(b[i])
					i++
				}
				if i < n && b[i] == '"' {
					i++
				}
				s = sb.String()
			} else if d := strings.IndexByte(head, '.'); d >= 0 {
				// "[section.subsection]": the subsection is lower-cased.
				head, s = head[:d], strings.ToLower(head[d+1:])
			}
			for i < n && b[i] != ']' && b[i] != '\n' {
				i++
			}
			if i < n && b[i] == ']' {
				i++
			}
			sec, sub = strings.ToLower(head), s
		default:
			start := i
			for i < n && isKeyChar(b[i]) {
				i++
			}
			if i == start {
				eol() // not a variable name
				continue
			}
			e := entry{sec: sec, sub: sub, key: strings.ToLower(string(b[start:i])), line: line}
			for i < n && (b[i] == ' ' || b[i] == '\t') {
				i++
			}
			if i >= n || b[i] != '=' {
				// "key" alone means true.
				e.val = "true"
				if i < n && b[i] != '\n' && b[i] != '\r' && b[i] != '#' && b[i] != ';' {
					eol()
					continue // "key junk": git refuses the line
				}
				out = append(out, e)
				continue
			}
			i++
			for i < n && (b[i] == ' ' || b[i] == '\t') {
				i++
			}
			var v strings.Builder
			quoted := false
			keep := 0 // length of v up to the last character that is not trailing blank space
		value:
			for i < n {
				ch := b[i]
				switch {
				case ch == '\\':
					i++
					if i >= n {
						break value
					}
					switch b[i] {
					case '\n':
						line++
					case '\r':
						if i+1 < n && b[i+1] == '\n' {
							i++
							line++
						}
					case 'n':
						v.WriteByte('\n')
						keep = v.Len()
					case 't':
						v.WriteByte('\t')
						keep = v.Len()
					case 'b':
						v.WriteByte('\b')
						keep = v.Len()
					default:
						v.WriteByte(b[i])
						keep = v.Len()
					}
					i++
				case ch == '"':
					quoted = !quoted
					keep = v.Len()
					i++
				case ch == '\n':
					break value
				case (ch == '#' || ch == ';') && !quoted:
					eol()
					break value
				default:
					v.WriteByte(ch)
					if quoted || (ch != ' ' && ch != '\t' && ch != '\r') {
						keep = v.Len()
					}
					i++
				}
			}
			e.val = v.String()[:keep]
			if sec != "" {
				out = append(out, e)
			}
		}
	}
	return out
}

// boolish reports whether v is one of git's spellings of true or false.
func boolish(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "true", "false", "yes", "no", "on", "off", "0", "1":
		return true
	}
	return false
}

// cmdKind says how git uses the value of a variable that names a program.
type cmdKind int

const (
	notCmd cmdKind = iota
	// kStrict: a program git starts by itself in the middle of ordinary
	// commands (pager, editor, ssh, signing program, filters). It has no
	// reason to start anything in the background.
	kStrict
	// kAlias: "!command" aliases, which people write as small shell
	// scripts.
	kAlias
	// kHelper: credential helpers; "!f() { ...; }; f" is a common form
	// and the text may hold a password.
	kHelper
	// kTransport: an "ext::" remote address, a command by definition.
	kTransport
)

// commandKey says whether the variable e names a program git runs, and
// gives the plain-word description used in findings.
func commandKey(e entry) (cmdKind, string) {
	switch e.sec {
	case "core":
		switch e.key {
		case "pager":
			return kStrict, "the program git pipes its output through (every git log, diff, show)"
		case "editor":
			return kStrict, "the editor git starts for commit messages"
		case "sshcommand":
			return kStrict, "the program git starts instead of ssh at every fetch and push"
		case "fsmonitor":
			if !boolish(e.val) {
				return kStrict, "a program git starts at every status, add and commit"
			}
		case "gitproxy":
			return kStrict, "the program git starts to reach git:// servers"
		case "askpass":
			return kStrict, "the program git starts to ask for a password"
		case "alternaterefscommand":
			return kStrict, "a program git starts when it looks at borrowed objects"
		}
	case "pager":
		if e.sub == "" && !boolish(e.val) {
			return kStrict, "the program git pipes the output of git " + e.key + " through"
		}
	case "sequence":
		if e.key == "editor" {
			return kStrict, "the editor git starts at every interactive rebase"
		}
	case "credential":
		if e.key == "helper" && e.val != "" {
			return kHelper, "the program git asks for passwords at every fetch and push"
		}
	case "alias":
		if (e.sub == "" || e.key == "command") && strings.HasPrefix(strings.TrimSpace(e.val), "!") {
			n := e.key
			if e.sub != "" {
				n = e.sub
			}
			return kAlias, "what runs when someone types git " + n
		}
	case "diff":
		if e.sub == "" && e.key == "external" || e.sub != "" && (e.key == "textconv" || e.key == "command") {
			return kStrict, "a program git starts to compare files"
		}
	case "merge":
		if e.sub != "" && e.key == "driver" {
			return kStrict, "a program git starts to merge files"
		}
	case "filter":
		if e.sub != "" && (e.key == "clean" || e.key == "smudge" || e.key == "process") {
			return kStrict, "a program git passes file contents through at every checkout and add"
		}
	case "gpg":
		if e.key == "program" {
			return kStrict, "the program git starts to sign and to check signatures"
		}
	case "uploadpack":
		if e.key == "packobjectshook" {
			return kStrict, "a program git starts whenever someone fetches from this repository"
		}
	case "sendemail":
		switch e.key {
		case "sendmailcmd", "tocmd", "cccmd", "headercmd":
			return kStrict, "a program git send-email starts"
		case "smtpserver":
			if strings.HasPrefix(strings.TrimSpace(e.val), "/") {
				return kStrict, "the program git send-email starts to send mail"
			}
		}
	case "difftool", "mergetool", "browser", "man", "guitool":
		if e.sub != "" && e.key == "cmd" {
			return kAlias, "the command of the " + e.sec + " " + e.sub
		}
	case "interactive":
		if e.key == "difffilter" {
			return kStrict, "a program git add -p passes every change through"
		}
	case "trailer":
		if e.sub != "" && (e.key == "command" || e.key == "cmd") {
			return kStrict, "a program git starts when it writes a commit message"
		}
	case "imap":
		if e.key == "tunnel" {
			return kStrict, "the program git imap-send starts to reach the mail server"
		}
	case "submodule":
		if e.sub != "" && e.key == "update" && strings.HasPrefix(strings.TrimSpace(e.val), "!") {
			return kAlias, "what runs at git submodule update"
		}
	case "remote":
		if e.sub != "" && (e.key == "url" || e.key == "pushurl") && strings.HasPrefix(strings.TrimSpace(e.val), "ext::") {
			return kTransport, "a command git starts as the connection to the remote " + e.sub
		}
	}
	return notCmd, ""
}
