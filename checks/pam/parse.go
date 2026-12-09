package pam

import (
	"strings"
)

// entry is one rule of a PAM configuration file.
type entry struct {
	file    string // guest path of the file
	line    int    // 1-based line number of the rule's first line
	raw     string // the rule as written (continuations joined)
	service string // service name (pam.conf only)
	typ     string // auth, account, password, session ("" for @include)
	silent  bool   // type written with a leading "-": a missing module is ignored
	control string // "required", "sufficient", "[success=1 default=ignore]", "include", ...
	module  string // module path or name; the included file for include/substack
	args    []string
	// include is the included file for "@include x" and the include and
	// substack controls ("" otherwise).
	include string
}

// parse reads the rules of one PAM file. pamConf is true for
// /etc/pam.conf, whose rules start with the service name.
func parse(file string, b []byte, pamConf bool) []entry {
	var out []entry
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		start := i + 1
		ln, more := physical(lines[i])
		// Backslash-newline joins lines, like libpam: a line with a comment
		// ends at the "#" and never continues, so a commented line ending
		// in a backslash cannot hide the next rule from this parser.
		for more && i+1 < len(lines) {
			i++
			var next string
			next, more = physical(lines[i])
			ln += " " + next
		}
		toks := tokens(ln)
		if len(toks) == 0 {
			continue
		}
		e := entry{file: file, line: start, raw: strings.Join(strings.Fields(ln), " ")}
		if pamConf {
			e.service = toks[0]
			toks = toks[1:]
			if len(toks) == 0 {
				continue
			}
		}
		if toks[0] == "@include" {
			if len(toks) > 1 {
				e.include = toks[1]
				e.module = toks[1]
				out = append(out, e)
			}
			continue
		}
		if len(toks) < 3 {
			continue // malformed: PAM ignores it too
		}
		e.typ = strings.ToLower(toks[0])
		if strings.HasPrefix(e.typ, "-") {
			e.silent = true
			e.typ = e.typ[1:]
		}
		e.control = toks[1]
		e.module = toks[2]
		e.args = toks[3:]
		if c := strings.ToLower(e.control); c == "include" || c == "substack" {
			e.include = e.module
		}
		out = append(out, e)
	}
	return out
}

// physical prepares one physical line the way libpam does: everything
// from the first "#" is a comment, and a line without a comment that ends
// in a backslash continues on the next line (more is true).
func physical(s string) (text string, more bool) {
	s = strings.TrimRight(s, "\r")
	if j := strings.IndexByte(s, '#'); j >= 0 {
		return s[:j], false
	}
	if strings.HasSuffix(s, "\\") {
		return strings.TrimSuffix(s, "\\"), true
	}
	return s, false
}

// tokens splits a PAM line into fields. A field starting with "[" runs to
// the matching "]" and may contain spaces ("[success=1 default=ignore]");
// "\]" inside brackets is a literal bracket.
func tokens(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		if s[i] == '[' {
			for i < len(s) && s[i] != ']' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				i++
			}
			if i < len(s) {
				i++ // the closing ]
			}
			// A bracketed argument may continue ("[a b]c").
			for i < len(s) && s[i] != ' ' && s[i] != '\t' {
				i++
			}
		} else {
			for i < len(s) && s[i] != ' ' && s[i] != '\t' {
				i++
			}
		}
		out = append(out, s[start:i])
	}
	return out
}

// mandatory reports whether a control is "required" or "requisite": the
// module's failure fails the stack. Bracketed controls are not counted:
// distributions use them for optional hardware (RHEL smartcard-auth names
// pam_pkcs11.so with default=die although it is rarely installed).
func mandatory(control string) bool {
	c := strings.ToLower(control)
	return c == "required" || c == "requisite"
}
