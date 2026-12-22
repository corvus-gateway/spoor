package eventhooks

import (
	"regexp"
	"strings"
)

// simple is one simple command of a shell text: the words of the command
// and the files its redirections write to.
type simple struct {
	argv []string
	// writes are redirection targets that are written (">" and ">>").
	writes []redirect
	// opaque is set when the command holds something the parser does not
	// follow (a here-document that expands commands).
	opaque bool
	// piped is set when the command reads the output of the one before it.
	piped bool
}

type redirect struct {
	target string
	append bool
}

// shParser splits shell text into simple commands. It is not a shell: it
// knows quoting, command substitution, redirections, here-documents, case
// patterns and function definitions well enough to say which programs a
// short hook script starts. Whatever it does not understand ends up as a
// command with an unknown program, which callers treat as "does something".
type shParser struct {
	s     string
	i     int
	cmds  []simple
	funcs map[string]bool
	// pending here-documents, read after the next newline.
	heredocs []*heredoc
	depth    int
	// noArithEnd is set once a search for "))" failed: the position only
	// moves forward, so every later search fails too.
	noArithEnd bool
}

type heredoc struct {
	delim  string
	quoted bool
	strip  bool // "<<-"
	cmd    int  // index in cmds of the command it belongs to, -1 if not flushed yet
}

// maxShellDepth bounds nested command substitutions.
const maxShellDepth = 40

// parseShell returns the simple commands of a shell text and the names of
// the functions it defines.
func parseShell(text string) ([]simple, map[string]bool) {
	p := &shParser{s: text, funcs: map[string]bool{}}
	p.list(0)
	// Something closed that was never opened: keep reading, so nothing
	// after a stray ")" is skipped.
	for p.i < len(p.s) {
		p.i++
		p.list(0)
	}
	return p.cmds, p.funcs
}

// state of the command being read by one call of list.
type cmdState struct {
	cur    simple
	word   strings.Builder
	inWord bool
	quoted bool // the word being read has a quoted or escaped part
	// lead counts the control words the command starts with. It is kept
	// as the words arrive, so that a long command is not scanned again
	// for every word.
	lead     int
	redir    int // 0 none, 1 next word is a write target, 2 append target, 3 a read target
	caseNest int
	pattern  bool // at a case pattern
	pendDocs []*heredoc
}

// list reads commands until an unmatched terminator (')' or '`') or the
// end of the text. The terminator is not consumed.
func (p *shParser) list(term byte) {
	p.depth++
	defer func() { p.depth-- }()
	st := &cmdState{}
	endWord := func() {
		if !st.inWord {
			return
		}
		w := st.word.String()
		quoted := st.quoted
		st.word.Reset()
		st.inWord, st.quoted = false, false
		if quoted && st.redir == 0 && shellKeywords[w] && st.lead == len(st.cur.argv) {
			// A quoted keyword ('case', "function") is an ordinary word to
			// the shell, so the text around it does not have the structure
			// this parser would read into it.
			st.cur.opaque = true
			w = "'" + w + "'"
		}
		switch st.redir {
		case 1, 2:
			st.cur.writes = append(st.cur.writes, redirect{target: w, append: st.redir == 2})
		case 3:
		default:
			if st.lead == len(st.cur.argv) && controlWords[w] {
				st.lead++
			}
			st.cur.argv = append(st.cur.argv, w)
			if rest := st.cur.argv[st.lead:]; len(rest) == 3 && w == "in" && rest[0] == "case" {
				st.caseNest++
				st.pattern = true
			}
		}
		st.redir = 0
	}
	flush := func() {
		endWord()
		st.redir = 0
		piped := st.cur.piped
		if len(st.cur.argv) > 0 || len(st.cur.writes) > 0 || st.cur.opaque {
			piped = false
			if len(st.cur.argv) >= 2 && st.cur.argv[0] == "function" {
				p.funcs[st.cur.argv[1]] = true
			}
			p.cmds = append(p.cmds, st.cur)
			for _, d := range st.pendDocs {
				d.cmd = len(p.cmds) - 1
			}
		}
		st.pendDocs = nil
		// A pipe sign followed by a line end: the next command is the reader.
		st.cur = simple{piped: piped}
		st.lead = 0
	}
	if p.depth > maxShellDepth {
		// Give up on the nesting: record an opaque command and skip.
		p.cmds = append(p.cmds, simple{opaque: true})
		p.i = len(p.s)
		return
	}
	for p.i < len(p.s) {
		if st.pattern {
			p.skipPattern(st)
			continue
		}
		c := p.s[p.i]
		switch {
		case c == '\\':
			if p.i+1 < len(p.s) && p.s[p.i+1] == '\n' {
				p.i += 2
				continue
			}
			if p.i+1 >= len(p.s) {
				p.i++ // a backslash at the very end escapes nothing
				continue
			}
			st.word.WriteByte(p.s[p.i+1])
			st.inWord, st.quoted = true, true
			p.i += 2
		case c == '\'':
			j := strings.IndexByte(p.s[p.i+1:], '\'')
			if j < 0 {
				st.word.WriteString(p.s[p.i+1:])
				p.i = len(p.s)
			} else {
				st.word.WriteString(p.s[p.i+1 : p.i+1+j])
				p.i += j + 2
			}
			st.inWord, st.quoted = true, true
		case c == '"':
			p.i++
			st.inWord, st.quoted = true, true
			p.dquote(&st.word)
		case c == '$' && p.i+1 < len(p.s) && p.s[p.i+1] == '{':
			st.inWord = true
			p.i += 2
			st.word.WriteString("${")
			p.param(&st.word)
		case c == '$' && p.i+1 < len(p.s) && p.s[p.i+1] == '(':
			st.inWord = true
			if p.i+2 < len(p.s) && p.s[p.i+2] == '(' {
				p.i++
				if p.arith(false) {
					st.word.WriteString("0")
					continue
				}
				p.i--
			}
			p.i += 2
			p.list(')')
			p.i++ // the ")"
			st.word.WriteString(substMark)
		case c == '`':
			if term == '`' {
				flush()
				return
			}
			st.inWord = true
			p.i++
			p.list('`')
			p.i++
			st.word.WriteString(substMark)
		case c == ')':
			if term == ')' {
				flush()
				return
			}
			// A subshell closing.
			flush()
			p.i++
		case c == '$' && p.i+1 < len(p.s) && p.s[p.i+1] == '\'':
			// $'...' (ANSI-C quoting): a backslash escapes the next
			// character, also a quote.
			st.inWord, st.quoted = true, true
			for p.i += 2; p.i < len(p.s) && p.s[p.i] != '\''; p.i++ {
				if p.s[p.i] == '\\' && p.i+1 < len(p.s) {
					p.i++
				}
				st.word.WriteByte(p.s[p.i])
			}
			p.i++
		case c == '(' && !st.inWord && p.i+1 < len(p.s) && p.s[p.i+1] == '(' && p.commandStart(st) && p.arith(true):
			// "(( x << 3 ))" is arithmetic, not a subshell with a
			// here-document.
			st.cur.argv = append(st.cur.argv, "let")
		case c == '(':
			// "name()" defines a function; anything else opens a subshell.
			endWord()
			j := p.i + 1
			for j < len(p.s) && (p.s[j] == ' ' || p.s[j] == '\t') {
				j++
			}
			if n := len(st.cur.argv); j < len(p.s) && p.s[j] == ')' && (n == 1 || n == 2 && st.cur.argv[0] == "function") && len(st.cur.writes) == 0 {
				p.funcs[st.cur.argv[n-1]] = true
				st.cur = simple{}
				st.lead = 0
				p.i = j + 1
				continue
			}
			flush()
			p.i++
		case c == '\n':
			flush()
			p.i++
			p.readHeredocs()
		case c == ';':
			flush()
			p.i++
			if p.i < len(p.s) && p.s[p.i] == ';' {
				p.i++
				if p.i < len(p.s) && p.s[p.i] == '&' {
					p.i++
				}
				if st.caseNest > 0 {
					st.pattern = true
				}
			}
		case c == '|':
			flush()
			p.i++
			if p.i < len(p.s) && p.s[p.i] == '|' {
				p.i++ // "||"
			} else {
				st.cur.piped = true
				if p.i < len(p.s) && p.s[p.i] == '&' {
					p.i++ // "|&"
				}
			}
		case c == '&':
			if p.i+1 < len(p.s) && p.s[p.i+1] == '>' {
				// "&> file" writes both outputs to the file.
				endWord()
				p.i += 2
				st.redir = 1
				if p.i < len(p.s) && p.s[p.i] == '>' {
					p.i++
					st.redir = 2
				}
				continue
			}
			flush()
			p.i++
		case c == '>' || c == '<':
			p.redirect(st, endWord)
		case c == '#' && !st.inWord:
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
			p.i++
		default:
			st.word.WriteByte(c)
			st.inWord = true
			p.i++
			// "esac" closes a case statement.
			if st.caseNest > 0 && !st.quoted && st.word.String() == "esac" && len(st.cur.argv) == 0 && p.wordEnds() {
				st.caseNest--
				st.word.Reset()
				st.inWord = false
			}
		}
	}
	flush()
}

// commandStart reports whether no word of the current command has been
// read yet (control words such as "if" and "while" aside).
func (p *shParser) commandStart(st *cmdState) bool {
	return st.lead == len(st.cur.argv)
}

// arithRe matches what is plainly arithmetic: an assignment or increment
// of a variable, or a comparison of two simple operands.
var arithRe = regexp.MustCompile(`^\s*((\+\+|--)?[A-Za-z_][A-Za-z0-9_]*\s*(\+\+|--|(<<|>>|[-+*/%&|^])?=[^=])|(\$[#?]|\$?\{?#?[A-Za-z0-9_]+\}?)\s*(==|!=|<=|>=|<|>|[-+*/%])\s*(\$[#?]|\$?\{?#?[A-Za-z0-9_]+\}?)\s*$)`)

// arithPathRe matches something that looks like a path, which arithmetic
// does not hold.
var arithPathRe = regexp.MustCompile(`/\s*[A-Za-z._~]|[.~]/`)

// arith skips an arithmetic expression "((...))" at the current position
// (which is at its first parenthesis). Command substitutions inside it are
// read as commands. It returns false, leaving the position alone, when
// there is no closing "))".
//
// command is set for "((...))" used as a command: a POSIX shell without
// arithmetic commands (dash) runs that as two nested subshells, so unless
// the text is plainly arithmetic it is read as commands, on its own, so
// that a "<<" in it cannot swallow the lines that follow.
func (p *shParser) arith(command bool) bool {
	if p.noArithEnd {
		return false
	}
	j := strings.Index(p.s[p.i:], "))")
	if j < 0 {
		p.noArithEnd = true
		return false
	}
	text := p.s[p.i+2 : p.i+j]
	p.i += j + 2
	switch {
	case p.depth >= maxShellDepth:
		p.cmds = append(p.cmds, simple{opaque: true})
	case command && (!arithRe.MatchString(text) || strings.ContainsAny(text, ";|&\n") || arithPathRe.MatchString(text)):
		sub := &shParser{s: text, funcs: p.funcs, depth: p.depth}
		sub.list(0)
		for sub.i < len(sub.s) {
			sub.i++
			sub.list(0)
		}
		p.cmds = append(p.cmds, sub.cmds...)
	case !strings.Contains(text, "$(") && !strings.Contains(text, "`"):
	case strings.ContainsAny(text, "\"'"):
		p.cmds = append(p.cmds, simple{opaque: true})
	default:
		sub := &shParser{s: text + "\"", funcs: p.funcs, depth: p.depth}
		var w strings.Builder
		sub.dquote(&w)
		p.cmds = append(p.cmds, sub.cmds...)
	}
	return true
}

// substMark stands for the output of a command substitution inside a word.
const substMark = "$()"

// wordEnds reports whether the word being read ends at the current
// position.
func (p *shParser) wordEnds() bool {
	if p.i >= len(p.s) {
		return true
	}
	return strings.IndexByte(" \t\r\n;&|)", p.s[p.i]) >= 0
}

// skipPattern skips a case pattern up to and including its ")", or reads
// the "esac" that ends the statement.
func (p *shParser) skipPattern(st *cmdState) {
	for p.i < len(p.s) && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
		p.i++
	}
	if strings.HasPrefix(p.s[p.i:], "esac") {
		p.i += 4
		if p.wordEnds() {
			st.pattern = false
			st.caseNest--
			return
		}
	}
	if p.i < len(p.s) && p.s[p.i] == '#' {
		for p.i < len(p.s) && p.s[p.i] != '\n' {
			p.i++
		}
		return
	}
	if p.i < len(p.s) && p.s[p.i] == '(' {
		p.i++
	}
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ')':
			p.i++
			st.pattern = false
			return
		case '\\':
			p.i++
		case '\'':
			if j := strings.IndexByte(p.s[p.i+1:], '\''); j >= 0 {
				p.i += j + 1
			}
		case '"':
			// Substitutions in a quoted pattern are run by the shell.
			var w strings.Builder
			p.i++
			p.dquote(&w)
			continue
		case '`':
			p.i++
			p.list('`')
		case '$':
			var w strings.Builder
			if p.i+1 < len(p.s) && p.s[p.i+1] == '(' {
				// "$(cmd)" in a pattern is run when the pattern is tried.
				p.i += 2
				p.list(')')
			} else if p.i+1 < len(p.s) && p.s[p.i+1] == '{' {
				p.i += 2
				p.param(&w)
				continue
			}
		}
		p.i++
	}
	st.pattern = false
}

// dquote reads a double-quoted string (the opening quote already
// consumed), following command substitutions inside it.
func (p *shParser) dquote(w *strings.Builder) {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return
		case c == '\\' && p.i+1 < len(p.s):
			if p.s[p.i+1] != '\n' {
				w.WriteByte(p.s[p.i+1])
			}
			p.i += 2
		case c == '$' && p.i+1 < len(p.s) && p.s[p.i+1] == '{':
			p.i += 2
			w.WriteString("${")
			p.param(w)
		case c == '$' && p.i+1 < len(p.s) && p.s[p.i+1] == '(':
			if p.i+2 < len(p.s) && p.s[p.i+2] == '(' {
				p.i++
				if p.arith(false) {
					w.WriteString("0")
					continue
				}
				p.i--
			}
			p.i += 2
			p.list(')')
			p.i++
			w.WriteString(substMark)
		case c == '`':
			p.i++
			p.list('`')
			p.i++
			w.WriteString(substMark)
		default:
			w.WriteByte(c)
			p.i++
		}
	}
}

// param reads a parameter expansion "${...}" (the "${" already consumed)
// up to its closing brace. Operators such as "<<" and "#" are plain text
// inside it; command substitutions in it are read as commands.
func (p *shParser) param(w *strings.Builder) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxShellDepth {
		p.cmds = append(p.cmds, simple{opaque: true})
		p.i = len(p.s)
		return
	}
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '}':
			w.WriteByte(c)
			p.i++
			return
		case c == '\\' && p.i+1 < len(p.s):
			w.WriteByte(p.s[p.i+1])
			p.i += 2
		case c == '\'':
			j := strings.IndexByte(p.s[p.i+1:], '\'')
			if j < 0 {
				w.WriteString(p.s[p.i+1:])
				p.i = len(p.s)
			} else {
				w.WriteString(p.s[p.i+1 : p.i+1+j])
				p.i += j + 2
			}
		case c == '"':
			p.i++
			p.dquote(w)
		case c == '$' && p.i+1 < len(p.s) && p.s[p.i+1] == '{':
			p.i += 2
			w.WriteString("${")
			p.param(w)
		case c == '$' && p.i+1 < len(p.s) && p.s[p.i+1] == '(':
			if p.i+2 < len(p.s) && p.s[p.i+2] == '(' {
				p.i++
				if p.arith(false) {
					w.WriteString("0")
					continue
				}
				p.i--
			}
			p.i += 2
			p.list(')')
			p.i++
			w.WriteString(substMark)
		case c == '`':
			p.i++
			p.list('`')
			p.i++
			w.WriteString(substMark)
		default:
			w.WriteByte(c)
			p.i++
		}
	}
}

// word reads one shell word made of plain text and quoted parts (as a
// here-document delimiter is) and returns it without its quotes.
func (p *shParser) word() (text string, quoted bool) {
	var w strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case strings.IndexByte(" \t\r\n;&|<>()", c) >= 0:
			return w.String(), quoted
		case c == '\\':
			quoted = true
			if p.i+1 < len(p.s) {
				w.WriteByte(p.s[p.i+1])
			}
			p.i += 2
		case c == '\'' || c == '"':
			quoted = true
			j := strings.IndexByte(p.s[p.i+1:], c)
			if j < 0 {
				w.WriteString(p.s[p.i+1:])
				p.i = len(p.s)
			} else {
				w.WriteString(p.s[p.i+1 : p.i+1+j])
				p.i += j + 2
			}
		default:
			w.WriteByte(c)
			p.i++
		}
	}
	if p.i > len(p.s) {
		p.i = len(p.s)
	}
	return w.String(), quoted
}

// redirect reads a redirection operator at the current position.
func (p *shParser) redirect(st *cmdState, endWord func()) {
	c := p.s[p.i]
	// A number right before the operator is a file descriptor, not a word.
	if st.inWord && isDigits(st.word.String()) {
		st.word.Reset()
		st.inWord = false
	}
	// "<(cmd)" and ">(cmd)" run a command.
	if p.i+1 < len(p.s) && p.s[p.i+1] == '(' {
		st.inWord = true
		p.i += 2
		p.list(')')
		p.i++
		st.word.WriteString(substMark)
		return
	}
	endWord()
	if c == '<' {
		switch {
		case strings.HasPrefix(p.s[p.i:], "<<<"):
			p.i += 3 // here-string: the next word is data
			st.redir = 3
		case strings.HasPrefix(p.s[p.i:], "<<"):
			p.i += 2
			d := &heredoc{cmd: -1}
			if p.i < len(p.s) && p.s[p.i] == '-' {
				d.strip = true
				p.i++
			}
			for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
				p.i++
			}
			// The delimiter is a word: quoted parts may hold spaces.
			d.delim, d.quoted = p.word()
			p.heredocs = append(p.heredocs, d)
			st.pendDocs = append(st.pendDocs, d)
		default:
			p.i++
			if p.i < len(p.s) && p.s[p.i] == '&' {
				p.i++
			}
			st.redir = 3
		}
		return
	}
	p.i++
	st.redir = 1
	if p.i < len(p.s) && p.s[p.i] == '>' {
		p.i++
		st.redir = 2
	} else if p.i < len(p.s) && p.s[p.i] == '|' {
		p.i++
	}
	if p.i < len(p.s) && p.s[p.i] == '&' {
		// ">&2", ">&-": a file descriptor; ">&file" writes the file.
		j := p.i + 1
		for j < len(p.s) && (p.s[j] >= '0' && p.s[j] <= '9' || p.s[j] == '-') {
			j++
		}
		if j > p.i+1 && (j == len(p.s) || strings.IndexByte(" \t\r\n;&|)<>", p.s[j]) >= 0) {
			p.i = j
			st.redir = 0
			return
		}
		p.i++
	}
}

// readHeredocs skips the bodies of the here-documents announced on the
// line that just ended. A body that expands commands marks its command as
// opaque.
func (p *shParser) readHeredocs() {
	docs := p.heredocs
	p.heredocs = nil
	for _, d := range docs {
		if d.delim == "" {
			continue
		}
		var body strings.Builder
		for p.i < len(p.s) {
			end := strings.IndexByte(p.s[p.i:], '\n')
			line := p.s[p.i:]
			if end >= 0 {
				line = p.s[p.i : p.i+end]
				p.i += end + 1
			} else {
				p.i = len(p.s)
			}
			t := strings.TrimSuffix(line, "\r")
			if d.strip {
				t = strings.TrimLeft(t, "\t")
			}
			if t == d.delim {
				break
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		text := body.String()
		if d.quoted || !strings.Contains(text, "$(") && !strings.Contains(text, "`") {
			continue // plain text
		}
		// The body expands commands. Without quote characters in it, it
		// reads like the inside of a double-quoted string; otherwise the
		// command is marked as one the parser did not follow.
		if strings.ContainsAny(text, "\"'") || p.depth >= maxShellDepth {
			if d.cmd >= 0 && d.cmd < len(p.cmds) {
				p.cmds[d.cmd].opaque = true
			} else {
				// Its command is not complete yet (the line ended inside
				// a substitution).
				p.cmds = append(p.cmds, simple{opaque: true})
			}
			continue
		}
		sub := &shParser{s: text + "\"", funcs: p.funcs, depth: p.depth}
		var w strings.Builder
		sub.dquote(&w)
		p.cmds = append(p.cmds, sub.cmds...)
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// controlWords start or join compound commands; the command proper follows
// them.
var controlWords = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true, "done": true, "while": true, "until": true, "!": true, "{": true, "}": true, "time": true, "esac": true}

// shellKeywords are the words that give shell text its structure when
// they are written without quotes.
var shellKeywords = map[string]bool{"case": true, "in": true, "esac": true, "function": true, "for": true, "select": true, "[[": true,
	"if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true, "done": true, "while": true, "until": true, "!": true, "{": true, "}": true, "time": true}

// strip removes leading control words and VAR=value assignments from a
// command. It returns the remaining words and the assignments.
func strip(argv []string) (rest []string, assigns []string) {
	i := 0
	for i < len(argv) {
		w := argv[i]
		if controlWords[w] {
			i++
			continue
		}
		if w == "function" && len(assigns) == 0 && i+1 < len(argv) {
			// "function name { command": the command follows the name.
			i += 2
			continue
		}
		if isAssignment(w) {
			assigns = append(assigns, w)
			i++
			continue
		}
		break
	}
	return argv[i:], assigns
}

// isAssignment reports whether w is a shell variable assignment
// ("NAME=value", "NAME+=value").
func isAssignment(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	name := strings.TrimSuffix(w[:eq], "+")
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
