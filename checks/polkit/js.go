package polkit

import (
	"strings"
)

// A small reader for polkit's JavaScript rule files. It is not a
// JavaScript engine: it splits the text into tokens, folds what can be
// folded without running anything ("Y"+"ES", x["name"], a variable set
// once), finds the functions handed to polkit.addRule and
// polkit.addAdminRule, and for every "return" in them works out under
// which conditions it is reached. What it cannot follow is reported as
// such, never taken for harmless.

type tokKind int

const (
	tIdent tokKind = iota
	tString
	tNumber
	tPunct
	tRegex
)

type token struct {
	kind tokKind
	s    string // identifier, decoded string, number text, operator, regex source
}

func (t token) is(k tokKind, s string) bool { return t.kind == k && t.s == s }
func (t token) punct(s string) bool         { return t.kind == tPunct && t.s == s }
func (t token) ident(s string) bool         { return t.kind == tIdent && t.s == s }

// maxTokens bounds the work on one file. Real rule files have a few
// hundred tokens.
const maxTokens = 200000

var puncts = []string{"===", "!==", "...", "=>", "==", "!=", "&&", "||", "<=", ">=", "++", "--", "+=", "-=", "?."}

func identStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func identPart(c byte) bool { return identStart(c) || (c >= '0' && c <= '9') }

// lex splits JavaScript text into tokens. obf is true when the text uses
// escapes inside identifiers or string literals that hide plain letters
// (\x59, \u0059): nothing honest writes "\x59ES".
func lex(src string) (toks []token, obf, complete bool) {
	i, n := 0, len(src)
	regexOK := func() bool {
		if len(toks) == 0 {
			return true
		}
		l := toks[len(toks)-1]
		switch l.kind {
		case tPunct:
			return l.s != ")" && l.s != "]" && l.s != "}" && l.s != "++" && l.s != "--"
		case tIdent:
			return l.s == "return" || l.s == "typeof" || l.s == "case" || l.s == "in" || l.s == "of"
		}
		return false
	}
	for i < n {
		if len(toks) >= maxTokens {
			return toks, obf, false
		}
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			e := strings.Index(src[i+2:], "*/")
			if e < 0 {
				i = n
			} else {
				i += e + 4
			}
		case c == '<' && strings.HasPrefix(src[i:], "<!--"), c == '-' && strings.HasPrefix(src[i:], "-->") && len(toks) == 0:
			// HTML-style comments are comments in scripts too.
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'' || c == '`':
			var b strings.Builder
			j := i + 1
			for j < n && src[j] != c {
				if src[j] == '\\' && j+1 < n {
					j++
					switch src[j] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case 'x':
						if v, ok := hexVal(src, j+1, 2); ok {
							b.WriteRune(rune(v))
							j += 2
							obf = true
						}
					case 'u':
						if j+1 < n && src[j+1] == '{' {
							e := strings.IndexByte(src[j:], '}')
							if e > 0 {
								if v, ok := hexVal(src, j+2, e-2); ok {
									b.WriteRune(rune(v))
									obf = true
								}
								j += e
							}
						} else if v, ok := hexVal(src, j+1, 4); ok {
							b.WriteRune(rune(v))
							j += 4
							obf = true
						}
					case '\n':
					default:
						if src[j] >= '0' && src[j] <= '7' && src[j] != '0' {
							obf = true
						}
						b.WriteByte(src[j])
					}
					j++
					continue
				}
				if c == '`' && src[j] == '$' && j+1 < n && src[j+1] == '{' {
					obf = true // a template with code in it: not a plain string
				}
				b.WriteByte(src[j])
				j++
			}
			toks = append(toks, token{tString, b.String()})
			i = j + 1
		case c == '/' && regexOK():
			j, class := i+1, false
			for j < n && src[j] != '\n' && (class || src[j] != '/') {
				switch src[j] {
				case '\\':
					j++
				case '[':
					class = true
				case ']':
					class = false
				}
				j++
			}
			if j >= n || src[j] != '/' {
				toks = append(toks, token{tPunct, "/"})
				i++
				break
			}
			re := src[i+1 : j]
			j++
			for j < n && identPart(src[j]) {
				j++
			}
			toks = append(toks, token{tRegex, re})
			i = j
		case identStart(c) || c == '\\':
			var b strings.Builder
			j := i
			for j < n && (identPart(src[j]) || src[j] == '\\') {
				if src[j] == '\\' {
					// \u0059 inside a name.
					obf = true
					if j+1 < n && src[j+1] == 'u' {
						if v, ok := hexVal(src, j+2, 4); ok {
							b.WriteRune(rune(v))
							j += 6
							continue
						}
					}
					j++
					continue
				}
				b.WriteByte(src[j])
				j++
			}
			if j == i {
				j++
			}
			if b.Len() > 0 {
				toks = append(toks, token{tIdent, b.String()})
			}
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < n && (identPart(src[j]) || src[j] == '.') {
				j++
			}
			toks = append(toks, token{tNumber, src[i:j]})
			i = j
		default:
			p := string(c)
			for _, m := range puncts {
				if strings.HasPrefix(src[i:], m) {
					p = m
					break
				}
			}
			toks = append(toks, token{tPunct, p})
			i += len(p)
		}
	}
	return toks, obf, true
}

func hexVal(s string, at, n int) (int, bool) {
	if n <= 0 || n > 6 || at+n > len(s) {
		return 0, false
	}
	v := 0
	for _, c := range []byte(s[at : at+n]) {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | int(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | int(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | int(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

func plainName(s string) bool {
	if s == "" || !identStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !identPart(s[i]) {
			return false
		}
	}
	return true
}

// fold rewrites tokens without running anything: adjacent string
// literals joined by "+", x["name"] into x.name, and names that stand for
// one fixed short expression ("var Y = polkit.Result.YES").
func fold(toks []token) []token {
	for pass := 0; pass < 4; pass++ {
		toks = foldStrings(toks)
		next, changed := foldVars(toks)
		toks = next
		if !changed {
			break
		}
	}
	return foldStrings(toks)
}

func foldStrings(toks []token) []token {
	out := make([]token, 0, len(toks))
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		// ( "abc" ) -> "abc"
		if t.punct("(") && i+2 < len(toks) && toks[i+1].kind == tString && toks[i+2].punct(")") {
			prevCall := len(out) > 0 && (out[len(out)-1].kind == tIdent || out[len(out)-1].punct(")") || out[len(out)-1].punct("]"))
			if !prevCall {
				out = append(out, toks[i+1])
				i += 2
				continue
			}
		}
		out = append(out, t)
		for {
			l := len(out)
			switch {
			// "a" + "b" -> "ab"
			case l >= 3 && out[l-1].kind == tString && out[l-2].punct("+") && out[l-3].kind == tString &&
				(l == 3 || !out[l-4].punct(".")):
				// The next operator must not bind tighter than "+".
				if i+1 < len(toks) && (toks[i+1].punct(".") || toks[i+1].punct("[") || toks[i+1].punct("(")) {
					break
				}
				s := out[l-3].s + out[l-1].s
				out = append(out[:l-3], token{tString, s})
				continue
			// x [ "name" ] -> x . name
			case l >= 4 && out[l-1].punct("]") && out[l-2].kind == tString && out[l-3].punct("[") && plainName(out[l-2].s) &&
				(out[l-4].kind == tIdent || out[l-4].punct(")") || out[l-4].punct("]")) && !keyword(out[l-4]):
				name := out[l-2].s
				out = append(out[:l-3], token{tPunct, "."}, token{tIdent, name})
				continue
			}
			break
		}
	}
	return out
}

func keyword(t token) bool {
	if t.kind != tIdent {
		return false
	}
	switch t.s {
	case "return", "case", "typeof", "in", "of", "else", "do", "void", "delete", "new", "throw":
		return true
	}
	return false
}

// foldVars replaces names declared once with a short fixed expression.
func foldVars(toks []token) ([]token, bool) {
	type def struct {
		expr []token
		n    int // how many times the name is assigned
	}
	defs := map[string]*def{}
	assigned := func(name string) *def {
		d := defs[name]
		if d == nil {
			d = &def{}
			defs[name] = d
		}
		d.n++
		return d
	}
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].kind != tIdent || !toks[i+1].punct("=") || (i > 0 && toks[i-1].punct(".")) {
			if toks[i].kind == tIdent && (toks[i+1].punct("+=") || toks[i+1].punct("-=") || toks[i+1].punct("++") || toks[i+1].punct("--")) && !(i > 0 && toks[i-1].punct(".")) {
				assigned(toks[i].s).n++
			}
			continue
		}
		d := assigned(toks[i].s)
		j, depth := i+2, 0
		for j < len(toks) {
			t := toks[j]
			if t.punct("(") || t.punct("[") || t.punct("{") {
				depth++
			} else if t.punct(")") || t.punct("]") || t.punct("}") {
				if depth == 0 {
					break
				}
				depth--
			} else if depth == 0 && (t.punct(";") || t.punct(",")) {
				break
			}
			j++
		}
		e := toks[i+2 : j]
		simple := len(e) > 0 && len(e) <= 9
		for _, t := range e {
			if t.punct("(") || t.punct("{") || t.punct("=") || t.punct("=>") || t.ident("function") || t.ident(toks[i].s) {
				simple = false
			}
		}
		if simple && (j >= len(toks) || toks[j].punct(";") || toks[j].punct(",") || toks[j].punct("}")) {
			d.expr = e
		} else {
			d.n++ // not a fixed value
		}
	}
	// Function parameters with the same name hide the definition.
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].ident("function") {
			j := i + 1
			for j < len(toks) && !toks[j].punct("(") && j < i+3 {
				j++
			}
			for j++; j < len(toks) && !toks[j].punct(")"); j++ {
				if d := defs[toks[j].s]; d != nil && toks[j].kind == tIdent {
					d.n++
				}
			}
		}
	}
	changed := false
	out := make([]token, 0, len(toks))
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == tIdent {
			if d := defs[t.s]; d != nil && d.n == 1 && d.expr != nil &&
				!(i > 0 && toks[i-1].punct(".")) &&
				!(i+1 < len(toks) && (toks[i+1].punct("=") || toks[i+1].punct(":"))) &&
				!(i > 0 && (toks[i-1].ident("var") || toks[i-1].ident("let") || toks[i-1].ident("const") || toks[i-1].ident("function"))) {
				chain := true // a.b.c needs no parentheses
				for _, e := range d.expr {
					chain = chain && (e.kind == tIdent || e.punct("."))
				}
				if len(d.expr) > 1 && !chain {
					out = append(out, token{tPunct, "("})
					out = append(out, d.expr...)
					out = append(out, token{tPunct, ")"})
				} else {
					out = append(out, d.expr...)
				}
				changed = true
				continue
			}
		}
		out = append(out, t)
	}
	if len(out) > maxTokens {
		return toks, false
	}
	return out, changed
}

// match returns the index of the bracket that closes the one at i, or
// len(toks) when it is never closed.
func match(toks []token, i int) int {
	depth := 0
	for j := i; j < len(toks); j++ {
		t := toks[j]
		if t.kind != tPunct {
			continue
		}
		switch t.s {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return len(toks)
}

// ruleFunc is one function given to polkit.addRule or polkit.addAdminRule.
type ruleFunc struct {
	admin bool
	body  []token
	// loose: the function was not found where it should be, and the whole
	// file is read as its body.
	loose bool
}

// rules finds the rule functions of a file.
func rules(toks []token) (out []ruleFunc, odd bool) {
	found := false
	for i := 0; i+3 < len(toks); i++ {
		if !toks[i].ident("polkit") || !toks[i+1].punct(".") || toks[i+2].kind != tIdent || !toks[i+3].punct("(") {
			continue
		}
		admin := toks[i+2].s == "addAdminRule"
		if !admin && toks[i+2].s != "addRule" {
			continue
		}
		found = true
		end := match(toks, i+3)
		args := toks[i+4 : min(end, len(toks))]
		body, ok := funcBody(args)
		if !ok && len(args) == 1 && args[0].kind == tIdent {
			// polkit.addRule(name): a function declared elsewhere.
			for j := 0; j+2 < len(toks); j++ {
				if toks[j].ident("function") && toks[j+1].ident(args[0].s) && toks[j+2].punct("(") {
					body, ok = funcBody(toks[j:])
					break
				}
				if toks[j].ident(args[0].s) && toks[j+1].punct("=") && j+2 < len(toks) {
					if b, k := funcBody(toks[j+2:]); k {
						body, ok = b, true
						break
					}
				}
			}
		}
		if !ok {
			out = append(out, ruleFunc{admin: admin, body: toks, loose: true})
			odd = true
			continue
		}
		out = append(out, ruleFunc{admin: admin, body: body})
	}
	if !found {
		// Something registers rules in a way that was not recognised
		// (an alias of polkit, a call built at run time).
		for _, t := range toks {
			if t.ident("addRule") || t.ident("addAdminRule") || (t.kind == tString && (t.s == "addRule" || t.s == "addAdminRule")) {
				return []ruleFunc{{admin: t.s == "addAdminRule", body: toks, loose: true}}, true
			}
		}
	}
	return out, odd
}

// funcBody returns the statements of a function expression at the start
// of toks, with its two parameters renamed to "action" and "subject".
func funcBody(toks []token) ([]token, bool) {
	i := 0
	var params []string
	switch {
	case i < len(toks) && toks[i].ident("function"):
		i++
		if i < len(toks) && toks[i].kind == tIdent {
			i++
		}
		if i >= len(toks) || !toks[i].punct("(") {
			return nil, false
		}
		e := match(toks, i)
		params = names(toks[i+1 : min(e, len(toks))])
		i = e + 1
	case i < len(toks) && toks[i].punct("("):
		e := match(toks, i)
		if e+1 >= len(toks) || !toks[e+1].punct("=>") {
			return nil, false
		}
		params = names(toks[i+1 : e])
		i = e + 2
	case i+1 < len(toks) && toks[i].kind == tIdent && toks[i+1].punct("=>"):
		params = []string{toks[i].s}
		i += 2
	default:
		return nil, false
	}
	if i >= len(toks) {
		return nil, false
	}
	var body []token
	if toks[i].punct("{") {
		e := match(toks, i)
		body = toks[i+1 : min(e, len(toks))]
	} else {
		// (a, s) => expression
		body = append([]token{{tIdent, "return"}}, toks[i:]...)
	}
	out := make([]token, len(body))
	copy(out, body)
	for k := range out {
		if out[k].kind != tIdent || (k > 0 && out[k-1].punct(".")) {
			continue
		}
		for pi, p := range params {
			if out[k].s == p && pi < 2 {
				out[k].s = [2]string{"action", "subject"}[pi]
			}
		}
	}
	return out, true
}

func names(toks []token) []string {
	var out []string
	for _, t := range toks {
		if t.kind == tIdent {
			out = append(out, t.s)
		}
	}
	return out
}

// ret is one "return" of a rule function and the conditions it sits
// under.
type ret struct {
	expr  []token
	guard []*cond
}

// returns walks the statements of a function body. nested is true when
// the body holds functions of its own, whose returns are not the rule's.
func returns(body []token) (out []ret, nested bool) {
	var walk func(i, end int, guard []*cond) int
	var stmt func(i, end int, guard []*cond) int
	walk = func(i, end int, guard []*cond) int {
		for i < end {
			i = stmt(i, end, guard)
		}
		return i
	}
	with := func(guard []*cond, c *cond) []*cond {
		g := make([]*cond, len(guard), len(guard)+1)
		copy(g, guard)
		return append(g, c)
	}
	stmt = func(i, end int, guard []*cond) int {
		t := body[i]
		switch {
		case t.punct("{"):
			e := min(match(body[:end], i), end)
			walk(i+1, e, guard)
			return e + 1
		case t.ident("if") && i+1 < end && body[i+1].punct("("):
			e := min(match(body[:end], i+1), end)
			c := parseCond(body[i+2 : e])
			j := e + 1
			if j < end {
				j = stmt(j, end, with(guard, c))
			}
			if j < end && body[j].ident("else") {
				j++
				if j < end {
					j = stmt(j, end, with(guard, &cond{op: opNot, kids: []*cond{c}}))
				}
			}
			return j
		case t.ident("switch") && i+1 < end && body[i+1].punct("("):
			e := min(match(body[:end], i+1), end)
			subj := body[i+2 : e]
			j := e + 1
			if j >= end || !body[j].punct("{") {
				return j
			}
			be := min(match(body[:end], j), end)
			// Each "case X:" is the condition subject == X; cases fall
			// through, so a return is under every label seen so far.
			var labels []*cond
			open := false // a default label is in effect
			k := j + 1
			for k < be {
				switch {
				case body[k].ident("case"):
					m := k + 1
					depth := 0
					for m < be && !(depth == 0 && body[m].punct(":")) {
						if body[m].punct("(") || body[m].punct("[") || body[m].punct("{") {
							depth++
						} else if body[m].punct(")") || body[m].punct("]") || body[m].punct("}") {
							depth--
						} else if body[m].punct("?") {
							depth++ // the ":" of a ?: is not the label's
						}
						m++
					}
					eq := append(append(append([]token{}, subj...), token{tPunct, "==="}), body[k+1:m]...)
					labels = append(labels, parseCond(eq))
					k = m + 1
				case body[k].ident("default") && k+1 < be && body[k+1].punct(":"):
					open = true
					k += 2
				case body[k].ident("break") && !open:
					labels = nil
					k++
				default:
					g := guard
					if !open {
						if len(labels) == 0 {
							g = with(guard, &cond{op: opAtom, atom: atom{never: true}})
						} else {
							g = with(guard, &cond{op: opOr, kids: labels})
						}
					}
					k = stmt(k, be, g)
				}
			}
			return be + 1
		case t.ident("return"):
			j, depth := i+1, 0
			for j < end {
				x := body[j]
				if x.punct("(") || x.punct("[") || x.punct("{") {
					depth++
				} else if x.punct(")") || x.punct("]") || x.punct("}") {
					if depth == 0 {
						break
					}
					depth--
				} else if depth == 0 && x.punct(";") {
					break
				}
				j++
			}
			out = append(out, split(body[i+1:j], guard)...)
			if j < end && body[j].punct(";") {
				j++
			}
			return j
		case t.ident("function") || t.punct("=>"):
			nested = true
			// Skip the nested function: its returns are its own.
			j := i + 1
			for j < end && !body[j].punct("{") && !body[j].punct(";") {
				if body[j].punct("(") {
					j = min(match(body[:end], j), end)
				}
				j++
			}
			if j < end && body[j].punct("{") {
				return min(match(body[:end], j), end) + 1
			}
			return j
		case t.punct("(") || t.punct("["):
			// A call's arguments or an array: no statements in there,
			// except nested functions, which are skipped.
			e := min(match(body[:end], i), end)
			for k := i + 1; k < e; k++ {
				if body[k].ident("function") || body[k].punct("=>") {
					nested = true
				}
			}
			return e + 1
		}
		return i + 1
	}
	walk(0, len(body), nil)
	return out, nested
}

// split takes "c ? a : b" and "c && a" apart, so each value is a return
// of its own under its own condition.
func split(expr []token, guard []*cond) []ret {
	expr = unparen(expr)
	depth := 0
	for i, t := range expr {
		if t.punct("(") || t.punct("[") || t.punct("{") {
			depth++
		} else if t.punct(")") || t.punct("]") || t.punct("}") {
			depth--
		} else if depth == 0 && t.punct("?") {
			// the matching ":" at depth 0
			d, q := 0, 0
			for j := i + 1; j < len(expr); j++ {
				x := expr[j]
				if x.punct("(") || x.punct("[") || x.punct("{") {
					d++
				} else if x.punct(")") || x.punct("]") || x.punct("}") {
					d--
				} else if d == 0 && x.punct("?") {
					q++
				} else if d == 0 && x.punct(":") {
					if q > 0 {
						q--
						continue
					}
					c := parseCond(expr[:i])
					yes := append(append([]*cond{}, guard...), c)
					no := append(append([]*cond{}, guard...), &cond{op: opNot, kids: []*cond{c}})
					return append(split(expr[i+1:j], yes), split(expr[j+1:], no)...)
				}
			}
		}
	}
	// "cond && value": the value is returned when cond holds.
	depth = 0
	last := -1
	for i, t := range expr {
		if t.punct("(") || t.punct("[") || t.punct("{") {
			depth++
		} else if t.punct(")") || t.punct("]") || t.punct("}") {
			depth--
		} else if depth == 0 && t.punct("||") {
			last = -1
			break
		} else if depth == 0 && t.punct("&&") {
			last = i
		}
	}
	if last > 0 && last+1 < len(expr) {
		c := parseCond(expr[:last])
		return split(expr[last+1:], append(append([]*cond{}, guard...), c))
	}
	return []ret{{expr: expr, guard: guard}}
}

func unparen(e []token) []token {
	for len(e) >= 2 && e[0].punct("(") && match(e, 0) == len(e)-1 {
		e = e[1 : len(e)-1]
	}
	return e
}

// answers polkit understands, by the name in polkit.Result and by the
// string behind it.
var resultNames = map[string]string{
	"YES": "yes", "NO": "no", "AUTH_SELF": "auth_self", "AUTH_SELF_KEEP": "auth_self_keep",
	"AUTH_ADMIN": "auth_admin", "AUTH_ADMIN_KEEP": "auth_admin_keep", "NOT_HANDLED": "",
}

// value classifies what a return hands back: a fixed answer ("yes", "no",
// ..., "" for "not handled"), a list of identities (admin rules), or
// something computed.
type value struct {
	fixed   bool
	answer  string
	list    []string // string elements of an array literal
	isList  bool
	partial bool // the array holds things that are not string literals
}

func classify(expr []token) value {
	e := unparen(expr)
	switch {
	case len(e) == 0:
		return value{fixed: true}
	case len(e) == 1 && e[0].kind == tIdent && (e[0].s == "null" || e[0].s == "undefined" || e[0].s == "false"):
		return value{fixed: true}
	case len(e) == 2 && e[0].ident("void"):
		return value{fixed: true}
	case len(e) == 1 && e[0].kind == tString:
		s := strings.ToLower(strings.TrimSpace(e[0].s))
		for _, v := range resultNames {
			if s == v {
				return value{fixed: true, answer: v}
			}
		}
		// polkit takes any other string for an error: no answer.
		return value{fixed: true}
	case len(e) == 5 && e[0].ident("polkit") && e[1].punct(".") && e[2].ident("Result") && e[3].punct(".") && e[4].kind == tIdent:
		if v, ok := resultNames[e[4].s]; ok {
			return value{fixed: true, answer: v}
		}
		return value{} // polkit.Result.<unknown>: undefined, but do not trust it
	case e[0].punct("[") && match(e, 0) == len(e)-1:
		v := value{isList: true, fixed: true}
		for i := 1; i < len(e)-1; i++ {
			switch {
			case e[i].kind == tString:
				v.list = append(v.list, e[i].s)
			case e[i].punct(","):
			default:
				v.partial = true
			}
		}
		return v
	}
	return value{}
}

// spawns returns the commands of polkit.spawn([...]) calls: the string
// literals of the array, and whether the program (first element) is one.
type spawn struct {
	argv    []string
	literal bool
}

func spawns(toks []token) []spawn {
	var out []spawn
	for i := 0; i+3 < len(toks); i++ {
		if !toks[i].punct(".") || !toks[i+1].ident("spawn") || !toks[i+2].punct("(") {
			continue
		}
		e := min(match(toks, i+2), len(toks))
		args := unparen(toks[i+3 : e])
		s := spawn{}
		if len(args) > 0 && args[0].punct("[") {
			in := args[1:min(match(args, 0), len(args))]
			depth := 0
			first := true
			for k, t := range in {
				if t.punct("(") || t.punct("[") || t.punct("{") {
					depth++
				} else if t.punct(")") || t.punct("]") || t.punct("}") {
					depth--
				}
				if depth != 0 {
					continue
				}
				if t.kind == tString && (k == 0 || in[k-1].punct(",")) && (k+1 == len(in) || in[k+1].punct(",")) {
					s.argv = append(s.argv, t.s)
					if first {
						s.literal = true
					}
				} else if !t.punct(",") && len(s.argv) > 0 && (k == 0 || in[k-1].punct(",")) {
					s.argv = append(s.argv, "…")
				}
				if !t.punct(",") {
					first = false
				}
			}
		}
		out = append(out, s)
	}
	return out
}
