package polkit

import (
	"sort"
	"strings"
)

// Conditions of a rule ("action.id == X && subject.isInGroup(G)") are
// reduced to the two questions that matter: which requests does this let
// through (what), and whose (who).

type condOp int

const (
	opAtom condOp = iota
	opAnd
	opOr
	opNot
)

type cond struct {
	op   condOp
	kids []*cond
	atom atom
}

// atom is one test without && or ||.
type atom struct {
	never  bool // false, 0: cannot hold
	always bool // true: always holds
	// neutral: a test that says nothing about who or what (subject.local,
	// subject.active); it and its opposite can both hold.
	neutral bool

	// what
	actExact   []string // action.id == "..."
	actPattern []string // prefix, substring or regular expression on action.id
	actOther   bool     // some other test of the request (action.lookup, ...)
	// who
	users    []string
	groups   []string
	whoOther bool // some other test of the caller

	// neg: the test is the opposite ("!=", "== -1").
	neg bool
	// opaque: a test that involves neither the request nor the caller in
	// a way that was understood (a variable, the clock, a program's
	// output).
	opaque bool
}

// term is one way for a condition to hold: all of these at once.
type term struct {
	actExact   []string
	actPattern []string
	actOther   bool
	actExcept  []string
	users      []string
	groups     []string
	whoOther   bool
	whoExcept  []string
	opaque     bool
}

const maxTerms = 128

// parseCond parses the tokens between the parentheses of an if.
func parseCond(toks []token) *cond {
	p := &condParser{toks: toks}
	c := p.or()
	if p.i < len(p.toks) {
		// Something was left over: do not pretend to understand it.
		return &cond{op: opAtom, atom: mixedAtom(toks)}
	}
	return c
}

type condParser struct {
	toks []token
	i    int
}

func (p *condParser) or() *cond {
	c := p.and()
	for p.i < len(p.toks) && p.toks[p.i].punct("||") {
		p.i++
		c = &cond{op: opOr, kids: []*cond{c, p.and()}}
	}
	return c
}

func (p *condParser) and() *cond {
	c := p.unary()
	for p.i < len(p.toks) && p.toks[p.i].punct("&&") {
		p.i++
		c = &cond{op: opAnd, kids: []*cond{c, p.unary()}}
	}
	return c
}

func (p *condParser) unary() *cond {
	if p.i < len(p.toks) && p.toks[p.i].punct("!") {
		p.i++
		return &cond{op: opNot, kids: []*cond{p.unary()}}
	}
	if p.i < len(p.toks) && p.toks[p.i].punct("(") {
		e := p.i + match(p.toks[p.i:], 0)
		// A group only when the whole operand is in the parentheses.
		if e < len(p.toks) && (e+1 == len(p.toks) || p.toks[e+1].punct("&&") || p.toks[e+1].punct("||") || p.toks[e+1].punct(")")) {
			in := parseCond(p.toks[p.i+1 : e])
			p.i = e + 1
			return in
		}
	}
	// An atom: up to the next && or || outside brackets.
	start, depth := p.i, 0
	for p.i < len(p.toks) {
		t := p.toks[p.i]
		if t.punct("(") || t.punct("[") || t.punct("{") {
			depth++
		} else if t.punct(")") || t.punct("]") || t.punct("}") {
			if depth == 0 {
				break
			}
			depth--
		} else if depth == 0 && (t.punct("&&") || t.punct("||")) {
			break
		}
		p.i++
	}
	if p.i == start {
		p.i++ // never loop on a stray token
		return &cond{op: opAtom, atom: atom{opaque: true}}
	}
	return &cond{op: opAtom, atom: readAtom(p.toks[start:p.i])}
}

func mentions(toks []token, name string) bool {
	for i, t := range toks {
		if t.ident(name) && !(i > 0 && toks[i-1].punct(".")) {
			return true
		}
	}
	return false
}

// mixedAtom is the atom for text that was not understood: it restricts in
// an unknown way whatever it mentions.
func mixedAtom(toks []token) atom {
	a := atom{actOther: mentions(toks, "action"), whoOther: mentions(toks, "subject")}
	if !a.actOther && !a.whoOther {
		a.opaque = true
	}
	return a
}

func seq(toks []token, at int, words ...string) bool {
	if at < 0 || at+len(words) > len(toks) {
		return false
	}
	for k, w := range words {
		t := toks[at+k]
		if (t.kind != tIdent && t.kind != tPunct) || t.s != w {
			return false
		}
	}
	return true
}

func isEq(t token) bool  { return t.punct("==") || t.punct("===") }
func isNeq(t token) bool { return t.punct("!=") || t.punct("!==") }

// indexTest reads what follows x.indexOf(y): "== 0" (starts with),
// "!= -1", ">= 0", "> -1" (contains), "== -1", "< 0" (does not contain).
// kind: "prefix", "has", "not", or "" when it is something else.
func indexTest(rest []token) string {
	num := func(ts []token) (string, bool) {
		if len(ts) == 1 && ts[0].kind == tNumber {
			return ts[0].s, true
		}
		if len(ts) == 2 && ts[0].punct("-") && ts[1].kind == tNumber {
			return "-" + ts[1].s, true
		}
		return "", false
	}
	if len(rest) < 2 || rest[0].kind != tPunct {
		return ""
	}
	n, ok := num(rest[1:])
	if !ok {
		return ""
	}
	op := rest[0].s
	switch {
	case (op == "==" || op == "===") && n == "0":
		return "prefix"
	case (op == "!=" || op == "!==") && n == "-1", op == ">=" && n == "0", op == ">" && n == "-1":
		return "has"
	case (op == "==" || op == "===") && n == "-1", op == "<" && n == "0":
		return "not"
	}
	return ""
}

// strList returns the string literals of an array literal at toks[0:],
// and the index after it.
func strList(toks []token) ([]string, int, bool) {
	if len(toks) == 0 || !toks[0].punct("[") {
		return nil, 0, false
	}
	e := match(toks, 0)
	if e >= len(toks) {
		return nil, 0, false
	}
	var out []string
	for _, t := range toks[1:e] {
		switch {
		case t.kind == tString:
			out = append(out, t.s)
		case t.punct(","):
		default:
			return nil, 0, false
		}
	}
	return out, e + 1, len(out) > 0
}

// truthTail strips "== true" / "=== true" and reports "== false".
func truthTail(toks []token) ([]token, bool) {
	if n := len(toks); n >= 2 && toks[n-1].kind == tIdent && (toks[n-1].s == "true" || toks[n-1].s == "false") && (isEq(toks[n-2]) || isNeq(toks[n-2])) {
		neg := (toks[n-1].s == "false") == isEq(toks[n-2])
		return toks[:n-2], neg
	}
	return toks, false
}

// readAtom classifies one test.
func readAtom(toks []token) atom {
	toks = unparen(toks)
	toks, neg := truthTail(toks)
	toks = unparen(toks)
	a := readPlain(toks)
	if neg {
		a.neg = !a.neg
	}
	return a
}

func readPlain(toks []token) atom {
	n := len(toks)
	if n == 1 && toks[0].kind == tIdent && toks[0].s == "true" || n == 1 && toks[0].kind == tNumber && toks[0].s != "0" {
		return atom{always: true}
	}
	if n == 1 && (toks[0].ident("false") || toks[0].ident("null") || toks[0].ident("undefined") || toks[0].is(tNumber, "0")) {
		return atom{never: true}
	}
	if n == 1 && toks[0].kind == tString {
		if toks[0].s == "" {
			return atom{never: true}
		}
		return atom{always: true}
	}
	act, sub := mentions(toks, "action"), mentions(toks, "subject")
	if !act && !sub {
		return atom{opaque: true}
	}
	if act && sub {
		return mixedAtom(toks)
	}

	// X == "literal" and "literal" == X
	var lhs []token
	lit, haveLit, negCmp := "", false, false
	if n >= 3 && toks[n-1].kind == tString && (isEq(toks[n-2]) || isNeq(toks[n-2])) {
		lhs, lit, haveLit, negCmp = toks[:n-2], toks[n-1].s, true, isNeq(toks[n-2])
	} else if n >= 3 && toks[0].kind == tString && (isEq(toks[1]) || isNeq(toks[1])) {
		lhs, lit, haveLit, negCmp = toks[2:], toks[0].s, true, isNeq(toks[1])
	}
	if haveLit {
		lhs = unparen(lhs)
		switch {
		case len(lhs) == 3 && seq(lhs, 0, "action", ".", "id"):
			return atom{actExact: []string{lit}, neg: negCmp}
		case len(lhs) == 3 && seq(lhs, 0, "subject", ".", "user"):
			return atom{users: []string{lit}, neg: negCmp}
		}
		return mixedAtom(toks)
	}

	if act {
		switch {
		// action.id.indexOf("x") <op> n
		case n >= 8 && seq(toks, 0, "action", ".", "id", ".", "indexOf", "(") && toks[6].kind == tString && toks[7].punct(")"):
			switch indexTest(toks[8:]) {
			case "prefix", "has":
				return atom{actPattern: []string{toks[6].s}}
			case "not":
				return atom{actPattern: []string{toks[6].s}, neg: true}
			}
		// action.id.startsWith("x"), .includes, .endsWith, .match, .search
		case n == 8 && seq(toks, 0, "action", ".", "id", ".") && toks[4].kind == tIdent && toks[5].punct("(") && toks[7].punct(")") &&
			(toks[6].kind == tString || toks[6].kind == tRegex):
			switch toks[4].s {
			case "startsWith", "includes", "endsWith":
				if toks[6].kind == tString {
					return atom{actPattern: []string{toks[6].s}}
				}
			case "match", "search":
				return atom{actPattern: []string{regexText(toks[6])}}
			}
		// /re/.test(action.id)
		case n == 8 && toks[0].kind == tRegex && seq(toks, 1, ".", "test", "(", "action", ".", "id", ")"):
			return atom{actPattern: []string{regexText(toks[0])}}
		}
		// ["a","b"].indexOf(action.id) != -1, .includes(action.id)
		if l, at, ok := strList(toks); ok {
			if seq(toks, at, ".", "includes", "(", "action", ".", "id", ")") && at+7 == n {
				return atom{actExact: l}
			}
			if seq(toks, at, ".", "indexOf", "(", "action", ".", "id", ")") {
				switch indexTest(toks[at+7:]) {
				case "has":
					return atom{actExact: l}
				case "not":
					return atom{actExact: l, neg: true}
				}
			}
		}
		return mixedAtom(toks)
	}

	switch {
	// subject.isInGroup("g"), subject.isInNetGroup("g")
	case n == 6 && seq(toks, 0, "subject", ".") && toks[2].kind == tIdent && toks[3].punct("(") && toks[4].kind == tString && toks[5].punct(")"):
		switch toks[2].s {
		case "isInGroup":
			return atom{groups: []string{toks[4].s}}
		case "isInNetGroup":
			return atom{groups: []string{"netgroup " + toks[4].s}}
		}
	// subject.groups.indexOf("g") <op> n, subject.groups.includes("g")
	case n >= 8 && seq(toks, 0, "subject", ".", "groups", ".", "indexOf", "(") && toks[6].kind == tString && toks[7].punct(")"):
		switch indexTest(toks[8:]) {
		case "has":
			return atom{groups: []string{toks[6].s}}
		case "not":
			return atom{groups: []string{toks[6].s}, neg: true}
		}
	case n == 8 && seq(toks, 0, "subject", ".", "groups", ".", "includes", "(") && toks[6].kind == tString && toks[7].punct(")"):
		return atom{groups: []string{toks[6].s}}
	// subject.local, subject.active, subject.session, ...: where the
	// caller sits, not who it is.
	case n == 3 && seq(toks, 0, "subject", ".") && toks[2].kind == tIdent:
		switch toks[2].s {
		case "local", "active", "session", "seat", "pid":
			return atom{neutral: true}
		}
	}
	if l, at, ok := strList(toks); ok {
		if seq(toks, at, ".", "includes", "(", "subject", ".", "user", ")") && at+7 == n {
			return atom{users: l}
		}
		if seq(toks, at, ".", "indexOf", "(", "subject", ".", "user", ")") {
			switch indexTest(toks[at+7:]) {
			case "has":
				return atom{users: l}
			case "not":
				return atom{users: l, neg: true}
			}
		}
	}
	return mixedAtom(toks)
}

func regexText(t token) string {
	if t.kind == tRegex {
		return "/" + t.s + "/"
	}
	return t.s
}

// terms turns a condition into the ways it can hold. ok is false when
// there are too many to list; the caller then treats the condition as not
// understood.
func (c *cond) terms(neg bool) (out []term, ok bool) {
	switch c.op {
	case opNot:
		return c.kids[0].terms(!neg)
	case opAnd, opOr:
		and := (c.op == opAnd) != neg
		if !and {
			for _, k := range c.kids {
				t, ok := k.terms(neg)
				if !ok || len(out)+len(t) > maxTerms {
					return nil, false
				}
				out = append(out, t...)
			}
			return out, true
		}
		out = []term{{}}
		for _, k := range c.kids {
			t, ok := k.terms(neg)
			if !ok || len(out)*len(t) > maxTerms {
				return nil, false
			}
			var next []term
			for _, a := range out {
				for _, b := range t {
					next = append(next, a.and(b))
				}
			}
			out = next
		}
		return out, true
	}
	a := c.atom
	n := a.neg != neg
	switch {
	case a.never && !neg, a.always && neg:
		return nil, true // cannot hold: no way
	case a.never, a.always, a.neutral:
		return []term{{}}, true
	case a.opaque:
		return []term{{opaque: true}}, true
	}
	t := term{}
	if n {
		// The opposite of a test narrows nothing down: "everyone but X",
		// "everything but Y". An unknown test stays unknown.
		t.actExcept = append(append(t.actExcept, a.actExact...), a.actPattern...)
		t.whoExcept = append(append(t.whoExcept, a.users...), groupNames(a.groups)...)
		t.actOther, t.whoOther = a.actOther, a.whoOther
		return []term{t}, true
	}
	t.actExact, t.actPattern, t.actOther = a.actExact, a.actPattern, a.actOther
	t.users, t.groups, t.whoOther = a.users, a.groups, a.whoOther
	if len(a.actExact) > 1 || len(a.users) > 1 {
		// A list: any one of them.
		out = nil
		for _, x := range orEmpty(a.actExact) {
			for _, u := range orEmpty(a.users) {
				s := t
				s.actExact, s.users = one(x), one(u)
				out = append(out, s)
			}
		}
		if len(out) > maxTerms {
			return nil, false
		}
		return out, true
	}
	return []term{t}, true
}

func orEmpty(l []string) []string {
	if len(l) == 0 {
		return []string{""}
	}
	return l
}

func one(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func groupNames(g []string) []string {
	out := make([]string, len(g))
	for i, s := range g {
		out[i] = "group " + s
	}
	return out
}

func (a term) and(b term) term {
	j := func(x, y []string) []string {
		if len(y) == 0 {
			return x
		}
		return append(append([]string{}, x...), y...)
	}
	return term{
		actExact: j(a.actExact, b.actExact), actPattern: j(a.actPattern, b.actPattern), actOther: a.actOther || b.actOther,
		actExcept: j(a.actExcept, b.actExcept), users: j(a.users, b.users), groups: j(a.groups, b.groups),
		whoOther: a.whoOther || b.whoOther, whoExcept: j(a.whoExcept, b.whoExcept), opaque: a.opaque || b.opaque,
	}
}

// guardTerms combines the conditions a return sits under.
func guardTerms(guard []*cond) ([]term, bool) {
	out := []term{{}}
	for _, g := range guard {
		t, ok := g.terms(false)
		if !ok || len(out)*len(t) > maxTerms {
			return nil, false
		}
		var next []term
		for _, a := range out {
			for _, b := range t {
				next = append(next, a.and(b))
			}
		}
		out = next
	}
	return out, true
}

func uniq(l []string) []string {
	if len(l) < 2 {
		return l
	}
	s := append([]string{}, l...)
	sort.Strings(s)
	out := s[:1]
	for _, x := range s[1:] {
		if x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}

func list(l []string, max int) string {
	l = uniq(l)
	if len(l) > max {
		return strings.Join(l[:max], ", ") + ", …"
	}
	return strings.Join(l, ", ")
}
