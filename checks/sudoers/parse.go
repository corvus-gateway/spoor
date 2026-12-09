package sudoers

import (
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// Limits that keep a hostile configuration from costing much.
const (
	maxDepth = 8
	maxFiles = 4096
	// maxFileBytes is far above any real policy. sudo reads files of any
	// size, so a larger file is reported (TooLarge), not skipped quietly.
	maxFileBytes = sysview.DefaultMaxRead
	// maxTotalBytes bounds the memory used by all files together.
	maxTotalBytes = 4 * sysview.DefaultMaxRead
)

// line is one logical line (continuations joined, comment removed).
type line struct {
	File string
	Line int // first physical line
	Text string
}

// Defaults is one parameter of a Defaults line.
type Defaults struct {
	File    string
	Line    int
	Scope   string // "" or ":alice", "@host", "!cmd", ">root"
	Negated bool   // "!name"
	Name    string
	Op      string // "", "=", "+=", "-="
	Value   string // quotes removed
}

// String is the normalized text of the parameter.
func (d Defaults) String() string {
	s := "Defaults" + d.Scope + " "
	if d.Negated {
		s += "!"
	}
	s += d.Name
	if d.Op != "" {
		s += d.Op + `"` + d.Value + `"`
	}
	return s
}

// Cmnd is one command of a rule with the tags in force for it.
type Cmnd struct {
	Runas    string // "(ALL : ALL)" or ""
	NoPasswd bool
	Negated  bool
	Command  string // "ALL", "/usr/bin/vim /etc/hosts", or an alias name
}

// Rule is one user specification.
type Rule struct {
	File  string
	Line  int
	Text  string   // normalized line
	Users []string // as written, comma separated items
	Hosts string
	Cmnds []Cmnd
}

// Sudoers is a parsed sudo policy with its included files.
type Sudoers struct {
	Files    []string // every file read, main first
	Dirs     []string // every includedir
	Rules    []Rule
	Defaults []Defaults
	// Aliases maps "User_Alias:NAME" style keys (type is "User", "Runas",
	// "Host" or "Cmnd") to their members.
	Aliases  map[string][]string
	Problems []string
	Ignored  []string // files skipped in includedirs (name with "." or "~")
	// TooLarge lists files not read because they exceed the size limits.
	TooLarge []string
	// Truncated is true when the file limit was reached.
	Truncated bool
}

// Load reads /etc/sudoers and every file it includes. It returns nil when
// /etc/sudoers does not exist.
func Load(root *sysview.Root) *Sudoers { return LoadMain(root, MainFile) }

// MainFile is sudo's default policy file.
const MainFile = "/etc/sudoers"

// LoadMain reads the policy starting at main (sudo.conf may point the
// sudoers plugin to another file). It returns nil when main does not
// exist.
func LoadMain(root *sysview.Root, main string) *Sudoers {
	if _, err := root.Stat(main); err != nil {
		return nil
	}
	s := &Sudoers{Aliases: map[string][]string{}}
	p := &parser{root: root, s: s, seen: map[string]bool{}}
	p.file(main, 0)
	return s
}

// ParseText parses sudoers text as a single file (no includes followed).
func ParseText(name, text string) *Sudoers {
	s := &Sudoers{Aliases: map[string][]string{}, Files: []string{name}}
	p := &parser{s: s, seen: map[string]bool{name: true}}
	p.text(name, text, 0)
	return s
}

type parser struct {
	root  *sysview.Root
	s     *Sudoers
	seen  map[string]bool
	total int64 // bytes read so far
}

func (p *parser) file(name string, depth int) {
	switch {
	case depth > maxDepth:
		p.s.Problems = append(p.s.Problems, name+": includes nested too deep")
		return
	case p.seen[name]:
		return
	case len(p.s.Files) >= maxFiles:
		p.s.Problems = append(p.s.Problems, name+": too many included files")
		p.s.Truncated = true
		return
	}
	p.seen[name] = true
	b, err := p.root.ReadFileLimit(name, min(int64(maxFileBytes), maxTotalBytes-p.total))
	if err != nil {
		if errors.Is(err, sysview.ErrTooLarge) {
			p.s.TooLarge = append(p.s.TooLarge, name)
		}
		p.s.Problems = append(p.s.Problems, name+": "+err.Error())
		return
	}
	p.total += int64(len(b))
	p.s.Files = append(p.s.Files, name)
	p.text(name, string(b), depth)
}

var includeRe = regexp.MustCompile(`^[#@](include|includedir)\s+(.+)$`)

func (p *parser) text(name, text string, depth int) {
	for _, l := range logicalLines(name, text) {
		if m := includeRe.FindStringSubmatch(l.Text); m != nil {
			target := unquote(strings.TrimSpace(m[2]))
			if !strings.HasPrefix(target, "/") {
				target = path.Join(path.Dir(name), target)
			}
			if p.root == nil {
				continue
			}
			if m[1] == "include" {
				p.file(target, depth+1)
			} else {
				p.dir(target, depth+1)
			}
			continue
		}
		p.statement(l)
	}
}

// dir reads an includedir like sudo: files whose name contains "." or ends
// in "~" are skipped, the rest are read in lexical order.
func (p *parser) dir(d string, depth int) {
	p.s.Dirs = append(p.s.Dirs, d)
	ents, err := p.root.ReadDir(d)
	if err != nil {
		return
	}
	for _, e := range ents {
		if p.s.Truncated {
			break
		}
		n := e.Name()
		full := path.Join(d, n)
		if strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
			p.s.Ignored = append(p.s.Ignored, full)
			continue
		}
		st, err := p.root.Stat(full)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		p.file(full, depth)
	}
}

// logicalLines joins backslash continuations and removes comments. Include
// directives are kept intact.
func logicalLines(name, text string) []line {
	var out []line
	var cur strings.Builder
	start := 0
	phys := strings.Split(text, "\n")
	for i, raw := range phys {
		if cur.Len() == 0 {
			start = i + 1
		}
		s := strings.TrimRight(raw, " \t\r")
		if strings.HasSuffix(s, `\`) && !strings.HasSuffix(s, `\\`) && i+1 < len(phys) {
			cur.WriteString(strings.TrimSuffix(s, `\`))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(s)
		t := strings.TrimSpace(cur.String())
		cur.Reset()
		if !includeRe.MatchString(t) {
			t = strings.TrimSpace(stripComment(t))
		}
		if t != "" {
			out = append(out, line{File: name, Line: start, Text: t})
		}
	}
	return out
}

// stripComment removes a "#" comment. "#" followed by a digit is a UID
// ("#1000") and quoted text is kept.
func stripComment(s string) string {
	inQ := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			inQ = !inQ
		case '#':
			if inQ {
				continue
			}
			if i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
				continue
			}
			return s[:i]
		}
	}
	return s
}

var (
	aliasRe    = regexp.MustCompile(`^(User|Runas|Host|Cmnd|Cmd)_Alias\s+(.*)$`)
	defaultsRe = regexp.MustCompile(`^Defaults([:@!>][^\s]*)?\s+(.*)$`)
	spaceRe    = regexp.MustCompile(`\s+`)
)

func (p *parser) statement(l line) {
	t := l.Text
	if m := defaultsRe.FindStringSubmatch(t); m != nil {
		for _, item := range splitTop(m[2], ',') {
			if d, ok := parseDefault(strings.TrimSpace(item)); ok {
				d.File, d.Line, d.Scope = l.File, l.Line, m[1]
				p.s.Defaults = append(p.s.Defaults, d)
			}
		}
		return
	}
	if m := aliasRe.FindStringSubmatch(t); m != nil {
		typ := m[1]
		if typ == "Cmd" {
			typ = "Cmnd"
		}
		// NAME = a, b : NAME2 = c
		for _, def := range splitTop(m[2], ':') {
			name, val, ok := strings.Cut(def, "=")
			if !ok {
				continue
			}
			var members []string
			for _, v := range splitTop(val, ',') {
				if v = strings.TrimSpace(v); v != "" {
					members = append(members, v)
				}
			}
			p.s.Aliases[typ+":"+strings.TrimSpace(name)] = members
		}
		return
	}
	if r, ok := parseRule(t); ok {
		r.File, r.Line = l.File, l.Line
		p.s.Rules = append(p.s.Rules, r)
	}
}

// parseDefault parses "name", "!name", "name=value", "name+=value".
func parseDefault(s string) (Defaults, bool) {
	var d Defaults
	if s == "" {
		return d, false
	}
	for strings.HasPrefix(s, "!") {
		d.Negated = !d.Negated
		s = strings.TrimSpace(s[1:])
	}
	i := strings.IndexAny(s, "+-=")
	if i < 0 {
		d.Name = s
		return d, true
	}
	d.Name = strings.TrimSpace(s[:i])
	rest := s[i:]
	switch {
	case strings.HasPrefix(rest, "+="):
		d.Op, rest = "+=", rest[2:]
	case strings.HasPrefix(rest, "-="):
		d.Op, rest = "-=", rest[2:]
	case strings.HasPrefix(rest, "="):
		d.Op, rest = "=", rest[1:]
	default:
		// A "-" or "+" inside a name is not valid sudoers; keep it whole.
		d.Name = s
		return d, true
	}
	d.Value = unquote(strings.TrimSpace(rest))
	return d, d.Name != ""
}

var (
	tagRe    = regexp.MustCompile(`^(NOPASSWD|PASSWD|SETENV|NOSETENV|NOEXEC|EXEC|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT)\s*:\s*`)
	optRe    = regexp.MustCompile(`^(ROLE|TYPE|CHROOT|CWD|TIMEOUT|NOTBEFORE|NOTAFTER|APPARMOR_PROFILE|PRIVS|LIMITPRIVS)\s*=\s*("[^"]*"|\S+)\s*`)
	digestRe = regexp.MustCompile(`^(sha224|sha256|sha384|sha512)\s*:\s*\S+\s+`)
	commaRe  = regexp.MustCompile(`\s*,\s*`)
	hostSep  = regexp.MustCompile(`^\s*[A-Za-z0-9_.\-!%+,]+\s*=`)
)

// parseRule parses "users hosts = (runas) TAGS: cmnd, cmnd : host = cmnd".
func parseRule(t string) (Rule, bool) {
	left, right, ok := strings.Cut(t, "=")
	if !ok {
		return Rule{}, false
	}
	left = commaRe.ReplaceAllString(strings.TrimSpace(left), ",")
	f := strings.Fields(left)
	if len(f) < 2 {
		return Rule{}, false
	}
	r := Rule{Text: spaceRe.ReplaceAllString(t, " "), Hosts: strings.Join(f[1:], " ")}
	for _, u := range strings.Split(f[0], ",") {
		if u != "" {
			r.Users = append(r.Users, u)
		}
	}
	var runas string
	var nopw bool
	for _, spec := range splitSpecs(right) {
		s := strings.TrimSpace(spec)
		if strings.HasPrefix(s, "(") {
			if i := strings.Index(s, ")"); i > 0 {
				runas = s[:i+1]
				s = strings.TrimSpace(s[i+1:])
			}
		}
		for {
			if m := tagRe.FindStringSubmatch(s); m != nil {
				switch m[1] {
				case "NOPASSWD":
					nopw = true
				case "PASSWD":
					nopw = false
				}
				s = s[len(m[0]):]
				continue
			}
			if m := optRe.FindString(s); m != "" {
				s = s[len(m):]
				continue
			}
			if m := digestRe.FindString(s); m != "" {
				s = s[len(m):]
				continue
			}
			break
		}
		c := Cmnd{Runas: runas, NoPasswd: nopw}
		for strings.HasPrefix(s, "!") {
			c.Negated = !c.Negated
			s = strings.TrimSpace(s[1:])
		}
		c.Command = strings.TrimSpace(s)
		if c.Command != "" {
			r.Cmnds = append(r.Cmnds, c)
		}
	}
	return r, len(r.Cmnds) > 0
}

// splitSpecs splits the right side of a rule into command specs at commas
// and at ": host =" separators, outside parentheses and quotes.
func splitSpecs(s string) []string {
	var out []string
	depth, start, inQ := 0, 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			i++
		case '"':
			inQ = !inQ
		case '(':
			if !inQ {
				depth++
			}
		case ')':
			if !inQ && depth > 0 {
				depth--
			}
		case ',':
			if !inQ && depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		case ':':
			if inQ || depth > 0 || i == 0 || (s[i-1] != ' ' && s[i-1] != '\t') {
				continue
			}
			if m := hostSep.FindString(s[i+1:]); m != "" {
				out = append(out, s[start:i])
				i += len(m)
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// splitTop splits on sep outside double quotes.
func splitTop(s string, sep byte) []string {
	var out []string
	start, inQ := 0, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			inQ = !inQ
		case sep:
			if !inQ {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func unquote(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}
