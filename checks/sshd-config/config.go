package sshdconfig

import (
	"errors"
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// MainConfig is the guest path of the OpenSSH server configuration.
const MainConfig = "/etc/ssh/sshd_config"

// Limits that keep a hostile configuration from costing much.
const (
	maxDepth = 16 // sshd's own Include depth limit
	maxFiles = 256
	// maxFileBytes is far above any real configuration. sshd itself reads
	// files of any size, so a larger file is reported, not skipped quietly.
	maxFileBytes = sysview.DefaultMaxRead
	// maxTotalBytes bounds the memory used by all files together.
	maxTotalBytes = 2 * sysview.DefaultMaxRead
)

// Directive is one keyword line of the configuration.
type Directive struct {
	// Keyword is lowercased ("permitrootlogin"); aliases are mapped to the
	// canonical name ("challengeresponseauthentication" ->
	// "kbdinteractiveauthentication").
	Keyword string
	// Name is the keyword as written.
	Name string
	// Args are the arguments, split like sshd does (quotes removed).
	Args []string
	// File and Line locate the directive.
	File string
	Line int
	// Match is the condition of the enclosing Match block ("User git"), or
	// "" for global options.
	Match string
}

// Value is the arguments joined by spaces.
func (d Directive) Value() string { return strings.Join(d.Args, " ") }

// Include is one Include directive and what it matched.
type Include struct {
	Pattern string // as written
	Abs     string // absolute glob pattern
	From    string // file containing the directive
	Line    int
	Match   string
	Files   []string // matched regular files, sorted
}

// Config is a parsed sshd configuration with its included files.
type Config struct {
	// Directives in the order sshd reads them (Includes expanded inline).
	Directives []Directive
	// Files lists every file read, main file first.
	Files []string
	// Includes lists every Include directive.
	Includes []Include
	// Problems lists files that could not be read or include loops.
	Problems []string
	// TooLarge lists files skipped because they exceed the read limit.
	TooLarge []string
	// Truncated is true when the Include limit (maxFiles) was reached and
	// some included files were not read.
	Truncated bool
}

// aliases maps deprecated or alternative keywords to the name sshd uses.
var aliases = map[string]string{
	"challengeresponseauthentication": "kbdinteractiveauthentication",
	"authorizedkeysfile2":             "authorizedkeysfile",
	"dsaauthentication":               "pubkeyauthentication",
}

// Load parses /etc/ssh/sshd_config of root with its Include files. It returns
// nil when the main file does not exist (no SSH server installed).
func Load(root *sysview.Root) *Config {
	if _, err := root.Stat(MainConfig); err != nil {
		return nil
	}
	c := &Config{}
	p := parser{root: root, cfg: c, seen: map[string]bool{}}
	p.file(MainConfig, "", 0)
	return c
}

// Parse parses configuration text as if it were the main file. Include
// directives are resolved through root (which may be nil to ignore them).
func Parse(root *sysview.Root, name, text string) *Config {
	c := &Config{}
	p := parser{root: root, cfg: c, seen: map[string]bool{name: true}}
	c.Files = append(c.Files, name)
	p.text(name, text, "", 0)
	return c
}

type parser struct {
	root  *sysview.Root
	cfg   *Config
	seen  map[string]bool
	total int64 // bytes read so far
}

func (p *parser) file(name, match string, depth int) {
	if depth > maxDepth {
		p.cfg.Problems = append(p.cfg.Problems, name+": Include nested too deep")
		return
	}
	if p.seen[name] {
		p.cfg.Problems = append(p.cfg.Problems, name+": included more than once")
		return
	}
	if len(p.cfg.Files) >= maxFiles {
		p.cfg.Problems = append(p.cfg.Problems, name+": too many included files")
		p.cfg.Truncated = true
		return
	}
	p.seen[name] = true
	limit := min(int64(maxFileBytes), maxTotalBytes-p.total)
	b, err := p.root.ReadFileLimit(name, limit)
	if err != nil {
		if errors.Is(err, sysview.ErrTooLarge) {
			p.cfg.TooLarge = append(p.cfg.TooLarge, name)
		}
		p.cfg.Problems = append(p.cfg.Problems, name+": "+err.Error())
		return
	}
	p.total += int64(len(b))
	p.cfg.Files = append(p.cfg.Files, name)
	p.text(name, string(b), match, depth)
}

// text parses one file. match is the Match condition in force when the file
// was included; a Match block opened inside the file ends with the file,
// like in OpenSSH 8.2 and later.
func (p *parser) text(name, text, match string, depth int) {
	cur := match
	for i, line := range strings.Split(text, "\n") {
		kw, args := splitLine(line)
		if kw == "" {
			continue
		}
		lk := strings.ToLower(kw)
		if a, ok := aliases[lk]; ok {
			lk = a
		}
		switch lk {
		case "match":
			cond := strings.Join(args, " ")
			if strings.EqualFold(cond, "all") {
				cur = match
			} else {
				cur = cond
			}
			continue
		case "include":
			for _, pat := range args {
				p.include(pat, name, i+1, cur, depth)
			}
			continue
		}
		p.cfg.Directives = append(p.cfg.Directives, Directive{Keyword: lk, Name: kw, Args: args, File: name, Line: i + 1, Match: cur})
	}
}

func (p *parser) include(pat, from string, line int, match string, depth int) {
	abs := pat
	if strings.HasPrefix(abs, "~") {
		// sshd expands ~ to root's home for the server config.
		abs = "/root" + strings.TrimPrefix(abs, "~")
	}
	if !strings.HasPrefix(abs, "/") {
		abs = path.Join("/etc/ssh", abs)
	}
	inc := Include{Pattern: pat, Abs: abs, From: from, Line: line, Match: match}
	if p.root != nil {
		matches, _ := p.root.Glob(abs)
		for _, m := range matches {
			st, err := p.root.Stat(m)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			inc.Files = append(inc.Files, m)
		}
	}
	p.cfg.Includes = append(p.cfg.Includes, inc)
	for _, f := range inc.Files {
		p.file(f, match, depth+1)
	}
}

// splitLine returns the keyword and arguments of a config line, or "" for
// blank lines and comments. "Keyword=value" is accepted like sshd does.
func splitLine(line string) (string, []string) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", nil
	}
	end := strings.IndexAny(s, " \t=")
	if end < 0 {
		return s, nil
	}
	kw := s[:end]
	rest := strings.TrimLeft(s[end:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	return kw, SplitArgs(rest)
}

// SplitArgs splits an argument string like sshd's argv_split: whitespace
// separates words, double or single quotes group them, a backslash escapes
// the next quote or backslash, and an unquoted "#" starts a comment.
func SplitArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && i+1 < len(s) && (s[i+1] == quote || s[i+1] == '\\') {
				i++
				cur.WriteByte(s[i])
			} else if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
			inWord = true
		case c == ' ' || c == '\t' || c == '\r':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == '#' && !inWord:
			return out
		case c == '\\' && i+1 < len(s) && strings.IndexByte(`"'\ `, s[i+1]) >= 0:
			i++
			cur.WriteByte(s[i])
			inWord = true
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out
}

// Global returns the effective global value of a keyword: like sshd, the
// first occurrence outside Match blocks wins.
func (c *Config) Global(keyword string) (Directive, bool) {
	keyword = strings.ToLower(keyword)
	for _, d := range c.Directives {
		if d.Keyword == keyword && d.Match == "" {
			return d, true
		}
	}
	return Directive{}, false
}

// All returns every occurrence of a keyword, global and inside Match blocks,
// in file order.
func (c *Config) All(keyword string) []Directive {
	keyword = strings.ToLower(keyword)
	var out []Directive
	for _, d := range c.Directives {
		if d.Keyword == keyword {
			out = append(out, d)
		}
	}
	return out
}

// Effective returns the directives of a keyword that sshd can use: the
// first global one, and the first one of each distinct Match condition.
func (c *Config) Effective(keyword string) []Directive {
	keyword = strings.ToLower(keyword)
	seen := map[string]bool{}
	var out []Directive
	for _, d := range c.Directives {
		if d.Keyword != keyword || seen[d.Match] {
			continue
		}
		seen[d.Match] = true
		out = append(out, d)
	}
	return out
}

// DefaultAuthorizedKeysFiles is sshd's built-in AuthorizedKeysFile value.
var DefaultAuthorizedKeysFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// AuthorizedKeysFiles returns every AuthorizedKeysFile pattern sshd may use
// (global and inside Match blocks), with the defaults when no global value
// is set. "none" is dropped. c may be nil (no sshd_config).
func (c *Config) AuthorizedKeysFiles() []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p != "" && !strings.EqualFold(p, "none") && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	hasGlobal := false
	if c != nil {
		for _, d := range c.Effective("authorizedkeysfile") {
			if d.Match == "" {
				hasGlobal = true
			}
			for _, a := range d.Args {
				add(a)
			}
		}
	}
	if !hasGlobal {
		for _, a := range DefaultAuthorizedKeysFiles {
			add(a)
		}
	}
	return out
}

// ExpandTokens expands the sshd tokens %h (home), %u (user name), %U (UID)
// and %% in an AuthorizedKeysFile pattern, and makes relative paths
// relative to the home directory. Unknown tokens are left unchanged.
func ExpandTokens(pattern, home, user, uid string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c != '%' || i+1 >= len(pattern) {
			b.WriteByte(c)
			continue
		}
		i++
		switch pattern[i] {
		case 'h':
			b.WriteString(home)
		case 'u':
			b.WriteString(user)
		case 'U':
			b.WriteString(uid)
		case '%':
			b.WriteByte('%')
		default:
			b.WriteByte('%')
			b.WriteByte(pattern[i])
		}
	}
	s := b.String()
	if !strings.HasPrefix(s, "/") {
		s = path.Join(home, s)
	}
	return path.Clean(s)
}
