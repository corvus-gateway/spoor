package pythonautoexec

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/heur"
)

// Reading Python source without running it.
//
// The check does not parse Python. It splits the text into code, string
// literals and comments, drops the comments and the documentation strings
// (neither is executed), and looks for a small set of things that start-up
// code of a package tool has no reason to do: run decoded data as code,
// open network connections, start programs, load machine code, write to
// the places that give access. What a tool like pip or setuptools writes
// (import one module, call one function of it) has none of them.

// token is a piece of Python source: code, or one string literal.
type token struct {
	str  bool
	text string // code as written, or the literal's value (escapes undone)
	// plain: a literal whose value is known from the text (not an
	// f-string, whose braces are evaluated).
	plain bool
	// doc: a literal that is a statement by itself (documentation).
	doc bool
}

func identByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// lex splits Python source into code and string literals. Comments are
// dropped. It never fails: text it does not understand stays code.
func lex(src string) []token {
	var out []token
	var code strings.Builder
	flush := func() {
		if code.Len() > 0 {
			out = append(out, token{text: code.String()})
			code.Reset()
		}
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '#':
			for i < len(src) && src[i] != '\n' && src[i] != '\r' {
				i++
			}
		case c == '\'' || c == '"':
			// String prefix letters just before the quote (r, b, u, f and
			// their combinations), when they are not the end of a name.
			cur := code.String()
			n := len(cur)
			k := n
			for k > 0 && n-k < 3 && strings.IndexByte("rRbBuUfF", cur[k-1]) >= 0 {
				k--
			}
			if k > 0 && identByte(cur[k-1]) {
				k = n
			}
			prefix := strings.ToLower(cur[k:])
			code.Reset()
			code.WriteString(cur[:k])
			raw := strings.Contains(prefix, "r")
			quote := string(c)
			if strings.HasPrefix(src[i:], quote+quote+quote) {
				quote = quote + quote + quote
			}
			j := i + len(quote)
			var val strings.Builder
			closed := false
			for j < len(src) {
				if src[j] == '\\' && j+1 < len(src) {
					if raw {
						val.WriteByte(src[j])
						val.WriteByte(src[j+1])
						j += 2
						continue
					}
					adv, s := unescape(src[j:])
					val.WriteString(s)
					j += adv
					continue
				}
				if strings.HasPrefix(src[j:], quote) {
					j += len(quote)
					closed = true
					break
				}
				if len(quote) == 1 && (src[j] == '\n' || src[j] == '\r') {
					break // unterminated: Python would stop here too
				}
				val.WriteByte(src[j])
				j++
			}
			_ = closed
			// A literal alone on its logical line is documentation.
			before := strings.TrimRight(code.String(), " \t")
			doc := before == "" && len(out) == 0 || strings.HasSuffix(before, "\n") || strings.HasSuffix(before, "\r")
			if doc {
				rest := src[j:]
				if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
					rest = rest[:nl]
				}
				rest = strings.TrimSpace(rest)
				doc = rest == "" || strings.HasPrefix(rest, "#")
			}
			flush()
			out = append(out, token{str: true, text: val.String(), plain: !strings.Contains(prefix, "f"), doc: doc})
			i = j
		default:
			code.WriteByte(c)
			i++
		}
	}
	flush()
	return out
}

// unescape undoes one backslash escape at the start of s and returns how
// many bytes it took.
func unescape(s string) (int, string) {
	if len(s) < 2 {
		return len(s), ""
	}
	switch c := s[1]; c {
	case 'n':
		return 2, "\n"
	case 't':
		return 2, "\t"
	case 'r':
		return 2, "\r"
	case '\n':
		return 2, ""
	case '\\', '\'', '"':
		return 2, string(c)
	case 'x':
		if len(s) >= 4 {
			if v, err := strconv.ParseUint(s[2:4], 16, 8); err == nil {
				return 4, string(rune(v))
			}
		}
	case 'u':
		if len(s) >= 6 {
			if v, err := strconv.ParseUint(s[2:6], 16, 32); err == nil {
				return 6, string(rune(v))
			}
		}
	case '0', '1', '2', '3', '4', '5', '6', '7':
		n := 1
		for n < 3 && 1+n < len(s) && s[1+n] >= '0' && s[1+n] <= '7' {
			n++
		}
		if v, err := strconv.ParseUint(s[1:1+n], 8, 16); err == nil {
			return 1 + n, string(rune(v))
		}
	}
	return 2, s[:2]
}

// Sign classes.
const (
	cExec    = "exec"    // runs text or bytes as code
	cDecode  = "decode"  // decodes or unpacks data
	cSpawn   = "spawn"   // starts programs
	cNet     = "net"     // talks to the network
	cNative  = "native"  // loads machine code
	cPersist = "persist" // names a place that gives access or runs at boot
	cWrite   = "write"   // writes files
	cSecret  = "secret"  // reads keys, tokens, the whole environment
	cObf     = "obf"     // builds names from pieces
	cDynImp  = "dynimp"  // imports a module by a computed name
	cShell   = "shell"   // a string that is an intruder's shell command
	cPad     = "pad"     // code behind hundreds of spaces
	cLong    = "long"    // one very long line of code
	cRunFile = "runfile" // runs the text of another file
	cURL     = "url"     // holds a network address
)

// mods builds a pattern for "uses one of these modules": imported, used
// with a dot, or named to __import__/import_module.
func mods(names ...string) string {
	m := "(?:" + strings.Join(names, "|") + ")"
	return `(?m)(?:\bimport[ \t]+(?:[\w.]+[ \t]*(?:[ \t]as[ \t]+\w+[ \t]*)?,[ \t]*)*` + m + `\b|\bfrom[ \t]+` + m + `\b|(?:^|[^\w.])` + m + `[ \t]*\.[ \t]*\w|getattr[ \t]*\([ \t]*` + m + `\b)`
}

// named builds a pattern for a module named in a string given to
// __import__ or import_module.
func named(names ...string) string {
	return `(?:__import__|import_module)[ \t]*\([ \t]*'(?:` + strings.Join(names, "|") + `)[.']`
}

// signRule is one pattern. Patterns with str set are about what strings
// hold (paths, names given as text) and always see them. The others are
// about code: in the start-up code itself they see strings too (a module
// name inside a string there is text about to be run), in an imported
// library module they see code only (there it is usually a table of names
// or a message).
type signRule struct {
	class string
	str   bool
	re    *regexp.Regexp
}

var (
	decodeMods = []string{"base64", "zlib", "lzma", "bz2", "gzip", "marshal", "binascii", "pickle", "cPickle"}
	spawnMods  = []string{"subprocess", "pty", "pexpect", "commands"}
	netMods    = []string{"socket", "urllib", "urllib2", "urllib3", "requests", "httplib", "httplib2", "ftplib", "smtplib", "paramiko", "telnetlib", "aiohttp", "httpx", "websocket", "websockets", "pycurl", "xmlrpc", "xmlrpclib", "socketserver", "asyncore"}
	nativeMods = []string{"ctypes", "cffi", "_ctypes"}
)

var signRules = []signRule{
	{cExec, false, regexp.MustCompile(`(?:^|[^\w.])(?:exec|eval|compile|execfile)[ \t]*\(`)},
	{cExec, false, regexp.MustCompile(`\b(?:FunctionType|CodeType)[ \t]*\(|\brunpy\b|\b__builtins__\b|\bbuiltins[ \t]*\.[ \t]*(?:exec|eval|compile)\b`)},
	{cExec, true, regexp.MustCompile(`,[ \t]*'(?:exec|eval)'[ \t]*\)[ \t]*\(|` + named("runpy"))},
	{cDecode, false, regexp.MustCompile(mods(decodeMods...))},
	{cDecode, false, regexp.MustCompile(`\b(?:b64decode|b32decode|b16decode|b85decode|a85decode|urlsafe_b64decode|unhexlify|a2b_\w+|fromhex|decompress)[ \t]*\(|\bcodecs[ \t]*\.[ \t]*decode\b`)},
	{cDecode, true, regexp.MustCompile(named(decodeMods...) + `|(?i:'rot[_-]?13')|\bdecode[ \t]*\([ \t]*'(?:base64|hex|zlib|bz2|uu)(?:_codec)?'`)},
	{cSpawn, false, regexp.MustCompile(mods(spawnMods...))},
	{cSpawn, false, regexp.MustCompile(`\b(?:os|posix)[ \t]*\.[ \t]*(?:system|popen\w*|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|fork|forkpty|dup2|startfile)\b|\bfrom[ \t]+(?:os|posix)[ \t]+import\b[^\n]*\b(?:system|popen\w*|exec[lv]p?e?|spawn[lv]p?e?|fork|forkpty|dup2)\b|\b(?:Popen|check_output|check_call|getoutput|getstatusoutput)[ \t]*\(`)},
	{cSpawn, true, regexp.MustCompile(named(spawnMods...) + `|\bgetattr[ \t]*\([^)\n]*'(?:system|popen|execv|execve|execvp|dup2|fork)'`)},
	{cNet, false, regexp.MustCompile(mods(netMods...))},
	{cNet, false, regexp.MustCompile(`\bhttp[ \t]*\.[ \t]*(?:client|server)\b|\b(?:urlopen|urlretrieve|create_connection|open_connection)[ \t]*\(`)},
	{cNet, true, regexp.MustCompile(named(netMods...) + `|/dev/(?:tcp|udp)/`)},
	{cURL, true, regexp.MustCompile(`(?i:\b(?:https?|ftp|wss?)://[^\s'"]{4,})`)},
	{cNative, false, regexp.MustCompile(mods(nativeMods...))},
	{cNative, false, regexp.MustCompile(`\b(?:memfd_create|mprotect|PROT_EXEC|CDLL|PyDLL|dlopen|fexecve)\b`)},
	{cNative, true, regexp.MustCompile(named(nativeMods...))},
	{cPersist, true, regexp.MustCompile(`authorized_keys|/etc/cron|/var/spool/cron|\bcrontab\b|/etc/passwd|/etc/shadow|/etc/sudoers|ld\.so\.preload|/systemd/system\b|\.bashrc|\.bash_profile|/\.profile\b|/etc/profile|/etc/rc\.local|/etc/init\.d|/etc/pam\.d|\.config/autostart`)},
	{cWrite, true, regexp.MustCompile(`\bopen[ \t]*\([^)\n]*,[ \t]*(?:mode[ \t]*=[ \t]*)?'[rwxab+t]*[wax+][rwxab+t]*'|\.[ \t]*write(?:lines|_text|_bytes)?[ \t]*\(|\bos[ \t]*\.[ \t]*(?:rename|replace|chmod|chown|symlink|link|mkfifo|O_WRONLY|O_RDWR|O_CREAT)\b|\bshutil[ \t]*\.[ \t]*(?:copy\w*|move)\b`)},
	{cSecret, true, regexp.MustCompile(`\.aws/|\.ssh/|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.kube/|\.npmrc|\.pypirc|\.git-credentials|\.docker/config|\.netrc|wallet\.dat|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|\benviron[ \t]*\.[ \t]*(?:copy|items)[ \t]*\(|\bdict[ \t]*\([ \t]*(?:os[ \t]*\.[ \t]*)?environ\b|169\.254\.169\.254|metadata\.google\.internal|/etc/shadow|/proc/\w+/environ`)},
	{cDynImp, false, regexp.MustCompile(`\b(?:__import__|import_module)[ \t]*\(`)},
	{cObf, true, regexp.MustCompile(`\[[ \t]*::[ \t]*-1[ \t]*\]|\bglobals[ \t]*\([ \t]*\)[ \t]*\[|\b(?:getattr|setattr|__import__)[ \t]*\([^)\n]*'[ \t]*\+|\bjoin[ \t]*\([^)\n]*\bchr[ \t]*\(|\blambda\b[^\n]*\b(?:exec|eval)\b`)},
}

var (
	chrRe     = regexp.MustCompile(`\bchr[ \t]*\(`)
	concatRe  = regexp.MustCompile(`'[ \t]*\+[ \t]*'`)
	hexEscRe  = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){8,}`)
	padRe     = regexp.MustCompile(`[ \t]{200,}[^ \t\r\n]`)
	execLitRe = regexp.MustCompile(`(?:^|[^\w.])(exec|eval)[ \t]*\([ \t]*$`)
	runFileRe = regexp.MustCompile(`(?:^|[^\w.])(?:exec|eval|compile)[ \t]*\([^\n]*\bopen[ \t]*\([ \t]*'([^'\n]+)'|\bexecfile[ \t]*\([ \t]*'([^'\n]+)'|\brun_path[ \t]*\([ \t]*'([^'\n]+)'`)

	importRe  = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*import[ \t]+([\w.]+(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[\w.]+(?:[ \t]+as[ \t]+\w+)?)*)`)
	fromRe    = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+\(?[ \t]*([\w*]+(?:[ \t]*,[ \t]*\w+)*)?`)
	dynNameRe = regexp.MustCompile(`(?:__import__|import_module)[ \t]*\([ \t]*'([\w.]+)'`)
)

const (
	// longLine is the length of one line of code past which nobody is
	// expected to have written it by hand or by a packaging tool (the
	// namespace lines setuptools writes are about 550 bytes).
	longLine = 2048
	// maxNest is how deep exec('...') of a literal is followed.
	maxNest = 3
)

// signs is what was seen in a piece of start-up code.
type signs struct {
	class map[string]string // class -> the line it was seen on
	// shell is what the shared command heuristics say about a string.
	shell string
	// imports are the modules the code imports, runFiles the files whose
	// text it runs (exec(open('/x').read())).
	imports  []string
	runFiles []string
}

func newSigns() *signs { return &signs{class: map[string]string{}} }

func (s *signs) has(c string) bool { _, ok := s.class[c]; return ok }

func (s *signs) mark(c, frag string) {
	if _, ok := s.class[c]; !ok {
		s.class[c] = frag
	}
}

// lineAround returns the line of text that holds text[a:b], shortened.
func lineAround(text string, a, b int) string {
	st := strings.LastIndexAny(text[:a], "\r\n") + 1
	en := len(text)
	if i := strings.IndexAny(text[b:], "\r\n"); i >= 0 {
		en = b + i
	}
	l := strings.Join(strings.Fields(text[st:en]), " ")
	if len(l) > 160 {
		// Keep the part that matched in view.
		m := strings.Join(strings.Fields(text[a:b]), " ")
		if i := strings.Index(l, m); i > 60 {
			l = "…" + l[i-60:]
		}
	}
	return heur.Truncate(l, 160)
}

// scan reads Python source and records its signs. direct is true for the
// start-up code itself and false for a module it imports (see signRule).
func (s *signs) scan(src string, direct bool, depth int) {
	toks := lex(src)
	// exec('literal'): the literal is code. Read it as such, and do not
	// count this exec as running unknown text.
	for i := range toks {
		t := toks[i]
		if !t.str || !t.plain || i == 0 || toks[i-1].str {
			continue
		}
		prev := toks[i-1].text
		if !execLitRe.MatchString(prev) {
			continue
		}
		next := ""
		if i+1 < len(toks) && !toks[i+1].str {
			next = strings.TrimLeft(toks[i+1].text, " \t\r\n")
		}
		if (strings.HasPrefix(next, ")") || strings.HasPrefix(next, ",")) && depth < maxNest {
			s.scan(t.text, direct, depth+1)
			cut := strings.LastIndex(prev, "(")
			toks[i-1].text = prev[:cut] + "_literal("
			toks[i].doc = true // already read as code; not again as a string
		}
	}

	var flat strings.Builder // code with literals written as '...'
	var codeOnly strings.Builder
	for _, t := range toks {
		if !t.str {
			flat.WriteString(t.text)
			codeOnly.WriteString(t.text)
			continue
		}
		codeOnly.WriteString("''")
		if t.doc {
			flat.WriteString("''")
			continue
		}
		flat.WriteByte('\'')
		flat.WriteString(strings.ReplaceAll(t.text, "'", "\""))
		flat.WriteByte('\'')
		// A string that is a shell command intruders use.
		if len(t.text) >= 8 && s.shell == "" {
			for _, l := range strings.Split(t.text, "\n") {
				if h := heur.Scan(l); heur.Strongest(h) == heur.Strong {
					s.shell = heur.Describe(h)
					s.mark(cShell, heur.Truncate(strings.Join(strings.Fields(l), " "), 160))
					break
				}
			}
		}
	}
	text := flat.String()
	code := codeOnly.String()
	for _, r := range signRules {
		if s.has(r.class) {
			continue
		}
		in := text
		if !r.str && !direct {
			in = code
		}
		if loc := r.re.FindStringIndex(in); loc != nil {
			s.mark(r.class, lineAround(in, loc[0], loc[1]))
		}
	}
	if !s.has(cObf) {
		switch {
		case len(chrRe.FindAllStringIndex(text, 5)) >= 4:
			loc := chrRe.FindStringIndex(text)
			s.mark(cObf, lineAround(text, loc[0], loc[1]))
		case len(concatRe.FindAllStringIndex(text, 4)) >= 3:
			loc := concatRe.FindStringIndex(text)
			s.mark(cObf, lineAround(text, loc[0], loc[1]))
		case hexEscRe.MatchString(src):
			loc := hexEscRe.FindStringIndex(src)
			s.mark(cObf, lineAround(src, loc[0], loc[1]))
		}
	}
	// Layout tricks are judged on the text as written.
	if loc := padRe.FindStringIndex(src); loc != nil && !s.has(cPad) {
		s.mark(cPad, heur.Truncate(strings.Join(strings.Fields(src[loc[1]-1:min(len(src), loc[1]+200)]), " "), 160))
	}
	if !s.has(cLong) {
		for _, l := range strings.FieldsFunc(codeOnly.String(), func(r rune) bool { return r == '\n' || r == '\r' }) {
			if len(l) > longLine {
				s.mark(cLong, heur.Truncate(strings.Join(strings.Fields(l), " "), 160))
				break
			}
		}
	}
	for _, m := range runFileRe.FindAllStringSubmatch(text, 8) {
		for _, p := range m[1:] {
			if p != "" {
				s.runFiles = append(s.runFiles, p)
				s.mark(cRunFile, lineAround(text, strings.Index(text, m[0]), strings.Index(text, m[0])+len(m[0])))
			}
		}
	}
	for _, m := range importRe.FindAllStringSubmatch(code, 64) {
		for _, part := range strings.Split(m[1], ",") {
			if f := strings.Fields(part); len(f) > 0 {
				s.imports = append(s.imports, f[0])
			}
		}
	}
	for _, m := range fromRe.FindAllStringSubmatch(code, 64) {
		if strings.HasPrefix(m[1], ".") {
			continue
		}
		s.imports = append(s.imports, m[1])
		// "from pkg import sub" may import the module pkg.sub.
		for _, n := range strings.Split(m[2], ",") {
			if n = strings.TrimSpace(n); n != "" && n != "*" {
				s.imports = append(s.imports, m[1]+"."+n)
			}
		}
	}
	for _, m := range dynNameRe.FindAllStringSubmatch(text, 16) {
		s.imports = append(s.imports, m[1])
	}
}

// reason is one thing to say about start-up code.
type reason struct {
	strong bool
	text   string
	class  string // the class whose line is the evidence
}

// judge turns signs into reasons. direct is false for a module the
// start-up code imports: ordinary library code decodes data and imports
// modules by name, so there those signs count only in combination.
func (s *signs) judge(direct bool) []reason {
	var out []reason
	used := map[string]bool{}
	strong := func(class, text string, with ...string) {
		out = append(out, reason{true, text, class})
		used[class] = true
		for _, w := range with {
			used[w] = true
		}
	}
	any := func(cs ...string) string {
		for _, c := range cs {
			if s.has(c) {
				return c
			}
		}
		return ""
	}
	if direct && s.has(cURL) {
		// In code that should only import a module, a network address is
		// network use; in a library it is usually part of a message.
		s.mark(cNet, s.class[cURL])
	}
	if s.has(cShell) {
		strong(cShell, "it holds a shell command that "+lowerFirst(s.shell))
	}
	if s.has(cExec) && s.has(cDecode) {
		strong(cExec, "it decodes or unpacks hidden data and runs the result as code", cDecode)
	}
	if s.has(cExec) && s.has(cNet) {
		strong(cExec, "it can fetch text from the network and run it as code", cNet)
	}
	if s.has(cSpawn) && s.has(cNet) {
		strong(cSpawn, "it opens network connections and starts programs, which is what a remote shell does", cNet)
	}
	if w := any(cNet, cDecode, cExec); s.has(cNative) && w != "" {
		strong(cNative, "it loads machine code into the running program", w)
	}
	if w := any(cWrite, cSpawn); s.has(cPersist) && w != "" {
		strong(cPersist, "it names a place that gives access to this server or runs at boot (login keys, cron, account files) and writes files or starts programs", w)
	}
	if s.has(cSecret) && s.has(cNet) {
		strong(cSecret, "it reads keys, tokens or the whole environment and talks to the network, which is how stolen credentials are sent out", cNet)
	}
	if w := any(cExec, cSpawn, cNet, cNative, cDynImp); s.has(cObf) && w != "" {
		strong(cObf, "it builds the names of what it uses from pieces so that they cannot be searched for", w)
	}
	if s.has(cPad) {
		if w := any(cExec, cSpawn, cNet, cNative, cDecode, cDynImp, cPersist, cSecret, cShell, cRunFile); w != "" {
			strong(cPad, "it hides code behind hundreds of spaces so that an editor shows an ordinary line", w)
		}
	}
	weak := func(class, text string) {
		if s.has(class) && !used[class] {
			out = append(out, reason{false, text, class})
		}
	}
	weak(cExec, "it runs text as code (exec, eval or compile on something other than a fixed string)")
	weak(cSpawn, "it starts other programs")
	weak(cNet, "it talks to the network")
	weak(cNative, "it loads machine code (ctypes)")
	weak(cPersist, "it names a place that gives access to this server or runs at boot")
	weak(cSecret, "it reads keys, tokens or the whole environment")
	weak(cRunFile, "it runs the text of another file as code")
	if direct {
		weak(cDecode, "it decodes or unpacks data")
		weak(cObf, "it builds names from pieces")
		weak(cPad, "it has hundreds of spaces in front of text on one line")
		weak(cLong, "it has a line of code longer than 2000 characters")
	}
	return out
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
