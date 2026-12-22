package webshell

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/heur"
)

// lang is the kind of script a file holds.
type lang int

const (
	langPHP lang = iota + 1
	langJSP
	langCGI // Perl, Python or shell script in cgi-bin, or *.cgi
	// langHtaccess is an Apache .htaccess file.
	langHtaccess
	// langUserIni is a per-directory PHP settings file (.user.ini).
	langUserIni
)

// hit is one matched rule.
type hit struct {
	rule   string
	line   int
	strong bool
	desc   string
}

// rule is a content pattern. When trig is set, the pattern is only tried
// near places where one of these lowercase literals occurs (much faster
// than running every pattern over every file).
type rule struct {
	name string
	desc string
	re   *regexp.Regexp
	trig []string
}

var (
	codeTrig    = []string{"eval", "assert"}
	cmdTrig     = []string{"system", "passthru", "exec", "popen", "proc_open"}
	requestTrig = []string{"$_get", "$_post", "$_request", "$_cookie"}
)

const (
	// reqVar is PHP request input: $_GET, $_POST, $_REQUEST, $_COOKIE and
	// HTTP headers in $_SERVER.
	reqVar = `\$_(?:GET|POST|REQUEST|COOKIE|SERVER\s*\[\s*['"]HTTP_[A-Z0-9_]+['"]\s*\])`
	// decoders may wrap the request input before it reaches a sink.
	decoders = `(?:(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|stripslashes|urldecode|rawurldecode|hex2bin|trim)\s*\(\s*@?\s*)*`
	// notMethod keeps "->exec(" (PDO) and "$exec(" from matching a function
	// name.
	notMethod = `(?:^|[^\w$>:])`
	codeSinks = `(?:eval|assert)`
	cmdSinks  = `(?:system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)`
)

// phpStrong are PHP patterns that practically only web shells contain.
var phpStrong = []rule{
	{"eval-request", "runs PHP code sent in a web request (eval/assert of request input)",
		regexp.MustCompile(`(?i)` + notMethod + codeSinks + `\s*\(\s*@?\s*` + decoders + reqVar), codeTrig},
	{"exec-request", "runs system commands sent in a web request",
		regexp.MustCompile(`(?i)` + notMethod + cmdSinks + `\s*\(\s*@?\s*` + decoders + reqVar), cmdTrig},
	{"backtick-request", "runs a system command sent in a web request (backtick operator)",
		regexp.MustCompile("`\\s*" + reqVar + `(?:\s*\[[^\]\n]{1,40}\])?\s*` + "`"), []string{"`$_", "` $_"}},
	{"request-call", "calls a function whose name comes from a web request",
		regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,40}\]\s*\(`), requestTrig},
	{"dynamic-call-request", "calls a function stored in a variable with web request input ($f($_POST[...]))",
		regexp.MustCompile(`(?:^|[^\w>:$])\$[A-Za-z][A-Za-z0-9_]{0,40}\s*\(\s*@?\s*` + decoders + reqVar), requestTrig},
	{"callback-request", "calls a function whose name comes from a web request (call_user_func, array_map, ...)",
		regexp.MustCompile(`(?i)` + notMethod + `(?:(?:call_user_func(?:_array)?|array_map|register_shutdown_function|register_tick_function|forward_static_call(?:_array)?)\s*\(\s*@?\s*` + decoders + reqVar + `|(?:array_filter|array_walk|usort|uasort|uksort|array_reduce|iterator_apply)\s*\([^;()\n]{1,80},\s*@?\s*` + decoders + reqVar + `)`),
		[]string{"call_user_func", "array_map", "register_shutdown_function", "register_tick_function", "forward_static_call", "array_filter", "array_walk", "usort", "uasort", "uksort", "array_reduce", "iterator_apply"}},
	{"create-function-request", "builds a function from web request input (create_function)",
		regexp.MustCompile(`(?i)` + notMethod + `create_function\s*\([^;\n]*` + reqVar), []string{"create_function"}},
	{"eval-decode", "runs hidden code that is decoded at run time (eval of base64/gzinflate/str_rot13 output)",
		regexp.MustCompile(`(?i)` + notMethod + codeSinks + `\s*\(\s*@?\s*(?:gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|strrev|convert_uudecode|hex2bin)\s*\(`), codeTrig},
	{"shell-marker", "contains the name of a well-known web shell (c99, r57, WSO, b374k, ...)",
		regexp.MustCompile(`(?i)\bc99shell\b|\br57shell\b|\bb374k\b|['"]FilesMan['"]|\bWSO\s+[0-9]\.[0-9]|\bwso_version\b|\bIndoXploit\b|\bAlfa[ _-]?Shell\b|\bAnonymousFox\b`),
		[]string{"c99shell", "r57shell", "b374k", "filesman", "wso", "indoxploit", "alfa", "anonymousfox"}},
}

var (
	// pregRe finds preg_replace calls: pattern literal and the rest of the
	// statement.
	pregRe = regexp.MustCompile(`(?i)preg_replace\s*\(\s*['"]([^\n]{1,300}?)['"]\s*,([^;\n]*)`)
	// reqVarRe matches request input anywhere.
	reqVarRe = regexp.MustCompile(reqVar)
	// assignRe captures variables assigned from request input
	// ("$cmd = $_GET['c'];").
	assignRe = regexp.MustCompile(`\$(\w{1,40})\s*=\s*@?\s*` + decoders + `\$_(?:GET|POST|REQUEST|COOKIE)\b`)
	// sinkCallRe captures the variable passed to a code or command sink.
	sinkCallRe = regexp.MustCompile(`(?i)` + notMethod + `(?:` + codeSinks + `|` + cmdSinks + `)\s*\(\s*@?\s*\$(\w{1,40})\s*[\),]`)
	// backtickVarRe captures a variable run with the backtick operator.
	backtickVarRe = regexp.MustCompile("`\\s*\\$(\\w{1,40})\\s*`")
	// evalLikeRe matches any code sink (for the obfuscation rule).
	evalLikeRe = regexp.MustCompile(`(?i)` + notMethod + `(?:eval|assert|create_function)\s*\(`)
	// obfuscation markers: chr() chains and long hex escape chains.
	chrRe    = regexp.MustCompile(`(?i)(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){8}`)
	hexEscRe = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){40}`)
)

// jspStrong are JSP patterns of command and memory-shell web shells.
var jspStrong = []rule{
	{"jsp-exec-request", "runs system commands sent in a web request (Runtime.exec of a request parameter)",
		regexp.MustCompile(`Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*request\s*\.\s*getParameter`), nil},
	{"jsp-processbuilder-request", "runs system commands sent in a web request (ProcessBuilder with a request parameter)",
		regexp.MustCompile(`new\s+ProcessBuilder\s*\([^;]{0,200}request\s*\.\s*getParameter`), nil},
}

var (
	jspExecRe      = regexp.MustCompile(`Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|new\s+ProcessBuilder\s*\(`)
	jspParamRe     = regexp.MustCompile(`request\s*\.\s*(?:getParameter|getReader|getInputStream|getHeader)\s*\(`)
	jspLoaderRe    = regexp.MustCompile(`extends\s+ClassLoader|defineClass\s*\(`)
	jspCryptoRe    = regexp.MustCompile(`(?i)Cipher\s*\.\s*getInstance|BASE64Decoder|Base64\s*\.\s*getDecoder|decodeBuffer`)
	jspDefineClass = regexp.MustCompile(`defineClass\s*\(`)
)

// cgiStrong are patterns of command shells written as CGI scripts.
var cgiStrong = []rule{
	{"cgi-exec-query", "runs commands taken from the web request (QUERY_STRING or form input)",
		regexp.MustCompile(`(?i)\b(?:system|exec|qx|popen|eval)\s*[({]?\s*[^;\n]{0,80}\$(?:ENV\{\s*['"]?QUERY_STRING|\{?QUERY_STRING\b)|` +
			"`[^`\\n]{0,40}\\$(?:ENV\\{\\s*['\"]?QUERY_STRING|\\{?QUERY_STRING\\b)" +
			`|\bsystem\s*\(?\s*(?:\$\w+\s*->\s*)?param\s*\(|\bos\s*\.\s*(?:system|popen)\s*\([^)\n]{0,80}(?:getvalue|getfirst|QUERY_STRING)|\bsubprocess\s*\.\s*\w+\s*\([^)\n]{0,80}(?:getvalue|getfirst|QUERY_STRING)`), nil},
}

// result is the outcome of analysing one file.
type result struct {
	hits []hit
}

// strong reports whether any strong rule matched.
func (r result) strong() bool {
	for _, h := range r.hits {
		if h.strong {
			return true
		}
	}
	return false
}

// lineOf returns the 1-based line of byte offset i.
func lineOf(b []byte, i int) int { return bytes.Count(b[:i], []byte{'\n'}) + 1 }

// analyze applies the rules for a file's language.
func analyze(l lang, b []byte) result {
	var r result
	add := func(name, desc string, i int, strong bool) {
		for _, h := range r.hits {
			if h.rule == name {
				return
			}
		}
		r.hits = append(r.hits, hit{rule: name, line: lineOf(b, i), strong: strong, desc: desc})
	}
	switch l {
	case langPHP:
		code := blankComments(b)
		lower := asciiLower(code)
		for _, ru := range phpStrong {
			if i, ok := find(code, lower, ru.trig, ru.re); ok {
				add(ru.name, ru.desc, i, true)
			}
		}
		for _, w := range windows(code, lower, []string{"preg_replace"}) {
			for _, m := range pregRe.FindAllSubmatchIndex(code[w[0]:w[1]], -1) {
				pat := code[w[0]+m[2] : w[0]+m[3]]
				rest := code[w[0]+m[4] : w[0]+m[5]]
				if pregEval(pat) && reqVarRe.Match(rest) {
					add("preg-e-request", "runs web request input as code (preg_replace with the /e modifier)", w[0]+m[0], true)
				}
			}
		}
		if i, ok := requestVarSink(code, lower); ok {
			add("request-var-exec", "passes web request input through a variable to eval or a system command", i, true)
		}
		if !r.strong() {
			if i, ok := find(code, lower, []string{"eval", "assert", "create_function"}, evalLikeRe); ok {
				if o := obfuscated(code, lower); o != "" {
					add("obfuscated-eval", "runs code and contains heavily obfuscated data ("+o+")", i, false)
				}
			}
		}
	case langJSP:
		for _, ru := range jspStrong {
			if loc := ru.re.FindIndex(b); loc != nil {
				add(ru.name, ru.desc, loc[0], true)
			}
		}
		if loc := jspDefineClass.FindIndex(b); loc != nil && jspLoaderRe.Match(b) && jspCryptoRe.Match(b) && jspParamRe.Match(b) {
			add("jsp-class-loader", "loads Java code sent in a web request (class loader with decoding, like the Behinder and Godzilla shells)", loc[0], true)
		}
		if !r.strong() {
			if loc := jspExecRe.FindIndex(b); loc != nil && jspParamRe.Match(b) {
				add("jsp-exec", "runs system commands and reads web request input", loc[0], false)
			}
		}
	case langCGI:
		for _, ru := range cgiStrong {
			if loc := ru.re.FindIndex(b); loc != nil {
				add(ru.name, ru.desc, loc[0], true)
			}
		}
		// Shared command-line heuristics: reverse shells, downloads piped
		// into a shell, miners.
		off := 0
		for n, line := range strings.Split(string(b), "\n") {
			if n > 20000 {
				break
			}
			for _, h := range heur.Scan(line) {
				if h.Level == heur.Strong {
					add("cmd-"+h.Rule, h.Desc, off, true)
				}
			}
			off += len(line) + 1
		}
	}
	return r
}

// pregEval reports whether a preg_replace pattern literal ends with
// modifiers that include "e" (evaluate the replacement as PHP).
func pregEval(pat []byte) bool {
	if len(pat) < 3 {
		return false
	}
	delim := pat[0]
	switch delim {
	case '(':
		delim = ')'
	case '{':
		delim = '}'
	case '[':
		delim = ']'
	case '<':
		delim = '>'
	}
	if isAlnum(delim) || delim == '\\' || delim == ' ' {
		return false
	}
	end := bytes.LastIndexByte(pat, delim)
	if end <= 0 {
		return false
	}
	mods := pat[end+1:]
	for _, c := range mods {
		if !isAlnum(c) {
			return false
		}
	}
	return bytes.IndexByte(mods, 'e') >= 0
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// requestVarSink finds a variable assigned from request input that is
// later passed to a code or command sink. It returns the sink's offset.
func requestVarSink(b, lower []byte) (int, bool) {
	vars := map[string]bool{}
	for _, w := range windows(b, lower, requestTrig) {
		for _, m := range assignRe.FindAllSubmatch(b[w[0]:w[1]], 64) {
			vars[string(m[1])] = true
		}
		if len(vars) > 64 {
			break
		}
	}
	if len(vars) == 0 {
		return 0, false
	}
	for _, w := range windows(b, lower, append(append([]string(nil), codeTrig...), cmdTrig...)) {
		for _, m := range sinkCallRe.FindAllSubmatchIndex(b[w[0]:w[1]], -1) {
			if vars[string(b[w[0]+m[2]:w[0]+m[3]])] {
				return w[0] + m[0], true
			}
		}
	}
	// The backtick operator runs its content as a shell command.
	for _, w := range windows(b, lower, []string{"`$", "` $"}) {
		for _, m := range backtickVarRe.FindAllSubmatchIndex(b[w[0]:w[1]], -1) {
			if vars[string(b[w[0]+m[2]:w[0]+m[3]])] {
				return w[0] + m[0], true
			}
		}
	}
	return 0, false
}

// obfuscated names an obfuscation marker found in b, or "".
func obfuscated(b, lower []byte) string {
	if longBase64(b, 1000) {
		return "a very long encoded string"
	}
	if _, ok := find(b, lower, []string{"chr"}, chrRe); ok {
		return "a chain of chr() calls"
	}
	if _, ok := find(b, lower, []string{`\x`}, hexEscRe); ok {
		return "a long chain of \\x escapes"
	}
	return ""
}

// longBase64 reports whether b contains a run of at least n base64
// characters.
func longBase64(b []byte, n int) bool {
	run := 0
	for _, c := range b {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
			run++
			if run >= n {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// windowLines is how many lines after a trigger a pattern may span.
const windowLines = 3

// maxWindows caps the windows examined per trigger list.
const maxWindows = 5000

// windows returns distinct regions of b around occurrences of the
// triggers in lower: from the start of the line with the trigger to the
// end of the windowLines-th line after it.
func windows(b, lower []byte, trig []string) [][2]int {
	var out [][2]int
	seen := map[int]bool{}
	for _, t := range trig {
		tb := []byte(t)
		pos := 0
		for pos < len(lower) && len(out) < maxWindows {
			i := bytes.Index(lower[pos:], tb)
			if i < 0 {
				break
			}
			i += pos
			start := bytes.LastIndexByte(b[:i], '\n') + 1
			end := i
			for n := 0; n < windowLines && end < len(b); n++ {
				j := bytes.IndexByte(b[end:], '\n')
				if j < 0 {
					end = len(b)
					break
				}
				end += j + 1
			}
			if !seen[start] {
				seen[start] = true
				out = append(out, [2]int{start, end})
			}
			pos = i + len(tb)
		}
	}
	return out
}

// find runs re over the windows around the triggers (or the whole of b
// when there are none) and returns the offset of the first match.
func find(b, lower []byte, trig []string, re *regexp.Regexp) (int, bool) {
	if len(trig) == 0 {
		if loc := re.FindIndex(b); loc != nil {
			return loc[0], true
		}
		return 0, false
	}
	best, ok := 0, false
	for _, w := range windows(b, lower, trig) {
		if ok && w[0] >= best {
			continue
		}
		if loc := re.FindIndex(b[w[0]:w[1]]); loc != nil {
			best, ok = w[0]+loc[0], true
		}
	}
	return best, ok
}

// asciiLower lowercases ASCII letters only, keeping byte offsets.
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// blankComments replaces PHP comment-only lines (doc blocks, "//" and "#"
// lines) with spaces, keeping offsets and line numbers. Code after a
// closing "*/" on the same line is kept.
func blankComments(b []byte) []byte {
	out := append([]byte(nil), b...)
	inBlock := false
	start := 0
	for start < len(out) {
		end := bytes.IndexByte(out[start:], '\n')
		if end < 0 {
			end = len(out)
		} else {
			end += start
		}
		line := out[start:end]
		t := bytes.TrimLeft(line, " \t")
		off := len(line) - len(t)
		blank := -1 // blank line[:blank]
		switch {
		case inBlock || bytes.HasPrefix(t, []byte("/*")):
			if j := bytes.Index(t, []byte("*/")); j >= 0 {
				blank = off + j + 2
				inBlock = false
			} else {
				blank = len(line)
				inBlock = true
			}
		case bytes.HasPrefix(t, []byte("//")) || (bytes.HasPrefix(t, []byte("#")) && !bytes.HasPrefix(t, []byte("#!"))):
			blank = len(line)
		case bytes.HasPrefix(t, []byte("* ")) || bytes.Equal(t, []byte("*")):
			// A doc block line whose opening was not seen (inside a
			// string); blank conservatively only up to a closing "*/".
			blank = len(line)
			if j := bytes.Index(t, []byte("*/")); j >= 0 {
				blank = off + j + 2
			}
		}
		for i := 0; i < blank && i < len(line); i++ {
			line[i] = ' '
		}
		start = end + 1
	}
	return out
}

var (
	phpCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/|(?m)(?://|#)[^\n]*$`)
	phpTagRe     = regexp.MustCompile(`(?i)<\?php|<\?=|<\?|\?>`)
	trivialRe    = regexp.MustCompile(`(?i)^(?:(?:header\s*\([^;]*\)|http_response_code\s*\(\s*\d+\s*\)|die\s*(?:\(\s*['"]?[^;'"]{0,40}['"]?\s*\))?|exit\s*(?:\(\s*\d*\s*\))?)\s*;?\s*)*$`)
)

// trivialPHP reports whether a PHP file does nothing: only comments
// ("Silence is golden"), a header() call or die/exit. WordPress and plugins
// put such index.php files into upload directories to stop directory
// listings.
func trivialPHP(b []byte) bool {
	if len(b) > 4096 {
		return false
	}
	s := phpCommentRe.ReplaceAllString(string(b), "")
	s = phpTagRe.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)
	return s == "" || trivialRe.MatchString(s)
}

var (
	// htAddRe matches AddType/AddHandler directives that hand files to PHP.
	htAddRe = regexp.MustCompile(`(?im)^[ \t]*(?:AddType|AddHandler)[ \t]+\S*php\S*[ \t]+([^\n]+)$`)
	// htFilesRe matches a <Files>/<FilesMatch> section for picture or text
	// files that sets the PHP handler.
	htFilesRe = regexp.MustCompile(`(?is)<Files(?:Match)?[^>\n]*(?:jpe?g|png|gif|ico|bmp|webp|svg|txt)[^>\n]*>[^<]{0,300}?(?:SetHandler|ForceType|AddHandler|AddType)[^\n]*php`)
	// htPictureExt are extensions that never hold PHP code on a normal site.
	htPictureExt = map[string]bool{".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".ico": true, ".bmp": true, ".webp": true, ".svg": true, ".txt": true, ".pdf": true, ".css": true, ".js": true, ".zip": true}
)

// htaccessPHP reports whether an .htaccess file makes PHP run files with
// picture or text extensions, and returns the line that does it. Running
// .html files as PHP is an old but legitimate practice and is not counted.
func htaccessPHP(b []byte) (string, bool) {
	s := stripComments(string(b))
	for _, m := range htAddRe.FindAllStringSubmatch(s, -1) {
		for _, e := range strings.Fields(m[1]) {
			e = strings.ToLower(e)
			if !strings.HasPrefix(e, ".") {
				e = "." + e
			}
			if htPictureExt[e] {
				return heur.Truncate(strings.TrimSpace(m[0]), 160), true
			}
		}
	}
	if loc := htFilesRe.FindStringIndex(s); loc != nil {
		return heur.Truncate(strings.Join(strings.Fields(s[loc[0]:loc[1]]), " "), 160), true
	}
	return "", false
}
