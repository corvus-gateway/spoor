// Package heur holds shared heuristics for command lines and paths found in
// persistence locations (cron, systemd units, shell startup files, init
// scripts, autostart entries).
//
// The rules favour precision: each one matches something a normal
// distribution install or a typical admin script almost never contains.
// Adding a rule here affects several checks; add a test case for a benign
// line it must NOT match along with the malicious one it must.
package heur

import (
	"path"
	"regexp"
	"strings"
)

// Level is how strongly a rule indicates compromise.
type Level int

const (
	// Weak: unusual but often legitimate (a script in /tmp).
	Weak Level = iota + 1
	// Strong: rarely legitimate in a persistence location (download piped
	// into a shell, reverse shell, base64-decoded payload executed).
	Strong
)

// Hit is a rule that matched a command line.
type Hit struct {
	Rule  string // short machine name ("download-exec")
	Level Level
	Desc  string // plain-English explanation for the finding's Reason
}

type rule struct {
	name  string
	level Level
	desc  string
	re    *regexp.Regexp
}

// A shell or interpreter after a pipe may be given with its path
// ("| /bin/sh", "| /usr/bin/python3"); droppers write it both ways.
var rules = []rule{
	{"download-exec", Strong, "downloads a script and runs it immediately",
		regexp.MustCompile(`(?i)\b(curl|wget|fetch|tftp)\b[^|;&\n]*\|\s*(sudo\s+)?(/[a-z/]*bin/)?(ba|da|z|k)?sh\b|\b(curl|wget)\b[^\n]*\|\s*(/[a-z/]*bin/)?(python[0-9.]*|perl|php|ruby)\b|(ba|da|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b|(ba|z)?sh\s*<\s*\(\s*(curl|wget)\b`)},
	{"download-tmp-exec", Strong, "downloads a file into a temporary directory and runs it",
		regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]*(-o|-O|--output|>)\s*["']?/(tmp|var/tmp|dev/shm)/[^\n]*(;|&&|\|\|)\s*[^\n]*(chmod\s+[+0-7]*x|/(tmp|var/tmp|dev/shm)/)`)},
	{"base64-exec", Strong, "decodes a hidden (base64) payload and runs it",
		regexp.MustCompile(`(?i)base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?(/[a-z/]*bin/)?((ba|da|z)?sh|python[0-9.]*|perl|php)\b|(echo|printf)\s+["']?[A-Za-z0-9+/]{40,}={0,2}["']?\s*\|\s*base64|\b(exec|eval)\s*\(?\s*["'$(]*[^\n]*b64decode|eval\s*\(?\s*base64_decode`)},
	{"reverse-shell", Strong, "opens a remote shell to another machine (reverse shell)",
		regexp.MustCompile(`(?i)/dev/(tcp|udp)/[^/\s]+/[0-9]+|\b(nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\s|\bsocat\b[^\n]*exec:|\bmkfifo\b[^\n]*\b(nc|ncat|netcat|telnet)\b|\bpython[0-9.]*\s+-c\s+["'][^\n]*socket[^\n]*(subprocess|pty|dup2)|\bperl\s+-e\s+["'][^\n]*socket[^\n]*(exec|open)|\bphp\s+-r\s+["'][^\n]*fsockopen|\bruby\s+-rsocket\b`)},
	{"miner", Strong, "mentions a cryptocurrency miner",
		regexp.MustCompile(`(?i)\b(xmrig|xmr-stak|minerd|cpuminer|kdevtmpfsi|kinsing|stratum\+(tcp|ssl)://|--donate-level|cryptonight|randomx)\b`)},
	{"history-wipe", Strong, "hides activity by disabling or deleting shell history",
		regexp.MustCompile(`(?i)\b(unset\s+HISTFILE|HISTFILE=/dev/null|history\s+-c\b|rm\s+(-[a-z]+\s+)*[^\n]*\.bash_history|ln\s+-sf?\s+/dev/null\s+[^\n]*_history|export\s+HISTSIZE=0)\b`)},
	{"chattr-immutable", Weak, "makes a file immutable so it cannot be removed (used to protect implants)",
		regexp.MustCompile(`\bchattr\s+[^\n]*\+[aiu]*i`)},
	{"ld-preload", Strong, "forces a library into every program (LD_PRELOAD)",
		regexp.MustCompile(`\bLD_PRELOAD=\S+|/etc/ld\.so\.preload`)},
	{"temp-exec", Weak, "runs a program from a temporary or shared-memory directory",
		regexp.MustCompile(`(^|[\s;&|'"=(])/(tmp|var/tmp|dev/shm)/[^\s;&|'"]*`)},
	{"hidden-path", Weak, "runs a program from a hidden directory or file",
		regexp.MustCompile(`(^|[\s;&|'"=(])(/[^\s;&|'"/]+)*/\.[A-Za-z0-9_][^\s;&|'"/]*/[^\s;&|'"]*[^\s;&|'"/]|(^|[\s;&|'"=(])/(tmp|var/tmp|dev/shm|usr/bin|usr/sbin|bin|sbin|usr/lib|lib)/\.[^\s;&|'"/]+`)},
	{"nohup-background", Weak, "starts a detached background program",
		regexp.MustCompile(`\bnohup\b[^\n]*&\s*$|\bsetsid\b[^\n]*&\s*$`)},
}

// benignHidden lists hidden directories that legitimately hold programs.
var benignHidden = []string{"/.local/", "/.cargo/", "/.rustup/", "/.nvm/", "/.npm/", "/.pyenv/", "/.rbenv/", "/.sdkman/", "/.config/", "/.cache/", "/.vscode-server/", "/.deno/", "/.bun/", "/.volta/", "/.asdf/", "/.krew/", "/.dotnet/", "/.linuxbrew/", "/.gem/", "/.go/", "/.acme.sh/", "/.oh-my-zsh/", "/.git/", "/.venv/", "/.virtualenvs/", "/node_modules/.bin/", "/.next/",
	// Remote editor servers and per-user tool managers that run programs
	// from the home directory.
	"/.vscode-server-insiders/", "/.cursor-server/", "/.windsurf-server/", "/.pycharm_helpers/",
	"/.codex/", "/.claude/", "/.rvm/", "/.ghcup/", "/.opam/", "/.goenv/", "/.nodenv/", "/.tfenv/", "/.jenv/", "/.juliaup/"}

// Scan returns the rules matching a command line. Comment lines (starting
// with #) never match.
func Scan(line string) []Hit {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return nil
	}
	var out []Hit
	for _, r := range rules {
		m := r.re.FindString(t)
		if m == "" {
			continue
		}
		if r.name == "hidden-path" && benignHiddenMatch(t) {
			continue
		}
		if r.name == "ld-preload" && benignPreload(t) {
			continue
		}
		if (r.name == "temp-exec" || r.name == "hidden-path") && redirectOnly(t, r.re) {
			continue
		}
		out = append(out, Hit{Rule: r.name, Level: r.level, Desc: r.desc})
	}
	return out
}

// redirectOnly reports whether every match of re in line is the target of a
// shell redirection ("2>> /tmp/job.log", "< /tmp/input"): writing a log to
// /tmp is not running a program from there.
func redirectOnly(line string, re *regexp.Regexp) bool {
	locs := re.FindAllStringIndex(line, -1)
	if len(locs) == 0 {
		return false
	}
	for _, l := range locs {
		start := l[0]
		// The pattern may start with the delimiter before the path.
		if start < len(line) && line[start] != '/' {
			start++
		}
		before := strings.TrimRight(line[:start], " \t")
		if !strings.HasSuffix(before, ">") && !strings.HasSuffix(before, "<") {
			return false
		}
	}
	return true
}

// preloadRe captures LD_PRELOAD values; allocatorRe matches memory
// allocator libraries that services (fluentd/td-agent, Redis, databases)
// preload for speed.
var (
	preloadRe   = regexp.MustCompile(`\bLD_PRELOAD=("[^"]*"|'[^']*'|\S+)`)
	allocatorRe = regexp.MustCompile(`^lib(jemalloc|tcmalloc|tcmalloc_minimal|mimalloc)\.so(\.[0-9]+)*$`)
)

// benignPreload reports whether every LD_PRELOAD on the line only loads a
// memory allocator library (and /etc/ld.so.preload is not touched).
func benignPreload(line string) bool {
	if strings.Contains(line, "/etc/ld.so.preload") {
		return false
	}
	ms := preloadRe.FindAllStringSubmatch(line, -1)
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms {
		v := strings.Trim(m[1], `"'`)
		libs := strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ' ' })
		if len(libs) == 0 {
			return false
		}
		for _, l := range libs {
			if !allocatorRe.MatchString(path.Base(l)) || !allocatorDir(l) {
				return false
			}
		}
	}
	return true
}

// allocatorDir reports whether an allocator library path is in a place
// where installed software keeps libraries (or is a bare name the loader
// looks up), not a temporary or hidden directory where an intruder may
// have named a library "libjemalloc.so".
func allocatorDir(l string) bool {
	if strings.HasPrefix(l, "$") {
		// "${AGENT_HOME}/embedded/lib/libjemalloc.so" in a vendor init
		// script: the directory is not known, judge what is visible.
		return !strings.Contains(l, "/.")
	}
	if !strings.HasPrefix(l, "/") {
		return !strings.Contains(l, "/")
	}
	l = path.Clean(l)
	if IsTempPath(l) || strings.Contains(l, "/.") {
		return false
	}
	for _, d := range []string{"/usr/lib", "/lib", "/usr/local/lib", "/opt/"} {
		if strings.HasPrefix(l, d) {
			return true
		}
	}
	return false
}

func benignHiddenMatch(line string) bool {
	for _, loc := range hiddenRe.FindAllString(line, -1) {
		ok := false
		for _, b := range benignHidden {
			if strings.Contains(loc, b) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

var hiddenRe = regexp.MustCompile(`/[^\s;&|'"]*/\.[A-Za-z0-9_][^\s;&|'"]*`)

// Strongest returns the highest level among hits (0 when none).
func Strongest(hits []Hit) Level {
	var l Level
	for _, h := range hits {
		if h.Level > l {
			l = h.Level
		}
	}
	return l
}

// Describe joins the descriptions of hits for a finding's Reason.
func Describe(hits []Hit) string {
	var parts []string
	seen := map[string]bool{}
	for _, h := range hits {
		if !seen[h.Desc] {
			seen[h.Desc] = true
			parts = append(parts, h.Desc)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	s := strings.Join(parts, "; ")
	return strings.ToUpper(s[:1]) + s[1:]
}

// Rules returns the rule names (for docs and tests).
func Rules() []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.name
	}
	return out
}

// IsTempPath reports whether p is in a world-writable temporary location.
func IsTempPath(p string) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"} {
		if strings.HasPrefix(p, d) || p == strings.TrimSuffix(d, "/") {
			return true
		}
	}
	return false
}

// IsHiddenPath reports whether any component of p starts with "." (and is
// not "." or ".."), ignoring well-known tool directories such as ~/.local.
func IsHiddenPath(p string) bool {
	for _, b := range benignHidden {
		if strings.Contains(p, b) {
			return false
		}
	}
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return true
		}
	}
	return false
}

// Truncate shortens s to n runes for evidence fields.
func Truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n-1]) + "…"
}
