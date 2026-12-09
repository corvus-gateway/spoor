package shellinit

import (
	"path"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// hit is one rule that matched a line.
type hit struct {
	sev    check.Severity
	rule   string
	title  string // completes "Startup file X ..."
	desc   string // for the Reason, lower case, no final period
	benign string // most common legitimate cause ("" for the default)
}

// analyze returns the rules matching one logical line.
func analyze(fc fileCtx, text string) []hit {
	var out []hit
	// LD_* settings are judged by ldHits alone.
	clean := ldRe.ReplaceAllString(sanitize(text), "")
	for _, h := range heur.Scan(clean) {
		switch h.Rule {
		case "ld-preload":
			continue // judged more precisely by ldHits
		case "hidden-path":
			if fc.kind == kindHome && sourcesOwnHome(clean, fc.home) {
				continue
			}
		}
		sev := check.Review
		benign := ""
		if h.Level == heur.Strong {
			sev = check.Suspicious
			benign = "Rarely legitimate in a startup file; some install guides add such lines, but a person should know about this one."
		}
		out = append(out, hit{sev: sev, rule: h.Rule, title: h.Desc, desc: h.Desc, benign: benign})
	}
	out = append(out, aliasHits(text)...)
	out = append(out, functionHits(text)...)
	out = append(out, promptHits(fc, text)...)
	out = append(out, ldHits(fc, text)...)
	if len(out) == 0 && !fc.env {
		out = append(out, backgroundHits(text)...)
	}
	return out
}

// strongOnly keeps the hits graded Suspicious or higher.
func strongOnly(hits []hit) []hit {
	var out []hit
	for _, h := range hits {
		if h.sev >= check.Suspicious {
			out = append(out, h)
		}
	}
	return out
}

// sourceCmdRe finds files read with "." or "source" at the start of a
// command.
var sourceCmdRe = regexp.MustCompile(`(?:^|[;&|({]\s*|\bthen\s+|\bdo\s+|\belse\s+)(?:\\?\.|source)\s+["']?([^\s"';&|()]+)`)

// sourcedFiles returns the absolute files a line sources ("$HOME" and "~"
// are expanded). Files of well-known tools in hidden home directories
// (~/.nvm/nvm.sh, ~/.cargo/env) are not followed: they are big scripts
// that the user installed knowingly.
func sourcedFiles(text, home string) []string {
	var out []string
	for _, m := range sourceCmdRe.FindAllStringSubmatch(text, -1) {
		p := expandHome(m[1], home)
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "$*?[`") {
			continue
		}
		p = path.Clean(p)
		if hasHiddenComponent(p) && !heur.IsHiddenPath(p) && !heur.IsTempPath(p) {
			continue // a known tool directory such as ~/.nvm
		}
		out = append(out, p)
	}
	return out
}

// hasHiddenComponent reports whether a component of p starts with ".".
func hasHiddenComponent(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return true
		}
	}
	return false
}

// disownRe matches the ways to detach a background program from the
// shell.
var disownRe = regexp.MustCompile(`\bdisown\b|(^|[;&|({]\s*)setsid\s`)

// backgroundHits flags a startup line that silently starts a program in
// the background ("x >/dev/null 2>&1 &", "(x &>/dev/null &)", "x &
// disown"): every login then starts another copy of it, which is how
// intruders restart an implant. Distribution files never do this.
func backgroundHits(s string) []hit {
	t := strings.TrimRight(s, " \t;)")
	bg := strings.HasSuffix(t, "&") && !strings.HasSuffix(t, "&&")
	if !(bg && strings.Contains(s, "/dev/null")) && !disownRe.MatchString(s) {
		return nil
	}
	return []hit{{sev: check.Review, rule: "background",
		title:  "starts a program in the background with its output hidden",
		desc:   "the line starts a program in the background and throws away its output, so it keeps running unseen after every login; intruders restart implants this way",
		benign: "A personal helper (an agent, a sync tool) the user starts at login."}}
}

var (
	// historySync is the common idiom that shares history between open
	// shells ("history -a; history -c; history -r"): history -c there only
	// clears the in-memory list before reloading it.
	historySync  = regexp.MustCompile(`\bhistory\s+-[anr]\b`)
	historyClear = regexp.MustCompile(`\bhistory\s+-c\b`)
	// tmpVar is a temporary directory setting, not a program run from it.
	tmpVar = regexp.MustCompile(`\b(TMPDIR|TMP|TEMP|TEMPDIR|TMPPREFIX)=["']?/(tmp|var/tmp|dev/shm)\b[^\s;&|'"]*["']?`)
)

// sanitize removes harmless fragments that the shared heuristics would
// otherwise match.
func sanitize(s string) string {
	if historySync.MatchString(s) {
		s = historyClear.ReplaceAllString(s, "")
	}
	return tmpVar.ReplaceAllString(s, "")
}

var sourceRe = regexp.MustCompile(`^(\.|source)\s+["']?([^\s"';&|]+)`)

// sourcesOwnHome reports whether the line only sources a file inside the
// user's own home ("source /home/bob/.dotfiles/aliases"), a common way to
// organize personal settings.
func sourcesOwnHome(s, home string) bool {
	m := sourceRe.FindStringSubmatch(s)
	if m == nil || home == "" {
		return false
	}
	if strings.ContainsAny(s, ";&|") {
		return false
	}
	return strings.HasPrefix(m[2], strings.TrimSuffix(home, "/")+"/")
}

// watchedAlias lists commands whose replacement by an alias is a known
// intruder trick: "cred" commands read a password, "hide" commands show
// files, processes and connections.
var watchedAlias = map[string]string{
	"sudo": "cred", "su": "cred", "ssh": "cred", "passwd": "cred",
	"ls": "hide", "ps": "hide", "netstat": "hide", "ss": "hide", "lsof": "hide",
}

// replacements are well-known tools people alias common commands to.
var replacements = map[string][]string{
	"ls":      {"eza", "exa", "lsd", "colorls", "grc"},
	"ps":      {"procs", "grc"},
	"netstat": {"grc"},
	"ss":      {"grc"},
	"lsof":    {"grc"},
	"ssh":     {"mosh", "kitty", "kitten", "grc", "autossh", "sshrc", "assh"},
	"sudo":    {"doas"},
}

// aliasRe finds alias commands, also when written as \alias, builtin
// alias or inside eval "...".
var aliasRe = regexp.MustCompile(`(^|[;&|{(\s\\"'])alias\s+`)

// aliasHits flags aliases that replace sudo, ssh, ls, ps ... with
// something other than the command itself with options.
func aliasHits(s string) []hit {
	var out []hit
	for _, loc := range aliasRe.FindAllStringIndex(s, -1) {
		for _, w := range shellWords(s[loc[1]:]) {
			name, value, ok := strings.Cut(w, "=")
			if !ok {
				continue
			}
			what, watched := watchedAlias[name]
			if !watched || harmlessAlias(name, value) {
				continue
			}
			h := hit{sev: check.Suspicious, rule: "alias-" + name,
				title:  "replaces the " + name + " command with an alias",
				benign: "Someone aliased " + name + " to a wrapper or a modern replacement on purpose; check that you recognize \"" + heur.Truncate(value, 60) + "\"."}
			if what == "cred" {
				h.desc = "the " + name + " command is replaced by an alias to something else; intruders do this to capture the passwords typed into it"
			} else {
				h.desc = "the " + name + " command is replaced by an alias to something else; intruders do this to hide their files, processes or connections"
			}
			out = append(out, h)
		}
	}
	return out
}

var envAssign = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// harmlessAlias reports whether an alias for name only adds options to the
// command itself (alias ls='ls --color=auto') or names a well-known
// replacement tool.
func harmlessAlias(name, value string) bool {
	if strings.ContainsAny(value, ";|&<>`") || strings.Contains(value, "$(") {
		return false
	}
	ws := strings.Fields(value)
	for len(ws) > 0 && envAssign.MatchString(ws[0]) {
		ws = ws[1:] // TERM=xterm-256color ssh
	}
	if len(ws) == 0 {
		return true
	}
	first := strings.TrimPrefix(ws[0], `\`)
	if first == "command" || first == "builtin" || first == "nocorrect" || first == "noglob" {
		if len(ws) == 1 {
			return true
		}
		first = strings.TrimPrefix(ws[1], `\`)
		ws = ws[1:]
	}
	for _, w := range ws[1:] {
		if heur.IsTempPath(w) || heur.IsHiddenPath(w) {
			return false
		}
	}
	if first == name {
		return true
	}
	if path.Base(first) == name {
		switch path.Dir(first) {
		case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin":
			return true
		}
		return false
	}
	for _, r := range replacements[name] {
		if first == r {
			return true
		}
	}
	return false
}

// shellWords splits s into shell words with quotes removed, stopping at an
// unquoted command separator or comment.
func shellWords(s string) []string {
	var out []string
	var cur strings.Builder
	inWord := false
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			} else if c == '\\' && q == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			q = c
			inWord = true
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == ';' || c == '&' || c == '|' || c == ')' || c == '}':
			if inWord {
				out = append(out, cur.String())
			}
			return out
		case c == '#' && !inWord:
			return out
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

// functionRe matches a shell function that redefines a password-reading
// command.
var functionRe = regexp.MustCompile(`(^|[;&|{(\s])(function\s+(sudo|su|passwd)\b|(sudo|su|passwd)\s*\(\s*\))`)

// functionHits flags shell functions named sudo, su or passwd.
func functionHits(s string) []hit {
	m := functionRe.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	name := m[3] + m[4]
	return []hit{{sev: check.Suspicious, rule: "function-" + name,
		title:  "redefines the " + name + " command as a shell function",
		desc:   "the " + name + " command is replaced by a shell function; intruders do this to capture the password typed into it",
		benign: "Rare; a personal wrapper function written by the user."}}
}

var (
	promptRe = regexp.MustCompile(`\bPROMPT_COMMAND(\[[^\]]*\])?\+?=(.*)`)
	// trapRe matches DEBUG traps; bash accepts the signal name in any
	// case.
	trapRe = regexp.MustCompile(`(?i)\btrap\s+(.+)\s+(SIG)?DEBUG\b`)
	// hookRe matches zsh hooks that run before or after every command:
	// functions named preexec/precmd and add-zsh-hook registrations.
	hookRe  = regexp.MustCompile(`\b(preexec|precmd)\s*\(\s*\)\s*\{(.*)|\bfunction\s+(preexec|precmd)\b(.*)|\badd-zsh-hook\s+(preexec|precmd)\s+(.*)`)
	netRe   = regexp.MustCompile(`\b(curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp)\b|/dev/(tcp|udp)/`)
	writeRe = regexp.MustCompile(`(>>?|\btee\s+(-a\s+|--append\s+)?)\s*["']?([^\s;&|'"()<>]+)`)
)

// promptHits flags PROMPT_COMMAND settings and DEBUG traps (which run
// with every command typed) that send data over the network or write it to
// a hidden or temporary file.
func promptHits(fc fileCtx, s string) []hit {
	var val, what string
	if m := promptRe.FindStringSubmatch(s); m != nil {
		val, what = m[2], "PROMPT_COMMAND"
	} else if m := trapRe.FindStringSubmatch(s); m != nil {
		val, what = m[1], "a DEBUG trap"
	} else if m := hookRe.FindStringSubmatch(s); m != nil {
		val, what = m[2]+m[4]+m[6], "a zsh "+m[1]+m[3]+m[5]+" hook"
	} else {
		return nil
	}
	if netRe.MatchString(val) {
		return []hit{{sev: check.Suspicious, rule: "prompt-network",
			title:  "sends shell activity over the network (" + what + ")",
			desc:   what + " runs with every command typed and here contacts another machine; intruders use this to steal typed commands and passwords",
			benign: "Rare; some audit setups ship command history to a central server."}}
	}
	for _, m := range writeRe.FindAllStringSubmatch(val, -1) {
		t := expandHome(m[3], fc.home)
		if t == "/dev/null" || strings.HasPrefix(t, "&") {
			continue
		}
		base := strings.ToLower(path.Base(t))
		if heur.IsTempPath(t) || (heur.IsHiddenPath(t) && !strings.Contains(base, "hist")) {
			return []hit{{sev: check.Suspicious, rule: "prompt-log",
				title:  "records shell activity in a hidden or temporary file (" + what + ")",
				desc:   what + " runs with every command typed and here writes to " + m[3] + "; intruders use this to collect typed commands and passwords",
				benign: "A personal \"keep all history\" setup that writes to an unusual file name."}}
		}
	}
	return nil
}

var ldRe = regexp.MustCompile(`\b(LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH)\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]*)`)

// ldHits judges LD_PRELOAD, LD_AUDIT and LD_LIBRARY_PATH settings.
func ldHits(fc fileCtx, s string) []hit {
	var out []hit
	for _, m := range ldRe.FindAllStringSubmatch(s, -1) {
		name := m[1]
		if fc.env && name != "LD_LIBRARY_PATH" {
			continue // /etc/environment preloads are reported by the ld-preload check
		}
		val := strings.Trim(m[2], `"'`)
		entries := strings.FieldsFunc(val, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' })
		bad, unowned := "", false
		for _, e := range entries {
			e = expandHome(e, fc.home)
			switch {
			case heur.IsTempPath(e) || heur.IsHiddenPath(e):
				if bad == "" {
					bad = e
				}
			case strings.Contains(e, "$") || !strings.HasPrefix(e, "/"):
				// Depends on another variable or the search path: Review.
			case name != "LD_LIBRARY_PATH" && fc.ctx.Pkg.Known() && !fc.ctx.Pkg.Owned(e):
				unowned = true
			}
		}
		switch {
		case bad != "":
			out = append(out, hit{sev: check.Suspicious, rule: "ld-temp",
				title:  "sets " + name + " to a temporary or hidden location",
				desc:   name + " points to " + bad + ", so every program started from this shell loads code from a temporary or hidden location; this is how user-space rootkits hook programs",
				benign: "Rarely legitimate; a developer testing a self-built library."})
		case name == "LD_LIBRARY_PATH" || len(entries) == 0:
		case unowned:
			out = append(out, hit{sev: check.Suspicious, rule: "ld-preload",
				title:  "forces a library into every program (" + name + ")",
				desc:   name + " loads a library that no package installed into every program started from this shell; this is how user-space rootkits hook programs",
				benign: "A self-built debugging or memory allocator library someone preloads on purpose."})
		default:
			out = append(out, hit{sev: check.Review, rule: "ld-preload",
				title:  "forces a library into every program (" + name + ")",
				desc:   name + " loads a library into every program started from this shell; it is rarely set in startup files",
				benign: "A memory allocator (jemalloc, tcmalloc) or a tool like libeatmydata that someone preloads on purpose."})
		}
	}
	return out
}

// expandHome replaces a leading ~, $HOME or ${HOME} with home.
func expandHome(p, home string) string {
	if home == "" {
		return p
	}
	for _, pre := range []string{"~/", "$HOME/", "${HOME}/"} {
		if strings.HasPrefix(p, pre) {
			return path.Join(home, p[len(pre):])
		}
	}
	return p
}

// secretRe matches credentials written on a command line (a password
// option, a token variable, user:password in a URL); evidence is sent in
// notifications, so they are masked.
var secretRe = regexp.MustCompile(`(?i)(://[^/\s:@]+:)[^@\s]+@|\b((?:[a-z0-9_]*(?:pass(?:word|wd)?|token|secret|api_?key)[a-z0-9_]*)\s*[=:]\s*|--?(?:pass(?:word)?|token|secret)[= ]\s*)("[^"]*"|'[^']*'|[^\s;&|]+)`)

// userPassRe matches "curl -u user:password".
var userPassRe = regexp.MustCompile(`(\s-u\s*|--user[= ])([^:\s'"]+:)[^\s'"]+`)

// redact masks credentials in a line used as evidence.
func redact(s string) string {
	s = userPassRe.ReplaceAllString(s, "${1}${2}***")
	return secretRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := secretRe.FindStringSubmatch(m)
		if sm[1] != "" {
			return sm[1] + "***@"
		}
		return sm[2] + "***"
	})
}
