package systemdunits

import (
	"path"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// MaxUnitSize caps how much of a unit file is read. Real unit files are a
// few kilobytes, but systemd itself has no size limit, so the cap is high:
// padding a file with comments must not hide it. Larger files are reported
// as such.
const MaxUnitSize = sysview.DefaultMaxRead

// Entry is one "Key=Value" assignment of a unit file or drop-in.
type Entry struct {
	Section string // without brackets ("Service")
	Key     string
	Value   string
	Line    int // 1-based line where the assignment starts
}

// Parse reads systemd unit file syntax: [Section] headers, Key=Value lines,
// comments starting with # or ;, and lines continued with a trailing
// backslash. Malformed lines are ignored.
func Parse(b []byte) []Entry {
	var out []Entry
	section := ""
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		start := i + 1
		line := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
			if next != "" && (next[0] == '#' || next[0] == ';') {
				// Comments inside a continuation are skipped by systemd.
				continue
			}
			line = strings.TrimSuffix(line, "\\") + " " + next
		}
		if strings.HasPrefix(line, "[") {
			if j := strings.IndexByte(line, ']'); j > 0 {
				section = line[1:j]
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out = append(out, Entry{Section: section, Key: strings.TrimSpace(k), Value: strings.TrimSpace(v), Line: start})
	}
	return out
}

// Exec is one command a unit runs.
type Exec struct {
	Key     string   // "ExecStart"
	Cmd     string   // the command with systemd prefixes removed
	Argv    []string // Cmd split like systemd does (quotes, backslashes)
	Program string   // MainProgram(Argv)
}

// IsExecKey reports whether key starts a command (ExecStart, ExecStartPre,
// ExecStop, ExecReload, ExecCondition, ...).
func IsExecKey(key string) bool {
	return strings.HasPrefix(key, "Exec") && key != "ExecSearchPath" && key != "ExecPaths" && key != "ExecPath"
}

// StripPrefixes removes systemd's command prefixes ("-", "@", ":", "+",
// "!", "!!" in any combination).
func StripPrefixes(v string) string {
	return strings.TrimLeft(strings.TrimSpace(v), "-@:+!|")
}

// SplitCommand splits a command line into words, honouring single and
// double quotes and backslash escapes. It is close to, not exactly, what
// systemd and sh do; good enough to find the program and its arguments.
func SplitCommand(s string) []string {
	var out []string
	var cur strings.Builder
	in := false
	var quote rune
	esc := false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
			in = true
		case r == '\\' && quote != '\'':
			esc = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			in = true
		case r == ' ' || r == '\t' || r == '\n':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		case r == ';' && !in:
			// A lone ";" separates commands in systemd; stop at the first.
			return out
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// interpreters run the script named by their first non-option argument.
// The value lists the options that take inline code or a module name
// instead of a script path.
var interpreters = map[string]string{
	"sh": "c", "bash": "c", "dash": "c", "zsh": "c", "ksh": "c", "ash": "c", "busybox": "c",
	"python": "cm", "python2": "cm", "python3": "cm", "perl": "eE", "ruby": "e", "php": "r",
	"node": "ep", "nodejs": "ep", "lua": "e", "tclsh": "",
}

// interpreter returns the inline-code option letters for an interpreter
// base name ("python3.11" counts as "python3").
func interpreter(base string) (string, bool) {
	if f, ok := interpreters[base]; ok {
		return f, true
	}
	f, ok := interpreters[strings.TrimRight(base, "0123456789.")]
	return f, ok
}

// IsInterpreter reports whether base names a shell or script interpreter.
func IsInterpreter(base string) bool {
	_, ok := interpreter(base)
	return ok
}

// wrapperArg lists options of env, nice and ionice that take a value.
var wrapperArg = map[string]bool{"-n": true, "-c": true, "-u": true, "-p": true, "-C": true, "--unset": true, "--adjustment": true, "--chdir": true, "--class": true, "--classdata": true}

// MainProgram returns the program that matters in argv: the executable,
// or the script it runs when the executable is a shell or interpreter
// ("/usr/bin/python3 /srv/app.py" -> "/srv/app.py"). Leading "env",
// "nice", "nohup" and VAR=value words are skipped. When an interpreter runs
// inline code (sh -c, perl -e, python -m) the interpreter itself is
// returned.
func MainProgram(argv []string) string {
	i := 0
	for i < len(argv) {
		w := argv[i]
		b := path.Base(w)
		if strings.Contains(w, "=") && !strings.HasPrefix(w, "/") && !strings.HasPrefix(w, "-") {
			i++ // VAR=value
			continue
		}
		if b == "env" || b == "nice" || b == "nohup" || b == "setsid" || b == "exec" || b == "ionice" {
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if wrapperArg[argv[i]] {
					i++ // the option's value
				}
				i++
			}
			continue
		}
		break
	}
	if i >= len(argv) {
		return ""
	}
	prog := argv[i]
	inline, ok := interpreter(path.Base(prog))
	if !ok {
		return prog
	}
	for _, a := range argv[i+1:] {
		if strings.HasPrefix(a, "--") {
			if a == "--eval" || a == "--command" {
				return prog
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			if inline != "" && strings.ContainsAny(a[1:], inline) {
				return prog // "-c", "-ec", "-m": inline code or module
			}
			continue
		}
		if strings.Contains(a, "/") {
			return a
		}
		return prog
	}
	return prog
}

// Analysis holds what a unit file or drop-in does that matters for
// grading.
type Analysis struct {
	Execs []Exec
	// Hits are heuristic matches on the Exec lines.
	Hits []heur.Hit
	// HitLine is the first Exec line with the strongest hit.
	HitLine string
	// BadProgram is a program run from a temporary or hidden directory.
	BadProgram string
	// BadFile is set by callers when the unit file itself lives in a
	// temporary or hidden directory (a linked unit).
	BadFile string
	// Preload is an LD_PRELOAD or LD_AUDIT assignment in Environment= or
	// an EnvironmentFile.
	Preload string
	// Trigger is the unit a timer or path unit starts (Unit=).
	Trigger string
	// Description is the Description= value.
	Description string
	// Incomplete is true when the commands held more than MaxScanText and
	// the rest was not scanned.
	Incomplete bool
}

var preloadRe = regexp.MustCompile(`\bLD_(PRELOAD|AUDIT)=\S+`)

// Analyze looks at the parsed entries of a unit. root, when not nil, is
// used to read EnvironmentFile= files for LD_PRELOAD.
func Analyze(root *sysview.Root, entries []Entry) Analysis {
	var a Analysis
	best := heur.Level(0)
	scanned := 0
	for _, e := range entries {
		switch {
		case IsExecKey(e.Key):
			cmd := StripPrefixes(e.Value)
			if cmd == "" {
				continue // "ExecStart=" resets the list
			}
			if scanned += len(cmd); scanned > MaxScanText {
				a.Incomplete = true
				continue
			}
			argv := SplitCommand(cmd)
			x := Exec{Key: e.Key, Cmd: cmd, Argv: argv, Program: MainProgram(argv)}
			a.Execs = append(a.Execs, x)
			if a.BadProgram == "" && BadLocation(x.Program) {
				a.BadProgram = x.Program
			}
			if a.BadProgram == "" && len(argv) > 0 && BadLocation(argv[0]) {
				a.BadProgram = argv[0]
			}
			if p := InlineProgram(argv); a.BadProgram == "" && BadLocation(p) {
				a.BadProgram = p
			}
			hits := heur.Scan(cmd)
			if l := heur.Strongest(hits); l > best {
				best = l
				a.HitLine = e.Key + "=" + e.Value
			}
			a.Hits = append(a.Hits, hits...)
		case e.Key == "Environment" && a.Preload == "":
			for _, m := range preloadRe.FindAllString(e.Value, -1) {
				if m = strings.Trim(m, `"'`); !benignPreload(m) {
					a.Preload = m
					break
				}
			}
		case e.Key == "EnvironmentFile" && a.Preload == "" && root != nil:
			p := strings.TrimPrefix(strings.TrimSpace(e.Value), "-")
			if !strings.HasPrefix(p, "/") {
				continue
			}
			if b, err := root.ReadFileLimit(p, 256<<10); err == nil {
				for _, l := range strings.Split(string(b), "\n") {
					l = strings.TrimSpace(l)
					if strings.HasPrefix(l, "#") {
						continue
					}
					if m := strings.Trim(preloadRe.FindString(l), `"'`); m != "" && !benignPreload(m) {
						a.Preload = m + " (from " + p + ")"
						break
					}
				}
			}
		case e.Key == "Unit" && (e.Section == "Timer" || e.Section == "Path"):
			a.Trigger = e.Value
		case e.Key == "Description" && e.Section == "Unit":
			a.Description = e.Value
		}
	}
	return a
}

// systemDirs never legitimately hold hidden files or directories; a hidden
// name there is treated as hiding, even ".cache" or ".config".
var systemDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/etc/", "/boot/", "/dev/", "/run/", "/var/run/", "/var/log/", "/var/cache/", "/var/spool/", "/var/lock/", "/var/tmp/", "/tmp/"}

// BadLocation reports whether a program path is in a temporary,
// shared-memory or hidden directory, or is itself a hidden file. In system
// directories any hidden name counts; elsewhere (homes, /srv, /opt)
// well-known tool directories such as ~/.local, .venv or node_modules/.bin
// are allowed, but only as directories: a hidden directory or hidden file
// below them (~/.config/.x/run, ~/.config/autostart/.run) still counts.
func BadLocation(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	p = path.Clean(p)
	if heur.IsTempPath(p) {
		return true
	}
	system := false
	for _, d := range systemDirs {
		if strings.HasPrefix(p, d) {
			system = true
			break
		}
	}
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, c := range comps {
		if len(c) < 2 || c[0] != '.' || c == ".." {
			continue
		}
		if system || i == len(comps)-1 || !benignHiddenDir(comps, i) {
			return true
		}
	}
	return false
}

// benignHiddenDir reports whether the hidden component comps[i] is one of
// the tool directories the shared heuristics accept (".local", ".venv",
// "node_modules/.bin"). Each hidden component is judged on its own, so a
// benign directory does not excuse a hidden one below it.
func benignHiddenDir(comps []string, i int) bool {
	if !heur.IsHiddenPath("/" + comps[i] + "/x") {
		return true
	}
	if i > 0 && !strings.HasPrefix(comps[i-1], ".") && !heur.IsHiddenPath("/"+comps[i-1]+"/"+comps[i]+"/x") {
		return true
	}
	return false
}

// InlineProgram returns the program an inline shell command starts
// ("/bin/sh -c '/dev/shm/x -d'" -> "/dev/shm/x"), or "" when argv is not a
// shell running inline code.
func InlineProgram(argv []string) string {
	for i := 0; i+2 < len(argv) && i < 4; i++ {
		b := path.Base(argv[i])
		switch b {
		case "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox":
		default:
			continue
		}
		for j := i + 1; j+1 < len(argv); j++ {
			a := argv[j]
			if !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "--") {
				break
			}
			if strings.Contains(a, "c") {
				inner := SplitCommand(argv[j+1])
				if p := MainProgram(inner); p != "" {
					return p
				}
				return ""
			}
		}
		return ""
	}
	return ""
}

// benignPreload reports whether an LD_PRELOAD assignment only loads a
// memory allocator (jemalloc, tcmalloc), which the shared heuristics do not
// count as injection.
func benignPreload(m string) bool {
	if !strings.HasPrefix(m, "LD_PRELOAD=") {
		return false
	}
	for _, h := range heur.Scan(m) {
		if h.Rule == "ld-preload" {
			return false
		}
	}
	return true
}

// Level is the overall heuristic level: Strong for a strong heuristic hit,
// a program in a temporary or hidden directory, or LD_PRELOAD; Weak for a
// weak hit; 0 otherwise.
func (a Analysis) Level() heur.Level {
	if a.BadProgram != "" || a.Preload != "" || a.BadFile != "" {
		return heur.Strong
	}
	return heur.Strongest(a.Hits)
}

// Explain says in plain words what is wrong (empty when nothing is).
func (a Analysis) Explain() string {
	var parts []string
	if a.BadProgram != "" {
		parts = append(parts, "It runs "+a.BadProgram+", which is in a temporary or hidden directory where real software is not installed.")
	}
	if a.BadFile != "" {
		parts = append(parts, "The unit file is a link to "+a.BadFile+", in a temporary or hidden directory where real software is not installed.")
	}
	if a.Preload != "" {
		parts = append(parts, "It forces a library into the program ("+heur.Truncate(a.Preload, 100)+"), a common way to hide malware.")
	}
	hits := a.Hits
	if a.BadProgram != "" {
		// Already said above; keep the other hits only.
		hits = nil
		for _, h := range a.Hits {
			if h.Rule != "temp-exec" && h.Rule != "hidden-path" {
				hits = append(hits, h)
			}
		}
	}
	if d := heur.Describe(hits); d != "" {
		parts = append(parts, "Its command "+lowerFirst(d)+".")
	}
	return strings.Join(parts, " ")
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// ExpandHome replaces the %h specifier (the home directory of the user the
// unit runs for) in command lines, so "%h/.x/run" is judged like the path
// it names. Other specifiers are left alone.
func ExpandHome(es []Entry, home string) []Entry {
	out := make([]Entry, len(es))
	for i, e := range es {
		if IsExecKey(e.Key) && strings.Contains(e.Value, "%h") {
			e.Value = strings.ReplaceAll(e.Value, "%h", home)
		}
		out[i] = e
	}
	return out
}

// FirstExec returns the first ExecStart command, or else the first command
// of any kind.
func (a Analysis) FirstExec() *Exec {
	for i := range a.Execs {
		if a.Execs[i].Key == "ExecStart" {
			return &a.Execs[i]
		}
	}
	if len(a.Execs) > 0 {
		return &a.Execs[0]
	}
	return nil
}

var (
	credURL   = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`)
	credParam = regexp.MustCompile(`(?i)((?:password|passwd|pwd|token|secret|api[_-]?key|auth)[A-Za-z_]*\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)`)
	credFlag  = regexp.MustCompile(`(?i)((?:^|\s)(?:--password|--pass|--token)(?:=|\s+))\S+`)
	credUser  = regexp.MustCompile(`((?:^|\s)(?:-u|--user)(?:=|\s+)[^\s:]+:)\S+`)
	credBear  = regexp.MustCompile(`(?i)(bearer\s+)[^\s"']+`)
	mysqlPass = regexp.MustCompile(`(\s-p)[^\s-]\S*`)
)

// Redact hides passwords and tokens in a command line before it goes into
// evidence (which may be sent in notifications).
func Redact(s string) string {
	s = credURL.ReplaceAllString(s, "${1}***@")
	s = credParam.ReplaceAllString(s, "${1}***")
	s = credFlag.ReplaceAllString(s, "${1}***")
	s = credUser.ReplaceAllString(s, "${1}***")
	s = credBear.ReplaceAllString(s, "${1}***")
	if strings.Contains(s, "mysql") || strings.Contains(s, "mariadb") {
		s = mysqlPass.ReplaceAllString(s, "${1}***")
	}
	return s
}

// Evidence formats a command line for evidence: redacted and shortened.
func Evidence(s string) string { return heur.Truncate(Redact(s), 200) }

// maxJoined caps how long a line joined from backslash continuations may
// grow, so a file of only backslashes cannot build a huge line.
const maxJoined = 64 << 10

// MaxScanText caps how much command text (comments and blank lines not
// counted) of one file goes through the heuristics. Real scripts and
// crontabs hold a few kilobytes; the heuristics cost about a second per
// MiB, so a padded file must not stall the scan.
const MaxScanText = 1 << 20

// ScanScript runs the command-line heuristics over each line of a shell
// script (comments skipped, CRLF line endings and backslash-continued
// lines joined, so "curl x \\\n | sh" is seen as one command). It returns
// all hits, the first line with the strongest one, and whether the whole
// script was scanned (false when it holds more than MaxScanText).
func ScanScript(b []byte) ([]heur.Hit, string, bool) {
	var all []heur.Hit
	best := heur.Level(0)
	line := ""
	n := 0
	for _, l := range ScriptLines(b) {
		if n += len(l); n > MaxScanText {
			return all, line, false
		}
		hits := heur.Scan(l)
		if len(hits) == 0 {
			continue
		}
		all = append(all, hits...)
		if lv := heur.Strongest(hits); lv > best {
			best, line = lv, l
		}
	}
	return all, line, true
}

// ScriptLines splits a shell script into logical lines: trimmed, CR
// removed, comment and blank lines dropped, lines ending in a backslash
// joined with the next one.
func ScriptLines(b []byte) []string {
	var out []string
	var cur strings.Builder
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(strings.TrimSuffix(l, "\r"))
		if cur.Len() == 0 && (t == "" || strings.HasPrefix(t, "#")) {
			continue
		}
		if strings.HasSuffix(t, "\\") && cur.Len() < maxJoined {
			cur.WriteString(strings.TrimSuffix(t, "\\"))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(t)
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}
