package reverseshell

import (
	"crypto/sha256"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

var (
	// shellRe matches the file names of command shells.
	shellRe = regexp.MustCompile(`^((ba|rba|da|a|z|k|mk|lk|pdk|c|tc|ya|po|hu)?sh|fish|ksh93|(bash|zsh|dash)-static|zsh[0-9.]*|bash[0-9.]*)$`)
	// interpRe matches the file names of script interpreters.
	interpRe = regexp.MustCompile(`^(python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*(-cli|-cgi)?|lua(jit)?[0-9.]*|node(js)?|tclsh[0-9.]*|expect|pwsh)$`)
	// relayRe matches the file names of tools that pass a connection on
	// to a program they start or are piped to.
	relayRe = regexp.MustCompile(`^(nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat[0-9]*|telnet|telnet\.netkit|inetutils-telnet)$`)
	// busyRelayRe matches the BusyBox applets that do the same.
	busyRelayRe = regexp.MustCompile(`^(nc|netcat|telnet)$`)
)

// progKind says what kind of program a process runs.
type progKind int

const (
	progOther  progKind = iota
	progShell           // a command shell
	progInterp          // a script interpreter
)

// codeFrom says where a shell or interpreter takes its code from.
type codeFrom int

const (
	codeStdin  codeFrom = iota // no script: it reads its standard input
	codeInline                 // given on the command line (-c, -e)
	codeScript                 // a script file
)

// program classifies what p runs by its program file, not by the name it
// shows. BusyBox is one file for many tools; there the name it was called
// by decides, and without a shell's name it stays progOther (the caller
// still reports it, see grade). name is the interpreter name used to read
// the command line.
func program(p *sysview.Process) (kind progKind, name string) {
	b := path.Base(p.Exe)
	switch {
	case shellRe.MatchString(b):
		return progShell, b
	case interpRe.MatchString(b):
		return progInterp, b
	case isBusybox(b):
		if a := applet(p); shellRe.MatchString(a) {
			return progShell, a
		}
	}
	return progOther, b
}

func isBusybox(base string) bool { return base == "busybox" || strings.HasPrefix(base, "busybox.") }

// applet is the name a multi-call program was started as.
func applet(p *sysview.Process) string {
	if len(p.Cmdline) == 0 {
		return ""
	}
	a := path.Base(strings.TrimPrefix(p.Cmdline[0], "-"))
	if isBusybox(a) && len(p.Cmdline) > 1 {
		return p.Cmdline[1] // "busybox sh"
	}
	return a
}

// relay reports whether p is a relay tool (netcat, socat, telnet,
// "openssl s_client").
func relay(p *sysview.Process) bool {
	b := path.Base(p.Exe)
	switch {
	case relayRe.MatchString(b):
		return true
	case isBusybox(b):
		return busyRelayRe.MatchString(applet(p))
	case b == "openssl":
		return len(p.Cmdline) > 1 && p.Cmdline[1] == "s_client"
	}
	return false
}

// argvOf returns the command line as the interpreter itself read it:
// "busybox sh -i" is "sh -i".
func argvOf(p *sysview.Process) []string {
	if isBusybox(path.Base(p.Exe)) && len(p.Cmdline) > 1 && isBusybox(path.Base(p.Cmdline[0])) {
		return p.Cmdline[1:]
	}
	return p.Cmdline
}

// source finds where interpreter interp with command line argv takes its
// code from. It follows the option grammar of each interpreter the way the
// proc-location check does, so option values are not taken for a script.
// A "script" below /dev or /proc (/dev/stdin, /proc/self/fd/0, /dev/tcp/…)
// is standard input under another name.
func source(interp string, argv []string) (codeFrom, string) {
	g := grammarOf(interp)
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-":
			return codeStdin, ""
		case a == "--":
			if i+1 < len(argv) {
				return scriptOr(argv[i+1])
			}
			return codeStdin, ""
		case strings.HasPrefix(a, "--"):
			name, _, hasValue := strings.Cut(a, "=")
			if g.longInline[name] {
				return codeInline, ""
			}
			if g.longValue[name] && !hasValue {
				i++
			}
			continue
		case len(a) > 1 && (a[0] == '-' || (g.plus && a[0] == '+')):
			for j := 1; j < len(a); j++ {
				if strings.IndexByte(g.inline, a[j]) >= 0 {
					return codeInline, ""
				}
				if strings.IndexByte(g.stdin, a[j]) >= 0 {
					return codeStdin, ""
				}
				if strings.IndexByte(g.attached, a[j]) >= 0 {
					break // the rest of the word is its value
				}
				if strings.IndexByte(g.value, a[j]) >= 0 {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		return scriptOr(a)
	}
	return codeStdin, ""
}

func scriptOr(a string) (codeFrom, string) {
	c := path.Clean(a)
	if a == "" || c == "/dev" || c == "/proc" || strings.HasPrefix(c, "/dev/") || strings.HasPrefix(c, "/proc/") {
		return codeStdin, ""
	}
	return codeScript, a
}

// grammar describes the options of an interpreter that matter for finding
// its script argument.
type grammar struct {
	inline     string          // short options that take code on the command line
	stdin      string          // short options that make it read standard input
	value      string          // short options that take a value
	attached   string          // short options whose value is the rest of the word
	longInline map[string]bool // long options that take code
	longValue  map[string]bool // long options that take a separate value
	plus       bool            // "+x" style options (shells)
}

func grammarOf(interp string) grammar {
	switch {
	case strings.HasPrefix(interp, "python"), strings.HasPrefix(interp, "pypy"):
		return grammar{inline: "cm", value: "WXQ", longValue: map[string]bool{"--check-hash-based-pycs": true}}
	case strings.HasPrefix(interp, "perl"):
		return grammar{inline: "eE", value: "I", attached: "MmF"}
	case strings.HasPrefix(interp, "ruby"):
		return grammar{inline: "e", value: "IrC"}
	case strings.HasPrefix(interp, "node"):
		return grammar{inline: "ep", stdin: "i",
			value:      "r",
			longInline: map[string]bool{"--eval": true, "--print": true},
			longValue:  map[string]bool{"--require": true, "--import": true, "--loader": true, "--experimental-loader": true, "--input-type": true}}
	case strings.HasPrefix(interp, "php"):
		return grammar{inline: "rRBE", stdin: "a", value: "cdz"}
	case strings.HasPrefix(interp, "lua"):
		return grammar{inline: "e", value: "l"}
	case strings.HasPrefix(interp, "tclsh"), interp == "expect":
		return grammar{inline: "c"}
	case interp == "pwsh":
		return grammar{inline: "ce"}
	}
	// Shells: -c takes a command string, -s reads standard input. "-i" is
	// not listed: "bash -i file" still runs the file.
	return grammar{inline: "c", stdin: "s", value: "oO", plus: true,
		longInline: map[string]bool{"--command": true},
		longValue:  map[string]bool{"--rcfile": true, "--init-file": true}}
}

// shellFiles are where the shells of a system are, besides /etc/shells.
var shellFiles = []string{"/bin/sh", "/bin/bash", "/bin/dash", "/bin/ash", "/bin/zsh", "/bin/ksh", "/bin/busybox",
	"/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/zsh", "/usr/bin/ksh", "/usr/bin/busybox", "/usr/bin/mksh", "/usr/bin/fish", "/usr/bin/tcsh"}

// maxShellSize bounds the files compared by shellCopies.
const maxShellSize = 32 << 20

// shellCopies recognises a copy of one of the system's shells under
// another name ("cp /bin/bash /usr/local/bin/httpd-helper"): the size is
// compared first, then the SHA-256.
type shellCopies struct {
	ctx    *check.Context
	loaded bool
	bySize map[int64][]string // guest paths of shells by size
	sums   map[string][32]byte
}

func (c *shellCopies) load() {
	if c.loaded {
		return
	}
	c.loaded = true
	c.bySize = map[int64][]string{}
	c.sums = map[string][32]byte{}
	files := append([]string(nil), shellFiles...)
	if b, err := c.ctx.Root.ReadFileLimit("/etc/shells", 1<<20); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "/") {
				files = append(files, l)
			}
		}
	}
	seen := map[string]bool{}
	for _, f := range files {
		g, err := c.ctx.Root.Resolve(f)
		if err != nil || seen[g] {
			continue
		}
		seen[g] = true
		st, err := c.ctx.Root.Stat(g)
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > maxShellSize {
			continue
		}
		if b := path.Base(g); !shellRe.MatchString(b) && !isBusybox(b) {
			continue // /etc/shells may name anything (git-shell, nologin)
		}
		c.bySize[st.Size()] = append(c.bySize[st.Size()], g)
	}
}

// match returns the shell that the program file of pid is a copy of.
func (c *shellCopies) match(pid int) string {
	c.load()
	f, err := c.ctx.Proc.OpenExe(pid)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || len(c.bySize[st.Size()]) == 0 {
		return ""
	}
	sum, ok := sumOf(f)
	if !ok {
		return ""
	}
	for _, g := range c.bySize[st.Size()] {
		s, ok := c.sums[g]
		if !ok {
			sf, err := c.ctx.Root.Open(g)
			if err != nil {
				continue
			}
			s, ok = sumOf(sf)
			sf.Close()
			if !ok {
				continue
			}
			c.sums[g] = s
		}
		if s == sum {
			return g
		}
	}
	return ""
}

func sumOf(f *os.File) ([32]byte, bool) {
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxShellSize+1)); err != nil {
		return [32]byte{}, false
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, true
}

var (
	credURL   = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`)
	credParam = regexp.MustCompile(`(?i)((?:password|passwd|pwd|token|secret|api[_-]?key|auth)[A-Za-z_]*\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)`)
	credFlag  = regexp.MustCompile(`(?i)((?:^|\s)(?:--password|--pass|--token)(?:=|\s+))\S+`)
)

// commandEvidence formats a command line for evidence: passwords and
// tokens replaced, shortened.
func commandEvidence(argv []string) string {
	s := strings.Join(argv, " ")
	s = credURL.ReplaceAllString(s, "${1}***@")
	s = credParam.ReplaceAllString(s, "${1}***")
	s = credFlag.ReplaceAllString(s, "${1}***")
	return heur.Truncate(s, 160)
}
