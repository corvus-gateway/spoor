package systemdunits

import (
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

// UnitFile is a unit file or drop-in that systemd would load, as found by
// this check (masked units left out).
type UnitFile struct {
	// Path is where the file was found (a link for linked units).
	Path string
	// File is the file whose contents count: Path, or the link target.
	File string
	// Unit is the unit name ("foo.service"); for drop-ins the unit they
	// apply to ("foo.service", "service" for top-level drop-ins,
	// "foo-.service" for prefix drop-ins).
	Unit   string
	Dropin bool
	// Prio is the priority of the unit directory it was found in, 0 being
	// the highest (/etc/systemd/system.control).
	Prio int
}

// Units lists the system unit files and drop-ins, for other checks that
// need to know what systemd runs.
func Units(ctx *check.Context) []UnitFile {
	s := newScanner(ctx)
	s.collect()
	prio := map[string]int{}
	for i, d := range s.dirs {
		prio[d] = i
	}
	out := make([]UnitFile, 0, len(s.items))
	for _, it := range s.items {
		p, ok := prio[it.dir]
		if !ok {
			p = len(s.dirs)
		}
		out = append(out, UnitFile{Path: it.path, File: it.file(), Unit: it.unit, Dropin: it.dropin, Prio: p})
	}
	return out
}

// Interpreted looks at a command whose program (argv[0]) is a shell or
// script interpreter. It returns the script the interpreter runs (its first
// non-option argument, as written, possibly relative) or the inline code it
// runs ("sh -c CODE", "perl -e CODE", "python -m MODULE"). shell is true
// when the program is a POSIX-style shell, whose inline code is a command
// line. ok is false when argv[0] is not an interpreter.
func Interpreted(argv []string) (script, code string, shell, ok bool) {
	if len(argv) == 0 {
		return "", "", false, false
	}
	base := path.Base(argv[0])
	inline, ok := interpreter(base)
	if !ok {
		return "", "", false, false
	}
	switch strings.TrimRight(base, "0123456789.") {
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "mksh":
		shell = true
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--":
			if i+1 < len(argv) {
				return argv[i+1], "", shell, true
			}
			return "", "", shell, true
		case a == "--eval" || a == "--command":
			if i+1 < len(argv) {
				return "", argv[i+1], shell, true
			}
			return "", "", shell, true
		case strings.HasPrefix(a, "--"):
			continue
		case shell && (a == "-o" || a == "+o" || a == "-O" || a == "+O"):
			i++ // "-o pipefail"
		case strings.HasPrefix(a, "-") || (shell && strings.HasPrefix(a, "+")):
			if inline != "" && strings.ContainsAny(a[1:], inline) {
				if i+1 < len(argv) {
					return "", argv[i+1], shell, true
				}
				return "", "", shell, true
			}
		default:
			return a, "", shell, true
		}
	}
	return "", "", shell, true
}
