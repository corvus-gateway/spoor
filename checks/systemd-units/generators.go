package systemdunits

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// GeneratorDirs hold systemd generators: programs systemd runs as root very
// early at every boot (and on every "systemctl daemon-reload") to create
// units on the fly. Their output in /run/systemd/generator* is not looked
// at, but the programs themselves are: a planted generator is a quiet way
// to run code at boot without any unit file.
var GeneratorDirs = []string{
	"/etc/systemd/system-generators", "/run/systemd/system-generators", "/usr/local/lib/systemd/system-generators", "/usr/lib/systemd/system-generators", "/lib/systemd/system-generators",
	"/etc/systemd/user-generators", "/run/systemd/user-generators", "/usr/local/lib/systemd/user-generators", "/usr/lib/systemd/user-generators", "/lib/systemd/user-generators",
	"/etc/systemd/system-environment-generators", "/run/systemd/system-environment-generators", "/usr/local/lib/systemd/system-environment-generators", "/usr/lib/systemd/system-environment-generators", "/lib/systemd/system-environment-generators",
	"/etc/systemd/user-environment-generators", "/usr/local/lib/systemd/user-environment-generators", "/usr/lib/systemd/user-environment-generators", "/lib/systemd/user-environment-generators",
}

// maxGenerator caps how much of a generator is read for scanning.
const maxGenerator = 4 << 20

// generators judges the programs in the generator directories.
func (s *scanner) generators() []check.Finding {
	ctx := s.ctx
	var out []check.Finding
	seenDir := map[string]bool{}
	seen := map[string]bool{}
	for _, d := range GeneratorDirs {
		c, err := ctx.Root.Resolve(d)
		if err != nil || seenDir[c] {
			continue
		}
		seenDir[c] = true
		ents, err := ctx.Root.ReadDir(c)
		if err != nil {
			continue
		}
		low := strings.HasPrefix(c, "/usr/lib/") || strings.HasPrefix(c, "/lib/")
		for i, e := range ents {
			if i >= maxEntries || ctx.Err() != nil {
				break
			}
			// systemd skips hidden files and directories here.
			if strings.HasPrefix(e.Name(), ".") || e.IsDir() {
				continue
			}
			p := path.Join(c, e.Name())
			if e.Type()&fs.ModeSymlink != 0 && s.isMaskLink(p) {
				continue
			}
			t, err := ctx.Root.Resolve(p)
			if err != nil || seen[t] {
				continue
			}
			st, err := ctx.Root.Stat(t)
			if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
				continue // systemd only runs executable files
			}
			seen[t] = true
			if f, ok := s.generator(p, t, low); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

// generator grades one generator program p (resolving to file t).
func (s *scanner) generator(p, t string, low bool) (check.Finding, bool) {
	ctx := s.ctx
	own, pkg := Own(ctx, t)
	if own == OwnSame {
		return check.Finding{}, false
	}
	b, err := ctx.Root.ReadFileLimit(t, maxGenerator)
	tooBig := errors.Is(err, sysview.ErrTooLarge)
	if err != nil && !tooBig {
		ctx.Note("systemd-units: cannot read %s: %v", t, err)
		return check.Finding{}, false
	}
	var hits []heur.Hit
	line := ""
	binary := bytes.HasPrefix(b, []byte("\x7fELF"))
	if !binary && !tooBig {
		var complete bool
		hits, line, complete = ScanScript(b)
		tooBig = !complete
	}
	level := heur.Strongest(hits)
	bad := BadLocation(t) || BadLocation(p)
	if own == OwnUnknown && low && level == 0 && !bad {
		return check.Finding{}, false
	}
	f := check.Finding{
		Key:         "generator:" + p,
		Path:        p,
		Verify:      "ls -l " + ShellQuote(p) + "; sudo head -50 " + ShellQuote(t),
		Benign:      "A package's own generator that was installed by hand or by a vendor script (rare).",
		Evidence:    map[string]string{},
		Fingerprint: "too-large",
	}
	if !tooBig || b != nil {
		f.Fingerprint = check.HashString(string(b))
	}
	if t != p {
		f.Evidence["link_target"] = t
	}
	if pkg != "" {
		f.Evidence["package"] = pkg
	}
	if line != "" {
		f.Evidence["line"] = Evidence(line)
	}
	switch {
	case binary:
		f.Evidence["type"] = "compiled program"
	case tooBig:
		f.Evidence["type"] = "too large to check fully"
	}
	const runs = "Generators run as root very early at every boot and on every \"systemctl daemon-reload\"."
	switch {
	case level == heur.Strong || bad:
		f.Severity = check.Suspicious
		f.Title = "Suspicious systemd generator " + p
		why := "It lives in a temporary or hidden directory where real software is not installed."
		if level == heur.Strong {
			why = "It " + lowerFirst(heur.Describe(hits)) + "."
		}
		f.Reason = why + " " + runs
		f.Benign = "Rarely legitimate."
	case own == OwnChanged:
		f.Severity = check.Review
		f.Title = "systemd generator " + p + " was changed after installation"
		f.Reason = "The file differs from what package " + pkg + " installed. " + runs
		f.Benign = "A damaged package; reinstalling the package restores it."
		f.Verify = VerifyPkgCmd(ctx, t, pkg) + "; " + f.Verify
	case own == OwnNone || level == heur.Weak:
		f.Severity = check.Review
		f.Title = "systemd generator " + p + " was not installed by a package"
		if own != OwnNone {
			f.Title = "Unusual command in systemd generator " + p
		}
		f.Reason = runs + " Almost all generators come from packages; one that no package installed is a known way to hide a program that starts at boot."
		if level == heur.Weak {
			f.Reason = "It " + lowerFirst(heur.Describe(hits)) + ". " + f.Reason
		}
	default:
		f.Severity = check.Info
		f.Title = "systemd generator " + p
		if own == OwnConfEdit {
			f.Title += " was edited (configuration file of " + pkg + ")"
		}
		f.Reason = "Listed so that new or changed generators are noticed."
	}
	return f, true
}
