// Package shellinit implements the "shell-init" check: shell startup files
// (/etc/profile, /etc/profile.d, ~/.bashrc, ...) that run an intruder's
// command every time someone logs in or opens a shell.
//
// Package-owned files that are unchanged are skipped. Every other file is
// read line by line: shared command-line heuristics (download and run,
// reverse shell, ...) plus rules that only make sense in startup files
// (aliases that replace sudo or ssh, PROMPT_COMMAND that sends commands
// away, LD_PRELOAD exports). Files in /etc/profile.d that no package
// installed are listed as Info so the watcher notices new ones.
package shellinit

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
)

func init() { check.Register(Check{}) }

// Check is the "shell-init" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "shell-init",
		Title:  "Shell startup files",
		Attack: []string{"T1546.004"},
		Tier:   check.TierFile,
		Watch: []string{"/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment",
			"/etc/zsh", "/etc/zshrc", "/etc/zprofile", "/etc/zshenv", "/etc/zlogin", "/etc/skel", completionDir,
			"~/.bashrc", "~/.bash_profile", "~/.profile", "~/.bash_login", "~/.bash_logout", "~/.bash_aliases",
			"~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.zlogin", "~/.zlogout"},
		NeedsProc: false,
	}
}

const (
	// maxFile caps how much of a startup file is read. A longer file is
	// reported and its start still checked, so padding cannot hide a line.
	maxFile = 4 << 20
	// maxSourceDepth caps how deep files sourced by startup files are
	// followed.
	maxSourceDepth = 2
	// maxSourced caps the sourced files read in one run.
	maxSourced = 2000
	// maxDirEntries caps the files looked at in /etc/profile.d.
	maxDirEntries = 1000
	// maxHomes caps the home directories looked at.
	maxHomes = 20000
)

// completionDir holds completion scripts that bash-completion sources at
// the start of every interactive bash.
const completionDir = "/etc/bash_completion.d"

// systemFiles are read by every user's login or interactive shell.
var systemFiles = []string{
	"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment",
	"/etc/zsh/zshrc", "/etc/zsh/zprofile", "/etc/zsh/zshenv", "/etc/zsh/zlogin", "/etc/zsh/zlogout",
	"/etc/zshrc", "/etc/zprofile", "/etc/zshenv", "/etc/zlogin", "/etc/zlogout",
}

// homeFiles are the per-user startup files, relative to a home directory.
// They are also looked for in /etc/skel, which is copied into new homes.
var homeFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".bash_aliases",
	".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout",
}

// kind says where a file comes from.
type kind int

const (
	kindSystem   kind = iota // /etc/profile and friends, /etc/skel
	kindProfileD             // /etc/profile.d/*
	kindHome                 // a user's own startup file
)

// Run reads every shell startup file.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if !ctx.Pkg.Known() {
		ctx.Note("shell-init: no package database found; system startup files are read in full")
	}
	r := &run{ctx: ctx, seen: map[string]bool{}}
	for _, p := range systemFiles {
		r.file(p, kindSystem, "", nil)
	}
	if ents, err := ctx.Root.ReadDir("/etc/profile.d"); err == nil {
		for i, e := range ents {
			if i >= maxDirEntries {
				ctx.Note("shell-init: /etc/profile.d has more than %d entries; the rest were skipped", maxDirEntries)
				break
			}
			if e.IsDir() {
				continue
			}
			r.file(path.Join("/etc/profile.d", e.Name()), kindProfileD, "", nil)
		}
	}
	for _, n := range homeFiles {
		r.file(path.Join("/etc/skel", n), kindSystem, "", nil)
	}
	for i, h := range ctx.Root.Homes() {
		if ctx.Err() != nil {
			return r.out, ctx.Err()
		}
		if i >= maxHomes {
			ctx.Note("shell-init: more than %d home directories; the rest were skipped", maxHomes)
			break
		}
		var users []string
		for _, u := range h.Users {
			users = append(users, u.Name)
		}
		for _, n := range homeFiles {
			r.file(path.Join(h.Dir, n), kindHome, h.Dir, users)
		}
	}
	// bash-completion sources every file in this legacy directory when an
	// interactive bash starts, which makes it a startup file too.
	if ents, err := ctx.Root.ReadDir(completionDir); err == nil {
		for i, e := range ents {
			if i >= maxDirEntries {
				ctx.Note("shell-init: %s has more than %d entries; the rest were skipped", completionDir, maxDirEntries)
				break
			}
			if !e.IsDir() {
				r.pending = append(r.pending, sourcing{path: path.Join(completionDir, e.Name()), kind: kindSystem,
					from: "bash-completion", depth: maxSourceDepth})
			}
		}
	}
	// Files sourced by the startup files come last, so that a startup file
	// sourced by another one (/etc/profile sources /etc/bash.bashrc) is
	// judged as a startup file in full.
	for len(r.pending) > 0 && ctx.Err() == nil {
		s := r.pending[0]
		r.pending = r.pending[1:]
		if r.sourced >= maxSourced {
			ctx.Note("shell-init: more than %d sourced files; the rest were skipped", maxSourced)
			break
		}
		r.sourced++
		r.read(s.path, s.kind, s.home, s.users, s.from, s.depth)
	}
	return r.out, ctx.Err()
}

// sourcing is a file sourced by a startup file, read after the startup
// files themselves.
type sourcing struct {
	path, home, from string
	kind             kind
	users            []string
	depth            int
}

// run collects the findings of one Run.
type run struct {
	ctx     *check.Context
	out     []check.Finding
	seen    map[string]bool // canonical paths already read
	sourced int             // sourced files read so far
	pending []sourcing      // sourced files still to read
}

// file reads and judges one startup file. home and users are set for
// per-user files.
func (r *run) file(p string, k kind, home string, users []string) {
	r.read(p, k, home, users, "", 0)
}

// read reads and judges one startup file, or a file it sources (from is
// then the sourcing file and depth > 0). Sourced files only report
// Suspicious lines: they are often big tool scripts (nvm, conda) whose
// weaker matches would be noise.
func (r *run) read(p string, k kind, home string, users []string, from string, depth int) {
	ctx := r.ctx
	canon, err := ctx.Root.Resolve(p)
	if err != nil {
		return
	}
	if r.seen[canon] {
		return
	}
	r.seen[canon] = true
	st, err := ctx.Root.Stat(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			ctx.Note("shell-init: cannot read %s: %v", p, err)
		}
		return
	}
	if !st.Mode().IsRegular() {
		return
	}
	own, pkg := ownership(ctx, p)
	if own == ownSame {
		return // exactly what the package installed
	}
	b, truncated, err := readHead(ctx, p, maxFile)
	if err != nil {
		ctx.Note("shell-init: cannot read %s: %v", p, err)
		return
	}
	fc := fileCtx{path: p, kind: k, home: home, users: users, pkg: pkg, env: p == "/etc/environment", ctx: ctx, from: from}
	found := false
	if truncated && depth == 0 {
		found = true
		// A system-wide startup file this big has no normal explanation;
		// a user's own file may be a long personal configuration.
		sev := check.Suspicious
		if k == kindHome {
			sev = check.Review
		}
		r.out = append(r.out, check.Finding{
			Severity: sev,
			Key:      "large:" + p,
			Path:     p,
			Title:    "Startup file " + p + " is unusually large",
			Reason:   fmt.Sprintf("Shell startup files are normally a few kilobytes; this one is %d bytes, so only its first part was checked. Padding a file is a way to hide a line from tools that read only the start.", st.Size()),
			Verify:   "ls -la " + check.Quote(p) + "; sudo tail -c 2000 " + check.Quote(p),
			Benign:   "A generated file or a long personal configuration.",
			Evidence: map[string]string{"size": fmt.Sprint(st.Size())},
		})
	}
	seenKey := map[string]bool{}
	for _, l := range logicalLines(string(b)) {
		if ctx.Err() != nil {
			return
		}
		if depth < maxSourceDepth && !fc.env {
			for _, sp := range sourcedFiles(l.text, home) {
				r.pending = append(r.pending, sourcing{path: sp, kind: k, home: home, users: users, from: p, depth: depth + 1})
			}
		}
		hits := analyze(fc, l.text)
		if depth > 0 {
			hits = strongOnly(hits)
		}
		if len(hits) == 0 {
			continue
		}
		f := lineFinding(fc, l, hits)
		if seenKey[f.Key] {
			continue // the same line twice in one file
		}
		seenKey[f.Key] = true
		r.out = append(r.out, f)
		found = true
	}
	if !found && k == kindProfileD && own == ownNone && depth == 0 {
		r.out = append(r.out, check.Finding{
			Severity:    check.Info,
			Key:         p,
			Path:        p,
			Title:       "Shell startup script " + p + " was not installed by a package",
			Reason:      "Every login shell runs the scripts in /etc/profile.d. Listed so that new or changed scripts are noticed.",
			Verify:      "sudo cat " + check.Quote(p),
			Benign:      "Added by an administrator or by software installed without a package (an installer script, a configuration tool).",
			Evidence:    map[string]string{"size": fmt.Sprint(len(b))},
			Fingerprint: check.HashString(string(b)),
		})
	}
}

// fileCtx is what the line rules need to know about the file.
type fileCtx struct {
	ctx   *check.Context
	path  string
	kind  kind
	home  string   // home directory for per-user files
	users []string // accounts using that home
	pkg   string   // owning package of an edited system file
	env   bool     // /etc/environment (KEY=VALUE, not a script)
	from  string   // the startup file that sources this one ("" for none)
}

// who says, in words, who runs the file.
func (fc fileCtx) who() string {
	switch {
	case fc.kind != kindHome:
		if strings.HasPrefix(fc.path, "/etc/skel/") {
			return "every new account (it is copied into new home directories)"
		}
		return "every user who logs in"
	case len(fc.users) == 1:
		return "user " + fc.users[0]
	case len(fc.users) > 1:
		return "users " + strings.Join(fc.users, ", ")
	}
	return "the owner of " + fc.home
}

// lineFinding builds the finding for one line with hits.
func lineFinding(fc fileCtx, l line, hits []hit) check.Finding {
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].sev > hits[j].sev })
	top := hits[0]
	var descs []string
	var rules []string
	seen := map[string]bool{}
	for _, h := range hits {
		if !seen[h.desc] {
			seen[h.desc] = true
			descs = append(descs, h.desc)
		}
		rules = append(rules, h.rule)
	}
	reason := strings.Join(descs, "; ")
	if fc.from != "" {
		reason = strings.ToUpper(reason[:1]) + reason[1:] + ". This file is run by " + fc.from + " for " + fc.who() + " at every login or new shell, so a command placed here keeps coming back."
	} else {
		reason = strings.ToUpper(reason[:1]) + reason[1:] + ". This file runs for " + fc.who() + " at every login or new shell, so a command placed here keeps coming back."
	}
	ev := map[string]string{
		"line":        heur.Truncate(redact(l.text), 200),
		"line_number": fmt.Sprint(l.num),
		"rules":       strings.Join(rules, ","),
	}
	if len(fc.users) > 0 {
		ev["user"] = strings.Join(fc.users, ",")
	}
	if fc.pkg != "" {
		ev["package"] = fc.pkg
	}
	if fc.from != "" {
		ev["sourced_by"] = fc.from
	}
	benign := top.benign
	if benign == "" {
		benign = "A tool you installed (an SDK, a version manager, a prompt theme) or an administrator added this line on purpose."
	}
	return check.Finding{
		Severity: top.sev,
		Key:      "line:" + fc.path + ":" + check.HashString(strings.Join(strings.Fields(l.text), " ")),
		Path:     fc.path,
		Title:    "Startup file " + fc.path + " " + top.title,
		Reason:   reason,
		Verify:   fmt.Sprintf("sudo sed -n '%dp' %s", l.num, check.Quote(fc.path)),
		Benign:   benign,
		Evidence: ev,
	}
}

// line is a logical line (continuations joined) with its first line number.
type line struct {
	num  int
	text string
}

// maxLogical caps a logical line; an unterminated quote must not turn the
// rest of a big file into one line.
const maxLogical = 64 << 10

// logicalLines splits a file into the command lines the shell sees:
// backslash continuations and quoted strings spanning lines are joined,
// comments are dropped. A "#" starts a comment only outside quotes and at
// the start of a word, and a backslash inside a comment does not continue
// the line, so "# note \" cannot swallow the payload on the next line.
func logicalLines(s string) []line {
	var out []line
	var cur strings.Builder
	start := 0
	var q byte // open quote carried across lines
	emit := func() {
		t := strings.TrimSpace(cur.String())
		cur.Reset()
		q = 0
		if t != "" {
			out = append(out, line{num: start, text: t})
		}
	}
	for i, raw := range strings.Split(s, "\n") {
		raw = strings.TrimRight(raw, "\r")
		if cur.Len() == 0 {
			start = i + 1
		}
		text, cont := scanPhysical(raw, &q)
		cur.WriteString(text)
		if (cont || q != 0) && cur.Len() < maxLogical {
			cur.WriteString(" ")
			continue
		}
		emit()
	}
	emit()
	return out
}

// scanPhysical returns one physical line without its comment, and whether
// it ends in a continuation backslash. q is the open quote, carried from
// and to the neighbouring lines.
func scanPhysical(s string, q *byte) (text string, cont bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case *q == '\'':
			if c == '\'' {
				*q = 0
			}
		case *q == '"':
			if c == '"' {
				*q = 0
			} else if c == '\\' {
				if i == len(s)-1 {
					return s[:i], true
				}
				i++
			}
		case c == '\\':
			if i == len(s)-1 {
				return s[:i], true
			}
			i++
		case c == '\'' || c == '"':
			*q = c
		case c == '#' && (i == 0 || strings.IndexByte(" \t;&|()", s[i-1]) >= 0):
			return s[:i], false
		}
	}
	return s, false
}

// ownership is the package state of a file.
type ownState int

const (
	ownUnknown  ownState = iota // no package database
	ownNone                     // no package installed it
	ownSame                     // installed by a package, unchanged
	ownConfEdit                 // a package configuration file that was edited
	ownChanged                  // a packaged non-configuration file that changed
)

// ownership reports the package state of p and the owning package.
func ownership(ctx *check.Context, p string) (ownState, string) {
	if !ctx.Pkg.Known() {
		return ownUnknown, ""
	}
	res := ctx.Pkg.Verify(p)
	if res.Status == pkgdb.NotOwned {
		// A link made by a maintainer script to a packaged file (Ubuntu's
		// /etc/profile.d/debuginfod.sh) runs exactly what the package
		// installed.
		if st, err := ctx.Root.Lstat(p); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			if target, err := ctx.Root.Resolve(p); err == nil && target != p {
				if tr := ctx.Pkg.Verify(target); tr.Status != pkgdb.NotOwned {
					res = tr
				}
			}
		}
	}
	switch res.Status {
	case pkgdb.NotOwned:
		return ownNone, ""
	case pkgdb.Match:
		return ownSame, res.File.Pkg
	case pkgdb.NoDigest:
		// No recorded content (an rpm %ghost file such as /root/.bashrc
		// from rootfiles): it cannot be verified, so read it.
		return ownConfEdit, res.File.Pkg
	case pkgdb.Mismatch:
		if res.File.Conffile {
			return ownConfEdit, res.File.Pkg
		}
		return ownChanged, res.File.Pkg
	}
	return ownChanged, res.File.Pkg // missing or unreadable: read it ourselves
}

// readHead reads at most max bytes of a regular file; truncated is true
// when the file is longer.
func readHead(ctx *check.Context, p string, max int64) (b []byte, truncated bool, err error) {
	f, err := ctx.Root.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > max {
		return b[:max], true, nil
	}
	return b, false, nil
}
