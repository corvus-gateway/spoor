// Package githooks implements the "git-hooks" check: the places where git
// itself starts a program.
//
// A hook in a repository, or one setting in a git configuration file, runs
// a command every time somebody uses git there: an administrator pulling
// the latest version, a deploy job, a git server receiving a push. The
// command runs as whoever ran git, nothing lists these places, and they
// survive reboots and package updates (PANIX --git).
package githooks

import (
	"errors"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "git-hooks" check.
type Check struct {
	// uid overrides the owner of files by path (tests only: a test cannot
	// create files owned by other accounts).
	uid map[string]int
}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "git-hooks",
		Title:     "Git hooks and git settings that run programs",
		Attack:    []string{"T1546", "T1059.004"},
		Tier:      check.TierDaily,
		NeedsProc: false,
	}
}

const (
	// maxConfig and maxHook cap how much of one file is read. Real ones
	// hold a few kilobytes.
	maxConfig = 1 << 20
	maxHook   = 1 << 20
	// maxIncludes caps the files one configuration file may include.
	maxIncludes = 16
	// maxHookFiles caps the files read in one hooks directory.
	maxHookFiles = 64
)

// scope is where a configuration file or hooks directory applies.
type scope struct {
	// who says whose git use is affected, for people: "every account",
	// "user deploy", "the repository /srv/app".
	who string
	// home is the home directory "~" stands for.
	home string
	// gitdir and worktree are set for a repository's own files. worktree
	// is "" for a bare repository.
	gitdir, worktree string
	// owner is the uid the repository belongs to (-1: not a repository or
	// unknown).
	owner int
}

type run struct {
	ctx     *check.Context
	uidHook map[string]int
	homes   []sysview.Home
	homeOf  map[int]string // uid -> home directory
	nameOf  map[int]string // uid -> account name

	walked map[string]bool
	dirs   int
	repos  int
	denied int

	seenRepo map[string]bool
	seenFile map[string]bool // configuration files and hooks directories already read
	out      []check.Finding
	seenKey  map[string]bool
	unread   int
}

// Run reads the git configuration files and the hooks of the repositories
// it finds.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, uidHook: c.uid, walked: map[string]bool{}, seenRepo: map[string]bool{}, seenFile: map[string]bool{},
		seenKey: map[string]bool{}, homeOf: map[int]string{}, nameOf: map[int]string{}}
	r.homes = ctx.Root.Homes()
	if us, err := ctx.Root.Users(); err == nil {
		for _, u := range us {
			if _, dup := r.nameOf[u.UID]; !dup {
				r.nameOf[u.UID] = u.Name
				r.homeOf[u.UID] = u.Home
			}
		}
	}
	if _, ok := r.homeOf[0]; !ok {
		r.homeOf[0] = "/root"
	}

	// Settings for every account, then each account's own.
	for _, p := range []string{"/etc/gitconfig", "/usr/local/etc/gitconfig"} {
		r.config(p, scope{who: "every account that uses git on this server", home: "/root", owner: -1}, 0)
	}
	for _, h := range r.homes {
		who := "whoever uses git with the home directory " + h.Dir
		if len(h.Users) > 0 {
			who = "user " + h.Users[0].Name
		}
		sc := scope{who: who, home: h.Dir, owner: -1}
		r.config(path.Join(h.Dir, ".gitconfig"), sc, 0)
		r.config(path.Join(h.Dir, ".config/git/config"), sc, 0)
	}
	r.discover()
	if r.unread > 0 {
		ctx.Note("git-hooks: could not read %d git settings or hook files, so they were not checked (run as root)", r.unread)
	}
	sort.SliceStable(r.out, func(i, j int) bool {
		if r.out[i].Severity != r.out[j].Severity {
			return r.out[i].Severity > r.out[j].Severity
		}
		return r.out[i].Key < r.out[j].Key
	})
	return r.out, ctx.Err()
}

func isPermission(err error) bool { return errors.Is(err, fs.ErrPermission) }

func (r *run) add(f check.Finding) {
	if r.seenKey[f.Key] {
		return
	}
	r.seenKey[f.Key] = true
	r.out = append(r.out, f)
}

// uidOf returns the owner of a file, -1 when unknown.
func (r *run) uidOf(p string, st fs.FileInfo) int {
	if u, ok := r.uidHook[p]; ok {
		return u
	}
	if st == nil {
		return -1
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid)
	}
	return -1
}

func (r *run) account(uid int) string {
	if n, ok := r.nameOf[uid]; ok {
		return "user " + n
	}
	return "uid " + strconv.Itoa(uid)
}

// repo reads one repository: gitdir is its .git directory (or the bare
// repository itself), worktree the directory it was found in ("" for a
// bare one).
func (r *run) repo(gitdir, worktree string) {
	// A linked worktree's own directory points at the shared one, which
	// holds the settings and the hooks.
	if b, err := r.ctx.Root.ReadFileLimit(path.Join(gitdir, "commondir"), 4096); err == nil {
		if c := strings.TrimSpace(string(b)); c != "" {
			if !strings.HasPrefix(c, "/") {
				c = path.Join(gitdir, c)
			}
			gitdir = path.Clean(c)
		}
	}
	canon := gitdir
	if c, err := r.ctx.Root.Resolve(gitdir); err == nil {
		canon = c
	}
	if r.seenRepo[canon] {
		return
	}
	st, err := r.ctx.Root.Stat(gitdir)
	if err != nil || !st.IsDir() || !r.ctx.Root.Exists(path.Join(gitdir, "HEAD")) {
		return
	}
	r.seenRepo[canon] = true
	r.repos++

	name := worktree
	if name == "" || path.Dir(gitdir) != worktree {
		name = gitdir
	}
	sc := scope{who: "whoever uses git in the repository " + name, gitdir: gitdir, worktree: worktree, owner: r.uidOf(gitdir, st)}
	sc.home = r.homeOf[sc.owner]
	if sc.worktree == "" {
		// Hooks of a bare repository run in the repository itself.
		sc.worktree = gitdir
	}
	r.openToAll(gitdir, sc)
	r.config(path.Join(gitdir, "config"), sc, 0)
	r.config(path.Join(gitdir, "config.worktree"), sc, 0)
	r.hooksDir(path.Join(gitdir, "hooks"), sc, "")
}

// openToAll reports a repository whose settings file or hooks directory
// every user of the server may write: whoever runs git there next runs
// what they put in.
func (r *run) openToAll(gitdir string, sc scope) {
	var open []string
	for _, p := range []string{path.Join(gitdir, "config"), path.Join(gitdir, "hooks")} {
		if st, err := r.ctx.Root.Stat(p); err == nil && st.Mode().Perm()&0o002 != 0 && st.Mode()&fs.ModeSticky == 0 {
			open = append(open, p)
		}
	}
	if len(open) == 0 {
		return
	}
	r.add(check.Finding{
		Severity: check.Review,
		Key:      "open:" + gitdir,
		Path:     open[0],
		Title:    "Every user may change what git runs in " + gitdir,
		Reason: "Every account on this server, also the one a web application or another service runs as, may write to " + strings.Join(open, " and ") +
			". A hook or a setting put there is run by " + sc.who + ", as that person. The repository belongs to " + r.account(sc.owner) + ".",
		Verify:      "ls -ld " + check.Quote(path.Join(gitdir, "config")) + " " + check.Quote(path.Join(gitdir, "hooks")),
		Benign:      "A shared directory made writable with chmod -R 777 to get around a permission problem.",
		Evidence:    map[string]string{"writable": strings.Join(open, ", "), "owner": r.account(sc.owner)},
		Fingerprint: check.HashString(open...),
	})
}

// expand turns a path from a configuration file into a guest path: "~/"
// and "$HOME/" stand for the home directory, a relative path starts at
// base. ok is false when the path cannot be followed.
func expand(p, home, base string) (string, bool) {
	p = strings.TrimSpace(p)
	for _, pre := range []string{"~/", "$HOME/", "${HOME}/"} {
		if rest, ok := strings.CutPrefix(p, pre); ok {
			if home == "" {
				return "", false
			}
			return path.Join(home, rest), true
		}
	}
	if p == "" || strings.ContainsAny(p, "$`~") {
		return "", false
	}
	if strings.HasPrefix(p, "/") {
		return path.Clean(p), true
	}
	if base == "" {
		return "", false
	}
	return path.Join(base, p), true
}

// config reads one configuration file and the files it includes.
func (r *run) config(file string, sc scope, depth int) {
	canon := file
	if c, err := r.ctx.Root.Resolve(file); err == nil {
		canon = c
	}
	if r.seenFile[canon] {
		return
	}
	b, err := r.ctx.Root.ReadFileLimit(file, maxConfig)
	if errors.Is(err, sysview.ErrTooLarge) {
		r.seenFile[canon] = true
		r.add(systemdunits.TooLarge(file, canon, "git settings file", ""))
		return
	}
	if err != nil {
		if isPermission(err) {
			r.unread++
		}
		return
	}
	r.seenFile[canon] = true
	includes := 0
	for _, e := range parseConfig(b) {
		if r.ctx.Err() != nil {
			return
		}
		switch {
		case (e.sec == "include" || e.sec == "includeif") && e.key == "path":
			t, ok := expand(e.val, sc.home, path.Dir(canon))
			if !ok {
				continue
			}
			if rt, err := r.ctx.Root.Resolve(t); err == nil {
				t = rt
			}
			if heur.IsTempPath(t) {
				r.add(r.settingFinding(file, e, sc, check.Suspicious,
					"It makes git read more settings from "+t+", a file in a temporary directory that every user can write to; any setting there can name a program to run.", t, "", "a line that makes git load settings from a temporary directory"))
			}
			if depth < 1 && includes < maxIncludes {
				includes++
				r.config(t, sc, depth+1)
			}
		case e.sec == "core" && e.key == "hookspath":
			base := sc.worktree
			d, ok := expand(e.val, sc.home, base)
			if !ok {
				continue
			}
			if rd, err := r.ctx.Root.Resolve(d); err == nil && heur.IsTempPath(rd) || heur.IsTempPath(d) {
				r.add(r.settingFinding(file, e, sc, check.Suspicious,
					"It makes git take its hooks from "+d+", a temporary directory that every user can write to: any file put there under a hook's name runs at the next commit, pull or push.", d, "", "git's hooks directory in a temporary directory"))
			}
			r.hooksDir(d, sc, file)
		case e.sec == "protocol" && e.sub == "ext" && e.key == "allow" && strings.EqualFold(strings.TrimSpace(e.val), "always"):
			r.add(r.settingFinding(file, e, sc, check.Review,
				"It lets every repository address of the form ext::<command> start that command, also when it comes from a submodule of a repository someone else wrote. Git has this off for such addresses unless told otherwise.", "", "", "git allowed to run commands given as repository addresses"))
		default:
			kind, what := commandKey(e)
			if kind == notCmd {
				continue
			}
			v := r.gradeCommand(e.val, kind, sc)
			if !v.show {
				continue
			}
			f := r.settingFinding(file, e, sc, v.sev, "This is "+what+". It "+v.why+".", v.prog, e.val, "")
			if kind == kHelper {
				// The text of a helper may hold a password.
				delete(f.Evidence, "value")
			}
			r.add(f)
		}
	}
}

// settingFinding builds the finding for one variable of a settings file.
func (r *run) settingFinding(file string, e entry, sc scope, sev check.Severity, why, prog, value, title string) check.Finding {
	name := e.name()
	f := check.Finding{
		Severity:    sev,
		Key:         file + ":" + name,
		Path:        file,
		Verify:      "sed -n '" + strconv.Itoa(e.line) + "p' " + check.Quote(file) + "; git config --file " + check.Quote(file) + " --get-all " + check.Quote(name),
		Evidence:    map[string]string{"setting": name, "line": strconv.Itoa(e.line), "applies_to": sc.who},
		Fingerprint: check.HashString(name, e.val, why),
	}
	if value != "" {
		f.Evidence["value"] = systemdunits.Evidence(value)
	}
	if prog != "" {
		f.Evidence["program"] = prog
		if strings.HasPrefix(prog, "/") {
			f.Verify += "; ls -l " + check.Quote(prog)
		}
	}
	if title == "" {
		title = "git setting " + name + " that runs a command"
	}
	switch sev {
	case check.Suspicious:
		f.Title = "Suspicious " + title + " in " + file
		f.Reason = why + " It affects " + sc.who + ". Intruders put a command here because it is run again and again by the people who look after the server, and nothing lists it."
		f.Benign = "Rarely legitimate; a test someone forgot to remove."
	default:
		f.Title = strings.ToUpper(title[:1]) + title[1:] + " in " + file + " needs a look"
		f.Reason = why + " It affects " + sc.who + ". Check that you know the program and who set this."
		f.Benign = "A tool the administrator installed by hand and configured for git."
	}
	return f
}
