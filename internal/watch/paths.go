package watch

import (
	"path"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// maxDirs bounds the inotify watches the watcher adds (the kernel default
// limit per user is 8192 on older systems, shared with other programs).
const maxDirs = 2000

// plan maps watched places to checks. All paths are canonical guest paths
// (links resolved inside the root), because inotify reports events under
// the path a watch was added with and two links to one directory would
// otherwise share a watch.
type plan struct {
	// targets are concrete paths (file or directory) and the checks that
	// care about them.
	targets map[string][]string
	// globs are patterns ("/etc/systemd/system/*.wants") and their checks.
	globs map[string][]string
	// dirs are the directories to add inotify watches to, sorted.
	dirs []string
	// truncated counts directories left out because of maxDirs.
	truncated int
}

func hasMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// literalPrefix returns the directory part of a glob before its first
// pattern component ("/etc/systemd/system/*.wants" -> "/etc/systemd/system").
func literalPrefix(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	out := "/"
	for _, c := range parts {
		if hasMeta(c) {
			break
		}
		out = path.Join(out, c)
	}
	return out
}

func canonical(root *sysview.Root, p string) string {
	p = path.Clean(p)
	c, err := root.Resolve(p)
	if err != nil {
		return p
	}
	// A watched file that is a link into /dev, /proc or /sys (a history or
	// key file linked to /dev/null) is watched where the link is: following
	// it would put a watch on /dev and wake the checks at every write to a
	// device.
	if pseudo(c) && !pseudo(p) && p != "/" {
		return path.Join(canonical(root, path.Dir(p)), path.Base(p))
	}
	return c
}

// pseudo reports whether p is in a file system of devices or kernel values.
func pseudo(p string) bool {
	for _, d := range []string{"/dev", "/proc", "/sys"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// buildPlan expands the Watch patterns of the checks: "~/" over every home,
// globs over the current matches. For every target, the target itself is
// watched when it is a directory (new entries), and its nearest existing
// parent directory is watched, which catches files that do not exist yet,
// atomic replacements (rename over the file) and a directory being
// created or removed.
func buildPlan(root *sysview.Root, checks []check.Check) *plan {
	pl := &plan{targets: map[string][]string{}, globs: map[string][]string{}}
	add := func(m map[string][]string, k, id string) {
		for _, x := range m[k] {
			if x == id {
				return
			}
		}
		m[k] = append(m[k], id)
	}
	for _, c := range checks {
		m := c.Meta()
		if m.Tier != check.TierFile {
			continue
		}
		for _, pat := range m.Watch {
			for _, p := range root.ExpandHome(pat) {
				if !hasMeta(p) {
					add(pl.targets, canonical(root, p), m.ID)
					continue
				}
				lp := canonical(root, literalPrefix(p))
				add(pl.globs, path.Join(lp, strings.TrimPrefix(p, literalPrefix(p))), m.ID)
				add(pl.targets, lp, m.ID)
				matches, _ := root.Glob(p)
				for _, mm := range matches {
					add(pl.targets, canonical(root, mm), m.ID)
				}
			}
		}
	}
	dirs := map[string]bool{}
	isDir := func(p string) bool {
		st, err := root.Stat(p)
		return err == nil && st.IsDir()
	}
	for t := range pl.targets {
		if isDir(t) {
			dirs[t] = true
		}
		// The nearest existing ancestor.
		for d := path.Dir(t); ; d = path.Dir(d) {
			if isDir(d) {
				dirs[d] = true
				break
			}
			if d == "/" {
				break
			}
		}
	}
	// New home directories change where "~/" patterns point.
	if isDir("/home") {
		dirs["/home"] = true
	}
	for d := range dirs {
		pl.dirs = append(pl.dirs, d)
	}
	sort.Strings(pl.dirs)
	if len(pl.dirs) > maxDirs {
		pl.truncated = len(pl.dirs) - maxDirs
		pl.dirs = pl.dirs[:maxDirs]
	}
	return pl
}

// match returns the checks affected by a change of guest path p: p is a
// target, an entry in a target directory, or a directory on the way to a
// target; or p (or its directory) matches a glob.
func (pl *plan) match(p string) []string {
	set := map[string]bool{}
	dir := path.Dir(p)
	for t, ids := range pl.targets {
		if p == t || dir == t || strings.HasPrefix(t, p+"/") {
			for _, id := range ids {
				set[id] = true
			}
		}
	}
	for g, ids := range pl.globs {
		ok1, _ := path.Match(g, p)
		ok2, _ := path.Match(g, dir)
		if ok1 || ok2 {
			for _, id := range ids {
				set[id] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// rearmNeeded reports whether a change at p may change the plan: a new or
// removed home, an account change, or a directory created or removed on
// the way to a target.
func rearmNeeded(p string, structural bool) bool {
	if p == "/etc/passwd" || p == "/home" || path.Dir(p) == "/home" {
		return true
	}
	return structural
}

// newTargets lists the targets in b that are not in a, with their checks.
func newTargets(a, b *plan) []string {
	set := map[string]bool{}
	for t, ids := range b.targets {
		if _, ok := a.targets[t]; !ok {
			for _, id := range ids {
				set[id] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
