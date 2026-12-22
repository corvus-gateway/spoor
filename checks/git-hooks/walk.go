package githooks

import (
	"io/fs"
	"path"
	"strings"
)

// Finding repositories.
//
// A repository matters where somebody runs git in it: an administrator's
// checkout, a deploy directory, a git server's storage. Those are in home
// directories and the handful of places servers keep their own data, so
// those are walked, with a depth limit and a budget, instead of the whole
// disk.

// walkRoot is a directory to look for repositories in.
type walkRoot struct {
	dir   string
	depth int
}

// treeRoots are searched besides every home directory.
var treeRoots = []walkRoot{
	{"/srv", 6}, {"/opt", 6}, {"/var/www", 6}, {"/var/opt", 5}, {"/usr/local", 5}, {"/var/git", 5},
	// Shallow: the homes of gitea, gitlab, jenkins and the like.
	{"/var/lib", 4},
	// etckeeper keeps /etc itself in git.
	{"/etc", 2},
}

// homeDepth is how deep home directories are searched.
const homeDepth = 6

// skipDirs are never entered: container engines' and package managers' own
// storage, where nobody runs git by hand and which can hold millions of
// files.
var skipDirs = map[string]bool{
	"/var/lib/docker": true, "/var/lib/containerd": true, "/var/lib/containers": true, "/var/lib/kubelet": true,
	"/var/lib/lxc": true, "/var/lib/lxd": true, "/var/lib/snapd": true, "/var/lib/flatpak": true,
	"/var/lib/dpkg": true, "/var/lib/rpm": true, "/var/lib/apt": true, "/var/lib/dnf": true,
	"/var/lib/machines": true, "/var/lib/rancher": true, "/var/lib/crio": true,
	"/proc": true, "/sys": true, "/dev": true, "/run": true,
}

// skipNames are directory names not entered anywhere: package caches and
// installed dependencies, which hold very many files and are no place
// where git is run.
var skipNames = map[string]bool{"node_modules": true, ".cache": true}

// Limits of the search. Variables so that tests can lower them.
var (
	// maxDirs is how many directories one scan enters.
	maxDirs = 200000
	// maxRepos is how many repositories one scan reads.
	maxRepos = 10000
	// maxDirEntries is how many entries of one directory are looked at.
	maxDirEntries = 5000
)

// discover walks the search roots and calls r.repo for each repository.
func (r *run) discover() {
	var roots []walkRoot
	for _, h := range r.homes {
		roots = append(roots, walkRoot{h.Dir, homeDepth})
	}
	roots = append(roots, treeRoots...)
	for _, wr := range roots {
		if r.stop() {
			break
		}
		d := wr.dir
		if c, err := r.ctx.Root.Resolve(d); err == nil {
			d = c
		}
		if st, err := r.ctx.Root.Stat(d); err != nil || !st.IsDir() {
			continue
		}
		r.walk(d, wr.depth)
	}
	if r.dirs >= maxDirs {
		r.ctx.Note("git-hooks: stopped looking for repositories after %d directories; repositories in the rest were not checked", maxDirs)
	}
	if r.repos >= maxRepos {
		r.ctx.Note("git-hooks: read the first %d repositories; the rest were not checked", maxRepos)
	}
	if r.denied > 0 {
		r.ctx.Note("git-hooks: could not read %d directories, so repositories in them were not checked (run as root)", r.denied)
	}
}

func (r *run) stop() bool {
	return r.dirs >= maxDirs || r.repos >= maxRepos || r.ctx.Err() != nil
}

// walk looks at dir and, down to depth more levels, at what is below it.
func (r *run) walk(dir string, depth int) {
	if r.stop() || r.walked[dir] || skipDirs[dir] {
		return
	}
	r.walked[dir] = true
	r.dirs++
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		if isPermission(err) {
			r.denied++
		}
		return
	}
	if len(ents) > maxDirEntries {
		ents = ents[:maxDirEntries]
	}
	has := map[string]fs.DirEntry{}
	for _, e := range ents {
		switch e.Name() {
		case "HEAD", "objects", "refs", ".git":
			has[e.Name()] = e
		}
	}
	if has["HEAD"] != nil && has["objects"] != nil && has["refs"] != nil {
		// A bare repository (or the storage of a server-side one).
		r.repo(dir, "")
		r.modules(path.Join(dir, "modules"), 4)
		return
	}
	if g := has[".git"]; g != nil {
		gd := path.Join(dir, ".git")
		if st, err := r.ctx.Root.Stat(gd); err == nil {
			switch {
			case st.IsDir():
				r.repo(gd, dir)
				r.modules(path.Join(gd, "modules"), 4)
			case st.Mode().IsRegular():
				// "gitdir: <path>": a linked worktree or a submodule.
				if b, err := r.ctx.Root.ReadFileLimit(gd, 4096); err == nil {
					l := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
					if t, ok := strings.CutPrefix(l, "gitdir:"); ok {
						t = strings.TrimSpace(t)
						if !strings.HasPrefix(t, "/") {
							t = path.Join(dir, t)
						}
						r.repo(path.Clean(t), dir)
					}
				}
			}
		}
	}
	if depth <= 0 {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() || n == ".git" || skipNames[n] {
			continue // links are not followed
		}
		r.walk(path.Join(dir, n), depth-1)
		if r.stop() {
			return
		}
	}
}

// modules finds the repositories of submodules below <gitdir>/modules.
func (r *run) modules(dir string, depth int) {
	if depth <= 0 || r.stop() {
		return
	}
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		return
	}
	if len(ents) > maxDirEntries {
		ents = ents[:maxDirEntries]
	}
	n := 0
	for _, e := range ents {
		switch e.Name() {
		case "HEAD", "objects", "refs":
			n++
		}
	}
	if n == 3 {
		r.repo(dir, "")
		dir = path.Join(dir, "modules")
		r.modules(dir, depth-1)
		return
	}
	for _, e := range ents {
		if e.IsDir() {
			r.modules(path.Join(dir, e.Name()), depth-1)
		}
	}
}
