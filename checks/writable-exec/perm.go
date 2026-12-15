package writableexec

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// node is what Lstat says about one guest path.
type node struct {
	err   error // nil, fs.ErrNotExist, or why it could not be looked at
	uid   int
	gid   int
	mode  fs.FileMode
	mtime time.Time
	link  string // link target when mode is a symbolic link
	acl   *acl   // extended ACL, nil when there is none
}

func (n *node) isLink() bool { return n.mode&fs.ModeSymlink != 0 }
func (n *node) isDir() bool  { return n.mode.IsDir() }

// owner is a uid/gid pair; tests use it to pretend a file belongs to
// another user, which an unprivileged test cannot arrange.
type owner struct{ uid, gid int }

// kind is who a grant lets change a path.
type kind int

const (
	kindUser kind = iota + 1
	kindGroup
	kindEveryone
)

// grant is one way a non-root user can change a path.
type grant struct {
	kind kind
	id   int    // uid or gid
	via  string // the path component that allows it
	how  string // plain words: "owned by deploy", "mode drwxrwxrwx"
	acl  bool   // granted by an ACL entry (ls and namei do not show it)
}

// walker decides who can change guest paths, with Lstat results cached
// per path component.
type walker struct {
	root     *sysview.Root
	rootUIDs map[int]bool // uid 0, and the owner of "/" of an offline tree
	rootGIDs map[int]bool
	cache    map[string]*node
	fake     map[string]owner
	names    *names
}

func newWalker(root *sysview.Root, fake map[string]owner, nm *names) *walker {
	w := &walker{root: root, rootUIDs: map[int]bool{0: true}, rootGIDs: map[int]bool{0: true}, cache: map[string]*node{}, fake: fake, names: nm}
	// An offline tree copied or unpacked by an unprivileged user (and the
	// fake roots of the tests) has "/" owned by that user; files owned by
	// the same user are the tree's root files.
	if !root.IsLive() {
		if n := w.lstat("/"); n.err == nil {
			w.rootUIDs[n.uid] = true
			w.rootGIDs[n.gid] = true
		}
	}
	return w
}

// lstat looks at a guest path whose directory components are known not to
// be links.
func (w *walker) lstat(p string) *node {
	if n, ok := w.cache[p]; ok {
		return n
	}
	n := &node{}
	h := w.root.Lexical(p)
	st, err := os.Lstat(h)
	switch {
	case err != nil && errors.Is(err, fs.ErrNotExist):
		n.err = fs.ErrNotExist
	case err != nil:
		n.err = err
	default:
		n.mode = st.Mode()
		n.mtime = st.ModTime()
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			n.uid, n.gid = int(s.Uid), int(s.Gid)
		}
		if o, ok := w.fake[p]; ok {
			n.uid, n.gid = o.uid, o.gid
		}
		if n.isLink() {
			n.link, n.err = os.Readlink(h)
		} else {
			n.acl = readACL(h)
		}
	}
	w.cache[p] = n
	return n
}

// result is who can change one path.
type result struct {
	grants  []grant
	missing string // first component that does not exist ("" if all do)
	unknown string // first component that could not be looked at
	unknErr error
	final   string   // canonical path of the file (links resolved)
	node    *node    // the final file, nil when missing or unknown
	inside  []string // files in this directory whose findings were folded into its own
}

const maxLinks = 40

// check walks every component of guest path p from "/" (following links
// inside the root) and collects who besides root can change what p names.
func (w *walker) check(p string) result {
	var r result
	parts := strings.Split(strings.TrimPrefix(path.Clean("/"+p), "/"), "/")
	cur := "/"
	links := 0
	for i := 0; i < len(parts); i++ {
		name := parts[i]
		if name == "" || name == "." {
			continue
		}
		if name == ".." {
			cur = path.Dir(cur)
			continue
		}
		dir := w.lstat(cur)
		next := path.Join(cur, name)
		n := w.lstat(next)
		if n.err != nil && errors.Is(n.err, fs.ErrNotExist) {
			r.missing = next
			for _, g := range w.writers(cur, dir) {
				g.how = path.Base(next) + " does not exist and " + g.how
				r.grants = append(r.grants, g)
			}
			r.final = path.Join(append([]string{next}, parts[i+1:]...)...)
			return r
		}
		if n.err != nil {
			r.unknown, r.unknErr = next, n.err
			return r
		}
		r.grants = append(r.grants, w.replacers(cur, dir, next, n)...)
		if n.isLink() {
			links++
			if links > maxLinks {
				r.unknown, r.unknErr = next, syscall.ELOOP
				return r
			}
			t := n.link
			rest := parts[i+1:]
			if strings.HasPrefix(t, "/") {
				cur = "/"
			}
			parts = append(strings.Split(t, "/"), rest...)
			i = -1
			continue
		}
		last := i == len(parts)-1
		if !last && !n.isDir() {
			r.unknown, r.unknErr = next, syscall.ENOTDIR
			return r
		}
		cur = next
	}
	n := w.lstat(cur)
	r.final, r.node = cur, n
	r.grants = append(r.grants, w.writers(cur, n)...)
	return r
}

// writers returns who besides root can write to (or, as owner, chmod) the
// file or directory p.
func (w *walker) writers(p string, n *node) []grant {
	if n == nil || n.err != nil {
		return nil
	}
	var out []grant
	mode := modeString(n.mode)
	if !w.rootUIDs[n.uid] {
		out = append(out, grant{kind: kindUser, id: n.uid, via: p, how: p + " is owned by " + w.names.user(n.uid) + " (" + mode + ")"})
	}
	groupW := n.mode&0o020 != 0
	if n.acl != nil {
		// With an ACL the group bits of the mode are the mask; the owning
		// group's own rights are in the ACL.
		groupW = n.acl.groupObj&2 != 0 && n.acl.maskAllows()
	}
	if groupW && !w.rootGIDs[n.gid] {
		out = append(out, grant{kind: kindGroup, id: n.gid, via: p, how: p + " is writable by group " + w.names.group(n.gid) + " (" + mode + ")"})
	}
	if n.mode&0o002 != 0 {
		out = append(out, grant{kind: kindEveryone, via: p, how: p + " is writable by everyone (" + mode + ")"})
	}
	if n.acl != nil && n.acl.maskAllows() {
		for _, e := range n.acl.users {
			if e.perm&2 != 0 && !w.rootUIDs[e.id] {
				out = append(out, grant{kind: kindUser, id: e.id, via: p, how: p + " has an ACL entry letting user " + w.names.user(e.id) + " write", acl: true})
			}
		}
		for _, e := range n.acl.groups {
			if e.perm&2 != 0 && !w.rootGIDs[e.id] {
				out = append(out, grant{kind: kindGroup, id: e.id, via: p, how: p + " has an ACL entry letting group " + w.names.group(e.id) + " write", acl: true})
			}
		}
	}
	return out
}

// replacers returns who can rename, delete or replace the entry child in
// directory dir. In a sticky directory (/tmp) only the directory's owner
// and the entry's owner can; the entry's owner is counted where its own
// rights are looked at, except for links, whose mode means nothing.
func (w *walker) replacers(dirPath string, dir *node, child string, n *node) []grant {
	ws := w.writers(dirPath, dir)
	if dir.mode&fs.ModeSticky == 0 {
		return ws
	}
	var out []grant
	others := false
	for _, g := range ws {
		if g.kind == kindUser && g.id == dir.uid {
			out = append(out, g)
		} else {
			others = true
		}
	}
	if others && n.isLink() && !w.rootUIDs[n.uid] {
		out = append(out, grant{kind: kindUser, id: n.uid, via: child, how: "the link " + child + " is owned by " + w.names.user(n.uid) + " in the shared directory " + dirPath})
	}
	return out
}

// modeString is like ls -l: "drwxrwxrwt", "-rwxrwxrwx".
func modeString(m fs.FileMode) string {
	b := []byte("----------")
	switch {
	case m.IsDir():
		b[0] = 'd'
	case m&fs.ModeSymlink != 0:
		b[0] = 'l'
	}
	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		if m&(1<<uint(8-i)) != 0 {
			b[i+1] = rwx[i]
		}
	}
	if m&fs.ModeSetuid != 0 {
		b[3] = map[bool]byte{true: 's', false: 'S'}[b[3] == 'x']
	}
	if m&fs.ModeSetgid != 0 {
		b[6] = map[bool]byte{true: 's', false: 'S'}[b[6] == 'x']
	}
	if m&fs.ModeSticky != 0 {
		b[9] = map[bool]byte{true: 't', false: 'T'}[b[9] == 'x']
	}
	return string(b)
}

// names turns uids and gids into names and lists group members, from the
// scanned system's /etc/passwd and /etc/group.
type names struct {
	users   map[int]string
	groups  map[int]string
	members map[int][]string
}

func loadNames(root *sysview.Root) *names {
	nm := &names{users: map[int]string{}, groups: map[int]string{}, members: map[int][]string{}}
	us, _ := root.Users()
	for _, u := range us {
		if _, ok := nm.users[u.UID]; !ok {
			nm.users[u.UID] = u.Name
		}
		nm.members[u.GID] = appendUnique(nm.members[u.GID], u.Name)
	}
	gs, _ := root.Groups()
	for _, g := range gs {
		if _, ok := nm.groups[g.GID]; !ok {
			nm.groups[g.GID] = g.Name
		}
		for _, m := range g.Members {
			nm.members[g.GID] = appendUnique(nm.members[g.GID], m)
		}
	}
	// uid 0 accounts are root: a group whose members are all root gives
	// nobody else anything, and naming root as a member only confuses.
	zero := map[string]bool{}
	for _, u := range us {
		if u.UID == 0 {
			zero[u.Name] = true
		}
	}
	for g, m := range nm.members {
		kept := m[:0]
		for _, n := range m {
			if !zero[n] {
				kept = append(kept, n)
			}
		}
		sort.Strings(kept)
		nm.members[g] = kept
	}
	return nm
}

// hasAccount reports whether an account on the scanned system has uid.
func (nm *names) hasAccount(uid int) bool {
	_, ok := nm.users[uid]
	return ok
}

func (nm *names) user(uid int) string {
	if n, ok := nm.users[uid]; ok {
		return n
	}
	return "uid " + strconv.Itoa(uid) + " (no account)"
}

func (nm *names) group(gid int) string {
	if n, ok := nm.groups[gid]; ok {
		return n
	}
	return "gid " + strconv.Itoa(gid)
}

// who describes a grant's beneficiary: "everyone", "user deploy",
// "group web (members: alice, bob)".
func (nm *names) who(g grant) string {
	switch g.kind {
	case kindEveryone:
		return "everyone"
	case kindGroup:
		m := nm.members[g.id]
		if len(m) > 8 {
			return fmt.Sprintf("group %s (members: %s and %d more)", nm.group(g.id), strings.Join(m[:8], ", "), len(m)-8)
		}
		return "group " + nm.group(g.id) + " (members: " + strings.Join(m, ", ") + ")"
	}
	if !nm.hasAccount(g.id) {
		return nm.user(g.id)
	}
	return "user " + nm.user(g.id)
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
