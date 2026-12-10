// Package pkgdb reads the package manager's record of installed files and
// their hashes, directly from its database files (dpkg, rpm, apk). The
// system's own dpkg/rpm commands are never run: an intruder may have
// replaced them.
//
// Paths are canonicalized inside the scanned root: on a merged-/usr system
// dpkg lists "/bin/ls" while the file lives at "/usr/bin/ls"; Lookup finds
// it under either name.
package pkgdb

import (
	"encoding/hex"
	"errors"
	"hash/maphash"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// File is one file recorded by the package manager.
type File struct {
	// Path is the canonical guest path (directory links resolved).
	Path string
	// Listed is the path as the database lists it.
	Listed string
	// Pkg is the owning package name.
	Pkg string
	// Algo is the digest algorithm ("md5", "sha1", "sha256", ...), "" if the
	// database has no digest for this file (directories, links, some
	// generated files).
	Algo string
	// Digest is the lowercase hex digest.
	Digest string
	// Conffile is true for configuration files the administrator is
	// expected to edit (dpkg conffiles, rpm %config).
	Conffile bool
	// Ghost is true for rpm %ghost files (owned, contents not recorded).
	Ghost bool
	// Dir is true when the entry is known to be a directory.
	Dir bool
}

// Status is the outcome of Verify.
type Status int

const (
	// NotOwned: no package lists this path.
	NotOwned Status = iota
	// Match: the file's hash equals the recorded one.
	Match
	// Mismatch: the file's hash differs from the recorded one.
	Mismatch
	// NoDigest: the package owns the path but recorded no hash.
	NoDigest
	// Missing: the package lists the path but it does not exist.
	Missing
	// Unreadable: the file exists but could not be hashed.
	Unreadable
)

func (s Status) String() string {
	return [...]string{"not-owned", "match", "mismatch", "no-digest", "missing", "unreadable"}[s]
}

// Result is the outcome of verifying one file.
type Result struct {
	Status Status
	File   File   // the database entry (zero when NotOwned)
	Actual string // the computed digest (Match/Mismatch)
	Err    error  // for Unreadable
}

// DB is a package database.
type DB interface {
	// Kind is "dpkg", "rpm", "apk" or "none".
	Kind() string
	// Known is false when no supported package database was found. Checks
	// must then not claim that a file is "not owned by any package".
	Known() bool
	// Packages is the number of installed packages.
	Packages() int
	// Installed reports whether package name is fully installed (not
	// only its configuration files left after removal, not half
	// installed).
	Installed(name string) bool
	// Lookup finds the entry for a guest path (any spelling that resolves
	// to the same file).
	Lookup(p string) (File, bool)
	// Owned is Lookup(p) != nil.
	Owned(p string) bool
	// Files calls fn for every recorded file until fn returns false.
	Files(fn func(File) bool)
	// Verify hashes the file at p and compares it with the record.
	Verify(p string) Result
	// Warnings lists problems found while loading (unreadable entries).
	Warnings() []string
}

// Index is the DB implementation shared by all backends.
//
// A package database lists a few hundred thousand files, and the watcher
// keeps the index in memory for days, so entries are stored compactly
// (about 45 bytes per file instead of about 400 as plain File values in a
// map): directories are interned (a few tens of thousands of distinct
// ones); each file keeps its base name in one byte arena; the listed path
// is an interned directory (it always has the same base name as the
// canonical path); package names are interned; digests are raw bytes in
// one arena; an open-addressing hash table maps (directory, base name) to
// the record. File values are rebuilt on Lookup.
type Index struct {
	kind     string
	root     *sysview.Root
	pkgs     map[string]bool
	partial  map[string]bool // dpkg packages present but not fully installed
	warnings []string

	recs    []rec
	slots   []uint32 // 0 = empty, else record index + 1; len is a power of 2
	names   []byte   // base names
	dirs    []string // interned directories
	dirIdx  map[string]uint32
	pkgName []string // interned package names
	pkgIdx  map[string]uint32
	algos   []string // interned digest algorithms; algos[0] = ""
	digests []byte   // raw digests
	// oddDigest keeps digests that are not lowercase hex (never seen in
	// practice), so behaviour does not depend on the digest format.
	oddDigest map[uint32]string

	mu       sync.Mutex
	dirCache map[string]string
}

// rec is one stored file.
type rec struct {
	dir       uint32 // canonical directory
	listedDir uint32
	pkg       uint32
	dig       uint32 // offset in digests
	nameOff   uint32 // offset of the base name in names
	nameLen   uint16
	digLen    uint8
	algo      uint8
	flags     uint8
}

const (
	flagConffile = 1 << iota
	flagGhost
	flagDir
	flagOddDigest
)

var hashSeed = maphash.MakeSeed()

// NewIndex creates an empty index for root. Backends call Add for every
// file. Exported for tests and fakes.
func NewIndex(kind string, root *sysview.Root) *Index {
	return &Index{
		kind: kind, root: root, pkgs: map[string]bool{},
		slots:  make([]uint32, 1024),
		dirIdx: map[string]uint32{}, pkgIdx: map[string]uint32{}, algos: []string{""},
		dirCache: map[string]string{"/": "/"},
	}
}

// split cuts a clean absolute path into directory and base name ("/" is
// ("/", "")).
func split(p string) (dir, base string) {
	if p == "/" {
		return "/", ""
	}
	i := strings.LastIndexByte(p, '/')
	if i == 0 {
		return "/", p[1:]
	}
	return p[:i], p[i+1:]
}

func join(dir, base string) string {
	switch {
	case base == "":
		return dir
	case dir == "/":
		return "/" + base
	}
	return dir + "/" + base
}

// internDir returns the index of dir, adding a private copy when new.
func (x *Index) internDir(dir string) uint32 {
	if i, ok := x.dirIdx[dir]; ok {
		return i
	}
	// Share the copy the directory cache already holds.
	x.mu.Lock()
	c, ok := x.dirCache[dir]
	x.mu.Unlock()
	if ok && c == dir {
		dir = c
	} else {
		dir = strings.Clone(dir)
	}
	i := uint32(len(x.dirs))
	x.dirs = append(x.dirs, dir)
	x.dirIdx[dir] = i
	return i
}

func (x *Index) internPkg(name string) uint32 {
	if i, ok := x.pkgIdx[name]; ok {
		return i
	}
	name = strings.Clone(name)
	i := uint32(len(x.pkgName))
	x.pkgName = append(x.pkgName, name)
	x.pkgIdx[name] = i
	return i
}

func (x *Index) internAlgo(a string) uint8 {
	for i, s := range x.algos {
		if s == a {
			return uint8(i)
		}
	}
	if len(x.algos) >= 255 {
		return 0
	}
	x.algos = append(x.algos, strings.Clone(a))
	return uint8(len(x.algos) - 1)
}

func (x *Index) name(r *rec) []byte { return x.names[r.nameOff : r.nameOff+uint32(r.nameLen)] }

func hashKey(dir uint32, base []byte) uint64 {
	return maphash.Bytes(hashSeed, base) ^ (uint64(dir)+1)*0x9e3779b97f4a7c15
}

func hashKeyString(dir uint32, base string) uint64 {
	return maphash.String(hashSeed, base) ^ (uint64(dir)+1)*0x9e3779b97f4a7c15
}

// find returns the record index for (dir, base), or -1 and the free slot
// where it would go.
func (x *Index) find(dir uint32, base string) (idx int, slot int) {
	mask := uint64(len(x.slots) - 1)
	for i := hashKeyString(dir, base) & mask; ; i = (i + 1) & mask {
		v := x.slots[i]
		if v == 0 {
			return -1, int(i)
		}
		r := &x.recs[v-1]
		if r.dir == dir && string(x.name(r)) == base {
			return int(v - 1), int(i)
		}
	}
}

func (x *Index) grow() {
	x.slots = make([]uint32, len(x.slots)*2)
	mask := uint64(len(x.slots) - 1)
	for n := range x.recs {
		r := &x.recs[n]
		i := hashKey(r.dir, x.name(r)) & mask
		for x.slots[i] != 0 {
			i = (i + 1) & mask
		}
		x.slots[i] = uint32(n + 1)
	}
}

// lookupKey finds the record index of a canonical path (-1 if none).
func (x *Index) lookupKey(p string) int {
	dir, base := split(p)
	d, ok := x.dirIdx[dir]
	if !ok {
		return -1
	}
	i, _ := x.find(d, base)
	return i
}

// file rebuilds the File of record n.
func (x *Index) file(n int) File {
	r := &x.recs[n]
	base := string(x.name(r))
	f := File{
		Path:     join(x.dirs[r.dir], base),
		Pkg:      x.pkgName[r.pkg],
		Algo:     x.algos[r.algo],
		Conffile: r.flags&flagConffile != 0,
		Ghost:    r.flags&flagGhost != 0,
		Dir:      r.flags&flagDir != 0,
	}
	if r.listedDir == r.dir {
		f.Listed = f.Path
	} else {
		f.Listed = join(x.dirs[r.listedDir], base)
	}
	switch {
	case r.flags&flagOddDigest != 0:
		f.Digest = x.oddDigest[uint32(n)]
	case r.digLen > 0:
		f.Digest = hex.EncodeToString(x.digests[r.dig : r.dig+uint32(r.digLen)])
	}
	return f
}

// Add records a file. Later entries for the same canonical path only replace
// earlier ones that had no digest.
func (x *Index) Add(f File) {
	if f.Listed == "" {
		f.Listed = f.Path
	}
	listed := cleanPath(f.Listed)
	canonical := x.canon(listed)
	pkg := x.internPkg(f.Pkg)
	x.pkgs[x.pkgName[pkg]] = true
	cdir, base := split(canonical)
	ldir, _ := split(listed)
	if len(base) > 0xffff {
		return // impossible on Linux (NAME_MAX is 255)
	}
	dir := x.internDir(cdir)
	n, slot := x.find(dir, base)
	if n >= 0 {
		old := &x.recs[n]
		oldHasDigest := old.digLen > 0 || old.flags&flagOddDigest != 0
		if oldHasDigest || f.Digest == "" {
			if f.Conffile && old.flags&flagConffile == 0 && old.pkg == pkg {
				old.flags |= flagConffile
			}
			return
		}
	}
	r := rec{dir: dir, listedDir: x.internDir(ldir), pkg: pkg, algo: x.internAlgo(f.Algo)}
	if f.Conffile {
		r.flags |= flagConffile
	}
	if f.Ghost {
		r.flags |= flagGhost
	}
	if f.Dir {
		r.flags |= flagDir
	}
	if n >= 0 {
		// Replace in place, keeping the stored name.
		r.nameOff, r.nameLen = x.recs[n].nameOff, x.recs[n].nameLen
		delete(x.oddDigest, uint32(n))
	} else {
		r.nameOff, r.nameLen = uint32(len(x.names)), uint16(len(base))
		x.names = append(x.names, base...)
	}
	idx := n
	if idx < 0 {
		idx = len(x.recs)
	}
	if f.Digest != "" {
		raw, err := hex.DecodeString(f.Digest)
		if err == nil && len(raw) <= 255 && hex.EncodeToString(raw) == f.Digest {
			r.dig, r.digLen = uint32(len(x.digests)), uint8(len(raw))
			x.digests = append(x.digests, raw...)
		} else {
			r.flags |= flagOddDigest
			if x.oddDigest == nil {
				x.oddDigest = map[uint32]string{}
			}
			x.oddDigest[uint32(idx)] = strings.Clone(f.Digest)
		}
	}
	if n >= 0 {
		x.recs[n] = r
		return
	}
	x.recs = append(x.recs, r)
	x.slots[slot] = uint32(len(x.recs))
	if len(x.recs)*4 > len(x.slots)*3 {
		x.grow()
	}
}

// trim releases the spare capacity left by appends once loading is done.
func (x *Index) trim() {
	x.recs = slices.Clip(slices.Clone(x.recs))
	x.names = slices.Clip(slices.Clone(x.names))
	x.digests = slices.Clip(slices.Clone(x.digests))
	x.dirs = slices.Clip(slices.Clone(x.dirs))
}

// AddPackage records a package that may have no files.
func (x *Index) AddPackage(name string) { x.pkgs[x.pkgName[x.internPkg(name)]] = true }

// Warn records a load problem.
func (x *Index) Warn(s string) { x.warnings = append(x.warnings, s) }

func cleanPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// canon resolves the directory part of p inside the root, with a cache:
// package databases list hundreds of thousands of files in a few thousand
// directories.
func (x *Index) canon(p string) string {
	p = cleanPath(p)
	if p == "/" {
		return p
	}
	dir, base := split(p)
	cd := x.canonDir(dir)
	if cd == dir {
		return p
	}
	return join(cd, base)
}

func (x *Index) canonDir(d string) string {
	x.mu.Lock()
	if c, ok := x.dirCache[d]; ok {
		x.mu.Unlock()
		return c
	}
	x.mu.Unlock()
	pd, base := split(d)
	parent := x.canonDir(pd)
	cand := d
	if parent != pd {
		cand = join(parent, base)
	}
	res := cand
	if x.root != nil {
		if st, err := x.root.Lstat(cand); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			if r, err := x.root.Resolve(cand); err == nil {
				res = r
			}
		}
	}
	d = strings.Clone(d)
	if res == cand && cand == d {
		res = d
	} else {
		res = strings.Clone(res)
	}
	x.mu.Lock()
	x.dirCache[d] = res
	x.mu.Unlock()
	return res
}

func (x *Index) Kind() string  { return x.kind }
func (x *Index) Known() bool   { return x.kind != "none" }
func (x *Index) Packages() int { return len(x.pkgs) }

// Installed reports whether package name is fully installed.
func (x *Index) Installed(name string) bool { return x.pkgs[name] && !x.partial[name] }

// markPartial records a package that dpkg lists in a state other than
// "installed" (config-files, half-configured, ...).
func (x *Index) markPartial(name string) {
	if x.partial == nil {
		x.partial = map[string]bool{}
	}
	x.partial[name] = true
}
func (x *Index) Warnings() []string {
	return append([]string(nil), x.warnings...)
}

// Len is the number of distinct recorded paths.
func (x *Index) Len() int { return len(x.recs) }

func (x *Index) Lookup(p string) (File, bool) {
	n := x.lookupKey(x.canon(p))
	if n < 0 {
		return File{}, false
	}
	return x.file(n), true
}

func (x *Index) Owned(p string) bool {
	return x.lookupKey(x.canon(p)) >= 0
}

// Files calls fn for every recorded file, in path order, until fn returns
// false.
func (x *Index) Files(fn func(File) bool) {
	order := make([]uint32, len(x.recs))
	for i := range order {
		order[i] = uint32(i)
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := &x.recs[order[i]], &x.recs[order[j]]
		return lessJoined(x.dirs[a.dir], x.name(a), x.dirs[b.dir], x.name(b))
	})
	for _, n := range order {
		if !fn(x.file(int(n))) {
			return
		}
	}
}

// lessJoined compares join(d1, b1) < join(d2, b2) without building the
// strings.
func lessJoined(d1 string, b1 []byte, d2 string, b2 []byte) bool {
	a := joinedReader{dir: d1, base: b1}
	b := joinedReader{dir: d2, base: b2}
	for {
		ca, oka := a.next()
		cb, okb := b.next()
		switch {
		case !oka || !okb:
			return !oka && okb
		case ca != cb:
			return ca < cb
		}
	}
}

// joinedReader yields the bytes of join(dir, base).
type joinedReader struct {
	dir  string
	base []byte
	i    int
}

func (r *joinedReader) next() (byte, bool) {
	sep := 1
	if len(r.base) == 0 {
		sep = 0
	} else if r.dir == "/" {
		// join("/", b) is "/"+b: the directory contributes no byte of
		// its own besides the separator.
		if r.i == 0 {
			r.i++
			return '/', true
		}
		j := r.i - 1
		if j < len(r.base) {
			r.i++
			return r.base[j], true
		}
		return 0, false
	}
	n := len(r.dir)
	switch {
	case r.i < n:
		r.i++
		return r.dir[r.i-1], true
	case r.i < n+sep:
		r.i++
		return '/', true
	case r.i-n-sep < len(r.base):
		r.i++
		return r.base[r.i-1-n-sep], true
	}
	return 0, false
}

func (x *Index) Verify(p string) Result {
	f, ok := x.Lookup(p)
	if !ok {
		return Result{Status: NotOwned}
	}
	if f.Algo == "" || f.Digest == "" {
		return Result{Status: NoDigest, File: f}
	}
	if x.root == nil {
		return Result{Status: Unreadable, File: f, Err: errors.New("no root")}
	}
	fh, err := x.root.Open(f.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Result{Status: Missing, File: f}
		}
		return Result{Status: Unreadable, File: f, Err: err}
	}
	defer fh.Close()
	sum, err := digest.Reader(f.Algo, fh)
	if err != nil {
		return Result{Status: Unreadable, File: f, Err: err}
	}
	if !strings.EqualFold(sum, f.Digest) {
		return Result{Status: Mismatch, File: f, Actual: sum}
	}
	return Result{Status: Match, File: f, Actual: sum}
}

// None is the database used when no package manager was recognized.
func None(root *sysview.Root) DB { return NewIndex("none", root) }

// Open detects and loads the package database of the system at root. It
// never returns nil: when nothing is recognized it returns None with an
// error explaining why.
func Open(root *sysview.Root) (DB, error) {
	db, err := open(root)
	if x, ok := db.(*Index); ok {
		x.trim()
	}
	return db, err
}

func open(root *sysview.Root) (DB, error) {
	var errs []error
	if root.Exists("/var/lib/dpkg/status") {
		db, err := loadDpkg(root)
		if err == nil {
			return db, nil
		}
		errs = append(errs, err)
	}
	for _, p := range rpmPaths {
		if root.Exists(p) {
			db, err := loadRPM(root, p)
			if err == nil {
				return db, nil
			}
			errs = append(errs, err)
			break
		}
	}
	if root.Exists("/lib/apk/db/installed") {
		db, err := loadAPK(root)
		if err == nil {
			return db, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no dpkg, rpm or apk database found"))
	}
	return None(root), errors.Join(errs...)
}
