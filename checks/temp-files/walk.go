package tempfiles

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// dirState is a directory waiting to be read.
type dirState struct {
	guest string
	// depth is the level below the tree's root (0 for the root itself).
	depth int
	// rootLike is true for the tree's root and for the tmp directory
	// inside a verified systemd private directory: the places where a
	// dropper creates its file or hidden directory.
	rootLike bool
	// private marks a verified systemd-private-* directory, whose "tmp"
	// child is the service's own /tmp.
	private bool
	// top is the entry directly below the root-like directory that this
	// directory belongs to ("" for a root-like directory).
	top string
	// why is set when this directory or one above it is hidden or has a
	// deceptive name.
	why *why
	// dev is the file system the directory is on: the tree's own, or that
	// of a memory file system mounted inside it.
	dev uint64
}

type walker struct {
	r        *run
	z        *zone
	dev      uint64
	devOK    bool
	entries  int
	deadline time.Time
	stop     string // why the walk was cut short
	prio     []dirState
	normal   []dirState

	denied     int // directories that could not be opened
	unreadable int // files that could not be opened
	deep       int // directories below the depth limit
	firstDeep  string
	bigDirs    int
	skimmed    int // entries beyond the per-directory limit, only listed
	mounts     int // hidden mount points of other file systems, not entered
	firstMount string
	young      int // plain programs newer than dormantAfter
}

func (r *run) devOf(guest string, st fs.FileInfo) (uint64, bool) {
	if r.h != nil && r.h.dev != nil {
		return r.h.dev(guest), true
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		//nolint:unconvert // Dev is uint32 on some architectures
		return uint64(s.Dev), true
	}
	return 0, false
}

const (
	tmpfsMagic = 0x01021994
	ramfsMagic = 0x858458f6
)

// memoryFS reports whether the directory is the root of a tmpfs or ramfs.
// Such a file system mounted inside a temporary directory is more of the
// same kind of place (and mounting one over a directory is a way to keep
// files out of sight of a scan that stays on one file system), so it is
// walked too. Disks, network shares, FUSE and container mounts are not.
func (r *run) memoryFS(guest string) bool {
	if r.h != nil && r.h.dev != nil {
		return r.h.memFS[guest]
	}
	var s syscall.Statfs_t
	if err := syscall.Statfs(r.ctx.Root.Lexical(guest), &s); err != nil {
		return false
	}
	//nolint:unconvert // Type is int32, int64 or uint32 depending on the architecture
	t := uint32(s.Type)
	return t == tmpfsMagic || t == ramfsMagic
}

// walk looks at one tree within the hard bounds. Directories are read
// breadth-first, hidden and deceptively named ones first, so that a large
// ordinary tree cannot use up the budget before the places droppers prefer
// were looked at. Other file systems mounted inside the tree are not
// entered, except memory file systems (see memoryFS).
func (r *run) walk(z *zone) {
	w := &walker{r: r, z: z, deadline: time.Now().Add(r.lim.time)}
	if st, err := r.ctx.Root.Lstat(z.root); err == nil {
		w.dev, w.devOK = r.devOf(z.root, st)
	}
	w.normal = append(w.normal, dirState{guest: z.root, rootLike: true, dev: w.dev})
	for w.stop == "" {
		var d dirState
		switch {
		case len(w.prio) > 0:
			d, w.prio = w.prio[0], w.prio[1:]
		case len(w.normal) > 0:
			d, w.normal = w.normal[0], w.normal[1:]
		default:
			w.notes()
			return
		}
		w.dir(d)
	}
	w.notes()
}

func (w *walker) notes() {
	ctx, root := w.r.ctx, w.z.root
	if w.stop != "" {
		ctx.Note("temp-files: %s was not checked completely: %s", root, w.stop)
	}
	if w.deep > 0 {
		ctx.Note("temp-files: %d directories in %s lie more than %d levels deep and were not entered (first: %s)", w.deep, root, w.r.lim.depth, w.firstDeep)
	}
	if w.bigDirs > 0 {
		ctx.Note("temp-files: %d directories in %s have more than %d entries; in each, the first %d were checked and, of the rest, only directories and files with a hidden or disguised name", w.bigDirs, root, w.r.lim.dirEntries, w.r.lim.dirEntries)
	}
	if w.mounts > 0 {
		ctx.Note("temp-files: %d hidden directories in %s are mount points of another file system and were not entered (first: %s; see what is mounted there with: findmnt)", w.mounts, root, w.firstMount)
	}
	if w.denied > 0 || w.unreadable > 0 {
		hint := ""
		if os.Geteuid() != 0 {
			hint = " (spoor is not running as root)"
		}
		var what []string
		if w.denied > 0 {
			what = append(what, count(w.denied, "directory", "directories"))
		}
		if w.unreadable > 0 {
			what = append(what, count(w.unreadable, "file", "files"))
		}
		was := "were"
		if w.denied+w.unreadable == 1 {
			was = "was"
		}
		ctx.Note("temp-files: %s in %s could not be read and %s not checked%s", strings.Join(what, " and "), root, was, hint)
	}
	if w.young == 1 {
		ctx.Note("temp-files: 1 program in %s changed less than %d minutes ago and is not reported yet (build tools create and delete such files; a program that stays is reported by the next scan)", root, int(dormantAfter.Minutes()))
	} else if w.young > 1 {
		ctx.Note("temp-files: %d programs in %s changed less than %d minutes ago and are not reported yet (build tools create and delete such files; a program that stays is reported by the next scan)", w.young, root, int(dormantAfter.Minutes()))
	}
}

// count returns "1 file" or "3 files".
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func (w *walker) dir(d dirState) {
	r := w.r
	// The path was built from the resolved root and names of real
	// directories, so it has no links; O_NOFOLLOW refuses one swapped in
	// since.
	f, err := os.OpenFile(r.ctx.Root.Lexical(d.guest), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			w.denied++
		}
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && w.devOK {
		if dev, ok := r.devOf(d.guest, st); ok && dev != d.dev {
			return // replaced by a mount or a link since it was listed
		}
	}
	inDir := 0
	for {
		ents, err := f.ReadDir(256)
		for _, e := range ents {
			if w.entries >= r.lim.entries {
				w.stop = fmt.Sprintf("it has more than %d entries (limit per directory tree)", r.lim.entries)
				return
			}
			if inDir >= r.lim.dirEntries {
				// A directory with more entries than are examined (PHP
				// session files in /tmp by the ten thousand). The rest
				// is only listed, which is cheap, and of it the
				// directories and the files with a hidden or disguised
				// name are still examined: a dropper's /tmp/.x must not
				// escape because it comes late in a long listing.
				if inDir == r.lim.dirEntries {
					w.bigDirs++
				}
				inDir++
				w.skimmed++
				if w.skimmed > maxSkimmed {
					w.stop = fmt.Sprintf("it has more than %d entries in overlong directories", maxSkimmed)
					return
				}
				if !e.IsDir() && !oddName(e.Name()) {
					if w.skimmed%1024 == 0 && time.Now().After(w.deadline) {
						w.stop = fmt.Sprintf("reading it took longer than %s (limit per directory tree)", r.lim.time)
						return
					}
					continue
				}
				inDir--
			}
			if w.entries%64 == 0 {
				if time.Now().After(w.deadline) {
					w.stop = fmt.Sprintf("reading it took longer than %s (limit per directory tree)", r.lim.time)
					return
				}
				if r.ctx.Err() != nil {
					w.stop = "the scan was cancelled"
					return
				}
			}
			w.entries++
			inDir++
			st, err := e.Info()
			if err != nil {
				continue
			}
			name := e.Name()
			guest := path.Join(d.guest, name)
			dev := d.dev
			if dv, ok := r.devOf(guest, st); ok && w.devOK && dv != d.dev {
				// A mount point: another file system.
				if !st.IsDir() || r.roots[guest] {
					continue
				}
				if !r.memoryFS(guest) {
					if strings.HasPrefix(name, ".") || len(deceptive(name)) > 0 {
						w.mounts++
						if w.firstMount == "" {
							w.firstMount = guest
						}
					}
					continue
				}
				dev = dv
			}
			switch {
			case st.IsDir():
				w.subdir(d, name, guest, st, dev)
			case st.Mode().IsRegular():
				r.file(w, d, name, guest, st)
			}
		}
		if err != nil || len(ents) == 0 {
			if err != nil && err != io.EOF {
				w.denied++
			}
			return
		}
	}
}

// besidePrivateTmp is the reason for anything found in a systemd private
// directory other than its "tmp" directory.
func besidePrivateTmp(dir string) *why {
	return &why{"placed inside a systemd private directory",
		fmt.Sprintf("It was put into %s beside the tmp directory. systemd creates such a directory for a service and puts only tmp into it; root alone can write there, and nobody looks.", shown(dir)),
		"None known: systemd puts nothing else there."}
}

// subdir queues a directory found in d.
func (w *walker) subdir(d dirState, name, guest string, st fs.FileInfo, dev uint64) {
	r := w.r
	if r.roots[guest] {
		return // another tree's root (/dev/shm inside /dev)
	}
	c := dirState{guest: guest, depth: d.depth + 1, top: d.top, why: d.why, dev: dev}
	if d.rootLike {
		c.top = guest
	}
	switch {
	case d.private && name == "tmp":
		// The /tmp of a service with PrivateTmp=yes: a web application
		// that was broken into drops its files here.
		c.rootLike, c.depth, c.top = true, 0, ""
	case d.private:
		// systemd puts nothing but "tmp" into its private directories.
		c.why = besidePrivateTmp(d.guest)
	case d.rootLike && w.z.kind == zoneTemp && strings.HasPrefix(name, "systemd-private-"):
		// systemd creates these for root with mode 0700. The name alone
		// proves nothing: anything else calling itself so is a disguise.
		if r.uidOf(guest, st) == 0 && st.Mode().Perm() == 0o700 {
			c.private = true
		} else if c.why == nil {
			c.why = &why{"imitation of a systemd private directory",
				fmt.Sprintf("The directory %s imitates the private temporary directories systemd creates, but those belong to root with mode 0700 and this one does not.", shown(guest)),
				"A private directory copied or restored from a backup by hand (the copy loses the owner or mode)."}
		}
	}
	if c.why == nil && !c.private {
		if ws := deceptive(name); len(ws) > 0 {
			c.why = &why{"directory " + ws[0].short,
				fmt.Sprintf("It is inside the directory %s, whose name is made to be overlooked or mistaken for something else (%s).", shown(guest), ws[0].short), noneNamed}
		} else if strings.HasPrefix(name, ".") && (d.rootLike || w.z.kind == zoneDev) {
			c.why = &why{"hidden directory",
				fmt.Sprintf("It is inside the hidden directory %s (the name starts with a dot, so a plain ls does not show it).", shown(guest)),
				"A service whose home directory is set to a temporary directory keeps its tool directories (.cache, .dotnet, .cargo) there. Check that you know the application and that it put the file there."}
		}
	}
	// A hidden or disguised tree is followed deeper than an ordinary one:
	// the entry and time bounds still hold, and "one level below what the
	// scanner reads" must not be a hiding place inside a hidden directory.
	maxDepth := r.lim.depth
	if c.why != nil {
		maxDepth *= markedDepthFactor
	}
	if c.depth >= maxDepth {
		w.deep++
		if w.firstDeep == "" {
			w.firstDeep = guest
		}
		return
	}
	if c.why != nil {
		w.prio = append(w.prio, c)
	} else {
		w.normal = append(w.normal, c)
	}
}

// file examines one regular file.
func (r *run) file(w *walker, d dirState, name, guest string, st fs.FileInfo) {
	if r.self != nil && os.SameFile(r.self, st) {
		return
	}
	if d.private {
		d.why = besidePrivateTmp(d.guest)
	}
	it := &item{path: guest, top: d.top, zone: w.z, st: st, uid: r.uidOf(guest, st)}
	if d.rootLike {
		it.top = guest
	}
	if age, ok := r.ageOf(guest, st); ok {
		it.age = age
	} else {
		it.age = -1
	}
	var head []byte
	var f *os.File
	if st.Size() > 0 {
		var err error
		f, err = r.ctx.Root.Open(guest)
		if err != nil {
			w.unreadable++
		} else {
			defer f.Close()
			head = make([]byte, headSize)
			n, _ := io.ReadFull(f, head)
			head = head[:n]
		}
	}
	if w.z.kind == zoneDev {
		r.devFile(d, name, it, f, head)
		return
	}
	if len(head) == 0 {
		return
	}
	if isELF(head) {
		if r.copyOfSelf(it) {
			return
		}
		r.elfFile(w, d, name, it, parseELF(f, head))
		return
	}
	r.textFile(w, d, name, it, f, head)
}

// copyOfSelf reports whether the file is a byte-for-byte copy of the running
// spoor program. The one-command runner unpacks spoor into /tmp and, when
// that is mounted noexec, copies it to /var/tmp or /dev/shm; the copies it
// could not start are still there during the scan. Equal content, not a
// name, is what counts: only spoor has spoor's hash.
func (r *run) copyOfSelf(it *item) bool {
	if r.self == nil || r.self.Size() != it.st.Size() {
		return false
	}
	if r.selfSum == "" {
		r.selfSum = "-"
		if f, err := os.Open("/proc/self/exe"); err == nil {
			h := sha256.New()
			if _, err := io.Copy(h, io.LimitReader(f, maxHash+1)); err == nil {
				r.selfSum = hex.EncodeToString(h.Sum(nil))
			}
			f.Close()
		}
	}
	return r.selfSum != "-" && r.hash(it) == r.selfSum
}

// elfFile grades a program or library in a temporary, shared-memory or
// lock directory.
func (r *run) elfFile(w *walker, d dirState, name string, it *item, info elfInfo) {
	if info.kind == elfNone {
		return
	}
	it.kind, it.typ = kindProgram, info.describe()
	if info.kind == elfLibrary {
		it.kind = kindLibrary
	}
	z := w.z
	if z.kind == zoneStrict {
		long := "Nothing keeps programs in the lock directory; it is for small lock files."
		if strings.Contains(z.noun, "shm") {
			long = "Nothing normally keeps programs in /dev/shm: it is memory for data shared between processes, and its content is gone after a reboot, which suits malware that wants to leave no file behind."
		}
		it.whys = append(it.whys, why{"", long, "Rare: an application whose temporary directory was pointed here on purpose (for speed, or because /tmp does not allow running programs)."})
	}
	if d.why != nil {
		it.whys = append(it.whys, *d.why)
	}
	nw := deceptive(name)
	if strings.HasPrefix(name, ".") && !allDots(name) {
		nw = append(nw, why{"hidden name", "Its name starts with a dot, so a plain ls does not show it.",
			"Rare. A copy tool that writes under a temporary hidden name (rsync) while it is still copying."})
	}
	nw = append(nw, disguise(name)...)
	it.whys = append(it.whys, nw...)
	if info.kind == elfProgram {
		if m := it.st.Mode(); m&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
			it.whys = append(it.whys, why{"setuid/setgid",
				fmt.Sprintf("It has the setuid or setgid bit: whoever starts it gets the rights of its owner (%s). Leaving such a file is how an intruder keeps those rights.", r.ownerName(it.uid)),
				"None common: privileged programs are not kept in temporary directories."})
		}
		if daemonNames[name] && (d.rootLike || len(it.whys) > 0) {
			it.whys = append(it.whys, why{"named like the system program " + name,
				fmt.Sprintf("It is called %s like a system program, but it is not where that program is installed; in the process list it would pass for the real one.", name),
				"A copy of the system program made by an administrator for testing."})
		}
	}
	if len(it.whys) > 0 {
		it.sev = check.Suspicious
		it.benign = firstBenign(it.whys)
		r.items = append(r.items, it)
		return
	}
	if info.kind != elfProgram {
		// A plainly named library in /tmp is what Java, Python and Node
		// applications unpack there; it cannot run by itself.
		return
	}
	if it.age >= 0 && it.age < dormantAfter {
		w.young++
		return
	}
	if r.serviceAccount(it.uid) {
		it.sev = check.Suspicious
		it.service = true
		o := r.ownerName(it.uid)
		it.whys = append(it.whys, why{short: "owned by the service account " + o,
			long: fmt.Sprintf("It belongs to %s, an account that runs a service and has no reason to keep programs here. This is what is left when a hole in a web application or database is used to download malware: the download lands in a temporary directory, owned by the service.", o)})
		it.benign = "A build or CI service that runs as a system account and left a build result; an application that unpacks a helper program when it starts."
		r.items = append(r.items, it)
		return
	}
	it.sev = check.Review
	it.benign = "Something an administrator downloaded or compiled here (an installer, an unpacked release, an interrupted build), or a tool an application unpacked. If you know it, delete it or accept the finding."
	r.items = append(r.items, it)
}

// firstBenign returns the first "when this is normal" text of the reasons.
// The reasons are in the order place, directory, name, mode: the most
// specific explanation of an ordinary cause comes first.
func firstBenign(ws []why) string {
	for _, w := range ws {
		if w.benign != "" {
			return w.benign
		}
	}
	return ""
}

// devFile grades a regular file in /dev.
func (r *run) devFile(d dirState, name string, it *item, f *os.File, head []byte) {
	it.kind, it.typ, it.sev = kindDevFile, "regular file", check.Review
	it.benign = "A script that wrote to a device name before /dev was set up leaves a regular file (for example /dev/null as a file, then usually found on an offline disk); some container tools place small marker files in /dev."
	switch {
	case isELF(head):
		it.sev = check.Suspicious
		it.typ = "ELF file"
		if info := parseELF(f, head); info.kind != elfNone {
			it.typ = info.describe()
		}
		it.whys = append(it.whys, why{long: "It is a program (ELF file): nothing legitimate keeps programs among the device files."})
	case strings.HasPrefix(string(head), "#!"):
		it.sev = check.Suspicious
		it.typ = "script (" + shebang(head) + ")"
		it.whys = append(it.whys, why{long: "It is a script: nothing legitimate keeps scripts among the device files."})
	case bootID(head, it):
		// A lone random ID, read-only for root: LXC keeps the container's
		// boot ID in /dev/.lxc-boot-id. Judged by content, not by name.
		return
	}
	if d.why != nil {
		it.sev = check.Suspicious
		it.whys = append(it.whys, *d.why)
	}
	if it.sev < check.Suspicious && f != nil {
		if does, matched := minerText(readText(f, head, it.st.Size())); does != "" {
			it.sev = check.Suspicious
			it.whys = append(it.whys, why{short: "miner settings", long: "It " + does + "."})
			it.detail = map[string]string{"matched": matched}
		}
	}
	if it.sev >= check.Suspicious {
		it.benign = "None known: nothing legitimate keeps programs, scripts or hidden directories among the device files."
	}
	if ws := deceptive(name); len(ws) > 0 {
		it.benign = noneNamed
		// A dot at the front is how LXC and old udev named their own files;
		// a space at the edge or a name of dots is only ever a disguise.
		it.sev = check.Suspicious
		it.whys = append(it.whys, ws...)
	}
	r.items = append(r.items, it)
}

// bootID reports whether the file holds nothing but one UUID and cannot be
// run or changed by anyone but root.
func bootID(head []byte, it *item) bool {
	s := strings.TrimSuffix(string(head), "\n")
	if len(s) != 36 || it.uid != 0 || it.st.Mode().Perm()&0o133 != 0 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdef", c) {
				return false
			}
		}
	}
	return true
}
