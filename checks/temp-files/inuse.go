package tempfiles

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// hash returns the SHA-256 of a reported file ("" when it cannot be read
// or is larger than maxHash).
func (r *run) hash(it *item) string {
	if it.st.Size() > maxHash {
		return ""
	}
	f, err := r.ctx.Root.Open(it.path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHash+1)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mapRef is one file mapping of a running process.
type mapRef struct {
	major, minor uint64
	path         string
	pid          int
}

// procUse is the table of files mapped by running processes, keyed by
// inode. It is built once, on the first finding that needs it.
type procUse struct {
	byIno   map[uint64][]mapRef
	denied  int // processes whose maps could not be read
	partial bool
}

const (
	maxMapsBytes = 8 << 20
	maxMapsPIDs  = 8000
	maxMapsTime  = 2 * time.Second
)

func (r *run) loadUse() *procUse {
	if r.use != nil {
		return r.use
	}
	u := &procUse{byIno: map[uint64][]mapRef{}}
	r.use = u
	want := map[uint64]bool{}
	for _, it := range r.items {
		if s, ok := it.st.Sys().(*syscall.Stat_t); ok {
			want[s.Ino] = true
		}
	}
	pids, err := r.ctx.Proc.PIDs()
	if err != nil {
		u.partial = true
		return u
	}
	deadline := time.Now().Add(maxMapsTime)
	for i, pid := range pids {
		if i >= maxMapsPIDs || time.Now().After(deadline) {
			u.partial = true
			break
		}
		f, err := os.Open(r.ctx.Proc.File(strconv.Itoa(pid) + "/maps"))
		if err != nil {
			if os.IsPermission(err) {
				u.denied++
			}
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(f, maxMapsBytes))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		seen := map[uint64]bool{}
		for sc.Scan() {
			// address perms offset dev inode path
			fl := strings.Fields(sc.Text())
			if len(fl) < 6 {
				continue
			}
			ino, err := strconv.ParseUint(fl[4], 10, 64)
			if err != nil || ino == 0 || !want[ino] || seen[ino] {
				continue
			}
			maj, min, ok := strings.Cut(fl[3], ":")
			if !ok {
				continue
			}
			ref := mapRef{pid: pid, path: strings.TrimSuffix(strings.Join(fl[5:], " "), " (deleted)")}
			ref.major, _ = strconv.ParseUint(maj, 16, 64)
			ref.minor, _ = strconv.ParseUint(min, 16, 64)
			seen[ino] = true
			u.byIno[ino] = append(u.byIno[ino], ref)
		}
		if sc.Err() != nil {
			// A read error in the middle (EACCES shows up on read, not on
			// open, for other users' processes).
			u.denied++
		}
		f.Close()
	}
	return u
}

// devNumbers splits a Linux dev_t into major and minor.
func devNumbers(dev uint64) (major, minor uint64) {
	major = (dev>>8)&0xfff | (dev>>32)&^0xfff
	minor = dev&0xff | (dev>>12)&^0xff
	return major, minor
}

// inUse reports whether a running process has the file mapped (runs it or
// loaded it), with a text for evidence. Processes are matched by inode
// and device, so a container's own /tmp/x is not confused with the
// host's. This is live information only: it does not change the grade.
func (r *run) inUse(it *item) (bool, string) {
	if r.ctx.Proc == nil {
		return false, "not checked (no running system: offline scan)"
	}
	s, ok := it.st.Sys().(*syscall.Stat_t)
	if !ok {
		return false, "not checked"
	}
	u := r.loadUse()
	//nolint:unconvert // Dev is uint32 on some architectures
	maj, min := devNumbers(uint64(s.Dev))
	var who []string
	n := 0
	for _, ref := range u.byIno[s.Ino] {
		// Some file systems (btrfs, overlay) show another device number in
		// maps than stat does: then the path must agree.
		if (ref.major != maj || ref.minor != min) && ref.path != it.path {
			continue
		}
		n++
		if len(who) < 3 {
			name := ""
			if p, err := r.ctx.Proc.Process(ref.pid); err == nil {
				name = " " + p.Comm
			}
			who = append(who, fmt.Sprintf("PID %d%s", ref.pid, name))
		}
	}
	if n > 0 {
		s := strings.Join(who, ", ")
		if n > len(who) {
			s += fmt.Sprintf(" and %d more", n-len(who))
		}
		return true, s
	}
	if u.denied > 0 || u.partial {
		return false, fmt.Sprintf("no process found, but %d processes could not be examined", u.denied)
	}
	return false, "no running process uses it"
}
