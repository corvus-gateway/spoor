package loginrecords

import (
	"encoding/binary"
	"io"
	"net/netip"
	"time"
)

// utmp record types (utmp(5)).
const (
	utEmpty    = 0
	utRunLvl   = 1
	utBootTime = 2
	utNewTime  = 3
	utOldTime  = 4
	utInit     = 5
	utLogin    = 6
	utUser     = 7
	utDead     = 8
	utMaxType  = 9
)

// layout is one on-disk form of struct utmp. glibc has two on the
// architectures spoor is built for: x86_64 keeps the 32-bit time fields of
// i386 (384 bytes), aarch64 has 64-bit ones (400 bytes). Which one a file
// uses is decided from the file itself, so a disk of the other architecture
// can be read with --root.
type layout struct {
	name    string
	size    int
	timeOff int
	time64  bool
	addrOff int
}

var (
	layout384 = layout{name: "384-byte records (x86_64)", size: 384, timeOff: 340, addrOff: 348}
	layout400 = layout{name: "400-byte records (aarch64)", size: 400, timeOff: 344, time64: true, addrOff: 360}
)

// Offsets shared by both layouts.
const (
	utOffType = 0
	utOffPID  = 4
	utOffLine = 8
	utLenLine = 32
	utOffUser = 44
	utLenUser = 32
	utOffHost = 76
	utLenHost = 256
)

// utRecord is one decoded record.
type utRecord struct {
	typ  int
	pid  int32
	line string
	user string
	host string
	t    time.Time // zero when the seconds field is 0
	sec  int64
	addr netip.Addr // invalid when the address field is all zero
	zero bool       // every byte of the record is 0
}

// maxUtmpRead bounds how much of a utmp-style file is read (a wtmp of a
// busy server is a few MB; lastb files of attacked servers reach hundreds
// of MB between rotations, of which the newest part matters).
const maxUtmpRead = 64 << 20

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func (l layout) decode(b []byte) utRecord {
	var r utRecord
	if allZero(b) {
		r.zero = true
		return r
	}
	r.typ = int(int16(binary.LittleEndian.Uint16(b[utOffType:])))
	r.pid = int32(binary.LittleEndian.Uint32(b[utOffPID:]))
	r.line = cstr(b[utOffLine : utOffLine+utLenLine])
	r.user = cstr(b[utOffUser : utOffUser+utLenUser])
	r.host = cstr(b[utOffHost : utOffHost+utLenHost])
	if l.time64 {
		r.sec = int64(binary.LittleEndian.Uint64(b[l.timeOff:]))
	} else {
		r.sec = int64(int32(binary.LittleEndian.Uint32(b[l.timeOff:])))
	}
	if r.sec != 0 {
		r.t = time.Unix(r.sec, 0).UTC()
	}
	a := b[l.addrOff : l.addrOff+16]
	switch {
	case allZero(a):
	case allZero(a[4:]):
		r.addr = netip.AddrFrom4([4]byte(a[:4]))
	default:
		r.addr = netip.AddrFrom16([16]byte(a)).Unmap()
	}
	return r
}

// plausible reports whether r looks like a record a program wrote: a known
// type and a time between 1990 and a day after now.
func (r utRecord) plausible(now time.Time) bool {
	if r.zero || r.typ < utEmpty || r.typ > utMaxType {
		return false
	}
	return r.sec > 631152000 && r.sec < now.Unix()+86400
}

// utFile is a parsed wtmp or btmp.
type utFile struct {
	layout   layout
	size     int64 // file size
	skipped  int64 // bytes at the start that were not read (file over maxUtmpRead)
	recs     []utRecord
	trailing int  // bytes after the last whole record
	guessed  bool // no layout fitted the size; the better-scoring one was used
}

// pickLayout chooses the record layout from the file size and, when both
// fit (or neither), from which one decodes the first records plausibly.
func pickLayout(size int64, head []byte, now time.Time) (layout, bool) {
	fit384, fit400 := size%384 == 0, size%400 == 0
	switch {
	case fit384 && !fit400:
		return layout384, false
	case fit400 && !fit384:
		return layout400, false
	}
	score := func(l layout) int {
		n := 0
		for off := 0; off+l.size <= len(head) && off < 64*l.size; off += l.size {
			if l.decode(head[off : off+l.size]).plausible(now) {
				n++
			}
		}
		return n
	}
	if score(layout400) > score(layout384) {
		return layout400, !fit400
	}
	return layout384, !fit384
}

// parseUtmp reads a utmp-style file of the given size from r (the newest
// maxUtmpRead bytes of it, aligned to records).
func parseUtmp(r io.ReaderAt, size int64, now time.Time) (*utFile, error) {
	f := &utFile{size: size}
	if size == 0 {
		f.layout = layout384
		return f, nil
	}
	headLen := int64(64 * 400)
	if headLen > size {
		headLen = size
	}
	head := make([]byte, headLen)
	if _, err := r.ReadAt(head, 0); err != nil && err != io.EOF {
		return nil, err
	}
	f.layout, f.guessed = pickLayout(size, head, now)
	rs := int64(f.layout.size)
	n := size / rs
	f.trailing = int(size % rs)
	start := int64(0)
	if n*rs > maxUtmpRead {
		start = (n - maxUtmpRead/rs) * rs
		f.skipped = start
	}
	buf := make([]byte, n*rs-start)
	if _, err := io.ReadFull(io.NewSectionReader(r, start, int64(len(buf))), buf); err != nil {
		return nil, err
	}
	f.recs = make([]utRecord, 0, len(buf)/int(rs))
	for off := 0; off+int(rs) <= len(buf); off += int(rs) {
		f.recs = append(f.recs, f.layout.decode(buf[off:off+int(rs)]))
	}
	return f, nil
}

// zeroRun is a run of all-zero records.
type zeroRun struct {
	first, n int  // index of the first zeroed record, and how many
	atEnd    bool // nothing follows the run
	beforeOK bool // the record before the run is a plausible one
	next     utRecord
}

// zeroRuns finds runs of all-zero records next to plausible records (after
// one, or at the start of the file before one). That is what the classic log cleaners leave: they
// overwrite the records of one user or address with zeros so that who(1)
// and last(1) skip them, instead of rewriting the file.
func (f *utFile) zeroRuns(now time.Time) []zeroRun {
	var out []zeroRun
	for i := 0; i < len(f.recs); i++ {
		if !f.recs[i].zero {
			continue
		}
		j := i
		for j < len(f.recs) && f.recs[j].zero {
			j++
		}
		z := zeroRun{first: i, n: j - i, atEnd: j == len(f.recs)}
		if i > 0 {
			z.beforeOK = f.recs[i-1].plausible(now)
		}
		if !z.atEnd {
			z.next = f.recs[j]
		}
		// A run at the very start counts when a real record follows it:
		// the first sessions of the file were blanked.
		if z.beforeOK || i == 0 && (f.skipped > 0 || !z.atEnd && z.next.plausible(now)) {
			out = append(out, z)
		}
		i = j
	}
	return out
}

// backStep is a place where time runs backwards in a file that is only
// ever appended to.
type backStep struct {
	index    int
	from, to time.Time
}

// backTolerance is how far a record may be older than the newest record
// before it without being reported. Measured on real wtmp files: records
// of one login are written by several processes within the same second and
// may be a second apart in either order; clock corrections by NTP are
// seconds; a manual time-zone mistake is whole hours.
const backTolerance = 30 * time.Minute

// bootSettle is how long after a boot record a backward step is put down
// to the clock being set (a wrong battery clock corrected from the network).
const bootSettle = 15 * time.Minute

// backSteps finds records older than the record before them by more than
// backTolerance, leaving out what a normal system produces: the records of
// a boot (a machine without a battery clock starts with an old time until
// it is set from the network), a correction shortly after a boot, and the
// pair the clock-setting programs write (OLD_TIME, NEW_TIME).
func (f *utFile) backSteps() []backStep {
	var out []backStep
	var prev, boot time.Time
	for i, r := range f.recs {
		if r.zero || r.sec == 0 {
			continue
		}
		switch r.typ {
		case utBootTime:
			prev, boot = r.t, r.t
			continue
		case utRunLvl, utNewTime, utOldTime:
			prev = r.t
			continue
		}
		if !prev.IsZero() && prev.Sub(r.t) > backTolerance {
			afterBoot := !boot.IsZero() && !prev.Before(boot) && prev.Sub(boot) < bootSettle
			if !afterBoot {
				out = append(out, backStep{index: i, from: prev, to: r.t})
			}
		}
		// Follow the record's own time so that one step is reported once.
		prev = r.t
	}
	return out
}
