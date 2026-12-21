package loginrecords

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// A small reader of systemd journal files, enough to get the SSH and su
// lines of a system that keeps no text log (Ubuntu 24.04 and Debian 12
// images without rsyslog). spoor does not run journalctl: that would
// execute a program of the system being examined, and it cannot read a
// detached disk.
//
// The format is documented by systemd (JOURNAL_FILE_FORMAT). A file is a
// header followed by objects, each with a 16-byte header (type, flags,
// size) and aligned to 8 bytes. DATA objects hold one "FIELD=value" each
// and are shared between entries; an ENTRY object lists the offsets of its
// DATA objects and carries the time. The reader walks the objects in file
// order, which is the order they were written in: a DATA object always
// comes before the first entry that uses it. It remembers the offsets of
// the few DATA objects that matter (a login message, a program name) and,
// at each entry, looks its items up.
//
// Values longer than 512 bytes may be compressed (zstd, lz4, xz); those are
// skipped, which loses nothing here: no login line is that long.

const (
	journalMagic   = "LPKSHHRH"
	jObjData       = 1
	jObjEntry      = 3
	jFlagCompact   = 1 << 4 // incompatible flag: 32-bit offsets in entries
	jCompressedAny = 1 | 2 | 4

	maxJournalFull  = 512 << 20
	maxJournalQuick = 64 << 20
	maxJournalFiles = 200
	maxEntryItems   = 4096
	maxJournalMsgs  = 4 << 20 // remembered message objects per file
)

// journalDirs are where journald keeps its files: /var/log/journal when
// storage is persistent, /run/log/journal otherwise (lost at reboot, so
// only present on a live system).
var journalDirs = []string{"/var/log/journal", "/run/log/journal"}

type journalFile struct {
	path string
	size int64
	head uint64 // realtime of the first entry (µs), from the header
}

type journalSource struct {
	found   int
	read    []string
	denied  []string
	capped  bool
	entries int // sshd, dropbear or su entries understood
	sshd    int
	before  time.Time // only entries older than this are taken (zero: all)
	oldest  time.Time
	newest  time.Time
}

func findJournals(ctx *check.Context) (files []journalFile, denied []string) {
	for _, dir := range journalDirs {
		ids, err := ctx.Root.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied = append(denied, dir)
			}
			continue
		}
		for _, id := range ids {
			if !id.IsDir() || len(files) >= maxJournalFiles {
				continue
			}
			sub := path.Join(dir, id.Name())
			ents, err := ctx.Root.ReadDir(sub)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					denied = append(denied, sub)
				}
				continue
			}
			for _, e := range ents {
				// system.journal and its archives system@....journal; the
				// per-user files hold no lines of the SSH server.
				n := e.Name()
				if !strings.HasPrefix(n, "system") || !strings.HasSuffix(n, ".journal") || len(files) >= maxJournalFiles {
					continue
				}
				p := path.Join(sub, n)
				st, err := ctx.Root.Lstat(p)
				if err != nil || !st.Mode().IsRegular() || st.Size() < 240 {
					continue
				}
				jf := journalFile{path: p, size: st.Size()}
				f, err := ctx.Root.Open(p)
				if err != nil {
					if errors.Is(err, fs.ErrPermission) {
						denied = append(denied, p)
					}
					continue
				}
				var h [240]byte
				_, err = io.ReadFull(f, h[:])
				f.Close()
				if err != nil || string(h[:8]) != journalMagic {
					continue
				}
				jf.head = binary.LittleEndian.Uint64(h[184:])
				files = append(files, jf)
			}
		}
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].head < files[j].head })
	return files, denied
}

// readJournal reads the newest journal files within budget (bytes of
// journal files) and calls emit for every understood entry, oldest file
// first. With a non-zero before, only entries older than that are taken
// (and only the files that can hold such entries are read): the part of
// the journal that reaches further back than the text logs.
func readJournal(ctx *check.Context, budget int64, before time.Time, emit func(event)) *journalSource {
	src := &journalSource{before: before}
	files, denied := findJournals(ctx)
	if !before.IsZero() {
		cut, n := before.UnixMicro(), 0
		for _, jf := range files {
			if cut > 0 && jf.head != 0 && jf.head < uint64(cut) {
				files[n] = jf
				n++
			}
		}
		files = files[:n]
	}
	src.found, src.denied = len(files), denied
	start := len(files)
	for left := budget; start > 0; start-- {
		if files[start-1].size > left {
			src.capped = true
			break
		}
		left -= files[start-1].size
	}
	for _, jf := range files[start:] {
		if ctx.Err() != nil {
			break
		}
		if err := readJournalFile(ctx, jf, src, emit); err != nil {
			if errors.Is(err, fs.ErrPermission) {
				src.denied = append(src.denied, jf.path)
				continue
			}
			ctx.Note("login-records: journal file %s: %v", jf.path, err)
		}
		src.read = append(src.read, jf.path)
	}
	return src
}

// jMsg is a remembered MESSAGE object.
type jMsg struct {
	family string
	ev     event
}

func readJournalFile(ctx *check.Context, jf journalFile, src *journalSource, emit func(event)) error {
	f, err := ctx.Root.Open(jf.path)
	if err != nil {
		return err
	}
	defer f.Close()
	var h [240]byte
	if _, err := io.ReadFull(f, h[:]); err != nil {
		return err
	}
	if string(h[:8]) != journalMagic {
		return errors.New("not a journal file")
	}
	incompat := binary.LittleEndian.Uint32(h[12:])
	compact := incompat&jFlagCompact != 0
	headerSize := binary.LittleEndian.Uint64(h[88:])
	tail := binary.LittleEndian.Uint64(h[136:])
	if headerSize < 208 || headerSize > 4096 || headerSize%8 != 0 {
		return errors.New("unexpected header size")
	}
	end := uint64(jf.size)
	// tail_object_offset is the start of the last object; a file being
	// written may have objects past what the header says, and a damaged
	// one fewer: the walk stops at the first object that does not fit.
	_ = tail
	// Offsets after the 16-byte object header: where the value of a DATA
	// object starts, and the size of one item of an ENTRY object.
	dataPayload, itemSize := uint64(48), uint64(16)
	if compact {
		dataPayload, itemSize = 56, 4
	}
	// DATA offset -> what that object is: a parsed login message, a program
	// name recorded by journald (_COMM), or one claimed by the sender
	// (SYSLOG_IDENTIFIER).
	refs := map[uint64]jRef{}
	nMsgs := 0

	br := bufio.NewReaderSize(io.NewSectionReader(f, int64(headerSize), jf.size-int64(headerSize)), 256<<10)
	var oh [16]byte
	buf := make([]byte, 0, 64+maxLine)
	for off, n := headerSize, 0; off+16 <= end; n++ {
		if n&0x3fff == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := io.ReadFull(br, oh[:]); err != nil {
			return nil
		}
		typ, flags := oh[0], oh[1]
		size := binary.LittleEndian.Uint64(oh[8:])
		if size < 16 || size > end-off {
			return nil // the unwritten rest of the file (zeros), or damage
		}
		padded := (size + 7) &^ 7
		body := size - 16
		used := uint64(0)
		switch {
		case typ == jObjData && body > dataPayload && flags&jCompressedAny == 0:
			// Read enough to see the field name and a login message.
			want := body
			if want > dataPayload+maxLine {
				want = dataPayload + maxLine
			}
			buf = buf[:want]
			if _, err := io.ReadFull(br, buf); err != nil {
				return nil
			}
			used = want
			if body <= dataPayload+maxLine {
				if ref, ok := classifyData(buf[dataPayload:]); ok && (ref.msg == nil || nMsgs < maxJournalMsgs) {
					refs[off] = ref
					if ref.msg != nil {
						nMsgs++
					}
				}
			}
		case typ == jObjEntry && body >= 48+itemSize:
			items := (body - 48) / itemSize
			if items > maxEntryItems {
				break
			}
			want := 48 + items*itemSize
			if uint64(cap(buf)) < want {
				buf = make([]byte, want)
			}
			buf = buf[:want]
			if _, err := io.ReadFull(br, buf); err != nil {
				return nil
			}
			used = want
			if nMsgs == 0 {
				break
			}
			realtime := binary.LittleEndian.Uint64(buf[8:])
			var m *jMsg
			comm, ident := "", ""
			for i := uint64(0); i < items; i++ {
				var o uint64
				if compact {
					o = uint64(binary.LittleEndian.Uint32(buf[48+i*4:]))
				} else {
					o = binary.LittleEndian.Uint64(buf[48+i*16:])
				}
				if ref, ok := refs[o]; ok {
					switch {
					case ref.msg != nil:
						m = ref.msg
					case ref.comm:
						comm = ref.family
					default:
						ident = ref.family
					}
				}
			}
			// The program name must be the one journald itself recorded
			// (_COMM); SYSLOG_IDENTIFIER alone is whatever the sender
			// claimed ("logger -t sshd ...").
			if m == nil || comm != m.family || ident != "" && ident != m.family {
				break
			}
			if realtime > 1<<62 {
				break
			}
			ev := m.ev
			ev.t = time.UnixMicro(int64(realtime)).UTC()
			if !src.before.IsZero() && !ev.t.Before(src.before) {
				break
			}
			src.entries++
			if m.family != "su" {
				src.sshd++
			}
			if src.oldest.IsZero() || ev.t.Before(src.oldest) {
				src.oldest = ev.t
			}
			if ev.t.After(src.newest) {
				src.newest = ev.t
			}
			if ev.kind != evOther {
				emit(ev)
			}
		}
		if rest := padded - 16 - used; rest > 0 {
			if rest > end {
				return nil
			}
			if _, err := br.Discard(int(rest)); err != nil {
				return nil
			}
		}
		off += padded
	}
	return nil
}

// jRef says what a remembered DATA object is.
type jRef struct {
	msg    *jMsg  // a parsed login message, or nil
	family string // program family of a _COMM or SYSLOG_IDENTIFIER value ("?" for others)
	comm   bool   // _COMM (true) or SYSLOG_IDENTIFIER (false)
}

// messageStarts are the first words of the messages parseMessage knows.
// Most journal entries are from other programs: they are rejected on
// these bytes, before any string is built.
var messageStarts = [][]byte{
	[]byte("Failed "), []byte("Accepted "), []byte("Invalid user "), []byte("Illegal user "), []byte("message repeated "),
	[]byte("error: "), []byte("Connection closed by "), []byte("Disconnected from "), []byte("maximum authentication "),
	[]byte("PAM: "), []byte("Received disconnect from "), []byte("Disconnecting "), []byte("Server listening on "),
	[]byte("pam_unix(su"), []byte("pam_unix(sshd:"),
	[]byte("Bad "), []byte("Password auth "), []byte("PAM password "), []byte("Pubkey auth "), []byte("Login attempt "),
	[]byte("Child connection "), []byte("Exit "),
}

func classifyData(payload []byte) (jRef, bool) {
	switch {
	case len(payload) > 8 && string(payload[:8]) == "MESSAGE=":
		body := payload[8:]
		known := false
		for _, p := range messageStarts {
			if bytes.HasPrefix(body, p) {
				known = true
				break
			}
		}
		if !known {
			return jRef{}, false
		}
		msg := string(body)
		// The program is not known yet (it is another DATA object of
		// the entry): try the families in turn; their patterns do not
		// overlap.
		for _, fam := range []string{"sshd", "su", "dropbear"} {
			if ev, ok := parseMessage(fam, msg); ok {
				return jRef{msg: &jMsg{family: fam, ev: ev}}, true
			}
		}
	case len(payload) > 6 && string(payload[:6]) == "_COMM=":
		if fam := progFamily(string(payload[6:])); fam != "" {
			return jRef{family: fam, comm: true}, true
		}
	case len(payload) > 18 && string(payload[:18]) == "SYSLOG_IDENTIFIER=":
		if fam := progFamily(string(payload[18:])); fam != "" {
			return jRef{family: fam}, true
		}
		return jRef{family: "?"}, true
	}
	return jRef{}, false
}
