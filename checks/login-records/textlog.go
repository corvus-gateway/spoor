package loginrecords

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// The text logs of the two families: Debian and Ubuntu write logins to
// auth.log, the RHEL family to secure.
var textLogs = []string{"/var/log/auth.log", "/var/log/secure"}

// rotatedSuffix matches what logrotate appends: ".1", ".2.gz",
// "-20261213", "-20261213.gz".
var rotatedSuffix = regexp.MustCompile(`^(\.[0-9]{1,3}|-[0-9]{8})(\.(gz|bz2|xz|zst))?$`)

const (
	// Read limits (uncompressed bytes of text logs). A full scan reads the
	// newest 200 MB; the watcher's re-runs after a login read the newest
	// 32 MB, which is days of a server under constant guessing.
	maxTextFull  = 200 << 20
	maxTextQuick = 32 << 20
	maxLine      = 4096
	maxLogFiles  = 400
)

// logFile is one text log file.
type logFile struct {
	path    string
	base    string // "/var/log/auth.log"
	current bool   // the file the logger writes now
	gz      bool
	size    int64 // on disk
	est     int64 // uncompressed size (from the gzip trailer for .gz)
	mtime   time.Time
	skip    int64 // bytes left out at the start (file larger than the budget)
	// Age by name: 0 for the current file, N for ".N" (kind 1), and the
	// date for "-YYYYMMDD" (kind 2).
	rotKind int
	rotNum  int
}

// older reports whether a was written before b. Files of one log are
// ordered by what logrotate named them, which a copy of the disk keeps
// (modification times are lost by "cp -r" and by some backups); files
// that cannot be compared by name are ordered by modification time.
func (a logFile) older(b logFile) bool {
	if a.base == b.base && a.current != b.current {
		return b.current
	}
	if a.base == b.base && a.rotKind == b.rotKind && a.rotNum != b.rotNum {
		if a.rotKind == 1 {
			return a.rotNum > b.rotNum // auth.log.2 is older than auth.log.1
		}
		return a.rotNum < b.rotNum // secure-20261206 is older than secure-20261213
	}
	if !a.mtime.Equal(b.mtime) {
		return a.mtime.Before(b.mtime)
	}
	return a.path > b.path
}

// rotation reads the age out of a rotated file's suffix.
func rotation(suffix string) (kind, num int) {
	if suffix == "" {
		return 0, 0
	}
	digits := suffix[1:]
	if i := strings.IndexByte(digits, '.'); i >= 0 {
		digits = digits[:i]
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n < 0 {
		return 3, 0
	}
	if suffix[0] == '.' {
		return 1, n
	}
	return 2, n
}

// textSource is what was found and read of the text logs.
type textSource struct {
	files    []logFile // every file found, oldest first
	chosen   []logFile // the files to read, newest first
	read     []string  // paths read
	denied   []string
	capped   bool
	lines    int // lines of sshd, dropbear or su that were understood
	sshd     int // of those, lines of an SSH server
	zoneless bool
	oldest   time.Time // time of the oldest line read
	newest   time.Time
}

// findLogs lists the text log files, oldest first.
func findLogs(ctx *check.Context) []logFile {
	var out []logFile
	for _, base := range textLogs {
		dir, name := path.Split(base)
		ents, err := ctx.Root.ReadDir(dir)
		if err != nil {
			continue
		}
		n := 0
		for _, e := range ents {
			suffix, ok := strings.CutPrefix(e.Name(), name)
			if !ok || suffix != "" && !rotatedSuffix.MatchString(suffix) {
				continue
			}
			p := path.Join(dir, e.Name())
			st, err := ctx.Root.Lstat(p)
			if err != nil || !st.Mode().IsRegular() {
				continue // links and devices are looked at by the tamper part
			}
			if n++; n > maxLogFiles {
				ctx.Note("login-records: more than %d rotated files of %s; the rest were skipped", maxLogFiles, base)
				break
			}
			lf := logFile{path: p, base: base, current: suffix == "", gz: strings.HasSuffix(suffix, ".gz"),
				size: st.Size(), est: st.Size(), mtime: st.ModTime()}
			lf.rotKind, lf.rotNum = rotation(suffix)
			out = append(out, lf)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].older(out[j]) })
	return out
}

// gzipSize reads the uncompressed size a gzip file states in its last
// four bytes (modulo 4 GiB). It is only an estimate for the budget: the
// real number of bytes read is counted as well.
func gzipSize(ctx *check.Context, lf logFile) int64 {
	f, err := ctx.Root.Open(lf.path)
	if err != nil || lf.size < 18 {
		return lf.size * 10
	}
	defer f.Close()
	var b [4]byte
	if _, err := f.ReadAt(b[:], lf.size-4); err != nil {
		return lf.size * 10
	}
	n := int64(binary.LittleEndian.Uint32(b[:]))
	if n < lf.size {
		return lf.size * 10
	}
	return n
}

// readText reads the newest text logs within budget and calls emit for
// every understood line, in time order.
func readText(ctx *check.Context, budget int64, loc *time.Location, emit func(event)) *textSource {
	src := planText(ctx, budget)
	src.readAll(ctx, loc, emit)
	return src
}

// planText finds the text logs and chooses the newest of them within
// budget, without reading any line yet.
func planText(ctx *check.Context, budget int64) *textSource {
	src := &textSource{files: findLogs(ctx)}
	// Choose from the newest file backwards until the budget is used.
	left := budget
	for i := len(src.files) - 1; i >= 0; i-- {
		lf := src.files[i]
		if lf.size == 0 {
			continue
		}
		if strings.HasSuffix(lf.path, ".bz2") || strings.HasSuffix(lf.path, ".xz") || strings.HasSuffix(lf.path, ".zst") {
			ctx.Note("login-records: %s is compressed in a form spoor does not read; it was skipped", lf.path)
			continue
		}
		if lf.gz {
			lf.est = gzipSize(ctx, lf)
		}
		if lf.est > left {
			src.capped = true
			if lf.gz || left < 1<<20 {
				break
			}
			lf.skip = lf.size - left // the newest part of a plain file
			lf.est = left
		}
		left -= lf.est
		src.chosen = append(src.chosen, lf)
		if lf.skip > 0 {
			break
		}
	}
	return src
}

// firstStamp returns the time of the first line that will be read: where
// the text logs begin. Zero when no line with a time is found near the
// start of the oldest chosen file.
func (src *textSource) firstStamp(ctx *check.Context, loc *time.Location) time.Time {
	if len(src.chosen) == 0 || ctx.Root == nil {
		return time.Time{}
	}
	lf := src.chosen[len(src.chosen)-1]
	f, err := ctx.Root.Open(lf.path)
	if err != nil {
		return time.Time{}
	}
	defer f.Close()
	var r io.Reader = f
	if lf.skip > 0 {
		if _, err := f.Seek(lf.skip, io.SeekStart); err != nil {
			return time.Time{}
		}
	}
	if lf.gz {
		zr, err := gzip.NewReader(bufio.NewReaderSize(f, 64<<10))
		if err != nil {
			return time.Time{}
		}
		defer zr.Close()
		r = zr
	}
	br := bufio.NewReaderSize(io.LimitReader(r, 1<<20), 64<<10)
	for i := 0; i < 2000; i++ {
		line, tooLong, err := readLine(br)
		if len(line) > 0 && !tooLong && (i > 0 || lf.skip == 0) {
			if st, _, _, ok := splitLine(string(line)); ok {
				t := st.resolve(lf.mtime, loc)
				if !st.zoned {
					// The zone of a traditional stamp is an assumption:
					// stay a day clear of it, so that no entry is taken
					// from both the journal and the text log.
					t = t.Add(-matchZoneless)
				}
				return t
			}
		}
		if err != nil {
			break
		}
	}
	return time.Time{}
}

// readAll reads the chosen files, oldest first.
func (src *textSource) readAll(ctx *check.Context, loc *time.Location, emit func(event)) {
	chosen := src.chosen
	for i := len(chosen) - 1; i >= 0; i-- {
		if ctx.Err() != nil {
			return
		}
		lf := chosen[i]
		n, err := readLog(ctx, lf, lf.est+lf.est/4+(1<<20), loc, src, emit)
		switch {
		case errors.Is(err, fs.ErrPermission):
			src.denied = append(src.denied, lf.path)
		case errors.Is(err, errOverBudget):
			src.capped = true
			ctx.Note("login-records: %s is larger than its gzip trailer says; reading stopped after %d MB", lf.path, n>>20)
		case err != nil:
			ctx.Note("login-records: %s: %v", lf.path, err)
		}
		if err == nil || n > 0 {
			src.read = append(src.read, lf.path)
		}
	}
}

var errOverBudget = errors.New("over budget")

// readLog reads one file. limit bounds the uncompressed bytes taken from
// it, whatever the file claims.
func readLog(ctx *check.Context, lf logFile, limit int64, loc *time.Location, src *textSource, emit func(event)) (int64, error) {
	f, err := ctx.Root.Open(lf.path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var r io.Reader = f
	if lf.skip > 0 {
		if _, err := f.Seek(lf.skip, io.SeekStart); err != nil {
			return 0, err
		}
	}
	if lf.gz {
		zr, err := gzip.NewReader(bufio.NewReaderSize(f, 64<<10))
		if err != nil {
			return 0, err
		}
		defer zr.Close()
		r = zr
	}
	cr := &countReader{r: r}
	br := bufio.NewReaderSize(cr, 64<<10)
	first := lf.skip > 0 // the first line after a seek is a partial one
	for i := 0; ; i++ {
		if cr.n > limit {
			return cr.n, errOverBudget
		}
		if i&0xfff == 0 && ctx.Err() != nil {
			return cr.n, ctx.Err()
		}
		line, tooLong, err := readLine(br)
		if len(line) > 0 && !tooLong && !first {
			handleLine(line, lf, loc, src, emit)
		}
		first = false
		if err != nil {
			if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
				// A log that is being written, or a rotated file cut
				// off in the middle: what was read counts.
				return cr.n, nil
			}
			return cr.n, err
		}
	}
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// readLine returns the next line without its newline. Lines longer than
// maxLine are consumed and reported as tooLong (no login line is that
// long; sshd cuts user names at 100 bytes).
func readLine(br *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		chunk, e := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > maxLine {
				tooLong, line = true, nil
			} else if e == bufio.ErrBufferFull || len(line) > 0 {
				line = append(line, chunk...)
			} else {
				line = chunk
			}
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		if n := len(line); n > 0 && line[n-1] == '\n' {
			line = line[:n-1]
		}
		return line, tooLong, e
	}
}

func handleLine(line []byte, lf logFile, loc *time.Location, src *textSource, emit func(event)) {
	// Cheap rejection first: nearly every line of a log under attack is
	// from sshd, but auth.log also carries cron and sudo.
	st, prog, msg, ok := splitLine(string(line))
	if !ok {
		return
	}
	fam := progFamily(prog)
	if fam == "" {
		return
	}
	ev, ok := parseMessage(fam, msg)
	if !ok {
		return
	}
	if !st.zoned {
		src.zoneless = true
	}
	ev.t = st.resolve(lf.mtime, loc)
	src.lines++
	if fam != "su" {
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

// localZone reads the scanned system's time zone (/etc/localtime), which
// the traditional syslog time stamps are written in. ok is false when it
// could not be read; UTC is used then.
func localZone(ctx *check.Context) (*time.Location, bool) {
	b, err := ctx.Root.ReadFileLimit("/etc/localtime", 1<<20)
	if err != nil {
		// Debian without tzdata data, containers: /etc/timezone or UTC.
		if !ctx.Root.Exists("/etc/localtime") {
			return time.UTC, true // no zone configured means UTC
		}
		return time.UTC, false
	}
	loc, err := time.LoadLocationFromTZData("scanned", b)
	if err != nil {
		return time.UTC, false
	}
	return loc, true
}
