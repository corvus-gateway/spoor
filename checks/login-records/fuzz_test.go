package loginrecords

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/corvus-gateway/spoor/internal/check"
)

// Log lines, utmp records and journal files are written or influenced by
// whoever attacks the server. The fuzz targets hold the parsers to: no
// panic, bounded output, no control characters in what is shown.

func FuzzLogLine(f *testing.F) {
	for _, d := range textDistros {
		for i, l := range strings.Split(data(f, d.name+"/"+d.log), "\n") {
			if i%7 == 0 {
				f.Add(l)
			}
		}
	}
	f.Add("Dec 20 03:00:00 h sshd[1]: Failed password for invalid user a from b from 203.0.113.5 port 1 ssh2")
	f.Add("2026-12-20T03:00:00+00:00 h sshd[1]: message repeated 999999999999 times: [ Failed password for root from ::1 port 1 ssh2]")
	f.Add("2026-12-20T03:00:00+00:00 h su: pam_unix(su:auth): authentication failure; logname= uid=33 euid=0 tty= ruser=x rhost=  user=root")
	f.Add("2026-12-20T03:00:00+00:00 h dropbear[7]: Bad password attempt for 'ro'ot' from [2001:db8::1]:22")
	f.Fuzz(func(t *testing.T, l string) {
		src := &textSource{}
		an := newAnalysis()
		handleLine([]byte(l), logFile{mtime: logTime}, time.UTC, src, func(e event) {
			if len(e.user) > maxUser || e.n < 1 || e.n > 1000000 {
				t.Fatalf("event out of bounds: %+v", e)
			}
			an.add(e)
		})
		for name := range an.accts {
			if s := show(name); len(s) > 43 || !utf8.ValidString(cleanText(s)) && utf8.ValidString(name) {
				t.Fatalf("show(%q) = %q", name, s)
			}
		}
	})
}

func FuzzUtmp(f *testing.F) {
	f.Add([]byte(data(f, "debian12/wtmp")))
	f.Add([]byte(data(f, "rocky9/btmp"))[:1234])
	f.Add(bytes.Repeat([]byte{0}, 800))
	f.Fuzz(func(t *testing.T, b []byte) {
		u, err := parseUtmp(bytes.NewReader(b), int64(len(b)), nowTime)
		if err != nil {
			return
		}
		u.zeroRuns(nowTime)
		u.backSteps()
	})
}

func FuzzJournal(f *testing.F) {
	whole := gunzip(f, "journal-forged/system.journal.gz")
	f.Add([]byte(whole[:200000]))
	f.Add([]byte(whole[:300]))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs := newFS(t)
		fs.File("/var/log/journal/x/system.journal", string(b), 0o640)
		ctx := fs.Context()
		got, _ := Check{}.Run(ctx)
		for _, x := range got {
			for _, s := range []string{x.Title, x.Reason, x.Verify, x.Benign} {
				if strings.ContainsAny(s, "\x00\x1b\r\n") {
					t.Fatalf("control character in %q", s)
				}
			}
		}
		_ = check.Info
	})
}
