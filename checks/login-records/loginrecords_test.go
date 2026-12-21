package loginrecords

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// The files in testdata were produced by real servers: containers of
// debian:12, ubuntu:22.04, ubuntu:24.04 and rockylinux:9 running sshd (and
// rsyslog or systemd-journald), in which failed and successful logins were
// made with ssh and sshpass against 127.0.0.1 and ::1: five attempts for
// accounts that do not exist, wrong passwords for root and alice, password
// and key logins of alice and root, a refused login for a name with a space
// in it, and su to root by alice and by www-data. Nothing was edited. They
// were made on an aarch64 machine, so wtmp and btmp have 400-byte records;
// the 384-byte form of x86_64 is derived from them in the tests (to384).

var (
	logTime = time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC)
	nowTime = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
)

var textDistros = []struct{ name, log string }{
	{"debian12", "auth.log"}, {"ubuntu2204", "auth.log"}, {"ubuntu2404", "auth.log"}, {"rocky9", "secure"},
}

func data(t testing.TB, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newFS(t testing.TB) *checktest.FS {
	fs := checktest.NewFS(t)
	fs.Now = nowTime
	return fs
}

// logFileAt writes a log file and gives it the time it was last written.
func logFileAt(fs *checktest.FS, p, content string, mtime time.Time) {
	fs.File(p, content, 0o640)
	fs.Chtime(p, mtime)
}

// distro builds a root from the real files of one distribution; edit may
// change the text log.
func distro(t testing.TB, name, log string, edit func(string) string) *checktest.FS {
	fs := newFS(t)
	fs.File("/etc/passwd", data(t, name+"/passwd"), 0o644)
	text := data(t, name+"/"+log)
	if edit != nil {
		text = edit(text)
	}
	logFileAt(fs, "/var/log/"+log, text, logTime)
	fs.File("/var/log/wtmp", data(t, name+"/wtmp"), 0o664)
	fs.File("/var/log/btmp", data(t, name+"/btmp"), 0o660)
	return fs
}

func journalRoot(t testing.TB, name string) *checktest.FS {
	fs := newFS(t)
	fs.File("/etc/passwd", data(t, name+"/passwd"), 0o644)
	zr, err := gzip.NewReader(strings.NewReader(data(t, name+"/system.journal.gz")))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	fs.File("/var/log/journal/530fea71c09b445db76748735f66e75a/system.journal", string(b), 0o640)
	fs.File("/var/log/wtmp", data(t, name+"/wtmp"), 0o664)
	fs.File("/var/log/btmp", data(t, name+"/btmp"), 0o660)
	return fs
}

func run1(t testing.TB, fs *checktest.FS) []check.Finding {
	t.Helper()
	return checktest.Run(t, Check{}, fs.Context())
}

func dropLines(s string, sub ...string) string {
	var out []string
	for _, l := range strings.SplitAfter(s, "\n") {
		keep := true
		for _, x := range sub {
			if strings.Contains(l, x) {
				keep = false
			}
		}
		if keep {
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}

// line writes one log line in the RFC 3339 form of Debian 12 and Ubuntu
// 24.04, or in the traditional form of Ubuntu 22.04 and the RHEL family.
func line(rfc bool, ts time.Time, tag, msg string) string {
	if rfc {
		return ts.UTC().Format("2006-01-02T15:04:05.000000+00:00") + " web1 " + tag + ": " + msg + "\n"
	}
	return ts.UTC().Format("Jan _2 15:04:05") + " web1 " + tag + ": " + msg + "\n"
}

const passwdBasic = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
postgres:x:105:109:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
alice:x:1000:1000::/home/alice:/bin/bash
upload:x:1001:1001:SFTP only:/srv/upload:/usr/sbin/nologin
`

// attack writes n failed password attempts from addr for a rotating list
// of names, one every step, starting at t0.
func attack(rfc bool, tag string, t0 time.Time, step time.Duration, n int, addr string, names ...string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		u := names[i%len(names)]
		ts := t0.Add(time.Duration(i) * step)
		if u == "root" || u == "alice" {
			b.WriteString(line(rfc, ts, tag, fmt.Sprintf("Failed password for %s from %s port %d ssh2", u, addr, 40000+i)))
		} else {
			b.WriteString(line(rfc, ts, tag, fmt.Sprintf("Invalid user %s from %s port %d", u, addr, 40000+i)))
			b.WriteString(line(rfc, ts, tag, fmt.Sprintf("Failed password for invalid user %s from %s port %d ssh2", u, addr, 40000+i)))
		}
	}
	return b.String()
}

func accepted(rfc bool, tag string, ts time.Time, method, user, addr string) string {
	tail := ""
	if method == "publickey" {
		tail = ": ED25519 SHA256:NonxEPIHSKWClsRmdHfEz+ZbIFGK62BK1355pYUAI9A"
	}
	return line(rfc, ts, tag, fmt.Sprintf("Accepted %s for %s from %s port 51234 ssh2%s", method, user, addr, tail))
}

func synthetic(t testing.TB, log, text string) *checktest.FS {
	fs := newFS(t)
	fs.File("/etc/passwd", passwdBasic, 0o644)
	logFileAt(fs, "/var/log/"+log, text, logTime)
	return fs
}

var day = time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)

// --- the real logs ---------------------------------------------------------------

// The real logs as they are: every source is the machine itself. The su of
// www-data to root is a real trace and is reported; the logins are listed;
// nothing is said about tampering.
func TestRealLogsUnchanged(t *testing.T) {
	for _, d := range textDistros {
		t.Run(d.name, func(t *testing.T) {
			fs := distro(t, d.name, d.log, nil)
			got := run1(t, fs)
			checktest.Want(t, got, check.Suspicious, "su-root:www-data")
			checktest.Want(t, got, check.Info, "logins:alice")
			f := checktest.Want(t, got, check.Info, "logins:root")
			if !strings.Contains(f.Title, "3 SSH logins from 2 addresses") {
				t.Errorf("root summary: %q", f.Title)
			}
			if !strings.Contains(f.Evidence["methods"], "password 2") || !strings.Contains(f.Evidence["methods"], "publickey 1") {
				t.Errorf("methods: %q", f.Evidence["methods"])
			}
			if !strings.Contains(f.Evidence["addresses"], "::1") {
				t.Errorf("IPv6 source missing: %q", f.Evidence["addresses"])
			}
			checktest.NoneAbout(t, got, check.Info, "tamper")
			checktest.NoneAbout(t, got, check.Info, "root-password")
			checktest.NoneAbout(t, got, check.Info, "service-login")
			for _, f := range got {
				// From the machine itself: never more than "look once".
				if strings.HasPrefix(f.Key, "guessed:") && f.Severity > check.Review {
					t.Errorf("loopback source graded %s", f.Severity)
				}
			}
		})
	}
}

// An ordinary server: the same real logs without the attempts for
// accounts that do not exist and without the su of www-data. A few wrong
// passwords before a login are an administrator's typos.
func TestOrdinaryServerIsSilent(t *testing.T) {
	for _, d := range textDistros {
		t.Run(d.name, func(t *testing.T) {
			fs := distro(t, d.name, d.log, func(s string) string {
				s = dropLines(s, "nvalid user", "user unknown", "by (uid=33)", "by (uid=998)", "by www-data(")
				// the administrator comes from the office, not from the machine itself
				return strings.ReplaceAll(s, "127.0.0.1", "10.20.30.40")
			})
			got := run1(t, fs)
			checktest.None(t, got, check.Review)
			checktest.Want(t, got, check.Info, "logins:alice")
		})
	}
}

// The same real logs seen from the internet: the address that tried five
// names that do not exist and then logged in with a password.
func TestRealLogsFromInternet(t *testing.T) {
	for _, d := range textDistros {
		t.Run(d.name, func(t *testing.T) {
			fs := distro(t, d.name, d.log, func(s string) string {
				s = strings.ReplaceAll(s, "127.0.0.1", "203.0.113.50")
				// The ubuntu image has an account "ubuntu": make the
				// attempt for it one for a name that does not exist, as
				// on the other distributions.
				return s
			})
			got := run1(t, fs)
			if d.name == "ubuntu2404" {
				// only four names do not exist there (the image has an
				// account "ubuntu"), 11 failures: below every threshold.
				checktest.NoneAbout(t, got, check.Info, "guessed:")
				checktest.Want(t, got, check.Review, "root-password:203.0.113.50")
				return
			}
			f := checktest.Want(t, got, check.Suspicious, "guessed:203.0.113.50")
			if !strings.Contains(f.Title, "logged in as alice") || !strings.Contains(f.Reason, "5 account names that do not exist") {
				t.Errorf("finding: %q / %q", f.Title, f.Reason)
			}
			if !strings.Contains(f.Evidence["names_tried"], "oracle") {
				t.Errorf("names: %q", f.Evidence["names_tried"])
			}
			if !strings.Contains(f.Verify, "/var/log/"+d.log+"*") {
				t.Errorf("verify: %q", f.Verify)
			}
			// already reported as guessing: no second finding for root
			checktest.NoneAbout(t, got, check.Info, "root-password:203.0.113.50")
		})
	}
}

func TestJournalOnly(t *testing.T) {
	for _, name := range []string{"journal-debian12", "journal-ubuntu2404", "journal-rocky9"} {
		t.Run(name, func(t *testing.T) {
			fs := journalRoot(t, name)
			ctx := fs.Context()
			got := checktest.Run(t, Check{}, ctx)
			checktest.Want(t, got, check.Suspicious, "su-root:www-data")
			f := checktest.Want(t, got, check.Info, "logins:root")
			if !strings.Contains(f.Title, "3 SSH logins from 2 addresses") || f.Evidence["source"] != "the systemd journal" {
				t.Errorf("root summary: %q %q", f.Title, f.Evidence["source"])
			}
			if !strings.Contains(f.Verify, "journalctl") {
				t.Errorf("verify: %q", f.Verify)
			}
			checktest.NoneAbout(t, got, check.Info, "tamper")
			if name != "journal-ubuntu2404" {
				checktest.Want(t, got, check.Review, "guessed:127.0.0.1")
			}
			if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "13 failed password attempts") {
				t.Errorf("notes: %v", ctx.Notes())
			}
		})
	}
}

// A text log that exists but has no SSH lines (the logger was installed
// later, or only cron writes there) does not hide the journal.
func TestJournalUsedWhenTextLogHasNoSSH(t *testing.T) {
	fs := journalRoot(t, "journal-debian12")
	logFileAt(fs, "/var/log/auth.log", line(true, day, "CRON[4]", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"), logTime)
	fs.File("/var/log/secure", "", 0o600)
	got := run1(t, fs)
	checktest.Want(t, got, check.Info, "logins:root")
	checktest.Want(t, got, check.Suspicious, "su-root:www-data")
}

// A damaged or cut-off journal file must not crash the reader.
func TestJournalDamaged(t *testing.T) {
	zr, _ := gzip.NewReader(strings.NewReader(data(t, "journal-debian12/system.journal.gz")))
	whole, _ := io.ReadAll(zr)
	used := 4 << 20
	for _, cut := range []int{0, 7, 239, 240, 264, 300, 5000, 100000, 1 << 20, used} {
		for _, flip := range []bool{false, true} {
			b := append([]byte(nil), whole[:cut]...)
			if flip {
				for i := 300; i < len(b); i += 97 {
					b[i] ^= 0xff
				}
			}
			fs := newFS(t)
			fs.File("/var/log/journal/x/system.journal", string(b), 0o640)
			run1(t, fs)
		}
	}
}

// --- guessing that succeeded -----------------------------------------------------

func TestGuessingThenLogin(t *testing.T) {
	for _, c := range []struct {
		name string
		rfc  bool
		log  string
		tag  string
	}{
		{"debian12", true, "auth.log", "sshd[812]"},
		{"ubuntu2204", false, "auth.log", "sshd[812]"},
		{"rocky9", false, "secure", "sshd-session[812]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := attack(c.rfc, c.tag, day, 20*time.Second, 60, "203.0.113.50", "root") +
				accepted(c.rfc, c.tag, day.Add(30*time.Minute), "password", "root", "203.0.113.50") +
				accepted(c.rfc, c.tag, day.Add(40*time.Minute), "publickey", "alice", "198.51.100.7")
			got := run1(t, synthetic(t, c.log, text))
			f := checktest.Want(t, got, check.Suspicious, "guessed:203.0.113.50")
			if !strings.Contains(f.Title, "logged in as root at 2026-12-20 03:30 UTC") {
				t.Errorf("title: %q", f.Title)
			}
			if f.Evidence["failed_attempts"] != "60" {
				t.Errorf("evidence: %v", f.Evidence)
			}
			if len(checktest.Find(got, "198.51.100.7")) != 0 {
				t.Errorf("key login reported: %s", checktest.Dump(got))
			}
		})
	}
}

func TestGuessingRules(t *testing.T) {
	const tag = "sshd[9]"
	names := []string{"admin", "test", "oracle", "ubuntu", "postgres9", "git", "ftp", "pi", "deploy", "hadoop"}
	for _, c := range []struct {
		name string
		text string
		want check.Severity // -1: nothing at Review or above
		key  string
	}{
		{"typos", attack(true, tag, day, time.Minute, 4, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), -1, ""},
		{"19 failures", attack(true, tag, day, time.Minute, 19, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), -1, ""},
		{"20 failures", attack(true, tag, day, time.Minute, 20, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), check.Suspicious, "guessed:198.51.100.7"},
		{"20 failures spread over weeks", attack(true, tag, day.Add(-19*48*time.Hour), 48*time.Hour, 19, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), -1, ""},
		{"ten names slowly", attack(true, tag, day.Add(-10*48*time.Hour), 47*time.Hour, 10, "198.51.100.7", names...) + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), check.Suspicious, "guessed:198.51.100.7"},
		{"five unknown names", attack(true, tag, day, time.Minute, 5, "198.51.100.7", names...) + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), check.Suspicious, "guessed:198.51.100.7"},
		{"four unknown names", attack(true, tag, day, time.Minute, 4, "198.51.100.7", names...) + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), -1, ""},
		{"login on a later day", attack(true, tag, day.Add(-72*time.Hour), time.Second, 500, "198.51.100.7", "root", "alice") + accepted(true, tag, day, "password", "alice", "198.51.100.7"), check.Suspicious, "guessed:198.51.100.7"},
		// Guessing that stays under the daily number: two tries a day for
		// three weeks, never a login in between.
		{"slow guessing of one account", attack(true, tag, day.Add(-21*24*time.Hour), 12*time.Hour, 40, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), check.Suspicious, "guessed:198.51.100.7"},
		{"29 slow failures", attack(true, tag, day.Add(-21*24*time.Hour), 12*time.Hour, 29, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), -1, ""},
		// A person who mistypes a few times before every login, for months.
		{"typos before every login", func() string {
			var b strings.Builder
			for i := 0; i < 40; i++ {
				t0 := day.Add(time.Duration(i-60) * 26 * time.Hour)
				b.WriteString(attack(true, tag, t0, 10*time.Second, 3, "198.51.100.7", "alice"))
				b.WriteString(accepted(true, tag, t0.Add(time.Minute), "password", "alice", "198.51.100.7"))
			}
			return b.String()
		}(), -1, ""},
		// A tool that tries one password for a list of names does not stop
		// at the name that works: the login comes before the address has
		// tried enough names to be recognised.
		{"login in the middle of a run", attack(true, tag, day, time.Second, 2, "198.51.100.7", "root", "admin") + accepted(true, tag, day.Add(3*time.Second), "password", "alice", "198.51.100.7") +
			attack(true, tag, day.Add(5*time.Second), time.Second, 12, "198.51.100.7", names...), check.Suspicious, "guessed:198.51.100.7"},
		{"login, and guessing at names days later", accepted(true, tag, day.Add(-72*time.Hour), "password", "alice", "198.51.100.7") +
			attack(true, tag, day, time.Second, 12, "198.51.100.7", names...), check.Review, "guessed:198.51.100.7"},
		{"key login in the middle of a run", attack(true, tag, day, time.Second, 2, "198.51.100.7", "root", "admin") + accepted(true, tag, day.Add(3*time.Second), "publickey", "alice", "198.51.100.7") +
			attack(true, tag, day.Add(5*time.Second), time.Second, 12, "198.51.100.7", names...), -1, ""},
		// An address many people share (office, campus, VPN exit): their
		// mistakes add up, but there are logins between them.
		{"shared address, many people mistype", func() string {
			var b strings.Builder
			for i := 0; i < 60; i++ {
				t0 := day.Add(time.Duration(i) * 10 * time.Minute)
				b.WriteString(line(true, t0, tag, fmt.Sprintf("Failed password for user%d from 198.51.100.7 port 4 ssh2", i)))
				if i%8 == 0 {
					b.WriteString(line(true, t0, tag, fmt.Sprintf("Failed password for invalid user usr%d from 198.51.100.7 port 4 ssh2", i)))
				}
				b.WriteString(accepted(true, tag, t0.Add(time.Minute), "password", fmt.Sprintf("user%d", i), "198.51.100.7"))
			}
			return b.String()
		}(), -1, ""},
		{"login before the guessing", accepted(true, tag, day.Add(-time.Hour), "password", "alice", "198.51.100.7") + attack(true, tag, day, time.Second, 500, "198.51.100.7", "alice"), -1, ""},
		{"key login after guessing", attack(true, tag, day, time.Second, 500, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "publickey", "alice", "198.51.100.7"), -1, ""},
		{"login from another address", attack(true, tag, day, time.Second, 500, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.99"), -1, ""},
		{"keyboard-interactive", attack(true, tag, day, time.Second, 30, "198.51.100.7", "alice") + accepted(true, tag, day.Add(time.Hour), "keyboard-interactive/pam", "alice", "198.51.100.7"), check.Suspicious, "guessed:198.51.100.7"},
		{"IPv6", attack(true, tag, day, time.Second, 30, "2001:db8::bad", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "2001:db8::bad"), check.Suspicious, "guessed:2001:db8::/64"},
		// A guessing tool with an IPv6 network uses a new address for every attempt.
		{"IPv6, a new address of one /64 each time", func() string {
			var b strings.Builder
			for i := 0; i < 30; i++ {
				b.WriteString(attack(true, tag, day.Add(time.Duration(i)*time.Second), time.Second, 1, fmt.Sprintf("2001:db8:5:6:%x::%x", i+1, i*7+1), "alice"))
			}
			return b.String() + accepted(true, tag, day.Add(time.Hour), "password", "alice", "2001:db8:5:6:ffff::1")
		}(), check.Suspicious, "guessed:2001:db8:5:6::/64"},
		{"IPv6, different networks", func() string {
			var b strings.Builder
			for i := 0; i < 30; i++ {
				b.WriteString(attack(true, tag, day.Add(time.Duration(i)*time.Second), time.Second, 1, fmt.Sprintf("2001:db8:5:%x::1", i+1), "alice"))
			}
			return b.String() + accepted(true, tag, day.Add(time.Hour), "password", "alice", "2001:db8:5:99::1")
		}(), -1, ""},
		{"internal address", attack(true, tag, day, time.Second, 30, "10.0.0.9", "alice") + accepted(true, tag, day.Add(time.Hour), "password", "alice", "10.0.0.9"), check.Review, "guessed:10.0.0.9"},
		{"folded lines", line(true, day, tag, "Failed password for alice from 198.51.100.7 port 4 ssh2") + line(true, day.Add(time.Second), "sshd[9]", "message repeated 24 times: [ Failed password for alice from 198.51.100.7 port 4 ssh2]") +
			accepted(true, tag, day.Add(time.Hour), "password", "alice", "198.51.100.7"), check.Suspicious, "guessed:198.51.100.7"},
		{"dropbear", strings.Repeat(line(false, day, "dropbear[77]", "Bad password attempt for 'root' from 198.51.100.7:40022"), 25) +
			line(false, day.Add(time.Hour), "dropbear[78]", "Password auth succeeded for 'root' from 198.51.100.7:40100"), check.Suspicious, "guessed:198.51.100.7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := run1(t, synthetic(t, "auth.log", c.text))
			if c.want < 0 {
				checktest.None(t, got, check.Review)
				return
			}
			checktest.Want(t, got, c.want, c.key)
		})
	}
}

// Guessing found in a rotated, compressed file; the login in the current
// one. Traditional time stamps across New Year get the right year.
func TestRotatedFilesAndYear(t *testing.T) {
	fs := newFS(t)
	fs.Now = time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)
	fs.File("/etc/passwd", passwdBasic, 0o644)
	old := time.Date(2026, 12, 30, 22, 0, 0, 0, time.UTC)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	io.WriteString(zw, attack(false, "sshd[5]", old, 10*time.Second, 40, "203.0.113.50", "root"))
	zw.Close()
	logFileAt(fs, "/var/log/secure-20270101.gz", zb.String(), time.Date(2027, 1, 1, 3, 30, 0, 0, time.UTC))
	logFileAt(fs, "/var/log/secure-20261225.bz2", "BZh91AY", time.Date(2026, 12, 25, 3, 30, 0, 0, time.UTC))
	logFileAt(fs, "/var/log/secure", accepted(false, "sshd[6]", time.Date(2027, 1, 2, 4, 5, 0, 0, time.UTC), "password", "root", "203.0.113.50"), time.Date(2027, 1, 2, 4, 5, 0, 0, time.UTC))
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	f := checktest.Want(t, got, check.Suspicious, "guessed:203.0.113.50")
	if f.Evidence["first_failure"] != "2026-12-30 22:00 UTC" || !strings.Contains(f.Evidence["first_login"], "2027-01-02 04:05 UTC") {
		t.Errorf("times: %v", f.Evidence)
	}
	if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "secure-20261225.bz2 is compressed in a form") {
		t.Errorf("notes: %v", ctx.Notes())
	}
}

// Traditional stamps are in the scanned system's time zone.
func TestLocalTimeZone(t *testing.T) {
	tz, err := os.ReadFile("/usr/share/zoneinfo/Asia/Seoul")
	if err != nil {
		t.Skip("no zoneinfo on this machine")
	}
	fs := synthetic(t, "secure", "Dec 20 12:00:00 web1 sshd[1]: Accepted password for root from 198.51.100.7 port 5 ssh2\n")
	fs.File("/etc/localtime", string(tz), 0o644)
	got := run1(t, fs)
	f := checktest.Want(t, got, check.Review, "root-password:198.51.100.7")
	if f.Evidence["last"] != "2026-12-20 03:00 UTC" {
		t.Errorf("last = %q, want 03:00 UTC (12:00 KST)", f.Evidence["last"])
	}
}

func TestManyGuessersAreCapped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 30; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		b.WriteString(attack(true, "sshd[1]", day.Add(time.Duration(i)*time.Hour), time.Second, 25, ip, "alice"))
		b.WriteString(accepted(true, "sshd[1]", day.Add(time.Duration(i)*time.Hour+time.Minute), "password", "alice", ip))
	}
	fs := synthetic(t, "auth.log", b.String())
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	n := 0
	for _, f := range got {
		if strings.HasPrefix(f.Key, "guessed:") {
			n++
		}
	}
	if n != maxBruteFindings {
		t.Errorf("%d findings, want %d", n, maxBruteFindings)
	}
	checktest.Want(t, got, check.Suspicious, "guessed:203.0.113.30") // newest kept
	if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "30 addresses that guessed passwords also logged in") {
		t.Errorf("notes: %v", ctx.Notes())
	}
}

// --- root and service accounts ---------------------------------------------------

func TestRootPasswordLogins(t *testing.T) {
	tag := "sshd[3]"
	text := accepted(true, tag, day, "password", "root", "198.51.100.7") +
		accepted(true, tag, day.Add(time.Hour), "password", "root", "198.51.100.7") +
		accepted(true, tag, day.Add(2*time.Hour), "password", "root", "192.168.1.5") +
		accepted(true, tag, day.Add(3*time.Hour), "password", "root", "100.100.1.2") + // carrier NAT / VPN range
		accepted(true, tag, day.Add(4*time.Hour), "password", "root", "::1") +
		accepted(true, tag, day.Add(5*time.Hour), "publickey", "root", "198.51.100.200") +
		accepted(true, tag, day.Add(6*time.Hour), "password", "alice", "198.51.100.201") +
		accepted(true, tag, day.Add(7*time.Hour), "password", "root", "2001:db8::7")
	got := run1(t, synthetic(t, "auth.log", text))
	f := checktest.Want(t, got, check.Review, "root-password:198.51.100.7")
	if !strings.Contains(f.Title, "2 times") || f.Evidence["first"] != "2026-12-20 03:00 UTC" || f.Evidence["last"] != "2026-12-20 04:00 UTC" {
		t.Errorf("finding: %q %v", f.Title, f.Evidence)
	}
	checktest.Want(t, got, check.Review, "root-password:2001:db8::7")
	for _, quiet := range []string{"192.168.1.5", "100.100.1.2", "root-password:::1", "198.51.100.200", "198.51.100.201"} {
		for _, f := range checktest.Find(got, quiet) {
			t.Errorf("unexpected finding %s %s", f.Severity, f.Key)
		}
	}
	checktest.None(t, got, check.Suspicious)
	sum := checktest.Want(t, got, check.Info, "logins:root")
	if !strings.Contains(sum.Evidence["methods"], "publickey 1") {
		t.Errorf("summary: %v", sum.Evidence)
	}
	// Keys must not change with counts or times.
	text += accepted(true, tag, day.Add(9*time.Hour), "password", "root", "198.51.100.7")
	again := run1(t, synthetic(t, "auth.log", text))
	if g := checktest.Want(t, again, check.Review, "root-password:198.51.100.7"); g.ID != f.ID {
		t.Errorf("ID changed: %s -> %s", f.ID, g.ID)
	}
}

func TestRootPasswordLoginsCapped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 25; i++ {
		b.WriteString(accepted(true, "sshd[3]", day.Add(time.Duration(i)*time.Minute), "password", "root", fmt.Sprintf("198.51.100.%d", i+1)))
	}
	fs := synthetic(t, "auth.log", b.String())
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	if n := len(checktest.Find(got, "root-password:")); n != maxRootFindings {
		t.Errorf("%d findings, want %d", n, maxRootFindings)
	}
	checktest.Want(t, got, check.Review, "root-password:198.51.100.25")
	if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "from 25 internet addresses") {
		t.Errorf("notes: %v", ctx.Notes())
	}
}

func TestServiceAccountLogins(t *testing.T) {
	tag := "sshd[3]"
	text := accepted(true, tag, day, "password", "www-data", "10.0.0.5") +
		accepted(true, tag, day.Add(time.Hour), "password", "postgres", "10.0.0.5") +
		accepted(true, tag, day.Add(2*time.Hour), "password", "upload", "10.0.0.5") + // SFTP-only person: UID 1001
		accepted(true, tag, day.Add(3*time.Hour), "publickey", "daemon", "10.0.0.5") +
		accepted(true, tag, day.Add(4*time.Hour), "password", "ldapuser", "10.0.0.5") + // not in /etc/passwd
		accepted(true, tag, day.Add(5*time.Hour), "password", "nobody", "10.0.0.5")
	got := run1(t, synthetic(t, "auth.log", text))
	f := checktest.Want(t, got, check.Suspicious, "service-login:www-data")
	if !strings.Contains(f.Reason, "UID 33") || f.Evidence["addresses"] != "10.0.0.5" {
		t.Errorf("finding: %q %v", f.Reason, f.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "service-login:nobody")
	checktest.Want(t, got, check.Review, "service-login:postgres")
	for _, quiet := range []string{"service-login:upload", "service-login:daemon", "service-login:ldapuser"} {
		if len(checktest.Find(got, quiet)) != 0 {
			t.Errorf("unexpected finding about %s", quiet)
		}
	}
}

func TestSuToRoot(t *testing.T) {
	for _, c := range []struct {
		name, msg string
		want      bool
	}{
		{"debian form", "pam_unix(su:session): session opened for user root(uid=0) by (uid=33)", true},
		{"rhel form", "pam_unix(su:session): session opened for user root(uid=0) by www-data(uid=33)", true},
		{"old form", "pam_unix(su:session): session opened for user root by (uid=33)", true},
		{"login shell", "pam_unix(su-l:session): session opened for user root(uid=0) by (uid=33)", true},
		{"nobody", "pam_unix(su:session): session opened for user root(uid=0) by (uid=65534)", true},
		{"a person", "pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)", false},
		{"refused, by a person", "pam_unix(su:auth): authentication failure; logname=alice uid=1000 euid=0 tty=pts/0 ruser=alice rhost=  user=root", false},
		{"refused, by postgres", "pam_unix(su:auth): authentication failure; logname= uid=105 euid=0 tty= ruser=postgres rhost=  user=root", false},
		{"refused, for another account", "pam_unix(su:auth): authentication failure; logname= uid=33 euid=0 tty= ruser=www-data rhost=  user=alice", false},
		{"refused, uid only inside the caller name", "pam_unix(su:auth): authentication failure; logname= uid=1000 euid=0 tty= ruser=uid=33 rhost=  user=root", false},
		{"SFTP-only account has no shell either", "pam_unix(su:session): session opened for user root(uid=0) by (uid=1001)", true},
		{"root to a service", "pam_unix(su:session): session opened for user www-data(uid=33) by (uid=0)", false},
		{"to another user", "pam_unix(su:session): session opened for user alice(uid=1000) by (uid=33)", false},
		{"unknown uid", "pam_unix(su:session): session opened for user root(uid=0) by (uid=4242)", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := run1(t, synthetic(t, "auth.log", line(true, day, "su[1299]", c.msg)))
			if !c.want {
				checktest.None(t, got, check.Review)
				return
			}
			if len(got) != 1 || got[0].Severity != check.Suspicious || !strings.HasPrefix(got[0].Key, "su-root:") {
				t.Errorf("got:\n%s", checktest.Dump(got))
			}
		})
	}
	// the same line from another program is not su
	got := run1(t, synthetic(t, "auth.log", line(true, day, "sudo", "pam_unix(su:session): session opened for user root(uid=0) by (uid=33)")))
	checktest.None(t, got, check.Info)

	// postgres has a login shell: an administrator may work as it, but it
	// is also what a broken-into database runs as.
	got = run1(t, synthetic(t, "auth.log", line(true, day, "su[7]", "pam_unix(su:session): session opened for user root(uid=0) by (uid=105)")))
	checktest.Want(t, got, check.Review, "su-root:postgres")
	checktest.None(t, got, check.Suspicious)

	// www-data tried root passwords with su and was refused (Debian and
	// RHEL forms of the line, su and su -).
	refused := line(true, day, "su[8]", "pam_unix(su:auth): authentication failure; logname= uid=33 euid=0 tty= ruser=www-data rhost=  user=root") +
		line(true, day.Add(time.Minute), "su[9]", "pam_unix(su-l:auth): authentication failure; logname= uid=33 euid=0 tty=pts/1 ruser=www-data rhost=  user=root") +
		line(true, day.Add(time.Minute), "su[9]", "FAILED SU (to root) www-data on pts/1")
	got = run1(t, synthetic(t, "auth.log", refused))
	f := checktest.Want(t, got, check.Review, "su-refused:www-data")
	if !strings.Contains(f.Title, "2 times") {
		t.Errorf("title: %q", f.Title)
	}
	checktest.None(t, got, check.Suspicious)
	// ... and then found it: one finding, the successful one.
	got = run1(t, synthetic(t, "auth.log", refused+line(true, day.Add(time.Hour), "su[10]", "pam_unix(su:session): session opened for user root(uid=0) by (uid=33)")))
	f = checktest.Want(t, got, check.Suspicious, "su-root:www-data")
	if f.Evidence["refused"] != "2" || len(checktest.Find(got, "su-refused")) != 0 {
		t.Errorf("got:\n%s", checktest.Dump(got))
	}
}

// The journal reaches further back than the text log (the text log was
// emptied, its old rotations were deleted, or the logger was installed
// later): what the journal has from before the text log begins is read
// too. Emptying auth.log does not hide a guessed password.
func TestJournalBeforeTextLog(t *testing.T) {
	// The journal fixture holds 2026-12-21 13:59 to 14:00; the text log begins a day later.
	fs := journalRoot(t, "journal-debian12")
	later := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	logFileAt(fs, "/var/log/auth.log", line(true, later, "CRON[4]", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")+
		accepted(true, "sshd[9]", later.Add(time.Minute), "publickey", "alice", "198.51.100.7"), later.Add(time.Minute))
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	f := checktest.Want(t, got, check.Review, "guessed:127.0.0.1")
	if !strings.Contains(f.Verify, "journalctl") || !strings.Contains(f.Evidence["source"], "journal") {
		t.Errorf("guessed: verify %q source %q", f.Verify, f.Evidence["source"])
	}
	checktest.Want(t, got, check.Suspicious, "su-root:www-data")
	f = checktest.Want(t, got, check.Info, "logins:alice")
	if !strings.Contains(f.Verify, "zgrep") || !strings.Contains(f.Title, "198.51.100.7") {
		t.Errorf("alice: %q %q", f.Title, f.Verify)
	}
	if n := strings.Join(ctx.Notes(), "\n"); !strings.Contains(n, "the systemd journal for the time before 2026-12-22 10:00 UTC") {
		t.Errorf("notes: %v", ctx.Notes())
	}

	// A text log that begins before the journal: nothing is read twice.
	// Traditional stamps have no zone, so the journal is only used for
	// what is more than a day older than the first line.
	for _, c := range []struct {
		rfc   bool
		start time.Time
		want  int
	}{
		{true, time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC), 0},
		{false, time.Date(2026, 12, 21, 23, 0, 0, 0, time.UTC), 0},
		{false, time.Date(2026, 12, 23, 23, 0, 0, 0, time.UTC), 1},
	} {
		fs = journalRoot(t, "journal-debian12")
		logFileAt(fs, "/var/log/auth.log", accepted(c.rfc, "sshd[9]", c.start, "publickey", "alice", "198.51.100.7"), c.start)
		got = run1(t, fs)
		if n := len(checktest.Find(got, "su-root:www-data")); n != c.want {
			t.Errorf("text log from %s (rfc %v): %d journal findings, want %d:\n%s", c.start, c.rfc, n, c.want, checktest.Dump(got))
		}
	}
}

// Rotated files are put in order by their names: a copy of a disk made
// without keeping modification times ("cp -r") still reads oldest first,
// so guessing in an old file comes before the login in a newer one.
func TestRotatedFilesOrderedByName(t *testing.T) {
	for _, names := range [][]string{
		{"/var/log/auth.log.3", "/var/log/auth.log.2", "/var/log/auth.log.1", "/var/log/auth.log"},
		{"/var/log/secure-20261129", "/var/log/secure-20261206", "/var/log/secure-20261213", "/var/log/secure"},
	} {
		fs := newFS(t)
		fs.File("/etc/passwd", passwdBasic, 0o644)
		parts := []string{
			attack(true, "sshd[5]", day.Add(-20*24*time.Hour), time.Minute, 30, "203.0.113.50", "alice"),
			accepted(true, "sshd[5]", day.Add(-13*24*time.Hour), "publickey", "alice", "198.51.100.7"),
			accepted(true, "sshd[5]", day.Add(-6*24*time.Hour), "password", "alice", "203.0.113.50"),
			accepted(true, "sshd[5]", day, "publickey", "alice", "198.51.100.7"),
		}
		// the copy wrote the newest file first
		for i, n := range names {
			logFileAt(fs, n, parts[i], nowTime.Add(-time.Duration(i)*time.Second))
		}
		got := run1(t, fs)
		checktest.Want(t, got, check.Suspicious, "guessed:203.0.113.50")
	}
}

// --- hostile input ---------------------------------------------------------------

func TestParseSSHD(t *testing.T) {
	ip := netip.MustParseAddr
	for _, c := range []struct {
		msg  string
		kind kind
		user string
		addr netip.Addr
		n    int
	}{
		{"Failed password for root from 203.0.113.5 port 22 ssh2", evFail, "root", ip("203.0.113.5"), 1},
		{"Failed password for invalid user admin from 203.0.113.5 port 22 ssh2", evFail, "admin", ip("203.0.113.5"), 1},
		{"Failed password for invalid user bad user from ::1 port 38346 ssh2", evFail, "bad user", ip("::1"), 1},
		{"Failed keyboard-interactive/pam for root from 203.0.113.5 port 22 ssh2", evFail, "root", ip("203.0.113.5"), 1},
		{"Failed none for invalid user guest from 203.0.113.5 port 22 ssh2", evFail, "guest", ip("203.0.113.5"), 1},
		{"Failed password for root from fe80::1%eth0 port 22 ssh2", evFail, "root", ip("fe80::1"), 1},
		{"Failed password for root from ::ffff:203.0.113.5 port 22 ssh2", evFail, "root", ip("203.0.113.5"), 1},
		{"Invalid user oracle from 203.0.113.5 port 57098", evInvalid, "oracle", ip("203.0.113.5"), 1},
		{"Invalid user oracle from 203.0.113.5", evInvalid, "oracle", ip("203.0.113.5"), 1},
		{"Accepted password for root from 203.0.113.5 port 39656 ssh2", evAccept, "root", ip("203.0.113.5"), 1},
		{"Accepted publickey for alice from 2001:db8::1 port 51746 ssh2: ED25519 SHA256:NonxEPIHSKWClsRmdHfEz+ZbIFGK62BK1355pYUAI9A", evAccept, "alice", ip("2001:db8::1"), 1},
		{"Accepted keyboard-interactive/pam for alice from 203.0.113.5 port 5 ssh2", evAccept, "alice", ip("203.0.113.5"), 1},
		{"message repeated 5 times: [ Failed password for root from 203.0.113.5 port 22 ssh2]", evFail, "root", ip("203.0.113.5"), 5},
		// a user name that tries to look like the rest of the line
		{"Failed password for invalid user root from 10.0.0.1 port 1 ssh2 from 203.0.113.5 port 22 ssh2", evFail, "root from 10.0.0.1 port 1 ssh2", ip("203.0.113.5"), 1},
		{"Invalid user x from 10.0.0.1 from 203.0.113.5 port 22", evInvalid, "x from 10.0.0.1", ip("203.0.113.5"), 1},
		// lines that are known and count nothing
		{"Connection closed by authenticating user root 203.0.113.5 port 42768 [preauth]", evOther, "", netip.Addr{}, 0},
		{"Connection closed by invalid user admin 203.0.113.5 port 45244 [preauth]", evOther, "", netip.Addr{}, 0},
		{"error: maximum authentication attempts exceeded for root from 203.0.113.5 port 22 ssh2 [preauth]", evOther, "", netip.Addr{}, 0},
		{"error: PAM: Authentication failure for root from 203.0.113.5", evOther, "", netip.Addr{}, 0},
		{"PAM: Authentication failure for illegal user x from 203.0.113.5", evOther, "", netip.Addr{}, 0},
		{"Failed publickey for alice from 203.0.113.5 port 22 ssh2: RSA SHA256:abc", evOther, "", netip.Addr{}, 0},
		{"Disconnected from user alice 127.0.0.1 port 39646", evOther, "", netip.Addr{}, 0},
	} {
		e, ok := parseSSHD(c.msg)
		if !ok || e.kind != c.kind || e.user != c.user || e.addr != c.addr || (c.n != 0 && e.n != c.n) {
			t.Errorf("%q\n  got  ok=%v kind=%d user=%q addr=%v n=%d\n  want kind=%d user=%q addr=%v n=%d", c.msg, ok, e.kind, e.user, e.addr, e.n, c.kind, c.user, c.addr, c.n)
		}
	}
	for _, msg := range []string{
		"", "Accepted", "Accepted password for root", "Accepted password for root from nowhere port 1 ssh2", "Accepted password for  from 1.2.3.4 port 1 ssh2",
		"Failed password for " + strings.Repeat("a", 300) + " from 1.2.3.4 port 1 ssh2",
		"message repeated 99999999999 times: [ Failed password for root from 1.2.3.4 port 22 ssh2]",
		"message repeated -3 times: [ Failed password for root from 1.2.3.4 port 22 ssh2]",
		"message repeated 3 times: [ Failed password for root from 1.2.3.4 port 22 ssh2",
		"pam_unix(sshd:auth): authentication failure; rhost=1.2.3.4 Accepted password for root from 1.2.3.4 port 1 ssh2 x",
		"User root from 1.2.3.4 not allowed because not listed in AllowUsers",
	} {
		if e, ok := parseSSHD(msg); ok && e.kind != evOther {
			t.Errorf("%q understood as kind %d user %q", msg, e.kind, e.user)
		}
	}
}

// What a client sends as its user name ends up in the log. It must not be
// able to forge a login, break the display or the pasted command.
func TestHostileUserNames(t *testing.T) {
	tag := "sshd[3]"
	evil := "x\x1b[2K\rroot; rm -rf /"
	text := attack(true, tag, day, time.Second, 30, "203.0.113.50", evil, "Accepted password for root from 198.51.100.1 port 2 ssh2", "a b", "$(reboot)", "`id`") +
		// an account whose name needs quoting (possible with useradd --badname)
		accepted(true, tag, day.Add(time.Hour), "password", "bad user;x", "203.0.113.50") +
		"\x00\x00\x00 binary junk \xff\xfe\n" + strings.Repeat("A", 100000) + "\n" +
		"2026-12-20T99:99:99+00:00 web1 sshd[1]: Accepted password for root from 198.51.100.2 port 2 ssh2\n" +
		"Dec 32 25:61:61 web1 sshd[1]: Accepted password for root from 198.51.100.3 port 2 ssh2\n" +
		line(true, day, "sshd[1] evil", "Accepted password for root from 198.51.100.4 port 2 ssh2") +
		line(true, day, "logger", "sshd[1]: Accepted password for root from 198.51.100.5 port 2 ssh2")
	got := run1(t, synthetic(t, "auth.log", text))
	f := checktest.Want(t, got, check.Suspicious, "guessed:203.0.113.50")
	for _, x := range got {
		for _, s := range append([]string{x.Title, x.Reason, x.Verify, x.Benign}, values(x.Evidence)...) {
			if strings.ContainsAny(s, "\x1b\r\n\x00") {
				t.Errorf("control character in %q", s)
			}
		}
		if strings.HasPrefix(x.Key, "root-password:") || x.Key == "logins:root" {
			t.Errorf("forged root login reported: %s %q", x.Key, x.Title)
		}
	}
	if n := checktest.VerifyQuoted(t, got, "bad user;x"); n == 0 {
		t.Errorf("no Verify command mentions the account: %s", f.Verify)
	}
	if !strings.Contains(f.Evidence["names_tried"], "$(reboot)") {
		t.Errorf("names: %q", f.Evidence["names_tried"])
	}
}

func values(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// --- limits ----------------------------------------------------------------------

func TestTextBudget(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/passwd", passwdBasic, 0o644)
	old := attack(true, "sshd[1]", day.Add(-48*time.Hour), time.Second, 20000, "203.0.113.50", "root")
	logFileAt(fs, "/var/log/auth.log.1", old, day.Add(-24*time.Hour))
	cur := attack(true, "sshd[1]", day, time.Second, 20000, "203.0.113.60", "root")
	logFileAt(fs, "/var/log/auth.log", cur, logTime)
	ctx := fs.Context()
	an := newAnalysis()
	src := readText(ctx, int64(len(cur))/2, time.UTC, an.add)
	if !src.capped || len(src.read) != 1 || an.addrs[netip.MustParseAddr("203.0.113.50")] != nil {
		t.Errorf("capped=%v read=%v", src.capped, src.read)
	}
	if s := an.addrs[netip.MustParseAddr("203.0.113.60")]; s == nil || s.fails < 9000 || s.fails > 11000 {
		t.Errorf("newest half not read: %+v", s)
	}
	// the whole of both within a larger budget, oldest first
	an = newAnalysis()
	src = readText(ctx, 1<<30, time.UTC, an.add)
	if src.capped || len(src.read) != 2 || src.read[0] != "/var/log/auth.log.1" || an.failures != 40000 {
		t.Errorf("capped=%v read=%v failures=%d", src.capped, src.read, an.failures)
	}
}

// A gzip file that claims to be small but is not is cut off.
func TestGzipBomb(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/passwd", passwdBasic, 0o644)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	chunk := []byte(attack(true, "sshd[1]", day, time.Second, 2000, "203.0.113.50", "root"))
	for i := 0; i < 40; i++ {
		zw.Write(chunk)
	}
	zw.Close()
	b := zb.Bytes()
	binary.LittleEndian.PutUint32(b[len(b)-4:], uint32(len(b))) // lie about the size
	logFileAt(fs, "/var/log/auth.log.2.gz", string(b), logTime)
	ctx := fs.Context()
	an := newAnalysis()
	src := readText(ctx, 1<<30, time.UTC, an.add)
	if !src.capped || an.failures >= 80000 || an.failures == 0 {
		t.Errorf("capped=%v failures=%d", src.capped, an.failures)
	}
}

// --- clean systems ---------------------------------------------------------------

// Fresh images and containers: empty or missing records, no logins.
func TestCleanSystemsAreSilent(t *testing.T) {
	t.Run("nothing at all", func(t *testing.T) {
		fs := newFS(t)
		fs.File("/etc/passwd", passwdBasic, 0o644)
		ctx := fs.Context()
		got := checktest.Run(t, Check{}, ctx)
		checktest.None(t, got, check.Info)
		if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "no login lines found") {
			t.Errorf("notes: %v", ctx.Notes())
		}
	})
	t.Run("empty files of an image", func(t *testing.T) {
		fs := newFS(t)
		fs.File("/etc/passwd", passwdBasic, 0o644)
		for _, p := range []string{"/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/auth.log", "/var/log/secure"} {
			fs.File(p, "", 0o664)
		}
		checktest.None(t, run1(t, fs), check.Info)
	})
	t.Run("server with sshd running and nobody logged in", func(t *testing.T) {
		fs := newFS(t)
		fs.File("/etc/passwd", passwdBasic, 0o644)
		fs.File("/var/log/wtmp", "", 0o664)
		fs.File("/var/log/btmp", "", 0o660)
		logFileAt(fs, "/var/log/auth.log", line(true, day, "sshd[1173]", "Server listening on 0.0.0.0 port 22.")+
			line(true, day, "sshd[1173]", "Server listening on :: port 22.")+
			line(true, day, "CRON[1200]", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"), logTime)
		fs.File("/var/log/secure", "", 0o600)
		checktest.None(t, run1(t, fs), check.Info)
	})
	t.Run("rotated last night and quiet since", func(t *testing.T) {
		fs := newFS(t)
		fs.File("/etc/passwd", passwdBasic, 0o644)
		logFileAt(fs, "/var/log/secure-20261220", accepted(false, "sshd[4]", day.Add(-48*time.Hour), "publickey", "alice", "10.0.0.5"), day)
		logFileAt(fs, "/var/log/secure", "", day)
		fs.File("/var/log/wtmp", "", 0o664)
		fs.File("/var/log/wtmp.1", data(t, "debian12/wtmp"), 0o664)
		fs.File("/var/log/btmp", "", 0o660)
		fs.File("/var/log/btmp.1", "", 0o660)
		checktest.None(t, run1(t, fs), check.Review)
	})
}

func TestMetaAndWatch(t *testing.T) {
	m := Check{}.Meta()
	if m.ID != "login-records" || m.Tier != check.TierFile || m.NeedsProc {
		t.Errorf("meta: %+v", m)
	}
	for _, w := range m.Watch {
		if strings.Contains(w, "auth.log") || strings.Contains(w, "secure") || strings.Contains(w, "btmp") || strings.Contains(w, "journal") {
			t.Errorf("watching %s would re-run the check on every connection attempt", w)
		}
	}
}

// A local user can write any text to the journal under any program name
// ("logger -t sshd ..."). The journal also records which program really
// sent an entry (_COMM), and only entries sent by the SSH server or su
// count. The fixture is a real journal in which the account mallory forged
// three root logins from 203.0.113.x and a su of www-data with logger, next
// to one real password login of root from 127.0.0.1.
func TestJournalForgedEntriesIgnored(t *testing.T) {
	if !strings.Contains(gunzip(t, "journal-forged/system.journal.gz"), "Accepted password for root from 203.0.113.99 port 22 ssh2") {
		t.Fatal("fixture does not hold the forged entry")
	}
	fs := newFS(t)
	fs.File("/etc/passwd", passwdBasic, 0o644)
	fs.File("/var/log/journal/bcde22147af44b25850c8f0898bd7044/system.journal", gunzip(t, "journal-forged/system.journal.gz"), 0o640)
	got := run1(t, fs)
	f := checktest.Want(t, got, check.Info, "logins:root")
	if !strings.Contains(f.Title, "root: 1 SSH login from 1 address") || !strings.Contains(f.Title, "127.0.0.1") {
		t.Errorf("title: %q", f.Title)
	}
	checktest.None(t, got, check.Review)
}

func gunzip(t testing.TB, rel string) string {
	t.Helper()
	zr, err := gzip.NewReader(strings.NewReader(data(t, rel)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
