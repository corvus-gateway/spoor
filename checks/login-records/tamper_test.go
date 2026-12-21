package loginrecords

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// rec builds one utmp record in the given layout.
func rec(l layout, typ int, pid int, lineName, user, host string, t time.Time, addr string) []byte {
	b := make([]byte, l.size)
	binary.LittleEndian.PutUint16(b[utOffType:], uint16(typ))
	binary.LittleEndian.PutUint32(b[utOffPID:], uint32(pid))
	copy(b[utOffLine:utOffLine+utLenLine], lineName)
	if strings.HasPrefix(lineName, "pts/") {
		copy(b[40:44], lineName[1:])
	}
	copy(b[utOffUser:utOffUser+utLenUser], user)
	copy(b[utOffHost:utOffHost+utLenHost], host)
	if l.time64 {
		binary.LittleEndian.PutUint64(b[l.timeOff:], uint64(t.Unix()))
	} else {
		binary.LittleEndian.PutUint32(b[l.timeOff:], uint32(t.Unix()))
	}
	if addr != "" {
		a := netip.MustParseAddr(addr)
		if a.Is4() {
			x := a.As4()
			copy(b[l.addrOff:], x[:])
		} else {
			x := a.As16()
			copy(b[l.addrOff:], x[:])
		}
	}
	return b
}

// to384 rewrites a file of 400-byte records (aarch64) as 384-byte records
// (x86_64): the same fields, with 32-bit session and time.
func to384(t testing.TB, in string) string {
	t.Helper()
	if len(in)%400 != 0 {
		t.Fatalf("size %d is not a multiple of 400", len(in))
	}
	var out []byte
	for off := 0; off < len(in); off += 400 {
		r := []byte(in[off : off+400])
		b := make([]byte, 384)
		copy(b[:336], r[:336])
		copy(b[336:340], r[336:340])                 // ut_session
		copy(b[340:344], r[layout400.timeOff:])      // tv_sec
		copy(b[344:348], r[layout400.timeOff+8:])    // tv_usec
		copy(b[348:364], r[layout400.addrOff:][:16]) // ut_addr_v6
		out = append(out, b...)
	}
	return string(out)
}

func session(l layout, i int, user, addr string, t time.Time) []byte {
	return rec(l, utUser, 1000+i, "pts/0", user, addr, t, addr)
}

func logout(l layout, i int, t time.Time) []byte {
	return rec(l, utDead, 1000+i, "pts/0", "", "", t, "")
}

func boot(l layout, t time.Time) []byte {
	return rec(l, utBootTime, 0, "~", "reboot", "6.1.0-28-amd64", t, "")
}

func cat(parts ...[]byte) string {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return string(b)
}

func TestParseRealUtmp(t *testing.T) {
	for _, d := range textDistros {
		for _, conv := range []bool{false, true} {
			w, b := data(t, d.name+"/wtmp"), data(t, d.name+"/btmp")
			want := layout400
			if conv {
				w, b, want = to384(t, w), to384(t, b), layout384
			}
			u, err := parseUtmp(strings.NewReader(w), int64(len(w)), nowTime)
			if err != nil || u.layout.size != want.size || u.trailing != 0 || len(u.recs) != 3 {
				t.Fatalf("%s wtmp: %+v %v", d.name, u, err)
			}
			r := u.recs[0]
			if r.typ != utUser || r.user != "alice" || r.line != "pts/1" && r.line != "pts/0" || r.addr != netip.MustParseAddr("127.0.0.1") || r.t.Year() != 2026 || !r.plausible(nowTime) {
				t.Errorf("%s wtmp record: %+v", d.name, r)
			}
			if len(u.zeroRuns(nowTime)) != 0 || len(u.backSteps()) != 0 {
				t.Errorf("%s: real wtmp reported as damaged", d.name)
			}
			u, err = parseUtmp(strings.NewReader(b), int64(len(b)), nowTime)
			if err != nil || u.layout.size != want.size || len(u.recs) < 15 {
				t.Fatalf("%s btmp: %+v %v", d.name, u, err)
			}
			v6 := false
			for _, r := range u.recs {
				if r.addr == netip.MustParseAddr("::1") && r.user == "bad user" {
					v6 = true
				}
			}
			if !v6 {
				t.Errorf("%s btmp: the IPv6 record of \"bad user\" was not decoded", d.name)
			}
		}
	}
}

// Both layouts fit a size that is a multiple of 9600: the content decides.
func TestLayoutChosenByContent(t *testing.T) {
	for _, l := range []layout{layout384, layout400} {
		var parts [][]byte
		for i := 0; i < 9600/l.size*2; i++ {
			parts = append(parts, session(l, i, "alice", "10.0.0.5", day.Add(time.Duration(i)*time.Minute)))
		}
		s := cat(parts...)
		u, err := parseUtmp(strings.NewReader(s), int64(len(s)), nowTime)
		if err != nil || u.layout.size != l.size || u.recs[5].user != "alice" || !u.recs[5].plausible(nowTime) {
			t.Errorf("layout %d: got %d", l.size, u.layout.size)
		}
	}
}

func wtmpRoot(t testing.TB, wtmp string) *checktest.FS {
	fs := newFS(t)
	fs.File("/etc/passwd", passwdBasic, 0o644)
	fs.File("/var/log/wtmp", wtmp, 0o664)
	return fs
}

func TestZeroedRecords(t *testing.T) {
	for _, l := range []layout{layout384, layout400} {
		zero := make([]byte, 3*l.size)
		t0 := day
		// a cleaner blanked three records between real ones
		got := run1(t, wtmpRoot(t, cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(time.Hour)), zero,
			logout(l, 1, t0.Add(2*time.Hour)), session(l, 2, "alice", "10.0.0.5", t0.Add(3*time.Hour)))))
		f := checktest.Want(t, got, check.Suspicious, "tamper:zeroed:/var/log/wtmp")
		if !strings.Contains(f.Title, "3 blanked-out records") || !strings.Contains(f.Evidence["where"], "3 zeroed at record 3") {
			t.Errorf("finding: %q %v", f.Title, f.Evidence)
		}
		// the newest records blanked (the intruder's own session)
		got = run1(t, wtmpRoot(t, cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(time.Hour)), zero[:l.size])))
		f = checktest.Want(t, got, check.Review, "tamper:zeroed:/var/log/wtmp") // an offline disk (the test root): a crash fits
		if !strings.Contains(f.Evidence["where"], "at the end") {
			t.Errorf("evidence: %v", f.Evidence)
		}
		// zeros followed by a boot record: what a power loss can leave
		got = run1(t, wtmpRoot(t, cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(time.Hour)), zero, boot(l, t0.Add(5*time.Hour)))))
		checktest.Want(t, got, check.Review, "tamper:zeroed:/var/log/wtmp")
		checktest.None(t, got, check.Suspicious)
		// more blanked records change the fingerprint (an accepted finding comes back)
		more := run1(t, wtmpRoot(t, cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(time.Hour)), zero, zero, boot(l, t0.Add(5*time.Hour)))))
		if a, b := checktest.Find(got, "tamper:zeroed")[0], checktest.Find(more, "tamper:zeroed")[0]; a.ID != b.ID || a.Fingerprint == b.Fingerprint {
			t.Errorf("ID %s/%s fingerprint %s/%s", a.ID, b.ID, a.Fingerprint, b.Fingerprint)
		}
		// the first sessions of the file blanked, real records after them
		got = run1(t, wtmpRoot(t, cat(zero[:2*l.size], logout(l, 1, t0.Add(2*time.Hour)), session(l, 2, "alice", "10.0.0.5", t0.Add(3*time.Hour)))))
		f = checktest.Want(t, got, check.Suspicious, "tamper:zeroed:/var/log/wtmp")
		if !strings.Contains(f.Evidence["where"], "2 zeroed at record 1") {
			t.Errorf("evidence: %v", f.Evidence)
		}
		// a file of nothing but zeros is not a login record at all: silent
		checktest.None(t, run1(t, wtmpRoot(t, string(zero))), check.Review)
		// rotated copy and btmp are looked at as well
		fs := wtmpRoot(t, cat(boot(l, t0)))
		fs.File("/var/log/wtmp.1", cat(boot(l, t0.Add(-time.Hour)), zero, session(l, 1, "alice", "10.0.0.5", t0)), 0o664)
		fs.File("/var/log/btmp", cat(rec(l, utLogin, 5, "ssh:notty", "root", "203.0.113.5", t0, "203.0.113.5"), zero, rec(l, utLogin, 6, "ssh:notty", "root", "203.0.113.5", t0, "203.0.113.5")), 0o660)
		got = run1(t, fs)
		checktest.Want(t, got, check.Suspicious, "tamper:zeroed:/var/log/wtmp.1")
		checktest.Want(t, got, check.Suspicious, "tamper:zeroed:/var/log/btmp")
	}
}

func TestDamagedSize(t *testing.T) {
	for _, conv := range []bool{false, true} {
		w := data(t, "debian12/wtmp")
		if conv {
			w = to384(t, w)
		}
		got := run1(t, wtmpRoot(t, w+"\x07\x00\x00"))
		f := checktest.Want(t, got, check.Review, "tamper:size:/var/log/wtmp")
		if f.Evidence["records"] != "3" {
			t.Errorf("evidence: %v", f.Evidence)
		}
		checktest.None(t, got, check.Suspicious)
	}
	// not a utmp file at all (another C library, or junk): a note, no finding
	fs := wtmpRoot(t, strings.Repeat("this is not a login record. ", 200))
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	checktest.None(t, got, check.Info)
	if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "not in a record layout spoor knows") {
		t.Errorf("notes: %v", ctx.Notes())
	}
}

func TestTimeOrder(t *testing.T) {
	l := layout384
	t0 := day
	// a record rewritten with an old time, in the middle of a running system
	got := run1(t, wtmpRoot(t, cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(10*time.Hour)),
		session(l, 2, "alice", "10.0.0.5", t0.Add(2*time.Hour)), session(l, 3, "alice", "10.0.0.5", t0.Add(11*time.Hour)))))
	f := checktest.Want(t, got, check.Review, "tamper:order:/var/log/wtmp")
	if !strings.Contains(f.Title, "1 record out of time order") {
		t.Errorf("title: %q", f.Title)
	}
	for name, w := range map[string]string{
		// a machine without a battery clock boots with an old time
		"boot with old clock": cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(10*time.Hour)), boot(l, t0.Add(-300*24*time.Hour)),
			rec(l, utRunLvl, 53, "~", "runlevel", "", t0.Add(-300*24*time.Hour), ""), rec(l, utLogin, 700, "tty1", "LOGIN", "", t0.Add(-300*24*time.Hour), ""),
			session(l, 2, "alice", "10.0.0.5", t0.Add(11*time.Hour))),
		// the clock was ahead at boot and corrected a minute later
		"corrected after boot": cat(boot(l, t0.Add(5*time.Hour)), rec(l, utLogin, 700, "tty1", "LOGIN", "", t0.Add(5*time.Hour+time.Minute), ""), session(l, 1, "alice", "10.0.0.5", t0)),
		// records of one login written a second apart in either order
		"same moment":      cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(time.Hour)), logout(l, 1, t0.Add(time.Hour-time.Second)), session(l, 2, "alice", "10.0.0.5", t0.Add(time.Hour-20*time.Minute))),
		"date set by hand": cat(boot(l, t0), session(l, 1, "alice", "10.0.0.5", t0.Add(9*time.Hour)), rec(l, utOldTime, 0, "|", "", "", t0.Add(9*time.Hour), ""), rec(l, utNewTime, 0, "{", "", "", t0.Add(time.Hour), ""), session(l, 2, "alice", "10.0.0.5", t0.Add(time.Hour+time.Minute))),
	} {
		got := run1(t, wtmpRoot(t, w))
		if len(checktest.Find(got, "tamper:")) != 0 {
			t.Errorf("%s: %s", name, checktest.Dump(got))
		}
	}
}

func TestNullLinks(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/passwd", passwdBasic, 0o644)
	fs.File("/dev/null", "", 0o666)
	fs.Symlink("/dev/null", "/var/log/wtmp")
	fs.Symlink("../../dev/null", "/var/log/auth.log")
	fs.Symlink("/dev/null", "/var/log/btmp")
	fs.Symlink("/dev/null", "/var/log/lastlog")
	fs.File("/var/log/secure.real", "", 0o600)
	fs.Symlink("secure.real", "/var/log/secure") // a link to a real file is not a trace
	got := run1(t, fs)
	checktest.Want(t, got, check.Suspicious, "tamper:null:/var/log/wtmp")
	checktest.Want(t, got, check.Suspicious, "tamper:null:/var/log/auth.log")
	checktest.Want(t, got, check.Review, "tamper:null:/var/log/btmp")
	checktest.Want(t, got, check.Review, "tamper:null:/var/log/lastlog")
	checktest.NoneAbout(t, got, check.Info, "/var/log/secure")
}

func TestEmptiedRecord(t *testing.T) {
	logins := accepted(true, "sshd[4]", day, "publickey", "alice", "10.0.0.5") +
		attack(true, "sshd[5]", day, time.Minute, 3, "203.0.113.9", "root")
	build := func(emptied time.Time) *checktest.FS {
		fs := synthetic(t, "auth.log", logins)
		fs.File("/var/log/wtmp", "", 0o664)
		fs.Chtime("/var/log/wtmp", emptied)
		fs.File("/var/log/btmp", "", 0o660)
		fs.Chtime("/var/log/btmp", emptied)
		return fs
	}
	// emptied a day after logins that the log still has
	got := run1(t, build(day.Add(24*time.Hour)))
	f := checktest.Want(t, got, check.Review, "tamper:emptied:/var/log/wtmp")
	if !strings.Contains(f.Title, "2026-12-21 03:00 UTC") {
		t.Errorf("title: %q", f.Title)
	}
	checktest.Want(t, got, check.Review, "tamper:emptied:/var/log/btmp")
	checktest.None(t, got, check.Suspicious)
	// an image: the empty file is older than every login
	checktest.None(t, run1(t, build(day.Add(-90*24*time.Hour))), check.Review)
	// rotation leaves an empty file and an old copy
	fs := build(day.Add(24 * time.Hour))
	fs.File("/var/log/wtmp.1", data(t, "debian12/wtmp"), 0o664)
	fs.File("/var/log/btmp.1", "", 0o660)
	checktest.None(t, run1(t, fs), check.Review)
}

// The session sshd recorded in wtmp has no "Accepted" line: someone took
// lines out of the log.
func TestSessionWithoutLogLine(t *testing.T) {
	for _, d := range textDistros {
		t.Run(d.name, func(t *testing.T) {
			rfc := d.name == "debian12" || d.name == "ubuntu2404"
			// the log reaches back three days before the real logins
			older := line(rfc, logTime.Add(-72*time.Hour), "sshd[100]", "Accepted publickey for alice from 10.9.9.9 port 5 ssh2: ED25519 SHA256:NonxEPIHSKWClsRmdHfEz+ZbIFGK62BK1355pYUAI9A")
			whole := distro(t, d.name, d.log, func(s string) string { return older + s })
			checktest.NoneAbout(t, run1(t, whole), check.Info, "tamper")

			// every line about root's logins removed (sed -i '/for root from/d')
			cut := distro(t, d.name, d.log, func(s string) string { return older + dropLines(s, " for root from ") })
			got := run1(t, cut)
			f := checktest.Want(t, got, check.Review, "tamper:unlogged")
			if !strings.Contains(f.Title, "1 SSH session") || !strings.Contains(f.Evidence["sessions"], "root from 127.0.0.1") {
				t.Errorf("finding: %q %v", f.Title, f.Evidence)
			}

			// the log emptied after the logins: only the old rotated file is left
			emptied := distro(t, d.name, d.log, func(string) string { return "" })
			logFileAt(emptied, "/var/log/"+d.log+".1", older, logTime.Add(-48*time.Hour))
			got = run1(t, emptied)
			f = checktest.Want(t, got, check.Review, "tamper:unlogged")
			if !strings.Contains(f.Title, "3 SSH sessions") {
				t.Errorf("title: %q", f.Title)
			}

			// without the older line the log does not reach back far
			// enough to expect a line for every session: silence
			short := distro(t, d.name, d.log, func(s string) string { return dropLines(s, " for root from ") })
			checktest.NoneAbout(t, run1(t, short), check.Info, "tamper")
		})
	}
	// A login line that only appears after the session does not explain it
	// (the same user and address logging in again later).
	l := layout384
	text := accepted(true, "sshd[1]", day.Add(-72*time.Hour), "publickey", "alice", "10.0.0.5") +
		accepted(true, "sshd[2]", day.Add(5*time.Hour), "password", "root", "198.51.100.7")
	late := synthetic(t, "auth.log", text)
	late.File("/var/log/wtmp", cat(boot(l, day.Add(-80*time.Hour)), session(l, 1, "alice", "10.0.0.5", day.Add(-71*time.Hour)),
		session(l, 2, "root", "198.51.100.7", day), session(l, 3, "root", "198.51.100.7", day.Add(5*time.Hour+2*time.Second)),
		// not SSH sessions: a console login, a session without an address
		rec(l, utUser, 9, "tty1", "root", "", day, ""), rec(l, utUser, 10, "pts/3", "alice", "tmux(1234).%0", day, "")), 0o664)
	got := run1(t, late)
	f := checktest.Want(t, got, check.Review, "tamper:unlogged")
	if !strings.Contains(f.Title, "1 SSH session ") || !strings.Contains(f.Evidence["sessions"], "root from 198.51.100.7 at 2026-12-20 03:00 UTC") {
		t.Errorf("finding: %q %v", f.Title, f.Evidence)
	}

	// x86_64 records and the journal as the log
	fs := journalRoot(t, "journal-debian12")
	fs.File("/var/log/wtmp", to384(t, data(t, "journal-debian12/wtmp"))+cat(session(layout384, 9, "mallory", "203.0.113.77", logTime.Add(-30*time.Minute))), 0o664)
	checktest.NoneAbout(t, run1(t, fs), check.Info, "tamper") // the journal starts minutes before: not far enough back
}

// No log line of an SSH server anywhere: failed logins from btmp and
// sessions from wtmp, graded lower because the method is unknown.
func TestBinaryRecordsOnly(t *testing.T) {
	for _, l := range []layout{layout384, layout400} {
		fs := newFS(t)
		fs.File("/etc/passwd", passwdBasic, 0o644)
		var b [][]byte
		for i := 0; i < 60; i++ {
			b = append(b, rec(l, utLogin, 3000+i, "ssh:notty", "root", "203.0.113.50", day.Add(time.Duration(i)*10*time.Second), "203.0.113.50"))
		}
		fs.File("/var/log/btmp", cat(b...), 0o660)
		fs.File("/var/log/wtmp", cat(boot(l, day.Add(-time.Hour)), session(l, 1, "root", "203.0.113.50", day.Add(time.Hour)), session(l, 2, "alice", "10.0.0.5", day.Add(2*time.Hour))), 0o664)
		ctx := fs.Context()
		got := checktest.Run(t, Check{}, ctx)
		f := checktest.Want(t, got, check.Review, "guessed:203.0.113.50")
		if !strings.Contains(f.Reason, "not known") || !strings.Contains(f.Verify, "lastb") {
			t.Errorf("finding: %q %q", f.Reason, f.Verify)
		}
		checktest.None(t, got, check.Suspicious)
		checktest.Want(t, got, check.Info, "logins:alice")
		if !strings.Contains(strings.Join(ctx.Notes(), "\n"), "taken from btmp and wtmp") {
			t.Errorf("notes: %v", ctx.Notes())
		}
	}
	// the real records alone: a handful of failures, nothing to report
	for _, d := range textDistros {
		fs := newFS(t)
		fs.File("/etc/passwd", data(t, d.name+"/passwd"), 0o644)
		fs.File("/var/log/wtmp", data(t, d.name+"/wtmp"), 0o664)
		fs.File("/var/log/btmp", data(t, d.name+"/btmp"), 0o660)
		checktest.None(t, run1(t, fs), check.Review)
	}
}

// The logger still writes to a log file that was deleted or replaced under
// it ("rm", "sed -i"): /proc shows its open file as "(deleted)". A rotated
// file that is still open (between the rename and the logger's reopening)
// and a logger in a container are not reported.
func TestLogDeletedUnderTheLogger(t *testing.T) {
	mk := func(open, ns string) *checktest.FS {
		fs := synthetic(t, "auth.log", accepted(true, "sshd[5]", day, "publickey", "alice", "198.51.100.7"))
		fs.Process(checktest.FakeProcess{PID: 412, PPID: 1, Comm: "rsyslogd", Cmdline: []string{"/usr/sbin/rsyslogd", "-n"}, Exe: "/usr/sbin/rsyslogd", MountNS: ns})
		fs.Process(checktest.FakeProcess{PID: 500, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx"}, Exe: "/usr/sbin/nginx", MountNS: "mnt:[4026531841]"})
		for pid, target := range map[string]string{"412": open, "500": "/var/log/auth.log (deleted)"} {
			if err := os.Symlink(target, filepath.Join(fs.ProcDir, pid, "fd", "7")); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(fs.ProcDir, "self", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531841]", filepath.Join(fs.ProcDir, "self", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
		return fs
	}
	got := run1(t, mk("/var/log/auth.log (deleted)", "mnt:[4026531841]"))
	f := checktest.Want(t, got, check.Review, "tamper:replaced:/var/log/auth.log")
	if !strings.Contains(f.Verify, "/proc/412/fd") || !strings.Contains(f.Reason, "is a new file") {
		t.Errorf("finding: %q %q", f.Verify, f.Reason)
	}
	checktest.None(t, got, check.Suspicious)
	for _, c := range [][2]string{
		{"/var/log/auth.log", "mnt:[4026531841]"},             // the normal state
		{"/var/log/auth.log.1", "mnt:[4026531841]"},           // rotated, not yet reopened
		{"/var/log/auth.log.1 (deleted)", "mnt:[4026531841]"}, // an old rotation removed
		{"/var/log/auth.log (deleted)", "mnt:[4026532999]"},   // a logger in a container
		{"/var/log/nginx/access.log (deleted)", "mnt:[4026531841]"},
	} {
		checktest.None(t, run1(t, mk(c[0], c[1])), check.Review)
	}
}
