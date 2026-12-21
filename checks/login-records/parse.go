package loginrecords

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// kind is what a log line says happened.
type kind int

const (
	evNone    kind = iota
	evFail         // a password (or keyboard-interactive) attempt was refused
	evInvalid      // an attempt named an account that does not exist
	evAccept       // a login was accepted
	evSuRoot       // su opened a session for root
	evSuFail       // su to root was refused (wrong password)
	evOther        // a line of sshd that needs no counting (it still proves sshd logs here)
)

// event is one parsed log line. Every string in it comes from the log,
// which is partly written by whoever connects (the user name of a failed
// login is the attacker's to choose): callers clean it before showing it.
type event struct {
	kind    kind
	t       time.Time
	user    string
	addr    netip.Addr
	method  string // evAccept, evFail: "password", "publickey", "keyboard-interactive", ...
	invalid bool   // evFail: the account does not exist
	n       int    // how many times (syslog's "message repeated N times")
	byUID   int    // evSuRoot: the uid that ran su (-1 unknown)
	byName  string // evSuRoot: its name, when the line has one
}

// Programs whose lines are read. OpenSSH 9.8 moved the per-connection work
// from sshd to sshd-session, and 10.0 the authentication to sshd-auth; the
// lines are the same.
func progFamily(prog string) string {
	switch prog {
	case "sshd", "sshd-session", "sshd-auth":
		return "sshd"
	case "dropbear":
		return "dropbear"
	case "su":
		return "su"
	}
	return ""
}

// maxUser bounds a user name taken from a log line (Linux allows 32
// bytes; sshd logs up to 100 of what a client sent).
const maxUser = 128

// parseMessage understands one message of the given program family.
func parseMessage(family, msg string) (event, bool) {
	switch family {
	case "sshd":
		return parseSSHD(msg)
	case "dropbear":
		return parseDropbear(msg)
	case "su":
		return parseSu(msg)
	}
	return event{}, false
}

// parseSSHD understands the OpenSSH server lines about logins. Patterns
// are anchored at the start of the message, so text inside a user name
// ("x: Accepted password for root from ...") cannot pass for a line of its
// own, and the address is taken from the end of the line, after the last
// " from ", because the user name comes before it and may contain " from ".
func parseSSHD(msg string) (event, bool) {
	n := 1
	// rsyslog on Debian and Ubuntu folds identical lines:
	// "message repeated 5 times: [ Failed password for root from ... ssh2]"
	if rest, ok := strings.CutPrefix(msg, "message repeated "); ok {
		i := strings.Index(rest, " times: [ ")
		if i <= 0 || i > 9 || !strings.HasSuffix(rest, "]") {
			return event{}, false
		}
		v, err := strconv.Atoi(rest[:i])
		if err != nil || v < 1 || v > 1000000 {
			return event{}, false
		}
		n = v
		msg = rest[i+len(" times: [ ") : len(rest)-1]
	}
	msg = strings.TrimPrefix(msg, "error: ")
	switch {
	case strings.HasPrefix(msg, "Failed "):
		method, rest, ok := strings.Cut(msg[len("Failed "):], " for ")
		if !ok || strings.ContainsAny(method, " \t") {
			return event{}, false
		}
		invalid := false
		if r, ok := strings.CutPrefix(rest, "invalid user "); ok {
			rest, invalid = r, true
		} else if r, ok := strings.CutPrefix(rest, "illegal user "); ok {
			rest, invalid = r, true
		}
		user, addr, ok := userFrom(rest)
		if !ok {
			return event{}, false
		}
		m := methodName(method)
		if m == "publickey" || m == "hostbased" || m == "gssapi" {
			// A refused key is not a guessed password (an agent offers
			// every key it holds); sshd logs these only at VERBOSE.
			return event{kind: evOther}, true
		}
		return event{kind: evFail, user: user, addr: addr, method: m, invalid: invalid, n: n}, true
	case strings.HasPrefix(msg, "Accepted "):
		method, rest, ok := strings.Cut(msg[len("Accepted "):], " for ")
		if !ok || strings.ContainsAny(method, " \t") {
			return event{}, false
		}
		user, addr, ok := userFrom(rest)
		if !ok {
			return event{}, false
		}
		return event{kind: evAccept, user: user, addr: addr, method: methodName(method), n: n}, true
	case strings.HasPrefix(msg, "Invalid user "), strings.HasPrefix(msg, "Illegal user "):
		user, addr, ok := userFrom(msg[len("Invalid user "):])
		if !ok {
			return event{}, false
		}
		return event{kind: evInvalid, user: user, addr: addr, n: n}, true
	case strings.HasPrefix(msg, "Connection closed by "), strings.HasPrefix(msg, "Disconnected from "),
		strings.HasPrefix(msg, "maximum authentication attempts exceeded "), strings.HasPrefix(msg, "PAM: "),
		strings.HasPrefix(msg, "Received disconnect from "), strings.HasPrefix(msg, "Disconnecting "),
		strings.HasPrefix(msg, "Server listening on "), strings.HasPrefix(msg, "pam_unix(sshd:"):
		// Known lines that add nothing to the counts: the failures they
		// speak of have "Failed ..." lines of their own.
		return event{kind: evOther}, true
	}
	return event{}, false
}

func methodName(m string) string {
	switch {
	case m == "password":
		return "password"
	case strings.HasPrefix(m, "keyboard-interactive"):
		return "keyboard-interactive"
	case m == "publickey":
		return "publickey"
	case strings.HasPrefix(m, "gssapi"):
		return "gssapi"
	case m == "hostbased":
		return "hostbased"
	case m == "none":
		return "none"
	}
	return "other"
}

// passwordLike reports whether a login method is one a guessed secret
// passes: a password, or the keyboard-interactive dialogue that PAM uses
// to ask for one. "none" is a login without any secret (an empty password).
func passwordLike(method string) bool {
	return method == "password" || method == "keyboard-interactive" || method == "none"
}

// userFrom splits "USER from ADDR port N ..." (or "USER from ADDR" as
// older servers wrote) at the last " from " that an address follows.
func userFrom(s string) (string, netip.Addr, bool) {
	for end := len(s); end > 0; {
		i := strings.LastIndex(s[:end], " from ")
		if i < 0 {
			break
		}
		tail := s[i+len(" from "):]
		word, after, _ := strings.Cut(tail, " ")
		if a, ok := parseAddr(word); ok && (after == "" || strings.HasPrefix(after, "port ")) {
			user := s[:i]
			if user == "" || len(user) > maxUser {
				return "", netip.Addr{}, false
			}
			return user, a, true
		}
		end = i
	}
	return "", netip.Addr{}, false
}

// parseAddr parses an IPv4 or IPv6 address as sshd prints it (a zone such
// as "%eth0" is dropped; IPv4-mapped IPv6 becomes IPv4).
func parseAddr(s string) (netip.Addr, bool) {
	if len(s) < 2 || len(s) > 64 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

// parseDropbear understands the Dropbear server (small systems, some
// rescue environments):
//
//	Bad password attempt for 'root' from 203.0.113.5:51234
//	Password auth succeeded for 'root' from 203.0.113.5:51234
//	Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:... from 203.0.113.5:51234
//	Login attempt for nonexistent user from 203.0.113.5:51234
func parseDropbear(msg string) (event, bool) {
	var e event
	var rest string
	switch {
	case strings.HasPrefix(msg, "Bad password attempt for "):
		e, rest = event{kind: evFail, method: "password", n: 1}, msg[len("Bad password attempt for "):]
	case strings.HasPrefix(msg, "Bad PAM password attempt for "):
		e, rest = event{kind: evFail, method: "password", n: 1}, msg[len("Bad PAM password attempt for "):]
	case strings.HasPrefix(msg, "Password auth succeeded for "):
		e, rest = event{kind: evAccept, method: "password", n: 1}, msg[len("Password auth succeeded for "):]
	case strings.HasPrefix(msg, "PAM password auth succeeded for "):
		e, rest = event{kind: evAccept, method: "password", n: 1}, msg[len("PAM password auth succeeded for "):]
	case strings.HasPrefix(msg, "Pubkey auth succeeded for "):
		e, rest = event{kind: evAccept, method: "publickey", n: 1}, msg[len("Pubkey auth succeeded for "):]
	case strings.HasPrefix(msg, "Login attempt for nonexistent user"):
		e, rest = event{kind: evInvalid, n: 1, user: "(unknown)"}, msg[len("Login attempt for nonexistent user"):]
	case strings.HasPrefix(msg, "Child connection from "), strings.HasPrefix(msg, "Exit "):
		return event{kind: evOther}, true
	default:
		return event{}, false
	}
	i := strings.LastIndex(rest, " from ")
	if i < 0 {
		return event{}, false
	}
	hp := strings.TrimSpace(rest[i+len(" from "):])
	j := strings.LastIndexByte(hp, ':')
	if j <= 0 {
		return event{}, false
	}
	a, ok := parseAddr(strings.Trim(hp[:j], "[]"))
	if !ok {
		return event{}, false
	}
	e.addr = a
	if q := strings.TrimSpace(rest[:i]); strings.HasPrefix(q, "'") {
		if k := strings.LastIndexByte(q, '\''); k > 0 {
			e.user = q[1:k]
		}
	}
	if e.user == "" || len(e.user) > maxUser {
		return event{}, false
	}
	return e, true
}

// parseSu understands the line PAM writes when su has opened a session
// for root. Three forms are in use:
//
//	pam_unix(su:session): session opened for user root(uid=0) by (uid=33)
//	pam_unix(su-l:session): session opened for user root(uid=0) by alice(uid=1000)
//	pam_unix(su:session): session opened for user root by (uid=33)
func parseSu(msg string) (event, bool) {
	rest, ok := strings.CutPrefix(msg, "pam_unix(su")
	if !ok {
		return event{}, false
	}
	// pam_unix(su:auth): authentication failure; logname= uid=33 euid=0 tty= ruser=www-data rhost=  user=root
	// The fields before ruser= are numbers and device names written by
	// PAM; ruser is the name of the caller and is not used.
	if i := strings.Index(rest, ":auth): authentication failure; "); i >= 0 && i <= 2 {
		rest = rest[i+len(":auth): authentication failure; "):]
		if !strings.HasSuffix(rest, " user=root") {
			return event{kind: evOther}, true
		}
		for _, f := range strings.Fields(rest) {
			if v, ok := strings.CutPrefix(f, "uid="); ok {
				uid, err := strconv.Atoi(v)
				if err != nil || uid < 0 {
					break
				}
				return event{kind: evSuFail, user: "root", byUID: uid, n: 1}, true
			}
			if strings.HasPrefix(f, "ruser=") {
				break
			}
		}
		return event{kind: evOther}, true
	}
	i := strings.Index(rest, ":session): session opened for user ")
	if i < 0 || i > 2 { // "" or "-l"
		return event{kind: evOther}, true
	}
	rest = rest[i+len(":session): session opened for user "):]
	target, by, ok := strings.Cut(rest, " by ")
	if !ok {
		return event{}, false
	}
	if target != "root" && target != "root(uid=0)" {
		return event{kind: evOther}, true
	}
	// "NAME(uid=N)" with an optional name; the uid is at the end.
	j := strings.LastIndex(by, "(uid=")
	if j < 0 || !strings.HasSuffix(by, ")") {
		return event{}, false
	}
	uid, err := strconv.Atoi(by[j+len("(uid=") : len(by)-1])
	if err != nil || uid < 0 {
		return event{}, false
	}
	name := by[:j]
	if len(name) > maxUser {
		name = ""
	}
	return event{kind: evSuRoot, user: "root", byUID: uid, byName: name, n: 1}, true
}

// --- syslog line framing -------------------------------------------------------

var months = map[string]time.Month{
	"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

// stamp is the time at the start of a syslog line.
type stamp struct {
	t     time.Time
	zoned bool // the line carried its own UTC offset (RFC 3339)
	// For the traditional form, which has no year and no zone:
	month           time.Month
	day, hh, mm, ss int
}

// splitLine takes a syslog file line apart: time, program name, message.
// It understands the traditional form ("Dec  9 06:25:01 host sshd[812]:
// ...") and the RFC 3339 form that rsyslog writes on Debian 12 and Ubuntu
// 24.04 ("2026-12-09T06:25:01.123456+00:00 host sshd[812]: ...").
func splitLine(line string) (st stamp, prog, msg string, ok bool) {
	var rest string
	switch {
	case len(line) > 20 && line[4] == '-' && line[7] == '-' && line[10] == 'T':
		i := strings.IndexByte(line, ' ')
		if i < 20 || i > 40 {
			return st, "", "", false
		}
		t, err := time.Parse(time.RFC3339Nano, line[:i])
		if err != nil {
			return st, "", "", false
		}
		st.t, st.zoned = t.UTC(), true
		rest = line[i+1:]
	case len(line) > 16 && line[3] == ' ' && line[6] == ' ' && line[9] == ':' && line[12] == ':' && line[15] == ' ':
		m, found := months[line[:3]]
		if !found {
			return st, "", "", false
		}
		d, err1 := strconv.Atoi(strings.TrimSpace(line[4:6]))
		hh, err2 := strconv.Atoi(line[7:9])
		mm, err3 := strconv.Atoi(line[10:12])
		ss, err4 := strconv.Atoi(line[13:15])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 60 || hh < 0 || mm < 0 || ss < 0 {
			return st, "", "", false
		}
		st.month, st.day, st.hh, st.mm, st.ss = m, d, hh, mm, ss
		rest = line[16:]
	default:
		return st, "", "", false
	}
	// "host tag: message"; the tag is "name" or "name[pid]".
	_, rest, found := strings.Cut(rest, " ")
	if !found {
		return st, "", "", false
	}
	tag, msg, found := strings.Cut(rest, ": ")
	if !found || tag == "" || len(tag) > 64 || strings.ContainsAny(tag, " \t") {
		return st, "", "", false
	}
	if i := strings.IndexByte(tag, '['); i > 0 {
		tag = tag[:i]
	}
	return st, tag, msg, true
}

// resolve gives a traditional stamp its year and zone: the year of the
// file's last change, or the year before when that would put the line
// after the file's last change (a file written across New Year).
func (st stamp) resolve(mtime time.Time, loc *time.Location) time.Time {
	if st.zoned {
		return st.t
	}
	y := mtime.In(loc).Year()
	t := time.Date(y, st.month, st.day, st.hh, st.mm, st.ss, 0, loc)
	if t.After(mtime.Add(36 * time.Hour)) {
		t = time.Date(y-1, st.month, st.day, st.hh, st.mm, st.ss, 0, loc)
	}
	return t.UTC()
}
