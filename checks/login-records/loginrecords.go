// Package loginrecords implements the "login-records" check: what the
// system's own login records say about who got in, and whether those
// records were tampered with.
//
// An SSH server on the internet is guessed at around the clock; the
// question an administrator has is whether a guess ever succeeded. The
// check reads the SSH server's lines in the text logs (/var/log/auth.log,
// /var/log/secure and their rotated files), or in the systemd journal when
// there is no text log, and the binary login records (/var/log/wtmp,
// /var/log/btmp), and reports:
//
//   - an address that guessed passwords and then logged in with one;
//   - password logins of root from the internet, and of service accounts;
//   - su to root by a service account;
//   - one line per account with successful logins, without judgement;
//   - records that were emptied, zeroed, pointed at /dev/null, or that
//     disagree with each other.
//
// Nothing is executed and nothing is written; all files are read through
// the scanned root, so a detached disk works the same (--root).
package loginrecords

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "login-records" check.
type Check struct{}

// Meta describes the check.
//
// Watch lists only /var/log/wtmp. The text logs change with every
// connection attempt, on an internet-facing server every few seconds
// without pause: watching them would keep the watcher's quiet-time timer
// from ever running out, or re-read the logs every few seconds. wtmp
// changes only when a terminal session starts or ends (and at boot), which
// is exactly when the login records are worth another look. Logins without
// a terminal ("ssh host command", scp) do not touch wtmp; those are seen by
// the daily full scan, which runs every check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "login-records",
		Title:  "Login records (password guessing that succeeded, root password logins, tampered login logs)",
		Attack: []string{"T1110", "T1078", "T1021.004", "T1070.002", "T1070.006"},
		Tier:   check.TierFile,
		Watch:  []string{"/var/log/wtmp"},
	}
}

const (
	maxBruteFindings = 20
	maxRootFindings  = 10
	maxSummary       = 30
	maxShownNames    = 8
	maxShownAddrs    = 8
)

// run holds the state of one Run.
type run struct {
	ctx    *check.Context
	out    []check.Finding
	users  map[string]sysview.User
	byUID  map[int]sysview.User
	haveU  bool
	uidMin int
	an     *analysis
	// where the login lines came from: "text", "journal", "utmp" or "".
	source  string
	logBase string // text: "/var/log/auth.log" or "/var/log/secure"
	text    *textSource
	journal *journalSource
	// cut is where the text logs begin, when the journal was read for
	// the time before it (zero otherwise).
	cut      time.Time
	zoneOK   bool
	wtmp     *utFile
	btmp     *utFile
	reported map[netip.Addr]bool
}

// Run reads the login records and reports what stands out.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, users: map[string]sysview.User{}, byUID: map[int]sysview.User{}, an: newAnalysis(), reported: map[netip.Addr]bool{}}
	if us, err := ctx.Root.Users(); err == nil {
		r.haveU = true
		for _, u := range us {
			if _, dup := r.users[u.Name]; !dup {
				r.users[u.Name] = u
			}
			if _, dup := r.byUID[u.UID]; !dup {
				r.byUID[u.UID] = u
			}
		}
	}
	r.uidMin = uidMin(ctx.Root)

	loc, zoneOK := localZone(ctx)
	r.zoneOK = zoneOK
	textBudget, journalBudget := int64(maxTextFull), int64(maxJournalFull)
	if !ctx.Full {
		textBudget, journalBudget = maxTextQuick, maxJournalQuick
	}
	r.text = planText(ctx, textBudget)
	// Where the journal reaches further back than the text logs (old
	// rotations were deleted, the logger was installed later, or the
	// text log was emptied), its older entries come first.
	if cut := r.text.firstStamp(ctx, loc); !cut.IsZero() {
		r.journal = readJournal(ctx, journalBudget, cut, r.an.add)
		if r.journal.sshd > 0 {
			r.cut = cut
		}
	}
	r.text.readAll(ctx, loc, r.an.add)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch {
	case r.text.sshd > 0:
		r.source = "text"
		r.logBase = r.text.files[len(r.text.files)-1].base
		for i := len(r.text.files) - 1; i >= 0; i-- {
			if r.text.files[i].size > 0 {
				r.logBase = r.text.files[i].base
				break
			}
		}
	default:
		// No SSH line in any text log: the journal is the log (or the
		// only one left).
		su := r.an.su
		r.an = newAnalysis()
		r.cut = time.Time{}
		r.journal = readJournal(ctx, journalBudget, time.Time{}, r.an.add)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if r.journal.entries > 0 {
			r.source = "journal"
		}
		for uid, st := range su { // su lines of a text log without SSH lines
			if _, ok := r.an.su[uid]; !ok {
				r.an.su[uid] = st
			}
		}
		if len(r.text.files) > 0 {
			r.logBase = r.text.files[len(r.text.files)-1].base
		}
	}
	r.wtmp = r.utmp("/var/log/wtmp")
	r.btmp = r.utmp("/var/log/btmp")
	if r.source == "" || r.sshdLines() == 0 {
		r.fromUtmp()
	}

	r.guessed()
	r.rootPasswords()
	r.serviceLogins()
	r.suRoot()
	r.summary()
	r.tamper()
	r.notes()
	for i := range r.out {
		f := &r.out[i]
		f.Title, f.Reason, f.Verify, f.Benign = cleanText(f.Title), cleanText(f.Reason), cleanText(f.Verify), cleanText(f.Benign)
		for k, v := range f.Evidence {
			f.Evidence[k] = cleanText(v)
		}
	}
	return r.out, ctx.Err()
}

func (r *run) sshdLines() int {
	n := r.text.sshd
	if r.journal != nil {
		n += r.journal.sshd
	}
	return n
}

// fromUtmp feeds the binary records to the analysis when no log line of
// an SSH server could be read: failed logins from btmp, sessions from
// wtmp. They do not say how a login was authenticated, so what comes out
// of them is graded lower.
func (r *run) fromUtmp() {
	if r.wtmp == nil && r.btmp == nil {
		return
	}
	su := r.an.su
	r.an = newAnalysis()
	r.an.su = su
	r.an.weak = true
	var evs []event
	if r.btmp != nil {
		var prev utRecord
		for _, rec := range r.btmp.recs {
			if rec.zero || !rec.addr.IsValid() || rec.user == "" || rec.sec == 0 {
				continue
			}
			// PAM and sshd each record a failed attempt for an unknown
			// account: count the pair once.
			if rec.pid == prev.pid && rec.user == prev.user && rec.addr == prev.addr && rec.sec-prev.sec < 5 {
				prev = rec
				continue
			}
			prev = rec
			evs = append(evs, event{kind: evFail, t: rec.t, user: rec.user, addr: rec.addr, method: "unknown", n: 1})
		}
	}
	if r.wtmp != nil {
		for _, rec := range r.wtmp.recs {
			if rec.typ == utUser && rec.addr.IsValid() && rec.user != "" && rec.sec != 0 {
				evs = append(evs, event{kind: evAccept, t: rec.t, user: rec.user, addr: rec.addr, method: "unknown", n: 1})
			}
		}
	}
	if len(evs) == 0 {
		return
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].t.Before(evs[j].t) })
	for _, e := range evs {
		r.an.add(e)
	}
	r.source = "utmp"
}

// inJournal reports whether an event at time t was read from the journal.
func (r *run) inJournal(t time.Time) bool {
	return r.source == "journal" || r.source == "text" && !r.cut.IsZero() && t.Before(r.cut)
}

// countThenAccepted ends a pipeline of one address's lines: it prints the
// accepted logins and the number of refused attempts, however many
// thousand refusals surround the login.
const countThenAccepted = `awk '/Accepted/ {print} /Failed/ {n++} END {print n+0, "failed attempts"}' | tail -n 30`

const journalSSH = "journalctl --no-pager -o short-iso _COMM=sshd + _COMM=sshd-session + _COMM=sshd-auth"

// grep returns a command that shows the log lines mentioning an address;
// t is the time of the login the finding is about.
func (r *run) grep(addr netip.Addr, t time.Time) string {
	a := addr.String()
	switch {
	case r.inJournal(t):
		return journalSSH + " | grep -F -e " + check.Quote("from "+a+" ") + " | " + countThenAccepted
	case r.source == "text":
		return "zgrep -a -h -F -e " + check.Quote("from "+a+" ") + " " + r.logBase + "* | " + countThenAccepted
	}
	return "lastb -i -F | grep -F -e " + check.Quote(a) + " | tail -n 20; last -i -F | grep -F -e " + check.Quote(a)
}

func (r *run) grepUser(user string, t time.Time) string {
	switch {
	case r.inJournal(t):
		return journalSSH + " | grep -F -e " + check.Quote(" for "+user+" from ") + " | grep Accepted | tail -n 40"
	case r.source == "text":
		return "zgrep -a -h -F -e " + check.Quote(" for "+user+" from ") + " " + r.logBase + "* | grep -a Accepted | tail -n 40"
	}
	return "last -i -F " + check.Quote(user) + " | head -n 40"
}

func (r *run) sourceName() string {
	switch r.source {
	case "text":
		if !r.cut.IsZero() {
			return r.logBase + " and its rotated files, and the systemd journal for the time before " + stamp16(r.cut)
		}
		return r.logBase + " and its rotated files"
	case "journal":
		return "the systemd journal"
	case "utmp":
		return "/var/log/wtmp and /var/log/btmp"
	}
	return "nothing"
}

// sourceAt names the record an event at time t was read from.
func (r *run) sourceAt(t time.Time) string {
	switch {
	case r.source == "text" && r.inJournal(t):
		return "the systemd journal (it reaches further back than " + r.logBase + ")"
	case r.source == "text":
		return r.logBase + " and its rotated files"
	}
	return r.sourceName()
}

// guessed reports addresses that guessed passwords and then logged in.
func (r *run) guessed() {
	type hit struct {
		addr netip.Addr
		s    *addrState
	}
	var hits []hit
	for a, s := range r.an.addrs {
		if len(s.succ) > 0 || s.earlyHit() && !r.an.weak {
			hits = append(hits, hit{a, s})
		}
	}
	newest := func(s *addrState) time.Time {
		if len(s.succ) > 0 {
			return s.succ[len(s.succ)-1].t
		}
		return s.early.t
	}
	sort.Slice(hits, func(i, j int) bool {
		ti, tj := newest(hits[i].s), newest(hits[j].s)
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return hits[i].addr.Less(hits[j].addr)
	})
	if len(hits) > maxBruteFindings {
		r.ctx.Note("login-records: %d addresses that guessed passwords also logged in; the %d with the newest logins are reported", len(hits), maxBruteFindings)
		hits = hits[:maxBruteFindings]
	}
	for _, h := range hits {
		s := h.s
		// before: the login came first and the guessing was recognised
		// afterwards (the address went on trying other names).
		before := len(s.succ) == 0
		first := s.early
		if !before {
			first = s.succ[0]
		}
		r.reported[h.addr] = true
		var accounts []string
		seen := map[string]bool{}
		for _, x := range append([]success{s.early}, s.succ...) {
			if x.user != "" && !seen[x.user] {
				seen[x.user] = true
				accounts = append(accounts, show(x.user))
			}
		}
		how := fmt.Sprintf("%d failed password attempts", first.failed)
		switch s.why {
		case "names":
			how = fmt.Sprintf("%d failed password attempts for %d different account names", first.failed, len(s.names))
		case "invalid":
			how = fmt.Sprintf("attempts for %d account names that do not exist (%d failed passwords)", len(s.invalid), first.failed)
		case "streak":
			how = fmt.Sprintf("%d failed password attempts since %s without a single login in between", first.failed, stamp16(s.firstFail))
		}
		const benign = "A person or a script of yours that kept trying an old password (a backup job, a monitoring probe, a deploy tool) and logged in after the password was corrected, or a security scanner you ran from an address you also log in from. If you do not know the address, treat the account as taken over: change its password, look at what it did, and check the other findings."
		f := check.Finding{
			Key:      "guessed:" + netName(h.addr),
			Attack:   []string{"T1110", "T1078"},
			Severity: check.Suspicious,
			Title:    fmt.Sprintf("Password guessing from %s succeeded: logged in as %s at %s", netName(h.addr), show(first.user), stamp16(first.t)),
			Reason: fmt.Sprintf("This address made %s and then logged in with a password as %s. That is what a guessed password looks like in the log: many refusals, then one acceptance from the same address.",
				how, show(first.user)),
			Verify: r.grep(first.addr, first.t),
			Benign: benign,
			Evidence: map[string]string{
				"address":         first.addr.String(),
				"failed_attempts": strconv.Itoa(s.fails),
				"most_in_24h":     strconv.Itoa(s.peak),
				"names_tried":     nameList(s.names),
				"first_failure":   stamp16(s.firstFail),
				"first_login":     stamp16(first.t) + " as " + show(first.user) + " (" + first.method + ")",
				"logins_after":    strconv.Itoa(s.nSucc),
				"accounts":        strings.Join(accounts, ", "),
				"source":          r.sourceAt(first.t),
			},
		}
		if len(s.names) >= maxNamesKept {
			f.Evidence["names_tried"] += " (and more)"
		}
		if h.addr.Is6() && !h.addr.IsLoopback() {
			// The command in "check" shows the one address that logged in.
			f.Evidence["network"] = netName(h.addr)
			f.Reason += fmt.Sprintf(" (IPv6 addresses of one /64 network are counted together, because one machine can use any address in it: here %s; the login came from %s.)", netName(h.addr), first.addr)
		}
		if before {
			f.Title = fmt.Sprintf("Address %s logged in as %s with a password at %s and guessed at other accounts", netName(h.addr), show(first.user), stamp16(first.t))
			f.Reason = fmt.Sprintf("This address logged in with a password as %s and afterwards tried passwords for at least %d other account names (%d failed attempts in all). Guessing tools try one password after another for a list of names and do not stop at the one that works; a person who knows a password has no reason to try other names.",
				show(first.user), guessNames, s.fails)
			f.Evidence["logins_before"] = strconv.Itoa(s.nEarly)
			f.Evidence["guessing_seen"] = stamp16(s.namesAt)
			if s.namesAt.Sub(first.t) > midRun {
				// Not one run: the login and the guessing are far apart
				// and may have nothing to do with each other.
				f.Severity = check.Review
				f.Reason += " Here the guessing came more than an hour after the login, so the two may be unrelated."
			}
		}
		switch {
		case r.an.weak:
			f.Severity = check.Review
			f.Title = fmt.Sprintf("Address %s had many failed logins and later a session as %s at %s", netName(h.addr), show(first.user), stamp16(first.t))
			f.Reason = fmt.Sprintf("The failed-login record (btmp) holds %d failed attempts from this address, and the login record (wtmp) a session from it afterwards. No log line of the SSH server could be read, so whether that login used a password or a key is not known.", first.failed)
		case !external(h.addr):
			// Behind a proxy, a jump host or a port forward every client
			// has the same internal address: the guesses and the login
			// may be different people.
			f.Severity = check.Review
			f.Benign = "The address is an internal one. If connections reach this server through a proxy, a jump host, a VPN gateway or a forwarded container port, everyone arrives from that address, and the guesses and the login may be different clients. Otherwise a machine in your own network guessed its way in: " + benign
		}
		r.out = append(r.out, f)
	}
}

// isRoot reports whether an account name is a UID 0 account.
func (r *run) isRoot(name string) bool {
	if u, ok := r.users[name]; ok {
		return u.UID == 0
	}
	return name == "root"
}

// rootPasswords reports password logins of root from internet addresses.
func (r *run) rootPasswords() {
	if r.an.weak {
		return
	}
	type hit struct {
		k  acceptKey
		sp *span
	}
	var hits []hit
	for k, sp := range r.an.pwLogins {
		if r.isRoot(k.user) && external(k.addr) && !r.reported[netKey(k.addr)] {
			hits = append(hits, hit{k, sp})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if !hits[i].sp.last.Equal(hits[j].sp.last) {
			return hits[i].sp.last.After(hits[j].sp.last)
		}
		return hits[i].k.addr.Less(hits[j].k.addr)
	})
	if len(hits) > maxRootFindings {
		r.ctx.Note("login-records: root logged in with a password from %d internet addresses; the %d newest are reported", len(hits), maxRootFindings)
		hits = hits[:maxRootFindings]
	}
	for _, h := range hits {
		times := "once"
		if h.sp.count > 1 {
			times = fmt.Sprintf("%d times", h.sp.count)
		}
		key := "root-password:" + h.k.addr.String()
		if h.k.user != "root" {
			key += ":" + h.k.user
		}
		r.out = append(r.out, check.Finding{
			Key:      key,
			Attack:   []string{"T1078", "T1021.004"},
			Severity: check.Review,
			Title:    fmt.Sprintf("%s logged in with a password from %s (%s, last %s)", show(h.k.user), h.k.addr, times, stamp16(h.sp.last)),
			Reason:   "The administrator account was entered with a password from an internet address. Guessing programs try root's password on every reachable server all day; if this address is not yours, one of them may have found it.",
			Verify:   r.grep(h.k.addr, h.sp.last),
			Benign:   "You, logging in as root with its password from home, the office or another server. If so, consider SSH keys and \"PermitRootLogin prohibit-password\"; then this cannot happen by guessing.",
			Evidence: map[string]string{
				"address": h.k.addr.String(),
				"account": show(h.k.user),
				"logins":  strconv.Itoa(h.sp.count),
				"first":   stamp16(h.sp.first),
				"last":    stamp16(h.sp.last),
				"source":  r.sourceName(),
			},
		})
	}
}

// serviceLogins reports password logins of system accounts.
func (r *run) serviceLogins() {
	if r.an.weak || !r.haveU {
		return
	}
	type agg struct {
		span
		addrs []netip.Addr
	}
	by := map[string]*agg{}
	for k, sp := range r.an.pwLogins {
		u, ok := r.users[k.user]
		if !ok || u.UID == 0 || !(u.UID < r.uidMin || u.UID == 65534) {
			continue
		}
		a := by[k.user]
		if a == nil {
			a = &agg{span: span{first: sp.first, last: sp.last}}
			by[k.user] = a
		}
		a.count += sp.count
		if sp.first.Before(a.first) {
			a.first = sp.first
		}
		if sp.last.After(a.last) {
			a.last = sp.last
		}
		a.addrs = append(a.addrs, k.addr)
	}
	names := make([]string, 0, len(by))
	for n := range by {
		names = append(names, n)
	}
	sort.Strings(names)
	for i, name := range names {
		if i >= maxBruteFindings {
			r.ctx.Note("login-records: %d system accounts logged in with a password; %d are reported", len(names), maxBruteFindings)
			break
		}
		a, u := by[name], r.users[name]
		f := check.Finding{
			Key:      "service-login:" + name,
			Attack:   []string{"T1078", "T1021.004"},
			Severity: check.Suspicious,
			Title:    fmt.Sprintf("System account %s logged in over SSH with a password (last %s)", show(name), stamp16(a.last)),
			Reason: fmt.Sprintf("%s (UID %d, shell %s) is an account for a service, not for a person: nobody logs in as it. A password login means it was given a password, or a weak one was guessed. Even without a shell, such a login can forward network connections through this server.",
				show(name), u.UID, show(u.Shell)),
			Verify: r.grepUser(name, a.last),
			Benign: "An account you use for file transfer (SFTP) or administration although it has a system UID.",
			Evidence: map[string]string{
				"account":   show(name),
				"uid":       strconv.Itoa(u.UID),
				"shell":     show(u.Shell),
				"logins":    strconv.Itoa(a.count),
				"first":     stamp16(a.first),
				"last":      stamp16(a.last),
				"addresses": addrList(a.addrs),
				"source":    r.sourceName(),
			},
		}
		if u.CanLogin() {
			// postgres, oracle, git: system UIDs with a real shell that
			// some administrators do log in as.
			f.Severity = check.Review
			f.Reason = fmt.Sprintf("%s (UID %d) is a system account with a login shell. Names like this are on every guessing list (postgres, oracle, git, mysql), and service accounts often have weak passwords.", show(name), u.UID)
			f.Benign = "An administrator who logs in as this account with its password, for example a database administrator as postgres."
		}
		r.out = append(r.out, f)
	}
}

// suRoot reports su to root by accounts that no person works as: any
// account without a login shell, and system accounts with one (postgres,
// git), which are what a broken-into service runs as.
func (r *run) suRoot() {
	if !r.haveU {
		return
	}
	uids := make([]int, 0, len(r.an.su))
	for uid := range r.an.su {
		uids = append(uids, uid)
	}
	sort.Ints(uids)
	for _, uid := range uids {
		st := r.an.su[uid]
		u, ok := r.byUID[uid]
		system := uid < r.uidMin || uid == 65534
		if !ok || uid == 0 || u.CanLogin() && !system {
			continue // root itself, a person, or an account that no longer exists
		}
		pattern := `session opened for user root.*uid=` + strconv.Itoa(uid) + `\)|authentication failure.* uid=` + strconv.Itoa(uid) + ` .*user=root`
		verify := "zgrep -a -h -E -e " + check.Quote(`su(\[[0-9]+\])?: .*(`+pattern+`)`) + " " + r.logBase + "* | tail -n 20"
		if r.inJournal(st.last) {
			verify = "journalctl --no-pager -o short-iso _COMM=su | grep -E -e " + check.Quote(pattern) + " | tail -n 20"
		} else if r.logBase == "" {
			verify = "grep -a -h -E 'session opened for user root|authentication failure' /var/log/auth.log* /var/log/secure* | grep -a ' su' | tail -n 20"
		}
		f := check.Finding{
			Key:      "su-root:" + u.Name,
			Attack:   []string{"T1078"},
			Severity: check.Suspicious,
			Title:    fmt.Sprintf("Service account %s became root with su (last %s)", show(u.Name), stamp16(st.last)),
			Reason: fmt.Sprintf("%s (UID %d) has no login shell: no person works as it. Something running as this account, typically a web application or database that was broken into, ran su and knew root's password (or su has been changed to let it in).",
				show(u.Name), uid),
			Verify: verify,
			Benign: "A maintenance script of yours that runs as this account and calls su with root's password. That is rare and worth replacing.",
			Evidence: map[string]string{
				"account": show(u.Name),
				"uid":     strconv.Itoa(uid),
				"shell":   show(u.Shell),
				"times":   strconv.Itoa(st.count),
				"refused": strconv.Itoa(st.refused),
				"first":   stamp16(st.first),
				"last":    stamp16(st.last),
			},
		}
		switch {
		case st.count == 0 && u.CanLogin():
			continue // a wrong password typed by whoever works as postgres
		case st.count == 0:
			// Tried and refused: nothing was gained, but the account has
			// no business running su at all.
			f.Key = "su-refused:" + u.Name
			f.Severity = check.Review
			f.Title = fmt.Sprintf("Service account %s tried to become root with su and was refused (%d %s, last %s)", show(u.Name), st.refused, plural(st.refused, "time", "times"), stamp16(st.last))
			f.Reason = fmt.Sprintf("%s (UID %d) has no login shell: no person works as it. Something running as this account ran su for root and gave a wrong password. That is what an intruder inside a web application or database does when trying root passwords.", show(u.Name), uid)
			f.Benign = "You, after switching to this account by hand (\"su -s /bin/sh " + u.Name + "\") and then typing su."
		case u.CanLogin():
			f.Severity = check.Review
			f.Title = fmt.Sprintf("System account %s became root with su (last %s)", show(u.Name), stamp16(st.last))
			f.Reason = fmt.Sprintf("%s (UID %d) is the account of a service, with a login shell. Whoever ran su as it knew root's password: an administrator who works as this account, or an intruder who got in through the service and guessed or found the password.", show(u.Name), uid)
			f.Benign = "An administrator who logs in or switches to this account (a database administrator as postgres) and then uses su to become root."
		}
		r.out = append(r.out, f)
	}
}

// summary lists, per account, the successful logins: a listing without
// judgement, with a key that does not change from run to run.
func (r *run) summary() {
	names := make([]string, 0, len(r.an.accts))
	for n := range r.an.accts {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := r.an.accts[names[i]], r.an.accts[names[j]]
		if !a.last.Equal(b.last) {
			return a.last.After(b.last)
		}
		return names[i] < names[j]
	})
	if len(names) > maxSummary {
		r.ctx.Note("login-records: %d accounts have logins; the %d most recent are listed", len(names), maxSummary)
		names = names[:maxSummary]
	}
	for _, name := range names {
		ac := r.an.accts[name]
		nAddr := len(ac.addrs) + ac.more
		what := "SSH logins"
		if r.an.weak {
			what = "sessions in wtmp"
		}
		if ac.count == 1 {
			what = strings.TrimSuffix(what, "s")
			if r.an.weak {
				what = "session in wtmp"
			}
		}
		title := fmt.Sprintf("%s: %d %s from %d %s, latest %s", show(name), ac.count, what, nAddr, plural(nAddr, "address", "addresses"), stamp16(ac.last))
		if ac.lastAddr.IsValid() {
			title += " from " + ac.lastAddr.String()
		}
		var meth []string
		for m, n := range ac.byMethod {
			meth = append(meth, fmt.Sprintf("%s %d", m, n))
		}
		sort.Strings(meth)
		type av struct {
			a  netip.Addr
			sp *span
		}
		var as []av
		for a, sp := range ac.addrs {
			as = append(as, av{a, sp})
		}
		sort.Slice(as, func(i, j int) bool {
			if !as[i].sp.last.Equal(as[j].sp.last) {
				return as[i].sp.last.After(as[j].sp.last)
			}
			return as[i].a.Less(as[j].a)
		})
		var shown []string
		for i, x := range as {
			if i >= maxShownAddrs {
				shown = append(shown, fmt.Sprintf("and %d more", nAddr-maxShownAddrs))
				break
			}
			shown = append(shown, fmt.Sprintf("%s (%d, last %s)", x.a, x.sp.count, stamp16(x.sp.last)))
		}
		r.out = append(r.out, check.Finding{
			Key:      "logins:" + name,
			Attack:   []string{"T1078", "T1021.004"},
			Severity: check.Info,
			Title:    title,
			Reason:   "Successful logins of this account in the records that were read. Listed without judgement, so you can see at a glance whether the addresses are yours.",
			Verify:   r.grepUser(name, ac.last),
			Evidence: map[string]string{
				"account":   show(name),
				"logins":    strconv.Itoa(ac.count),
				"methods":   strings.Join(meth, ", "),
				"addresses": strings.Join(shown, "; "),
				"source":    r.sourceName(),
			},
		})
	}
}

// notes says what could not be read and what was left out.
func (r *run) notes() {
	ctx := r.ctx
	if n := len(r.text.denied); n > 0 {
		ctx.Note("login-records: could not read %s (permission denied); run as root to check the login logs", strings.Join(headOf(r.text.denied, 4), ", "))
	}
	if r.text.capped {
		limit := maxTextFull
		if !ctx.Full {
			limit = maxTextQuick
		}
		ctx.Note("login-records: the text logs are larger than %d MB; only the newest %d MB were read (oldest line read: %s)", limit>>20, limit>>20, stamp16(r.text.oldest))
	}
	if r.text.zoneless && !r.zoneOK {
		ctx.Note("login-records: the log has time stamps without a time zone and /etc/localtime could not be read; times are shown as if the log were in UTC")
	}
	if j := r.journal; j != nil {
		if len(j.denied) > 0 {
			ctx.Note("login-records: could not read the journal in %s (permission denied); run as root to check the login logs", strings.Join(headOf(j.denied, 3), ", "))
		}
		if j.capped {
			ctx.Note("login-records: the journal is larger than the read limit; only its newest files were read (oldest entry read: %s)", stamp16(j.oldest))
		}
	}
	if r.an.dropped > 0 {
		ctx.Note("login-records: more than %d source addresses in the logs; %d lines of further addresses were not followed", maxAddrs, r.an.dropped)
	}
	switch {
	case r.source == "" && len(r.text.denied) == 0 && (r.journal == nil || len(r.journal.denied) == 0):
		ctx.Note("login-records: no login lines found: no SSH server lines in /var/log/auth.log or /var/log/secure, none in the systemd journal, and no remote logins in wtmp or btmp (normal for a fresh system or a container)")
	case r.source == "utmp":
		ctx.Note("login-records: no SSH server lines in the text logs or the journal; failed and successful logins were taken from btmp and wtmp, which do not say whether a password was used")
	case r.source != "":
		ctx.Note("login-records: read %s: %d failed password attempts from %d %s, %d accepted logins", r.sourceName(), r.an.failures, r.an.refused, plural(r.an.refused, "address", "addresses"), r.an.accepts)
	}
}

// --- small helpers -----------------------------------------------------------

func headOf(s []string, n int) []string {
	if len(s) > n {
		return append(append([]string(nil), s[:n]...), fmt.Sprintf("and %d more", len(s)-n))
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// show prepares a string from a log line (an account name) for display:
// control characters replaced, length bounded.
func show(s string) string {
	s = cleanText(s)
	if len(s) > 40 {
		s = s[:40] + "..."
	}
	return s
}

func nameList(m map[string]bool) string {
	names := sortedNames(m)
	out := make([]string, 0, maxShownNames+1)
	for i, n := range names {
		if i >= maxShownNames {
			out = append(out, fmt.Sprintf("and %d more", len(names)-maxShownNames))
			break
		}
		out = append(out, show(n))
	}
	return strings.Join(out, ", ")
}

func addrList(as []netip.Addr) string {
	sort.Slice(as, func(i, j int) bool { return as[i].Less(as[j]) })
	out := make([]string, 0, maxShownAddrs+1)
	for i, a := range as {
		if i >= maxShownAddrs {
			out = append(out, fmt.Sprintf("and %d more", len(as)-maxShownAddrs))
			break
		}
		out = append(out, a.String())
	}
	return strings.Join(out, ", ")
}

// cleanText replaces control characters and Unicode direction overrides,
// which could rewrite a terminal line or disguise text, with "?".
func cleanText(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '\t':
			return ' '
		case c < 0x20, c == 0x7f, c >= 0x80 && c < 0xa0, c == 0xfffd:
			return '?'
		case c >= 0x202a && c <= 0x202e, c >= 0x2066 && c <= 0x2069, c == 0x200e, c == 0x200f, c == 0x061c:
			return '?'
		}
		return c
	}, s)
}

// uidMin reads UID_MIN from /etc/login.defs: accounts below it are system
// accounts. 1000 when the file does not say.
func uidMin(root *sysview.Root) int {
	b, err := root.ReadFileLimit("/etc/login.defs", 1<<20)
	if err != nil {
		return 1000
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "UID_MIN" {
			if v, err := strconv.Atoi(f[1]); err == nil && v >= 100 && v <= 60000 {
				return v
			}
		}
	}
	return 1000
}

func isDenied(err error) bool { return errors.Is(err, fs.ErrPermission) }
