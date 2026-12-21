package loginrecords

import (
	"net/netip"
	"sort"
	"time"
)

// Thresholds for "this address was guessing passwords". All of them count
// what an address did without logging in: every accepted login from the
// address starts the counts again. A person who mistypes logs in in the
// end, and an address many people share (an office, a campus, a VPN exit)
// has logins between its mistakes; a guessing tool has none until it
// finds a password. An address counts as guessing once one of these is
// true:
//
//   - guessFails failed password attempts within guessWindow. People
//     mistype: three tries per connection, a few connections. Twenty in a
//     day without getting in is beyond a person with the right password in
//     mind, and far below any guessing run (hundreds to thousands).
//   - guessStreak failed attempts at any pace. Tools that stay under the
//     daily number (a few tries a day for weeks, as they do against
//     fail2ban) are caught by this.
//   - guessNames different account names tried.
//   - guessInvalid different names that do not exist. A person may mistype
//     one name, hardly five different ones.
//
// Once an address counts as guessing it stays so: a password login from it
// days later is still reported.
const (
	guessFails   = 20
	guessWindow  = 24 * time.Hour
	guessStreak  = 30
	guessNames   = 10
	guessInvalid = 5
)

// midRun is how soon after a password login an address must have tried
// guessNames other names for the login to count as part of the same run (a
// tool that tries one password for a list of names does not stop at the
// name that worked).
const midRun = time.Hour

const (
	maxAddrs     = 300000 // addresses followed (the rest are counted)
	maxNamesKept = 40     // names remembered per address
	maxSucc      = 5      // successes after guessing remembered per address
	maxAcctAddrs = 200    // addresses remembered per account
	maxAccounts  = 5000
)

// addrState is what is known about one source address.
type addrState struct {
	fails      int // failed password attempts in all
	winStart   time.Time
	winFails   int
	streak     int             // failures since the last accepted login from the address
	peak       int             // most failures within one window
	names      map[string]bool // every name tried (for display)
	invalid    map[string]bool
	runNames   map[string]bool // names tried since the last accepted login
	runInvalid map[string]bool
	namesAt    time.Time // when runNames reached guessNames
	firstFail  time.Time
	lastFail   time.Time
	guessingAt time.Time // when a threshold was crossed (zero: never)
	why        string
	succ       []success // password logins after guessingAt
	nSucc      int
	// The last password login before guessingAt, and how many there
	// were: reported when the address then guesses at account names.
	early  success
	nEarly int
}

// earlyHit reports whether the address logged in with a password and
// afterwards turned out to be guessing at account names.
func (s *addrState) earlyHit() bool {
	return s.nEarly > 0 && !s.namesAt.IsZero()
}

type success struct {
	t      time.Time
	user   string
	addr   netip.Addr
	method string
	failed int // failures counted up to this login
}

// acctState summarises the successful logins of one account.
type acctState struct {
	count    int
	byMethod map[string]int
	addrs    map[netip.Addr]*span
	more     int // addresses beyond maxAcctAddrs
	last     time.Time
	lastAddr netip.Addr
	lastMeth string
}

type span struct {
	first, last time.Time
	count       int
}

// suState is su to root by one uid.
type suState struct {
	uid         int
	name        string
	count       int // sessions opened for root
	refused     int // attempts refused
	first, last time.Time
}

type acceptKey struct {
	user string
	addr netip.Addr
}

type analysis struct {
	addrs     map[netip.Addr]*addrState
	refused   int // addresses with a refused attempt
	dropped   int // events of addresses beyond maxAddrs
	accts     map[string]*acctState
	pwLogins  map[acceptKey]*span // password logins by account and address
	firstSeen map[acceptKey]time.Time
	su        map[int]*suState
	accepts   int
	failures  int
	// weak is true when the events come from wtmp and btmp, which do not
	// say how a login was authenticated.
	weak bool
}

func newAnalysis() *analysis {
	return &analysis{addrs: map[netip.Addr]*addrState{}, accts: map[string]*acctState{}, pwLogins: map[acceptKey]*span{},
		firstSeen: map[acceptKey]time.Time{}, su: map[int]*suState{}}
}

func (a *analysis) state(addr netip.Addr, create bool) *addrState {
	if s, ok := a.addrs[addr]; ok {
		return s
	}
	if !create {
		return nil
	}
	if len(a.addrs) >= maxAddrs {
		a.dropped++
		return nil
	}
	s := &addrState{names: map[string]bool{}, invalid: map[string]bool{}, runNames: map[string]bool{}, runInvalid: map[string]bool{}}
	a.addrs[addr] = s
	return s
}

// add takes one event. Events arrive in time order (per source file, and
// files oldest first); small disorder does not matter.
func (a *analysis) add(e event) {
	if e.n < 1 {
		e.n = 1
	}
	switch e.kind {
	case evFail, evInvalid:
		if !e.addr.IsValid() {
			return
		}
		s := a.state(netKey(e.addr), true)
		if s == nil {
			return
		}
		if s.fails == 0 && len(s.names) == 0 {
			a.refused++
		}
		if len(s.names) < maxNamesKept {
			s.names[e.user] = true
		}
		if len(s.runNames) < maxNamesKept {
			s.runNames[e.user] = true
			if len(s.runNames) == guessNames && s.namesAt.IsZero() {
				s.namesAt = e.t
			}
		}
		if e.kind == evInvalid || e.invalid {
			if len(s.invalid) < maxNamesKept {
				s.invalid[e.user] = true
			}
			if len(s.runInvalid) < maxNamesKept {
				s.runInvalid[e.user] = true
			}
		}
		if e.kind == evFail {
			a.failures += e.n
			s.fails += e.n
			if s.firstFail.IsZero() {
				s.firstFail = e.t
			}
			s.lastFail = e.t
			if s.winStart.IsZero() || e.t.Sub(s.winStart) > guessWindow {
				s.winStart, s.winFails = e.t, 0
			}
			s.winFails += e.n
			s.streak += e.n
			if s.winFails > s.peak {
				s.peak = s.winFails
			}
		}
		if s.guessingAt.IsZero() {
			switch {
			case s.winFails >= guessFails:
				s.guessingAt, s.why = e.t, "fails"
			case len(s.runNames) >= guessNames:
				s.guessingAt, s.why = e.t, "names"
			case len(s.runInvalid) >= guessInvalid:
				s.guessingAt, s.why = e.t, "invalid"
			case s.streak >= guessStreak:
				s.guessingAt, s.why = e.t, "streak"
			}
		}
	case evAccept:
		a.accepts += e.n
		ac := a.accts[e.user]
		if ac == nil {
			if len(a.accts) >= maxAccounts {
				return
			}
			ac = &acctState{byMethod: map[string]int{}, addrs: map[netip.Addr]*span{}}
			a.accts[e.user] = ac
		}
		ac.count += e.n
		ac.byMethod[e.method] += e.n
		if !e.t.Before(ac.last) {
			ac.last, ac.lastAddr, ac.lastMeth = e.t, e.addr, e.method
		}
		if e.addr.IsValid() {
			sp := ac.addrs[e.addr]
			if sp == nil {
				if len(ac.addrs) >= maxAcctAddrs {
					ac.more++
				} else {
					sp = &span{first: e.t}
					ac.addrs[e.addr] = sp
				}
			}
			if sp != nil {
				sp.count += e.n
				sp.last = e.t
			}
			k := acceptKey{e.user, e.addr}
			if _, ok := a.firstSeen[k]; !ok && len(a.firstSeen) < maxAddrs {
				a.firstSeen[k] = e.t
			}
			if passwordLike(e.method) || a.weak {
				sp := a.pwLogins[k]
				if sp == nil && len(a.pwLogins) < maxAddrs {
					sp = &span{first: e.t}
					a.pwLogins[k] = sp
				}
				if sp != nil {
					sp.count += e.n
					sp.last = e.t
				}
				// The address is followed from its first password login
				// on, so that guessing which starts afterwards is seen.
				if s := a.state(netKey(e.addr), !a.weak); s != nil {
					x := success{t: e.t, user: e.user, addr: e.addr, method: e.method, failed: s.fails}
					if s.guessingAt.IsZero() {
						s.early, s.nEarly = x, s.nEarly+e.n
					} else {
						s.nSucc += e.n
						if len(s.succ) < maxSucc {
							s.succ = append(s.succ, x)
						}
					}
				}
			}
			if s := a.state(netKey(e.addr), false); s != nil && s.namesAt.IsZero() {
				// Someone got in from this address: what was refused
				// before is put down to mistakes, and counting starts
				// again. (Not once the address has tried guessNames
				// names in one go: that is decided.)
				s.streak, s.winFails, s.winStart = 0, 0, time.Time{}
				if s.guessingAt.IsZero() {
					clear(s.runNames)
					clear(s.runInvalid)
				}
			}
		}
	case evSuRoot, evSuFail:
		st := a.su[e.byUID]
		if st == nil {
			if len(a.su) >= maxAccounts {
				return
			}
			st = &suState{uid: e.byUID, name: e.byName, first: e.t}
			a.su[e.byUID] = st
		}
		if e.kind == evSuFail {
			st.refused += e.n
		} else {
			st.count += e.n
		}
		st.last = e.t
	}
}

// netKey is what failures and logins are counted under: the address
// itself for IPv4, and the /64 network for IPv6. One IPv6 customer or
// machine has a whole /64 (or more) to itself, and a guessing tool can use a
// new address from it for every attempt.
func netKey(a netip.Addr) netip.Addr {
	if a.Is6() && !a.IsLoopback() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// netName shows a netKey: "203.0.113.5", "2001:db8:1:2::/64".
func netName(k netip.Addr) string {
	if k.Is6() && !k.IsLoopback() {
		return k.String() + "/64"
	}
	return k.String()
}

// cgnat is the shared address space of carrier-grade NAT (RFC 6598), which
// VPN products such as Tailscale also use: not an address from the open
// internet.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// external reports whether addr is an address of the open internet: not
// loopback, not a private or link-local range.
func external(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	return !(addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() ||
		addr.IsMulticast() || cgnat.Contains(addr))
}

func sortedNames(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func stamp16(t time.Time) string {
	if t.IsZero() {
		return "unknown time"
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}
