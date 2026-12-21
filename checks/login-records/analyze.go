package loginrecords

import (
	"net/netip"
	"sort"
	"time"
)

// Thresholds for "this address was guessing passwords". An address counts
// as guessing once one of these is true:
//
//   - guessFails failed password attempts within guessWindow. People
//     mistype: three tries per connection, a few connections. Twenty in a
//     day is beyond a person with the right password in mind, and far
//     below any guessing run (hundreds to thousands of attempts).
//   - guessNames different account names tried, at any pace. This catches
//     the slow runs that stay under every rate limit.
//   - guessInvalid different names that do not exist. A person may mistype
//     one name, hardly five different ones.
const (
	guessFails   = 20
	guessWindow  = 24 * time.Hour
	guessNames   = 10
	guessInvalid = 5
)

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
	peak       int // most failures within one window
	names      map[string]bool
	invalid    map[string]bool
	firstFail  time.Time
	lastFail   time.Time
	guessingAt time.Time // when a threshold was crossed (zero: never)
	why        string
	succ       []success // password logins after guessingAt
	nSucc      int
}

type success struct {
	t      time.Time
	user   string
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
	count       int
	first, last time.Time
}

type acceptKey struct {
	user string
	addr netip.Addr
}

type analysis struct {
	addrs     map[netip.Addr]*addrState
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
	s := &addrState{names: map[string]bool{}, invalid: map[string]bool{}}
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
		s := a.state(e.addr, true)
		if s == nil {
			return
		}
		if len(s.names) < maxNamesKept {
			s.names[e.user] = true
		}
		if (e.kind == evInvalid || e.invalid) && len(s.invalid) < maxNamesKept {
			s.invalid[e.user] = true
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
			if s.winFails > s.peak {
				s.peak = s.winFails
			}
		}
		if s.guessingAt.IsZero() {
			switch {
			case s.winFails >= guessFails:
				s.guessingAt, s.why = e.t, "fails"
			case len(s.names) >= guessNames:
				s.guessingAt, s.why = e.t, "names"
			case len(s.invalid) >= guessInvalid:
				s.guessingAt, s.why = e.t, "invalid"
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
				if s := a.state(e.addr, false); s != nil && !s.guessingAt.IsZero() {
					s.nSucc += e.n
					if len(s.succ) < maxSucc {
						s.succ = append(s.succ, success{t: e.t, user: e.user, method: e.method, failed: s.fails})
					}
				}
			}
		}
	case evSuRoot:
		st := a.su[e.byUID]
		if st == nil {
			if len(a.su) >= maxAccounts {
				return
			}
			st = &suState{uid: e.byUID, name: e.byName, first: e.t}
			a.su[e.byUID] = st
		}
		st.count += e.n
		st.last = e.t
	}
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
