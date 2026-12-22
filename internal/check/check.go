// Package check defines what a spoor check is and what it reports.
//
// A check looks at one place where intruders leave traces (MITRE ATT&CK
// persistence, defense evasion, ...) and returns findings. A check never
// changes the system it looks at. It reads everything through Context, so
// the same code works on the running system ("/") and on an offline disk
// mounted somewhere else (--root /mnt/disk).
package check

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
	"github.com/corvus-gateway/spoor/ioc"
)

// Severity is the grade of a finding. Higher is worse.
type Severity int

const (
	// Info is a listing without a judgement (open ports, login accounts).
	Info Severity = iota
	// Review may be normal, but a person should look at it.
	Review
	// Suspicious rarely happens on a normally run server.
	Suspicious
	// Malicious matches a known malicious indicator.
	Malicious
)

// String returns the stable machine name used in JSON and config.
func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Review:
		return "review"
	case Suspicious:
		return "suspicious"
	case Malicious:
		return "malicious"
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// ParseSeverity is the inverse of String.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return Info, nil
	case "review":
		return Review, nil
	case "suspicious":
		return Suspicious, nil
	case "malicious":
		return Malicious, nil
	}
	return Info, fmt.Errorf("unknown severity %q (info, review, suspicious, malicious)", s)
}

// MarshalText makes severities appear as names in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses a severity name.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Tier says how often the background watcher runs a check.
type Tier int

const (
	// TierFile checks run when one of their Watch paths changes (inotify),
	// and in every full scan.
	TierFile Tier = iota
	// TierQuick checks are cheap enough to run every minute (processes,
	// sockets, kernel modules).
	TierQuick
	// TierDaily checks are expensive (hashing every package file, walking
	// the whole file system) and run once a day and on `spoor scan`.
	TierDaily
)

func (t Tier) String() string {
	switch t {
	case TierFile:
		return "file"
	case TierQuick:
		return "quick"
	case TierDaily:
		return "daily"
	}
	return "unknown"
}

// Meta describes a check. It is static: the same value every call.
type Meta struct {
	// ID is a short kebab-case name, unique among checks ("cron").
	ID string
	// Title is a short English description ("Cron jobs").
	Title string
	// Attack lists MITRE ATT&CK technique IDs ("T1053.003").
	Attack []string
	// Tier says how often the watcher runs the check.
	Tier Tier
	// Watch lists guest paths or glob patterns whose change should re-run
	// the check (TierFile). "~" at the start means every home directory
	// ("~/.ssh/authorized_keys"). Directories are watched for new entries.
	Watch []string
	// NeedsProc is true when the check reads live processes, sockets or
	// kernel modules. Such checks are skipped when no process view is
	// available (offline disk without --proc).
	NeedsProc bool
}

// Check is one detection. Implementations live in checks/<id>/ and register
// themselves with Register from an init function.
type Check interface {
	Meta() Meta
	// Run looks at the system and returns findings. It must not modify the
	// system. Errors that only affect one item should be skipped (or noted
	// with ctx.Note), not returned; return an error only when the check as a
	// whole could not run.
	Run(ctx *Context) ([]Finding, error)
}

// Finding is one thing a person should know about.
type Finding struct {
	// ID is stable across runs for the same trace: CheckID + "-" + 8 hex
	// characters derived from Key. It is what `spoor accept` takes.
	ID string `json:"id"`
	// Check is the check ID.
	Check string `json:"check"`
	// Severity is the grade.
	Severity Severity `json:"severity"`
	// Key identifies the trace within the check (a path, "user:bob",
	// "pid-exe:/tmp/x"). It must not contain secrets. It is hashed into ID.
	Key string `json:"key"`
	// Title is one line saying what was found, in plain words.
	Title string `json:"title"`
	// Reason says why this is suspicious, in one or two plain sentences.
	Reason string `json:"reason"`
	// Verify is a shell command the user can run to look themselves.
	Verify string `json:"verify,omitempty"`
	// Benign is the most common legitimate cause, so a beginner is not
	// alarmed by something normal.
	Benign string `json:"benign,omitempty"`
	// Attack lists ATT&CK technique IDs. Defaults to the check's Meta.Attack.
	Attack []string `json:"attack,omitempty"`
	// Path is the file involved, if any (guest path, as seen on the scanned
	// system).
	Path string `json:"path,omitempty"`
	// PID is the process involved, if any.
	PID int `json:"pid,omitempty"`
	// Evidence holds short facts (owner package, hash, line). Never put
	// password hashes, private keys or file contents beyond one line here:
	// evidence is sent in notifications.
	Evidence map[string]string `json:"evidence,omitempty"`
	// Fingerprint changes when the trace changes in a way that matters (for
	// example a file's hash). An accepted finding whose fingerprint changes
	// is reported again. Empty means "never changes".
	Fingerprint string `json:"fingerprint,omitempty"`
	// Related lists the IDs of findings of other checks in the same scan
	// that concern the same object (the same file or process). The scan
	// runner fills it after all checks ran; checks leave it empty. It is
	// not part of the finding's identity: ID, Key and Fingerprint do not
	// depend on it.
	Related []string `json:"related,omitempty"`
}

// MakeID derives the stable finding ID from a check ID and a key.
func MakeID(checkID, key string) string {
	sum := sha256.Sum256([]byte(checkID + "\x00" + key))
	return checkID + "-" + hex.EncodeToString(sum[:4])
}

// HashString is a short helper for fingerprints.
func HashString(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// Normalize fills ID, Check and Attack from the check's metadata. The scan
// runner calls it for every finding, so checks need not.
func (f *Finding) Normalize(m Meta) {
	if f.Check == "" {
		f.Check = m.ID
	}
	if f.Key == "" {
		f.Key = f.Path
	}
	if f.ID == "" {
		f.ID = MakeID(f.Check, f.Key)
	}
	if len(f.Attack) == 0 {
		f.Attack = append([]string(nil), m.Attack...)
	}
}

// Context is everything a check may read.
type Context struct {
	context.Context

	// Root gives read access to the scanned file system.
	Root *sysview.Root
	// Proc gives access to live processes, sockets and modules. Nil when
	// the scan has no process view (offline disk); checks with
	// Meta.NeedsProc are then skipped by the runner.
	Proc *sysview.Proc
	// Pkg is the package database of the scanned system. Never nil; when no
	// supported package manager was found it is pkgdb.None, whose Known()
	// is false. Checks must not report "not owned by any package" when
	// Pkg.Known() is false.
	Pkg pkgdb.DB
	// IOC holds known-bad hashes, pool domains and ports. Never nil.
	IOC *ioc.DB
	// Now is the scan time.
	Now time.Time
	// Full is true for a full scan (spoor scan, daily timer) and false for
	// the watcher's quick re-runs.
	Full bool
	// Workers bounds parallel work inside a check (hashing).
	Workers int

	mu    sync.Mutex
	notes []string
}

// Note records a remark that is not a finding (a file that could not be
// read, a feature that was unavailable). Notes appear in verbose output and
// in JSON; the report also lists the ones that say something was not looked
// at ("could not read ...", "... were not checked") before its summary.
func (c *Context) Note(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.notes = append(c.notes, fmt.Sprintf(format, args...))
}

// Notes returns the recorded notes.
func (c *Context) Notes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.notes...)
}

var (
	regMu    sync.Mutex
	registry = map[string]Check{}
)

// Register adds a check. It panics on duplicate IDs, which is a programming
// error caught by the tests.
func Register(c Check) {
	regMu.Lock()
	defer regMu.Unlock()
	id := c.Meta().ID
	if id == "" {
		panic("check: empty ID")
	}
	if _, dup := registry[id]; dup {
		panic("check: duplicate ID " + id)
	}
	registry[id] = c
}

// All returns the registered checks sorted by ID.
func All() []Check {
	regMu.Lock()
	defer regMu.Unlock()
	out := make([]Check, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta().ID < out[j].Meta().ID })
	return out
}

// Get returns the check with the given ID.
func Get(id string) (Check, bool) {
	regMu.Lock()
	defer regMu.Unlock()
	c, ok := registry[id]
	return c, ok
}

// Quote returns s quoted for a POSIX shell, for use in Finding.Verify
// commands built from paths an intruder may have chosen ("x; rm -rf /").
// Plain paths are returned unchanged so commands stay readable.
func Quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+:@%=,") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}
