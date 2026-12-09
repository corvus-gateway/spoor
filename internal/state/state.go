// Package state keeps spoor's files: the accepted baseline (signed), the
// last scan, and the key used to sign the baseline.
//
// Layout (defaults):
//
//	/etc/spoor/config.toml        settings written by `spoor enable`
//	/etc/spoor/spoor.key          ed25519 seed signing the baseline (0600)
//	/var/lib/spoor/baseline.json  accepted findings
//	/var/lib/spoor/baseline.sig   signature of baseline.json
//	/var/lib/spoor/last-scan.json result of the last full scan
//	/var/lib/spoor/alerts.json    findings already notified (watcher)
package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
)

// Default locations.
const (
	DefaultStateDir  = "/var/lib/spoor"
	DefaultConfigDir = "/etc/spoor"
)

// Dirs locates spoor's files. Tests point them at temporary directories.
type Dirs struct {
	State  string // /var/lib/spoor
	Config string // /etc/spoor
}

// Default returns the standard locations, overridable with SPOOR_STATE_DIR
// and SPOOR_CONFIG_DIR.
func Default() Dirs {
	d := Dirs{State: DefaultStateDir, Config: DefaultConfigDir}
	if v := os.Getenv("SPOOR_STATE_DIR"); v != "" {
		d.State = v
	}
	if v := os.Getenv("SPOOR_CONFIG_DIR"); v != "" {
		d.Config = v
	}
	return d
}

func (d Dirs) BaselinePath() string { return filepath.Join(d.State, "baseline.json") }
func (d Dirs) SigPath() string      { return filepath.Join(d.State, "baseline.sig") }
func (d Dirs) LastScanPath() string { return filepath.Join(d.State, "last-scan.json") }
func (d Dirs) AlertsPath() string   { return filepath.Join(d.State, "alerts.json") }
func (d Dirs) KeyPath() string      { return filepath.Join(d.Config, "spoor.key") }
func (d Dirs) ConfigPath() string   { return filepath.Join(d.Config, "config.toml") }
func (d Dirs) IOCDir() string       { return filepath.Join(d.Config, "ioc.d") }

// Entry is one accepted finding.
type Entry struct {
	Check       string         `json:"check"`
	Key         string         `json:"key"`
	Title       string         `json:"title"`
	Severity    check.Severity `json:"severity"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	AcceptedAt  time.Time      `json:"accepted_at"`
	Note        string         `json:"note,omitempty"`
}

// Baseline is the set of findings a person has checked and accepted as
// normal.
type Baseline struct {
	Version  int              `json:"version"`
	Host     string           `json:"host"`
	Created  time.Time        `json:"created"`
	Updated  time.Time        `json:"updated"`
	Accepted map[string]Entry `json:"accepted"`
}

// ErrTampered means baseline.json does not match its signature.
var ErrTampered = errors.New("baseline signature does not match: the baseline was changed outside spoor")

// NewBaseline returns an empty baseline.
func NewBaseline(host string, now time.Time) *Baseline {
	return &Baseline{Version: 1, Host: host, Created: now, Updated: now, Accepted: map[string]Entry{}}
}

// LoadBaseline reads and verifies the baseline. A missing baseline returns
// (nil, nil). A signature mismatch returns the parsed baseline together with
// ErrTampered so callers can report it and still decide what to do.
func LoadBaseline(d Dirs) (*Baseline, error) {
	b, err := ReadFileNoFollow(d.BaselinePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var bl Baseline
	if err := json.Unmarshal(b, &bl); err != nil {
		return nil, fmt.Errorf("%s: %w", d.BaselinePath(), err)
	}
	if bl.Accepted == nil {
		bl.Accepted = map[string]Entry{}
	}
	if err := verify(d, b); err != nil {
		return &bl, err
	}
	return &bl, nil
}

// SaveBaseline writes and signs the baseline.
func SaveBaseline(d Dirs, bl *Baseline) error {
	b, err := json.MarshalIndent(bl, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	key, err := loadOrCreateKey(d)
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, b))
	if err := os.MkdirAll(d.State, 0o700); err != nil {
		return err
	}
	if err := WriteFileAtomic(d.BaselinePath(), b, 0o600); err != nil {
		return err
	}
	return WriteFileAtomic(d.SigPath(), []byte(sig+"\n"), 0o600)
}

func verify(d Dirs, b []byte) error {
	sigB, err := os.ReadFile(d.SigPath())
	if err != nil {
		return ErrTampered
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigB)))
	if err != nil {
		return ErrTampered
	}
	key, err := loadKey(d)
	if err != nil {
		return ErrTampered
	}
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), b, sig) {
		return ErrTampered
	}
	return nil
}

func loadKey(d Dirs) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(d.KeyPath())
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: invalid key", d.KeyPath())
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func loadOrCreateKey(d Dirs) (ed25519.PrivateKey, error) {
	k, err := loadKey(d)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(d.Config, 0o755); err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(d.KeyPath(), []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Accept records findings as accepted.
func (bl *Baseline) Accept(fs []check.Finding, now time.Time, note string) {
	for _, f := range fs {
		bl.Accepted[f.ID] = Entry{Check: f.Check, Key: f.Key, Title: f.Title, Severity: f.Severity, Fingerprint: f.Fingerprint, AcceptedAt: now, Note: note}
	}
	bl.Updated = now
}

// Revoke removes accepted IDs; it returns how many were present.
func (bl *Baseline) Revoke(ids []string) int {
	n := 0
	for _, id := range ids {
		if _, ok := bl.Accepted[id]; ok {
			delete(bl.Accepted, id)
			n++
		}
	}
	return n
}

// Split separates findings into those still to report and those accepted.
// An accepted finding whose fingerprint changed is reported again, with
// evidence "changed_since_accept".
func (bl *Baseline) Split(fs []check.Finding) (active, accepted []check.Finding) {
	if bl == nil {
		return fs, nil
	}
	for _, f := range fs {
		e, ok := bl.Accepted[f.ID]
		if !ok {
			active = append(active, f)
			continue
		}
		if e.Fingerprint != "" && e.Fingerprint != f.Fingerprint {
			if f.Evidence == nil {
				f.Evidence = map[string]string{}
			}
			f.Evidence["changed_since_accept"] = e.AcceptedAt.Format(time.RFC3339)
			active = append(active, f)
			continue
		}
		accepted = append(accepted, f)
	}
	return active, accepted
}

// IDs returns the accepted IDs sorted.
func (bl *Baseline) IDs() []string {
	out := make([]string, 0, len(bl.Accepted))
	for id := range bl.Accepted {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// WriteFileAtomic writes via a temporary file and rename.
//
// Running as root, it refuses to write into a directory another user can
// change (see CheckDir). The temporary file is created exclusively and
// renamed over p, so a link planted at p is replaced, never followed.
func WriteFileAtomic(p string, b []byte, mode os.FileMode) error {
	if err := CheckDir(filepath.Dir(p)); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// SaveJSON writes v as indented JSON atomically (0600).
func SaveJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(p, append(b, '\n'), 0o600)
}

// LoadJSON reads JSON into v. A missing file returns fs.ErrNotExist.
func LoadJSON(p string, v any) error {
	b, err := ReadFileNoFollow(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ReadFileNoFollow reads p, refusing a symbolic link at p: spoor's own
// files are never links, and following one planted there would make root
// read (and possibly show in an error) another file.
func ReadFileNoFollow(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symbolic link; spoor does not follow links for its own files", p)
		}
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// OpenLock opens (creating it 0600) a lock file in a directory that
// passes CheckDir, without following a link at p.
func OpenLock(p string) (*os.File, error) {
	if err := CheckDir(filepath.Dir(p)); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(p, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
}

// ErrInsecureDir means a directory spoor writes to as root can be changed
// by another user: they could replace spoor's files (the alert record,
// the settings) or plant links that make root write elsewhere.
var ErrInsecureDir = errors.New("can be changed by a user other than root")

// Replaced by tests.
var (
	geteuid    = os.Geteuid
	trustedUID = 0
)

// CheckDir verifies, when running as root, that dir and every directory
// above it can only be changed by root: owned by root and not writable by
// group or others (a sticky directory such as /tmp is accepted above dir,
// not as dir itself). The part of dir that does not exist yet is skipped
// (spoor creates it). Not running as root nothing is checked: the files
// are then the user's own.
func CheckDir(dir string) error {
	if geteuid() != 0 {
		return nil
	}
	p := filepath.Clean(dir)
	self := true
	for {
		real, err := filepath.EvalSymlinks(p)
		if err == nil {
			p = real
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p, self = parent, false
	}
	for d, first := p, self; ; d, first = filepath.Dir(d), false {
		st, err := os.Stat(d)
		if err != nil {
			return err
		}
		mode := st.Mode()
		sticky := mode&fs.ModeSticky != 0 && !first
		if uid := statUID(st); (uid != 0 && uid != trustedUID) || (mode&0o022 != 0 && !sticky) {
			return fmt.Errorf("%s %w (fix: sudo chown root:root %s && sudo chmod go-w %s)", d, ErrInsecureDir, d, d)
		}
		if parent := filepath.Dir(d); parent == d {
			return nil
		}
	}
}
