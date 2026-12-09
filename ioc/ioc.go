// Package ioc holds public indicators of compromise: hashes of known
// malicious Linux files, cryptocurrency mining pool domains and ports.
//
// The lists live in data/ and are compiled into the binary. Every data file
// starts with a header naming its source and license; entries whose
// redistribution rights are unclear are not included (see data/README.md).
// Users can add their own lists in /etc/spoor/ioc.d/ (same formats).
package ioc

import (
	"bufio"
	"bytes"
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

//go:embed data
var builtin embed.FS

// Hash is a known malicious file.
type Hash struct {
	SHA256 string
	Family string // "Kinsing", "XMRig (miner)", ...
	Source string // list file the entry came from
}

// DB is a loaded set of indicators.
type DB struct {
	hashes  map[string]Hash
	domains []string // lowercase, no leading dot; match domain or subdomain
	ports   map[int]string
	sources []string
}

// Empty returns a DB with no indicators.
func Empty() *DB { return &DB{hashes: map[string]Hash{}, ports: map[int]string{}} }

// Load returns the built-in indicators plus files in extraDir (may be "" or
// missing). Malformed lines are skipped.
func Load(extraDir string) (*DB, error) {
	db := Empty()
	err := fs.WalkDir(builtin, "data", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := builtin.ReadFile(p)
		if err != nil {
			return err
		}
		db.add("builtin:"+strings.TrimPrefix(p, "data/"), b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if extraDir != "" {
		ents, _ := os.ReadDir(extraDir)
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(extraDir, e.Name())
			st, err := os.Stat(p)
			if err != nil || !st.Mode().IsRegular() || st.Size() > 256<<20 {
				continue
			}
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			db.add(p, b)
		}
	}
	sort.Strings(db.domains)
	return db, nil
}

// add parses one list. The kind is chosen by file name: *.sha256 (or
// hashes*.tsv) for hashes, *pools*.txt / *.domains for domains,
// *ports*.txt for ports. Other files (README) are ignored.
func (db *DB) add(source string, b []byte) {
	base := strings.ToLower(filepath.Base(source))
	var kind string
	switch {
	case strings.HasSuffix(base, ".sha256") || (strings.HasPrefix(base, "hashes") && strings.HasSuffix(base, ".tsv")):
		kind = "hash"
	case strings.HasSuffix(base, ".domains") || strings.Contains(base, "pools"):
		kind = "domain"
	case strings.Contains(base, "ports"):
		kind = "port"
	default:
		return
	}
	db.sources = append(db.sources, source)
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) == 1 {
			f = strings.Fields(line)
		}
		switch kind {
		case "hash":
			h := strings.ToLower(strings.TrimSpace(f[0]))
			if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
				continue
			}
			fam := "known malware"
			if len(f) > 1 {
				if v := printable(f[1], 60); v != "" {
					fam = v
				}
			}
			db.hashes[h] = Hash{SHA256: h, Family: fam, Source: source}
		case "domain":
			// "*.pool.example" (wildcard style) means the same as
			// "pool.example": subdomains always match.
			d := strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f[0])), "*."), ".")
			if d != "" && strings.Contains(d, ".") {
				db.domains = append(db.domains, d)
			}
		case "port":
			n, err := strconv.Atoi(strings.TrimSpace(f[0]))
			if err != nil || n <= 0 || n > 65535 {
				continue
			}
			label := "mining pool port"
			if len(f) > 1 {
				label = strings.TrimSpace(strings.Join(f[1:], " "))
			}
			db.ports[n] = label
		}
	}
}

// LookupHash returns the entry for a sha256 hex digest.
func (db *DB) LookupHash(sha256 string) (Hash, bool) {
	h, ok := db.hashes[strings.ToLower(sha256)]
	return h, ok
}

// MatchDomain reports whether host is a listed domain or a subdomain of
// one, and returns the listed domain.
func (db *DB) MatchDomain(host string) (string, bool) {
	host = strings.Trim(strings.ToLower(host), ".")
	for _, d := range db.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return d, true
		}
	}
	return "", false
}

// Domains returns the listed domains.
func (db *DB) Domains() []string { return append([]string(nil), db.domains...) }

// Port returns the label of a listed port.
func (db *DB) Port(n int) (string, bool) {
	l, ok := db.ports[n]
	return l, ok
}

// HashCount is the number of known hashes.
func (db *DB) HashCount() int { return len(db.hashes) }

// Sources lists the loaded list files.
func (db *DB) Sources() []string { return append([]string(nil), db.sources...) }

// printable keeps s to one line of at most n printable characters: list
// entries end up in finding titles and notifications.
func printable(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}
