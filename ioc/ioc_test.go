package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// selftestText is the harmless content whose hash is listed in
// data/hashes-selftest.sha256.
const selftestText = "spoor-selftest: harmless file used to test known-malware detection\n"

func TestBuiltinSelftestHash(t *testing.T) {
	db, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(selftestText))
	h, ok := db.LookupHash(hex.EncodeToString(sum[:]))
	if !ok {
		t.Fatalf("self-test hash not found")
	}
	if h.Family != "spoor self-test (harmless)" {
		t.Errorf("family = %q", h.Family)
	}
	if h.Source != "builtin:hashes-selftest.sha256" {
		t.Errorf("source = %q", h.Source)
	}
}

func TestBuiltinPoolsAndPorts(t *testing.T) {
	db, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"pool.supportxmr.com":             "supportxmr.com",
		"gulf.moneroocean.stream":         "moneroocean.stream",
		"xmr-eu1.nanopool.org":            "nanopool.org",
		"SUPPORTXMR.COM.":                 "supportxmr.com",
		"donate.v2.xmrig.com":             "donate.v2.xmrig.com",
		"rx.unmineable.com":               "unmineable.com",
		"auto.c3pool.com":                 "c3pool.com",
		"pool.hashvault.pro":              "hashvault.pro",
		"xmr.2miners.com":                 "2miners.com",
		"monero.herominers.com":           "herominers.com",
		"xmr.kryptex.network":             "kryptex.network",
		"randomxmonero.auto.nicehash.com": "nicehash.com",
	} {
		got, ok := db.MatchDomain(host)
		if !ok || got != want {
			t.Errorf("MatchDomain(%q) = %q, %v; want %q", host, got, ok, want)
		}
	}
	for _, host := range []string{"example.com", "github.com", "xmrig.com", "notsupportxmr.com", "debian.org", "com", "pool"} {
		if d, ok := db.MatchDomain(host); ok {
			t.Errorf("MatchDomain(%q) matched %q", host, d)
		}
	}
	for _, p := range []int{3333, 4444, 10128, 14444, 14433} {
		if _, ok := db.Port(p); !ok {
			t.Errorf("port %d not listed", p)
		}
	}
	// Ports that ordinary services use (ADB 5555, game servers 7777, web
	// and app servers) must not be listed: a connection to a listed port is
	// reported.
	for _, p := range []int{22, 25, 53, 80, 443, 3000, 3306, 5000, 5432, 5555, 6379, 7777, 8000, 8080, 8443, 8888, 9000, 9090, 9999, 27017} {
		if l, ok := db.Port(p); ok {
			t.Errorf("port %d listed (%s); too common", p, l)
		}
	}
}

// TestDataHeaders checks that every built-in list names its source and
// license, and that ports stay out of the local (ephemeral) port range,
// where client source ports would look like mining ports.
func TestDataHeaders(t *testing.T) {
	ents, err := builtin.ReadDir("data")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() == "README.md" {
			continue
		}
		b, err := builtin.ReadFile("data/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		var head []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, "#") {
				break
			}
			head = append(head, l)
		}
		h := strings.ToLower(strings.Join(head, "\n"))
		if !strings.Contains(h, "source:") || !strings.Contains(h, "license") {
			t.Errorf("%s: header must name the source and the license:\n%s", e.Name(), h)
		}
	}
	db, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for p, l := range db.ports {
		if p >= 32768 || p < 1024 {
			t.Errorf("port %d (%s) is a well-known or local port; listing it gives false positives", p, l)
		}
	}
	for _, d := range db.domains {
		if strings.Count(d, ".") < 1 || strings.ContainsAny(d, " /:") {
			t.Errorf("malformed domain %q", d)
		}
	}
}

// TestSelftestFile checks the self-test hash against the exact text the
// data file documents, so the two cannot drift apart.
func TestSelftestFile(t *testing.T) {
	b, err := builtin.ReadFile("data/hashes-selftest.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "printf '"+strings.TrimSuffix(selftestText, "\n")+"\\n'") {
		t.Errorf("hashes-selftest.sha256 does not document the self-test text %q", selftestText)
	}
	sum := sha256.Sum256([]byte(selftestText))
	if !strings.Contains(string(b), hex.EncodeToString(sum[:])+"\t") || len(selftestText) != 67 {
		t.Errorf("self-test hash or length does not match the documented text")
	}
}

func TestExtraDir(t *testing.T) {
	dir := t.TempDir()
	h := "aa" + "00112233445566778899aabbccddeeff00112233445566778899aabbccddee"
	if err := os.WriteFile(filepath.Join(dir, "local.sha256"), []byte("# mine\n"+h+"\tTestFamily\nnot-a-hash\tx\n"+strings.Repeat("b", 64)+"\tEvil\x1b[2Jname\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "my.domains"), []byte("evil-pool.example\n*.wild-pool.example\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := db.LookupHash(h); !ok || got.Family != "TestFamily" {
		t.Errorf("extra hash: %+v %v", got, ok)
	}
	if got, _ := db.LookupHash(strings.Repeat("b", 64)); got.Family != "Evil [2Jname" {
		t.Errorf("family with control characters: %q", got.Family)
	}
	if _, ok := db.MatchDomain("a.evil-pool.example"); !ok {
		t.Errorf("extra domain not loaded")
	}
	if d, ok := db.MatchDomain("x.wild-pool.example"); !ok || d != "wild-pool.example" {
		t.Errorf("wildcard domain: %q %v", d, ok)
	}
}

// FuzzAdd feeds arbitrary list contents to the parser: it must never panic
// and must only keep well-formed entries.
func FuzzAdd(f *testing.F) {
	f.Add("hashes.sha256", "# x\n"+strings.Repeat("a", 64)+"\tFam\n")
	f.Add("pools.txt", "pool.example\n*.x.example\n.\n")
	f.Add("ports.txt", "3333\tlabel\n-1\n99999\n")
	f.Fuzz(func(t *testing.T, name, data string) {
		db := Empty()
		db.add(name, []byte(data))
		for h := range db.hashes {
			if len(h) != 64 {
				t.Fatalf("bad hash %q", h)
			}
		}
		for p := range db.ports {
			if p <= 0 || p > 65535 {
				t.Fatalf("bad port %d", p)
			}
		}
		for _, d := range db.domains {
			db.MatchDomain(d)
		}
	})
}
