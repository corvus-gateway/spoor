// Command iocupdate regenerates ioc/data/hashes-malwarebazaar.sha256 from
// the MalwareBazaar API of abuse.ch (data licensed CC0).
//
// MalwareBazaar requires a free Auth-Key (https://auth.abuse.ch/). Only
// SHA-256 hashes and family names are downloaded, never samples.
//
//	ABUSECH_AUTH_KEY=... go run ./tools/iocupdate -out ioc/data/hashes-malwarebazaar.sha256
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"
)

// defaultTags are MalwareBazaar tags of Linux malware that hits servers:
// miners, their droppers and botnets.
var defaultTags = []string{
	"Kinsing", "kdevtmpfsi", "XMRig", "CoinMiner", "TeamTNT", "Mirai", "Gafgyt",
	"perfctl", "Tsunami", "XorDDoS", "Kaiji", "Diicot", "RedTail", "Muhstik",
	"Sysrv", "WatchDog", "8220", "SkidMap", "Outlaw", "P2PInfect",
}

// fileTypes are the MalwareBazaar file types kept: Linux binaries and shell
// droppers. Windows files would never match on a Linux server.
var fileTypes = map[string]bool{"elf": true, "sh": true}

const apiURL = "https://mb-api.abuse.ch/api/v1/"

// entry is one sample as returned by get_taginfo.
type entry struct {
	SHA256    string   `json:"sha256_hash"`
	FileType  string   `json:"file_type"`
	Signature string   `json:"signature"`
	Tags      []string `json:"tags"`
	FirstSeen string   `json:"first_seen"`
}

type response struct {
	Status string  `json:"query_status"`
	Data   []entry `json:"data"`
}

func main() {
	out := flag.String("out", "ioc/data/hashes-malwarebazaar.sha256", "output file")
	tags := flag.String("tags", strings.Join(defaultTags, ","), "comma-separated MalwareBazaar tags")
	limit := flag.Int("limit", 1000, "samples per tag (API maximum 1000)")
	flag.Parse()
	key := os.Getenv("ABUSECH_AUTH_KEY")
	if key == "" {
		fmt.Fprintln(os.Stderr, "iocupdate: set ABUSECH_AUTH_KEY (free key from https://auth.abuse.ch/)")
		os.Exit(2)
	}
	client := &http.Client{Timeout: 60 * time.Second}
	families := map[string]string{}
	var used []string
	for _, tag := range strings.Split(*tags, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		es, err := fetch(client, key, tag, *limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "iocupdate: tag %s: %v\n", tag, err)
			continue
		}
		n := 0
		for _, e := range es {
			h := strings.ToLower(e.SHA256)
			if !validHash(h) || !fileTypes[e.FileType] {
				continue
			}
			if _, dup := families[h]; dup {
				continue
			}
			families[h] = family(e, tag)
			n++
		}
		used = append(used, tag)
		fmt.Fprintf(os.Stderr, "iocupdate: %s: %d hashes\n", tag, n)
		time.Sleep(time.Second) // be polite to the API
	}
	if len(families) == 0 {
		fmt.Fprintln(os.Stderr, "iocupdate: no hashes fetched; output not written")
		os.Exit(1)
	}
	if err := write(*out, families, used); err != nil {
		fmt.Fprintln(os.Stderr, "iocupdate:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "iocupdate: wrote %d hashes to %s\n", len(families), *out)
}

// fetch asks the API for the newest samples with a tag.
func fetch(c *http.Client, key, tag string, limit int) ([]entry, error) {
	form := url.Values{"query": {"get_taginfo"}, "tag": {tag}, "limit": {fmt.Sprint(limit)}}
	req, err := http.NewRequest(http.MethodPost, apiURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Auth-Key", key)
	req.Header.Set("User-Agent", "spoor-iocupdate")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s: %s", resp.Status, strings.TrimSpace(string(b[:min(len(b), 200)])))
	}
	var r response
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	switch r.Status {
	case "ok":
		return r.Data, nil
	case "no_results", "tag_not_found":
		return nil, nil
	}
	return nil, fmt.Errorf("query_status %q", r.Status)
}

// family names a sample: the MalwareBazaar signature if any, else the tag
// it was found under.
func family(e entry, tag string) string {
	f := strings.TrimSpace(e.Signature)
	if f == "" || strings.EqualFold(f, "null") {
		f = tag
	}
	// The name ends up in finding titles and notifications: keep it one
	// short line of printable characters.
	f = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == '#' {
			return ' '
		}
		return r
	}, f)
	f = strings.Join(strings.Fields(f), " ")
	if r := []rune(f); len(r) > maxFamily {
		f = string(r[:maxFamily])
	}
	if f == "" {
		f = "known malware"
	}
	return f
}

// maxFamily caps the length of a family name.
const maxFamily = 60

// validHash reports whether h is a lowercase hex SHA-256.
func validHash(h string) bool {
	return len(h) == 64 && strings.Trim(h, "0123456789abcdef") == ""
}

// write stores the list with its source header, sorted for stable diffs.
func write(path string, families map[string]string, tags []string) error {
	hs := make([]string, 0, len(families))
	for h := range families {
		hs = append(hs, h)
	}
	sort.Strings(hs)
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "# Linux malware SHA-256 hashes from MalwareBazaar (abuse.ch).\n")
	fmt.Fprintf(w, "# Source: %s (query get_taginfo)\n", apiURL)
	fmt.Fprintf(w, "# License: CC0 1.0 (https://bazaar.abuse.ch/faq/#tos)\n")
	fmt.Fprintf(w, "# Date: %s\n", time.Now().UTC().Format("2006-01-02"))
	fmt.Fprintf(w, "# Tags: %s\n", strings.Join(tags, ", "))
	fmt.Fprintf(w, "# File types: elf, sh. Generated by tools/iocupdate; do not edit.\n")
	fmt.Fprintf(w, "# Format: <sha256>\\t<family>\n")
	for _, h := range hs {
		fmt.Fprintf(w, "%s\t%s\n", h, families[h])
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
