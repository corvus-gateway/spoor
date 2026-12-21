package tempfiles

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// scriptRules are the heur rules that make a script in a temporary
// directory Suspicious: what a dropper's first stage does. Weaker or more
// common patterns (LD_PRELOAD, history settings, running something from
// /tmp) are left out: installers and test scripts contain them.
var scriptRules = map[string]bool{
	"download-exec": true, "download-tmp-exec": true, "base64-exec": true, "reverse-shell": true, "miner": true,
}

// shebang returns the interpreter line of a script, shortened.
func shebang(head []byte) string {
	line, _, _ := bytes.Cut(head, []byte("\n"))
	return heur.Truncate(string(line), 60)
}

// readText returns the content of a text file of at most maxText bytes,
// given its first bytes; "" for larger or binary files.
func readText(f *os.File, head []byte, size int64) string {
	if size > maxText || bytes.IndexByte(head, 0) >= 0 {
		return ""
	}
	if int64(len(head)) >= size {
		return string(head)
	}
	b := make([]byte, maxText)
	n, _ := io.ReadFull(io.NewSectionReader(f, 0, maxText), b)
	return string(b[:n])
}

var credURL = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`)

// textFile looks at a non-ELF file in a temporary, shared-memory or lock
// directory: an attack script, or the settings of a mining program.
func (r *run) textFile(w *walker, d dirState, name string, it *item, f *os.File, head []byte) {
	isScript := bytes.HasPrefix(head, []byte("#!"))
	if it.st.Size() > maxText || bytes.IndexByte(head, 0) >= 0 {
		return
	}
	nw := deceptive(name)
	if strings.HasPrefix(name, ".") && !allDots(name) {
		nw = append(nw, why{"hidden name", "Its name starts with a dot, so a plain ls does not show it."})
	}
	text := readText(f, head, it.st.Size())
	// A script counts when it can be started as a program (a "#!" line and
	// an execute bit) or lies where only something hidden would be.
	if isScript && (it.st.Mode().Perm()&0o111 != 0 || w.z.kind == zoneStrict || d.why != nil || len(nw) > 0) {
		var hits []heur.Hit
		var first string
		for _, line := range strings.Split(text, "\n") {
			for _, h := range heur.Scan(line) {
				if h.Level == heur.Strong && scriptRules[h.Rule] {
					hits = append(hits, h)
					if first == "" {
						first = line
					}
				}
			}
		}
		if len(hits) > 0 {
			it.kind, it.sev = kindScript, check.Suspicious
			it.typ = "script (" + shebang(head) + ")"
			seen := map[string]bool{}
			var rules []string
			for _, h := range hits {
				if !seen[h.Rule] {
					seen[h.Rule] = true
					rules = append(rules, h.Rule)
				}
			}
			it.detail = map[string]string{
				"rule": strings.Join(rules, ","),
				"line": heur.Truncate(credURL.ReplaceAllString(first, "${1}***@"), 160),
				"does": heur.Describe(hits),
			}
			it.whys = append(it.whys, why{lowerFirst(heur.Describe(hits)), ""})
			if d.why != nil {
				it.whys = append(it.whys, *d.why)
			}
			it.whys = append(it.whys, nw...)
			it.benign = "An installer or provisioning script an administrator downloaded: many install instructions pipe a download into a shell. If you put it there, delete it or accept the finding."
			r.items = append(r.items, it)
			return
		}
	}
	if does, matched := minerText(text); does != "" {
		it.kind, it.sev = kindMiner, check.Suspicious
		it.typ = "text file"
		if jsonLike(text) {
			it.typ = "JSON settings file"
		}
		it.detail = map[string]string{"matched": matched, "does": does}
		if d.why != nil {
			it.whys = append(it.whys, *d.why)
		}
		it.whys = append(it.whys, nw...)
		it.benign = "Only if cryptocurrency is mined on this server on purpose, or the file is test data of a security tool."
		r.items = append(r.items, it)
	}
}

var (
	// The settings file of XMRig and its many forks: a "pools" list next
	// to keys no other software uses together.
	minerPools = regexp.MustCompile(`"pools"\s*:\s*\[`)
	minerKeys  = regexp.MustCompile(`"(donate-level|donate-over-proxy|randomx|rig-id|nicehash|cryptonight|cn-heavy|argon2|astrobwt|kawpow)"\s*:`)
	// A mining pool address: the stratum protocol with a host and a port.
	stratumURL = regexp.MustCompile(`(?i)stratum\+(tcp|ssl|tls)://([A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]{2,5}`)
)

// jsonLike reports whether text starts like a JSON object.
func jsonLike(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(text, "\ufeff")), "{")
}

// minerText recognizes mining settings by content: what the file does (for
// the finding's text) and what matched (for evidence). The file name plays
// no part.
func minerText(text string) (does, matched string) {
	if text == "" {
		return "", ""
	}
	if jsonLike(text) && minerPools.MatchString(text) {
		seen := map[string]bool{}
		var keys []string
		for _, m := range minerKeys.FindAllStringSubmatch(text, 20) {
			if !seen[m[1]] {
				seen[m[1]] = true
				keys = append(keys, m[1])
			}
		}
		if len(keys) > 0 {
			return "holds the settings of a cryptocurrency mining program (XMRig style: a list of mining pools and the keys " + strings.Join(keys, ", ") + ")",
				"pools, " + strings.Join(keys, ", ")
		}
	}
	if u := stratumURL.FindString(text); u != "" {
		return fmt.Sprintf("contains the address of a cryptocurrency mining pool (%s)", heur.Truncate(u, 80)), heur.Truncate(u, 80)
	}
	return "", ""
}
