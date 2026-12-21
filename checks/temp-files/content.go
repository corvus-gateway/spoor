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
		nw = append(nw, why{short: "hidden name", long: "Its name starts with a dot, so a plain ls does not show it."})
	}
	text := readText(f, head, it.st.Size())
	miner := func() bool {
		does, matched := minerText(text)
		if does == "" {
			return false
		}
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
		return true
	}
	// Settings are not commands: a file without a "#!" line that holds miner
	// settings is reported as such, not as a script.
	if !isScript && miner() {
		return
	}
	// A script counts when it can be started as a program (a "#!" line and
	// an execute bit) or lies where only something hidden would be. In
	// those places a short file of commands counts without the "#!" line
	// too: droppers save a stage as a plain file and start it with
	// "sh file". Short, because longer text without "#!" is documentation
	// (install instructions quote "curl ... | sh") far more often.
	exec := it.st.Mode().Perm()&0o111 != 0
	odd := w.z.kind == zoneStrict || d.why != nil || len(nw) > 0
	if isScript && (exec || odd) || !isScript && odd && it.st.Size() <= headSize {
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
			it.typ = "shell commands (no #! line)"
			if isScript {
				it.typ = "script (" + shebang(head) + ")"
			}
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
			// The title names the first pattern; the explanation lists all.
			short := hits[0].Desc
			if n := len(rules) - 1; n > 0 {
				short += fmt.Sprintf(" (and %d more)", n)
			}
			it.whys = append(it.whys, why{short: short})
			if d.why != nil {
				it.whys = append(it.whys, *d.why)
			}
			it.whys = append(it.whys, nw...)
			it.benign = "An installer or provisioning script an administrator downloaded: many install instructions pipe a download into a shell. If you put it there, delete it or accept the finding."
			r.items = append(r.items, it)
			return
		}
	}
	miner()
}

var (
	// The settings file of XMRig and its many forks: a "pools" list next
	// to keys no other software uses together.
	minerPools = regexp.MustCompile(`"pools"\s*:\s*\[`)
	minerKeys  = regexp.MustCompile(`"(donate-level|donate-over-proxy|randomx|rig-id|nicehash|cryptonight|cn-heavy|argon2|astrobwt|kawpow|max-threads-hint|huge-pages-jit|1gb-pages|tls-fingerprint|self-select|retry-pause)"\s*:`)
	// A pool entry as every miner writes it: an address, an account (the
	// wallet) and a password next to each other.
	poolURL  = regexp.MustCompile(`"url"\s*:\s*"[^"]*[A-Za-z0-9]:[0-9]{2,5}"`)
	poolUser = regexp.MustCompile(`"user"\s*:\s*"[^"]+"`)
	poolPass = regexp.MustCompile(`"pass"\s*:`)
	poolMore = regexp.MustCompile(`"(keepalive|algo|coin)"\s*:`)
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
		if len(keys) == 0 && poolURL.MatchString(text) && poolUser.MatchString(text) && poolPass.MatchString(text) {
			// Settings with the miner's own keys removed still need this.
			if m := poolMore.FindStringSubmatch(text); m != nil {
				keys = []string{"url", "user", "pass", m[1]}
			}
		}
		if len(keys) > 0 {
			return "holds the settings of a cryptocurrency mining program (XMRig style: a list of mining pools with " + strings.Join(keys, ", ") + ")",
				"pools, " + strings.Join(keys, ", ")
		}
	}
	// The regular expression is slow on thousands of files; most have no
	// "+" followed by a scheme at all.
	if !strings.Contains(text, "://") || !strings.Contains(strings.ToLower(text), "stratum+") {
		return "", ""
	}
	if u := stratumURL.FindString(text); u != "" {
		return fmt.Sprintf("contains the address of a cryptocurrency mining pool (%s)", heur.Truncate(u, 80)), heur.Truncate(u, 80)
	}
	return "", ""
}
