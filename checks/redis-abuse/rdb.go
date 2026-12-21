package redisabuse

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// An RDB file (the database dump of Redis, Valkey and KeyDB) starts with a
// magic word and a format version: "REDIS0011" (Redis, KeyDB, Valkey up to
// 8) or "VALKEY080" (Valkey 9 and later). Since Redis 3.2 the header is
// followed by "auxiliary fields": the byte 0xFA, a length byte and a name
// such as "redis-ver" or "redis-bits".
var headerRe = regexp.MustCompile(`^(?:REDIS[0-9]{4}|VALKEY[0-9]{3})`)

// auxMarkers are the auxiliary field names every dump starts with, each
// with the opcode and length byte that precede it in the file. Requiring
// those two bytes keeps a script that merely mentions "redis-version" from
// looking like a dump.
var auxMarkers = [][]byte{
	[]byte("\xfa\x09redis-ver"),
	[]byte("\xfa\x0aredis-bits"),
	[]byte("\xfa\x0avalkey-ver"),
}

// rdbInfo is what was recognised in the beginning of a file.
type rdbInfo struct {
	// Header is the magic word with the format version ("REDIS0011"), ""
	// when only auxiliary fields were found further inside the file.
	Header string
	// Version is the server version recorded in the dump ("7.0.15"), ""
	// when the dump has none.
	Version string
}

// sniffRDB reports whether b (the beginning of a file) is, or contains, a
// Redis database dump.
func sniffRDB(b []byte) (rdbInfo, bool) {
	var in rdbInfo
	if h := headerRe.Find(b); h != nil {
		in.Header = string(h)
	}
	found := in.Header != ""
	for _, m := range auxMarkers {
		i := bytes.Index(b, m)
		if i < 0 {
			continue
		}
		found = true
		if in.Version == "" && (bytes.HasSuffix(m, []byte("redis-ver")) || bytes.HasSuffix(m, []byte("valkey-ver"))) {
			in.Version = auxString(b[i+len(m):])
		}
	}
	return in, found
}

// auxString reads a short length-prefixed string (the value of an
// auxiliary field) and returns it when it looks like a version number.
func auxString(b []byte) string {
	if len(b) < 2 || b[0] == 0 || b[0] > 20 || int(b[0]) > len(b)-1 {
		return ""
	}
	s := string(b[1 : 1+int(b[0])])
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			return ""
		}
	}
	return s
}

// majorVersion returns the first number of a version string, 0 when
// unknown.
func majorVersion(v string) int {
	head, _, _ := strings.Cut(v, ".")
	n, _ := strconv.Atoi(head)
	return n
}

// payload is the readable text an attacker stored in the database so that
// it ends up inside the dump: a cron line, an SSH key, script code.
type payload struct {
	Cron string
	Key  string
	Code string
}

var (
	// cronLineRe matches a crontab job line: five schedule fields (or an
	// @keyword) and a command.
	cronLineRe = regexp.MustCompile(`^\s*(?:@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)|[0-9*][0-9*/,-]*(?:[ \t]+[0-9*A-Za-z][0-9*/,A-Za-z-]*){4})[ \t]+\S.*$`)
	// sshKeyRe matches a public key as it stands in authorized_keys.
	sshKeyRe = regexp.MustCompile(`(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp[0-9]+|sk-[a-z0-9-]+@openssh\.com) AAAA[0-9A-Za-z+/=]{20,}(?: [^\s]{1,60})?`)
	// codeRe matches the start of script code written into a web root or a
	// shell start file.
	codeRe = regexp.MustCompile(`<\?(?:php|=)|<%[@=!]?|^#!\s*/`)
)

// minRun is the shortest run of printable bytes looked at.
const minRun = 8

// findPayload looks through the printable runs of a dump for text that
// only makes sense as an attack: a job line, a key, code. A dump is binary,
// so the text stands between unreadable bytes (and may be cut where Redis
// compressed a value).
func findPayload(b []byte) payload {
	var p payload
	start := -1
	flush := func(end int) {
		if start < 0 || end-start < minRun {
			return
		}
		s := string(b[start:end])
		switch {
		case p.Cron == "" && cronLineRe.MatchString(s):
			p.Cron = systemdunits.Evidence(s)
		case p.Key == "" && sshKeyRe.MatchString(s):
			p.Key = heur.Truncate(sshKeyRe.FindString(s), 100)
		case p.Code == "" && (codeRe.MatchString(s) || heur.Strongest(heur.Scan(s)) == heur.Strong):
			p.Code = systemdunits.Evidence(s)
		}
	}
	for i, c := range b {
		if c >= 0x20 && c < 0x7f || c == '\t' {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
		start = -1
	}
	flush(len(b))
	return p
}
