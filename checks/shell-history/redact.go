package shellhistory

import (
	"regexp"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// A history file is full of passwords typed on the command line. Evidence
// goes into reports and notifications, so every line shown passes through
// the shared Redact and the patterns below first.
var secretRes = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(\bsshpass\s+-p\s*)("[^"]*"|'[^']*'|\S+)`), "${1}***"},
	{regexp.MustCompile(`(\bredis-cli\b[^|;&]*\s(?:-a|--pass)\s+)(\S+)`), "${1}***"},
	{regexp.MustCompile(`(?i)(authorization:\s*)[^"'\n]+`), "${1}***"},
	{regexp.MustCompile(`(?i)((?:x-api-key|x-auth-token|private-token|cookie):\s*)[^"'\n]+`), "${1}***"},
	{regexp.MustCompile(`(?i)(\b(?:echo|printf)\s+(?:-[a-z]+\s+)*)("[^"]*"|'[^']*'|\S+)(\s*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:-S\b|chpasswd|passwd|su\b|openssl|cryptsetup|docker\s+login|podman\s+login|kinit|gpg|ssh-add))`), "${1}***${3}"},
	{regexp.MustCompile(`(\bsudo\s+(?:-\S+\s+)*-S\b[^|;&]*<<<\s*)("[^"]*"|'[^']*'|\S+)`), "${1}***"},
	{regexp.MustCompile(`(\bhtpasswd\s+-\S*b\S*\s+\S+\s+\S+\s+)(\S+)`), "${1}***"},
	{regexp.MustCompile(`(\b(?:useradd|usermod|adduser)\b[^|;&]*\s(?:-p|--password)\s+)("[^"]*"|'[^']*'|\S+)`), "${1}***"},
	{regexp.MustCompile(`(\s-p)([^\s-]\S*)`), "${1}***"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "***"},
	{regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,})`), "***"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`), "***"},
	{regexp.MustCompile(`(-----BEGIN [A-Z ]*PRIVATE KEY-----)[^\n]*`), "${1}***"},
}

// redact hides passwords and tokens in a typed command.
func redact(s string) string {
	s = systemdunits.Redact(s)
	for _, r := range secretRes {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// shown formats a typed command for evidence: one line, redacted, short.
func shown(s string) string {
	b := []byte(redact(s))
	for i, c := range b {
		if c < 0x20 || c == 0x7f {
			b[i] = ' ' // newlines of a multi-line command, terminal escapes
		}
	}
	return heur.Truncate(string(b), 160)
}
