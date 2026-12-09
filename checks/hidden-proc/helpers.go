package hiddenproc

import (
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/heur"
)

var (
	credURL   = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`)
	credParam = regexp.MustCompile(`(?i)((?:password|passwd|pwd|token|secret|api[_-]?key|auth)[A-Za-z_]*\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)`)
	credFlag  = regexp.MustCompile(`(?i)((?:^|\s)(?:--password|--pass|--token)(?:=|\s+))\S+`)
	credUser  = regexp.MustCompile(`((?:^|\s)(?:-u|--user)(?:=|\s+)[^\s:]+:)\S+`)
	credBear  = regexp.MustCompile(`(?i)(bearer\s+)[^\s"']+`)
	mysqlPass = regexp.MustCompile(`(\s-p)[^\s-]\S*`)
)

// redact hides passwords and tokens in a command line before it goes into
// evidence, which may be sent in notifications.
func redact(s string) string {
	s = credURL.ReplaceAllString(s, "${1}***@")
	s = credParam.ReplaceAllString(s, "${1}***")
	s = credFlag.ReplaceAllString(s, "${1}***")
	s = credUser.ReplaceAllString(s, "${1}***")
	s = credBear.ReplaceAllString(s, "${1}***")
	if strings.Contains(s, "mysql") || strings.Contains(s, "mariadb") {
		s = mysqlPass.ReplaceAllString(s, "${1}***")
	}
	return s
}

// commandEvidence formats a command line for evidence: redacted, shortened.
func commandEvidence(argv []string) string {
	return heur.Truncate(redact(strings.Join(argv, " ")), 160)
}
