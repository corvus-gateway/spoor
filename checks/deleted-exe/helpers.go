package deletedexe

import (
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// selfID identifies spoor's own process so it is never reported.
type selfID struct {
	pid  int
	exe  string
	file os.FileInfo // spoor's executable, to compare by device and inode
	// sum returns the SHA-256 of spoor's executable ("" if unreadable).
	sum func() string
}

func selfInfo(ctx *check.Context) selfID {
	var s selfID
	if ctx.Proc.Path() == "/proc" {
		s.pid = os.Getpid()
	}
	if e, err := os.Readlink("/proc/self/exe"); err == nil {
		s.exe = strings.TrimSuffix(e, " (deleted)")
	}
	s.file, _ = os.Stat("/proc/self/exe")
	var once sync.Once
	var sum string
	s.sum = func() string {
		once.Do(func() { sum = hashLocal("/proc/self/exe") })
		return sum
	}
	return s
}

// oldSpoor reports whether group g is another spoor process, typically
// the background watcher ("spoor watch"), running an older copy of spoor
// whose file was replaced by the spoor that runs this scan (an upgrade or
// reinstall). Its image must be byte-identical to the running spoor, or
// the file now at its path must be the running spoor's own file (same
// device and inode, or same contents); a name alone is never enough.
func (s selfID) oldSpoor(ctx *check.Context, g *group) bool {
	if s.sum == nil {
		return false
	}
	if g.sha256 != "" && g.sha256 == s.sum() {
		return true
	}
	if path.Base(g.exe) != "spoor" || g.foreign || strings.HasPrefix(g.exe, "/memfd:") {
		return false
	}
	st, err := ctx.Root.Stat(g.exe)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	if s.file != nil && os.SameFile(s.file, st) {
		return true
	}
	f, err := ctx.Root.Open(g.exe)
	if err != nil {
		return false
	}
	defer f.Close()
	sum, err := digest.Reader("sha256", io.LimitReader(f, maxHash))
	return err == nil && sum != "" && sum == s.sum()
}

// hashLocal returns the SHA-256 of a local file ("" on error).
func hashLocal(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	sum, err := digest.Reader("sha256", io.LimitReader(f, maxHash))
	if err != nil {
		return ""
	}
	return sum
}

// systemTrees are directories that are never a person's home, although
// system accounts name them as their home ("daemon" has /usr/sbin).
var systemTrees = []string{"/bin", "/sbin", "/usr", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/dev", "/proc", "/sys", "/run", "/var/run", "/boot", "/tmp", "/var/tmp", "/var/spool", "/var/cache", "/var/log", "/var/mail", "/var/empty", "/nonexistent"}

// homeDirs returns /root/, /home/ and the homes of regular accounts (UID
// 1000 and up) outside system directories, each with a trailing slash.
func homeDirs(ctx *check.Context) []string {
	out := []string{"/root/", "/home/"}
next:
	for _, h := range ctx.Root.Homes() {
		d := strings.TrimSuffix(h.Dir, "/")
		if d == "" || d == "/root" || strings.HasPrefix(d, "/home/") {
			continue
		}
		for _, s := range systemTrees {
			if d == s || strings.HasPrefix(d, s+"/") {
				continue next
			}
		}
		for _, u := range h.Users {
			if u.UID >= 1000 && u.UID < 65534 {
				out = append(out, d+"/")
				continue next
			}
		}
	}
	return out
}

// inHome reports whether p is below one of homes.
func inHome(p string, homes []string) bool {
	for _, h := range homes {
		if strings.HasPrefix(p, h) && len(p) > len(h) {
			return true
		}
	}
	return false
}

// oddName reports whether a directory or file name in p is made to be
// overlooked: only blanks or dots, or control characters.
func oddName(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." || c == ".." {
			continue
		}
		if strings.Trim(c, ". \t\u00a0") == "" {
			return true
		}
		for _, r := range c {
			if r < 0x20 || r == 0x7f || r == 0x200b || r == 0xfeff {
				return true
			}
		}
	}
	return false
}

// is reports whether p is spoor. Another process with the same executable
// path counts only when it is the same file, so a different program placed
// at spoor's path (for example inside a container) is still examined.
func (s selfID) is(ctx *check.Context, p *sysview.Process) bool {
	if s.pid != 0 && p.PID == s.pid {
		return true
	}
	if s.exe == "" || p.Exe != s.exe {
		return false
	}
	if s.file == nil {
		return true
	}
	st, err := os.Stat(ctx.Proc.ExeFile(p.PID))
	if err != nil {
		return true // cannot tell; the path matches
	}
	return os.SameFile(s.file, st)
}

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
