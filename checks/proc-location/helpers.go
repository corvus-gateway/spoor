package proclocation

import (
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// kernelThread reports whether p is a kernel thread. Kernel threads have
// neither an executable nor a command line. sysview's Process.Kernel also
// counts every child of PID 2, which inside a container's PID namespace is
// an ordinary process, and children of kthreadd on the host include
// programs the kernel starts (core_pattern pipes, modprobe), which can be
// an intruder's program; so only the absence of both is trusted here.
func kernelThread(p *sysview.Process) bool {
	return p.Exe == "" && len(p.Cmdline) == 0
}

// projectHidden are hidden directories that legitimately hold programs
// anywhere, not only in home directories (project-local tool folders).
var projectHidden = []string{"/.git/", "/.venv/", "/.virtualenvs/", "/node_modules/.bin/", "/.next/"}

// systemTrees are directories that are never a person's home, although
// system accounts name them as their home in /etc/passwd ("daemon" has
// /usr/sbin, "bin" has /bin, "sys" has /dev, "sshd" has /run/sshd).
var systemTrees = []string{"/bin", "/sbin", "/usr", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/dev", "/proc", "/sys", "/run", "/var/run", "/boot", "/tmp", "/var/tmp", "/var/spool", "/var/cache", "/var/log", "/var/mail", "/var/empty", "/var/backups", "/nonexistent"}

func inSystemTree(d string) bool {
	if d == "/" || d == "" {
		return true
	}
	for _, s := range systemTrees {
		if d == s || strings.HasPrefix(d, s+"/") {
			return true
		}
	}
	return false
}

// loginShell reports whether shell lets the account log in.
func loginShell(shell string) bool {
	b := path.Base(shell)
	return shell != "" && b != "nologin" && b != "false" && b != "true" && b != "sync" && b != "shutdown" && b != "halt"
}

// homeDirs returns the home directories people use on the scanned system,
// with a trailing slash ("/root/", "/home/", "/var/lib/jenkins/"): /root,
// everything under /home, and the homes of accounts that are regular
// (UID 1000 and up) or have a login shell, unless the home is a system
// directory. System accounts' homes such as /usr/sbin or /bin are not
// homes in this sense: a hidden directory there is never a user's tool.
func homeDirs(ctx *check.Context) []string {
	set := map[string]bool{"/root/": true, "/home/": true}
	for _, h := range ctx.Root.Homes() {
		d := strings.TrimSuffix(h.Dir, "/")
		if inSystemTree(d) {
			continue
		}
		for _, u := range h.Users {
			if (u.UID >= 1000 && u.UID < 65534) || loginShell(u.Shell) {
				set[d+"/"] = true
				break
			}
		}
	}
	// Process paths are real paths: add the real location of homes
	// reached through a link (/home -> /data/home).
	for d := range set {
		if g, err := ctx.Root.Resolve(strings.TrimSuffix(d, "/")); err == nil && g != "" && !inSystemTree(g) {
			set[strings.TrimSuffix(g, "/")+"/"] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// containerHomes are the home directories assumed for processes in other
// mount namespaces (containers), whose /etc/passwd is not read.
var containerHomes = []string{"/root/", "/home/"}

// placeKind grades where a program or script lives.
type placeKind int

const (
	placeNormal     placeKind = iota
	placeHomeHidden           // a hidden directory inside a home directory
	placeHidden               // a hidden directory elsewhere
	placeTemp                 // a temporary or shared-memory directory
)

// where describes a place for titles and reasons.
func (k placeKind) where() string {
	switch k {
	case placeTemp:
		return "a temporary directory"
	case placeHidden:
		return "a hidden directory"
	case placeHomeHidden:
		return "a hidden folder in a home directory"
	}
	return ""
}

// classify grades path p. homes are home directories with a trailing
// slash.
//
//   - temporary directories (/tmp, /var/tmp, /dev/shm, /run/shm): placeTemp;
//   - a directory whose name is blank, only dots, or holds control
//     characters ("/usr/lib/ /x", "/root/.../x", "/root/. /x"): placeHidden
//     everywhere, such names only serve to hide;
//   - a hidden directory below a home directory: placeHomeHidden, or
//     nothing for well-known tool directories (~/.local, ~/.cache, ...).
//     User-installed tools commonly live in such folders;
//   - a hidden directory anywhere else (/usr/lib/.x, /var/.cache):
//     placeHidden, except project tool folders (.venv, node_modules/.bin).
func classify(p string, homes []string) placeKind {
	if heur.IsTempPath(p) {
		return placeTemp
	}
	if oddComponent(p) {
		return placeHidden
	}
	if !hasHiddenComponent(p) {
		return placeNormal
	}
	for _, h := range homes {
		if strings.HasPrefix(p, h) && len(p) > len(h) {
			if !heur.IsHiddenPath(p[len(h)-1:]) {
				return placeNormal
			}
			return placeHomeHidden
		}
	}
	for _, b := range projectHidden {
		if strings.Contains(p, b) {
			return placeNormal
		}
	}
	return placeHidden
}

// hasHiddenComponent reports whether a path component starts with ".".
func hasHiddenComponent(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return true
		}
	}
	return false
}

// oddComponent reports whether a directory in p has a name made to be
// overlooked: only blanks, only dots (beyond "." and ".."), or control or
// invisible characters.
func oddComponent(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." || c == ".." {
			continue
		}
		if strings.Trim(c, ". \t\u00a0") == "" {
			return true
		}
		for _, r := range c {
			if r < 0x20 || r == 0x7f || r == 0x200b || r == 0xfeff || r == 0xa0 {
				return true
			}
		}
	}
	return false
}

// selfID identifies spoor's own process, which may legitimately run from
// /tmp (the curl | sh installer), so it is never reported.
type selfID struct {
	pid  int
	exe  string
	file os.FileInfo // spoor's executable, to compare by device and inode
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
	return s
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
