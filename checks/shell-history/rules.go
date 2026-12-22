package shellhistory

import (
	"net/netip"
	"path"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/ioc"
)

// level is how much one typed command says.
type level int

const (
	// minor: administrators type this often (stopping a firewall, an
	// installer piped into a shell). Never a finding alone; it counts when
	// it stands next to stronger lines.
	minor level = iota + 1
	// medium: unusual, sometimes an administrator's own doing (clearing
	// the history, emptying a log). Review alone.
	medium
	// strong: an ordinary administrator does not type this (a reverse
	// shell, a second UID 0 account, wiping the login records).
	strong
)

// hit is one rule that matched one command.
type hit struct {
	rule string
	lvl  level
	desc string // plain words, continues "a command that ..."
}

// owner is what the rules need to know about whose history it is.
type owner struct {
	home string
	root bool
}

var (
	// A shell wired to /dev/tcp. "echo > /dev/tcp/host/80" alone is how
	// administrators test a port and is not matched.
	devTCP      = regexp.MustCompile(`/dev/(tcp|udp)/[^/\s]+/[0-9]+`)
	devTCPShell = regexp.MustCompile(`\b(ba|da|z|k|a)?sh\s+-[a-zA-Z]*i\b|(^|[^0-9])0[<>]&\s*[0-9]|\b(ba|da|z|k|a)?sh\s+([0-9]?[<>]&?\s*)?/dev/(tcp|udp)/|\b(ba|da|z|k|a)?sh\s+[0-9]?<&\s*[0-9]|/dev/(tcp|udp)/[^/\s]+/[0-9]+\s*\|\s*(/\S*/)?(ba|da|z|k|a)?sh\b`)

	b64Exec = regexp.MustCompile(`(?i)base64\s+(-d|--decode|-D)\b[^\n|]*\|\s*(sudo\s+)?(/\S*/)?((ba|da|z|k)?sh|python[0-9.]*|perl|php|ruby)\b|\beval\s+["']?\$\(\s*(echo|printf)\b[^)]*\|\s*base64\s+(-d|--decode)`)

	userTool   = regexp.MustCompile(`^(useradd|usermod|adduser)$`)
	uidZero    = regexp.MustCompile(`\s-[a-zA-Z]*u\s*0(\s|$)|\s--uid[= ]0(\s|$)`)
	nonUnique  = regexp.MustCompile(`\s-[a-zA-Z]*o[a-zA-Z]*(\s|$)|\s--non-unique(\s|$)`)
	uid0Passwd = regexp.MustCompile(`:0:0:[^\n]*>>\s*/etc/passwd\b`)

	suidSet   = regexp.MustCompile(`\bchmod\s+(-[a-zA-Z]+\s+)*(((u[go]*|[go]*u|a|)[+=][rwxXt]*s[rwxXst]*(,\S+)?)|[0-7]?[4-7][0-7]{3})\s+([^\n;|&]+)`)
	shellFile = regexp.MustCompile(`(^|[\s/])\.?(ba|da|z|k|a|c|tc)?sh([\s;|&]|$)`)
	tempFile  = regexp.MustCompile(`(^|\s)["']?/(tmp|var/tmp|dev/shm)/`)

	logWipe  = regexp.MustCompile(`\b(shred|rm|unlink|truncate|wipe|srm)\b[^\n;|&]*(/var/log/(wtmp|lastlog|auth\.log|secure|audit/audit\.log|faillog)\b|/var/run/utmp\b|/run/utmp\b)|(^|[\s;|&])(:|true|cat\s+/dev/null|echo(\s+-n)?(\s+["']{2})?)?\s*>\s*(/var/log/(wtmp|lastlog|auth\.log|secure|audit/audit\.log|faillog)\b|/var/run/utmp\b|/run/utmp\b)|\bcp\s+/dev/null\s+(/var/log/(wtmp|lastlog|auth\.log|secure|audit/audit\.log)\b|/var/run/utmp\b)|\brm\s+(-[a-zA-Z]+\s+)+/var/log(/\*)?(\s|$)|\bsed\s+(-[a-zA-Z]+\s+)*-i\b[^\n;|&]*/var/log/(auth\.log|secure|wtmp|lastlog)\b|\b(utmpdump|wtmpclean|logtamper|mig-logcleaner)\b[^\n]*\b[wbu]tmp\b`)
	logTrunc = regexp.MustCompile(`\b(shred|rm|unlink|truncate)\b[^\n;|&]*/var/log/(btmp|messages|syslog|kern\.log|cron|maillog)\b|(^|[\s;|&])(:|true|cat\s+/dev/null|echo(\s+-n)?(\s+["']{2})?)?\s*>\s*/var/log/(btmp|messages|syslog|kern\.log|cron|maillog)\b|\bfind\s+/var/log\b[^\n;|]*(-delete\b|-exec\s+(rm|shred|truncate)\b)|\bjournalctl\b[^\n;|&]*--vacuum-(time|size)=(0|1(s|sec|seconds?|m|ms|K|k|B)?)\b`)

	histOff  = regexp.MustCompile(`\bunset\s+(-v\s+)?HISTFILE\b|\b(export\s+)?HISTFILE=(/dev/null|["']{2}(\s|;|$)|\s|;|$)|\b(export\s+)?HIST(FILE)?SIZE=0\b|\bset\s+\+o\s+history\b|\bhistory\s+-[a-z]*c[a-z]*\b|\b(rm|shred|unlink|truncate|wipe)\b[^\n;|&]*(_history|\.zhistory|\.history)\b|(^|[\s;|&])(:|true|cat\s+/dev/null|echo(\s+-n)?(\s+["']{2})?)?\s*>\s*[^\s>&]*(_history|\.zhistory)\b|\bln\s+(-[a-zA-Z]+\s+)*/dev/null\s+\S*(_history|\.zhistory|\.history)\b|\bkill\s+-(9|KILL|SIGKILL)\s+\$\$`)
	histSync = regexp.MustCompile(`\bhistory\s+-[anr]\b`)
	histC    = regexp.MustCompile(`\bhistory\s+-[a-z]*c[a-z]*\b`)

	keyWrite = regexp.MustCompile(`(>>?|\btee(\s+-a|\s+--append)?)\s*["']?([^\s"';|&]*authorized_keys2?)\b`)

	lockFile = regexp.MustCompile(`\bchattr\s+[^\n;|&]*\+[a-zA-Z]*[ia][^\n;|&]*(authorized_keys|/etc/cron|/var/spool/cron|ld\.so\.preload|/etc/passwd|/etc/shadow|/etc/sudoers|/(tmp|var/tmp|dev/shm)/)`)

	setCap = regexp.MustCompile(`(?i)\bsetcap\b[^\n;|&]*cap_(setuid|setgid|sys_admin|dac_override|dac_read_search|sys_ptrace|sys_module)\b`)

	preloadWrite = regexp.MustCompile(`(>>?|\btee(\s+-a)?)\s*/etc/ld\.so\.preload\b|\b(cp|mv|install)\b[^\n;|&]*\s/etc/ld\.so\.preload\b`)
	preloadTemp  = regexp.MustCompile(`\bLD_(PRELOAD|AUDIT)=["']?(/tmp/|/var/tmp/|/dev/shm/|\S*/\.[^\s/]+/)`)

	modLoad = regexp.MustCompile(`\binsmod\s+(-\S+\s+)*["']?(/tmp/|/var/tmp/|/dev/shm/|\S*/\.[^\s/.][^\s/]*/|\.[^\s/.]\S*\.ko)`)

	secOff = regexp.MustCompile(`(?i)\bsystemctl\s+(--now\s+)?(stop|disable|mask|kill)\s+(--now\s+)?[^\n;|&]*\b(auditd|fail2ban|apparmor|firewalld|ufw|falco\S*|clamav\S*|clamd\S*|crowdsec\S*|wazuh\S*|ossec\S*|aide\S*|rsyslog|syslog-ng|osqueryd|aliyun\S*|aegis\S*|cloudmonitor|qcloud\S*|YDService|tat_agent|bcm-agent|hostguard)\b|\bservice\s+(auditd|fail2ban|apparmor|firewalld|ufw|rsyslog|syslog-ng|aegis\S*)\s+stop\b|\bsetenforce\s+0\b|\bufw\s+disable\b|\b(ip6?tables)\s+(-t\s+\S+\s+)?(-F|--flush)\b|\bnft\s+flush\s+ruleset\b|>\s*/proc/sys/kernel/(randomize_va_space|yama/ptrace_scope|kptr_restrict|dmesg_restrict|nmi_watchdog|modules_disabled)\b|\bsysctl\s+(-w\s+)?kernel\.(randomize_va_space|yama\.ptrace_scope|kptr_restrict|dmesg_restrict|nmi_watchdog)\s*=\s*0\b|\bauditctl\s+-(e\s*0|D)\b`)

	urlHost  = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://(?:[^/\s:@"']+(?::[^/\s@"']*)?@)?(\[[0-9a-f:]+\]|[a-z0-9.-]+)`)
	bareIP   = regexp.MustCompile(`(?:^|\s)((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?::[0-9]+)?/\S`)
	hostLike = regexp.MustCompile(`(?i)\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b`)

	// minerRun: the settings a miner is started with, whatever it is called.
	minerRun  = regexp.MustCompile(`(?i)stratum\+(tcp|ssl|tls)://|--donate-level\b|--(coin|algo)[= ](monero|xmr|rx/|randomx|cn/|cryptonight)|\s-o\s+\S+:[0-9]+\s+(-u|--user)\s+[48][0-9A-Za-z]{90,}`)
	minerName = regexp.MustCompile(`(?i)^(xmrig\S*|xmr-stak\S*|minerd|cpuminer\S*|kdevtmpfsi|kinsing\S*|ccminer|ethminer|nbminer|t-rex|lolminer|phoenixminer|srbminer\S*)$`)
)

// pasteHosts hand out whatever was pasted or uploaded there, to anyone,
// with no name attached; droppers fetch their next stage from them.
var pasteHosts = []string{"pastebin.com", "paste.ee", "transfer.sh", "termbin.com", "ix.io", "0x0.st", "sprunge.us", "ghostbin.co",
	"hastebin.com", "rentry.co", "pastes.io", "paste.c-net.org", "oshi.at", "temp.sh", "file.io", "bashupload.com", "tmpfiles.org"}

// lookWords are commands that look for or remove something. A miner's name
// as their argument is someone hunting a miner, not running one.
var lookWords = map[string]bool{"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "pgrep": true, "pkill": true, "kill": true,
	"killall": true, "ps": true, "find": true, "locate": true, "which": true, "whereis": true, "rm": true, "ls": true, "ll": true, "cat": true,
	"less": true, "more": true, "tail": true, "head": true, "top": true, "htop": true, "systemctl": true, "journalctl": true, "service": true,
	"stat": true, "file": true, "lsof": true, "strings": true, "sha256sum": true, "md5sum": true, "echo": true, "man": true, "apt": true,
	"apt-get": true, "yum": true, "dnf": true, "crontab": true, "awk": true, "sed": true, "history": true, "docker": true, "kubectl": true,
	"git": true, "vi": true, "vim": true, "nano": true, "cd": true, "du": true, "chattr": true, "lsattr": true, "netstat": true, "ss": true}

// wrappers are words in front of the program a command really starts.
var wrappers = map[string]bool{"sudo": true, "nohup": true, "setsid": true, "env": true, "time": true, "exec": true, "nice": true, "ionice": true,
	"command": true, "builtin": true, "doas": true, "stdbuf": true, "timeout": true, "screen": true, "tmux": true}

// segments splits a line into its simple commands. It does not know
// quoting: a ";" inside quotes splits too, which only gives the rules more
// starts of commands to look at.
func segments(line string) []string {
	return strings.FieldsFunc(line, func(r rune) bool {
		return r == ';' || r == '|' || r == '&' || r == '\n' || r == '(' || r == ')' || r == '`'
	})
}

// cmdWord returns the program a simple command starts, past wrappers,
// their options and variable assignments.
func cmdWord(seg string) string {
	for _, w := range strings.Fields(seg) {
		w = strings.Trim(w, `"'{}`)
		if w == "" || strings.HasPrefix(w, "-") || wrappers[w] {
			continue
		}
		if i := strings.IndexByte(w, '='); i > 0 && !strings.Contains(w[:i], "/") {
			continue
		}
		if _, err := netip.ParseAddr(w); err == nil {
			continue
		}
		if len(w) > 0 && w[0] >= '0' && w[0] <= '9' && strings.Trim(w, "0123456789smhd.") == "" {
			continue // "timeout 10", "nice 5"
		}
		return w
	}
	return ""
}

// publicIP reports whether host is a literal address on the internet
// (not private, loopback or link-local).
func publicIP(host string) (isIP, public bool) {
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false, false
	}
	return true, !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified())
}

// hostsOf returns the hosts of the URLs on a line, and addresses given
// without a scheme ("wget 203.0.113.5/x.sh").
func hostsOf(line string) []string {
	var out []string
	for _, m := range urlHost.FindAllStringSubmatch(line, -1) {
		out = append(out, strings.ToLower(strings.TrimSuffix(m[1], ".")))
	}
	for _, m := range bareIP.FindAllStringSubmatch(line, -1) {
		out = append(out, m[1])
	}
	return out
}

func pasteHost(h string) bool {
	if strings.HasSuffix(h, ".onion") {
		return true
	}
	for _, p := range pasteHosts {
		if h == p || strings.HasSuffix(h, "."+p) {
			return true
		}
	}
	return false
}

// ownPath reports whether a path written on the command line is inside the
// history owner's own home (or relative to it).
func ownPath(p string, o owner) bool {
	p = strings.Trim(p, `"'`)
	switch {
	case strings.HasPrefix(p, "~/"), strings.HasPrefix(p, "$HOME/"), strings.HasPrefix(p, "${HOME}/"):
		return true
	case !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~") && !strings.HasPrefix(p, "$"):
		return true // relative: wherever the user stood, most often home
	}
	return o.home != "" && o.home != "/" && strings.HasPrefix(path.Clean(p), o.home+"/")
}

// quick says whether a line can match any rule at all. The rules are
// regular expressions over every command of every account; most lines are
// "ls" and "cd".
var quickWords = []string{"/dev/tcp", "/dev/udp", "nc ", "ncat", "netcat", "socat", "mkfifo", "socket", "fsockopen", "curl", "wget", "fetch ", "tftp",
	"base64", "useradd", "usermod", "adduser", "/etc/passwd", "chmod", "/var/log", "utmp", "wtmp", "journalctl", "HIST", "history", "kill ",
	"authorized_keys", "chattr", "setcap", "ld.so.preload", "LD_PRELOAD", "LD_AUDIT", "insmod", "systemctl", "service ", "setenforce", "ufw ",
	"tables", "nft ", "/proc/sys/kernel", "sysctl", "auditctl", "stratum", "donate", "xmr", "miner", "kinsing", "kdevtmpfsi", "pool", "randomx",
	"cryptonight", "/dev/shm/", "/tmp/.", "/var/tmp/."}

func quick(line string) bool {
	for _, w := range quickWords {
		if strings.Contains(line, w) {
			return true
		}
	}
	return false
}

// scanLine returns what the rules say about one typed command.
func scanLine(line string, o owner, db *ioc.DB) []hit {
	if !quick(line) {
		return nil
	}
	var out []hit
	add := func(rule string, lvl level, desc string) { out = append(out, hit{rule, lvl, desc}) }

	hs := heur.Scan(line)
	has := func(rule string) bool {
		for _, h := range hs {
			if h.Rule == rule {
				return true
			}
		}
		return false
	}

	// Reverse shells. The shared rule takes any /dev/tcp for one; typed by
	// hand that is most often a port test, so a /dev/tcp line needs a shell
	// wired to it, and the other forms are tried with /dev/tcp cut out.
	if has("reverse-shell") {
		rest := devTCP.ReplaceAllString(line, " ")
		other := false
		for _, h := range heur.Scan(rest) {
			other = other || h.Rule == "reverse-shell"
		}
		if other || (devTCP.MatchString(line) && devTCPShell.MatchString(line)) {
			add("reverse-shell", strong, "opens a remote shell to another machine (reverse shell)")
		}
	}

	// Miners.
	if minerRun.MatchString(line) {
		add("miner", strong, "starts a cryptocurrency miner (pool address, wallet or miner options)")
	} else {
		ran, named := false, false
		for _, seg := range segments(line) {
			w := cmdWord(seg)
			if minerName.MatchString(path.Base(w)) {
				ran = true
			} else if !lookWords[path.Base(w)] && has("miner") {
				for _, h := range heur.Scan(seg) {
					named = named || h.Rule == "miner"
				}
			}
		}
		pool := ""
		if strings.Contains(line, "pool") || strings.Contains(line, "xmr") || strings.Contains(line, "mine") || strings.Contains(line, " -o ") {
			for _, m := range hostLike.FindAllStringSubmatch(line, 8) {
				if d, ok := db.MatchDomain(strings.ToLower(m[1])); ok {
					pool = d
					break
				}
			}
		}
		switch {
		case ran:
			add("miner", strong, "starts a cryptocurrency miner")
		case pool != "":
			add("miner", strong, "names a mining pool ("+pool+")")
		case named:
			add("miner-name", medium, "names a cryptocurrency miner (downloaded, unpacked or configured, not searched for)")
		}
	}

	if b64Exec.MatchString(line) {
		add("base64-exec", strong, "decodes a hidden (base64) payload and runs it")
	}

	// Downloads that are run at once.
	if has("download-exec") || has("download-tmp-exec") {
		lvl, why := minor, "downloads a script and runs it at once"
		for _, h := range hostsOf(line) {
			if ip, pub := publicIP(h); ip && pub {
				lvl, why = strong, "downloads a program from a bare internet address ("+h+") and runs it at once"
				break
			} else if ip && lvl < medium {
				lvl, why = medium, "downloads a program from a bare address ("+h+") and runs it at once"
			}
			if pasteHost(h) {
				lvl, why = strong, "downloads a program from an anonymous paste or upload site ("+h+") and runs it at once"
				break
			}
		}
		add("download-exec", lvl, why)
	}

	uid0 := uid0Passwd.MatchString(line)
	for _, seg := range segments(line) {
		if userTool.MatchString(path.Base(cmdWord(seg))) && uidZero.MatchString(seg+" ") && nonUnique.MatchString(seg+" ") {
			uid0 = true
		}
	}
	if uid0 {
		add("uid0-account", strong, "creates a second account with UID 0 (another root)")
	}

	for _, m := range suidSet.FindAllStringSubmatch(line, -1) {
		switch {
		case shellFile.MatchString(m[6]):
			add("suid-shell", strong, "makes a shell set-user-ID, so that anyone who starts it becomes its owner")
		case tempFile.MatchString(m[6]):
			add("suid-temp", medium, "makes a file in a temporary directory set-user-ID")
		}
	}

	if logWipe.MatchString(line) {
		add("log-wipe", strong, "deletes or empties the records of who logged in (wtmp, lastlog, auth.log, secure, the audit log)")
	} else if logTrunc.MatchString(line) {
		add("log-truncate", minor, "deletes or empties system logs")
	}

	if histOff.MatchString(line) && !(histSync.MatchString(line) && !histOff.MatchString(histC.ReplaceAllString(line, ""))) {
		add("history-off", medium, "turns off or deletes the shell history")
	}

	for _, m := range keyWrite.FindAllStringSubmatch(line, -1) {
		if ownPath(m[3], o) {
			continue
		}
		if o.root {
			add("key-added", minor, "adds a login key for an account")
		} else {
			add("key-added", medium, "adds a login key for another account")
		}
		break
	}

	if lockFile.MatchString(line) {
		add("lock-file", medium, "locks a login key, cron, account or temporary file with chattr so it cannot be changed or removed")
	}
	if setCap.MatchString(line) {
		add("setcap", medium, "gives a program a capability that amounts to root (setcap)")
	}
	if preloadWrite.MatchString(line) {
		add("preload", medium, "writes /etc/ld.so.preload, which loads a library into every program")
	} else if preloadTemp.MatchString(line) {
		add("preload", medium, "loads a library from a temporary or hidden directory into a program (LD_PRELOAD)")
	}
	if modLoad.MatchString(line) {
		add("module-load", medium, "loads a kernel module from a temporary or hidden place")
	}
	if secOff.MatchString(line) {
		add("defence-off", minor, "stops a security tool, the firewall, the logger or a kernel protection")
	}

	// A program started from /dev/shm, or from a hidden place in /tmp.
	for _, seg := range segments(line) {
		w := cmdWord(seg)
		if w == "sh" || w == "bash" || w == "." || w == "source" || w == "python" || w == "python3" || w == "perl" || w == "chmod" {
			f := strings.Fields(seg)
			w = strings.Trim(f[len(f)-1], `"'`)
		}
		c := path.Clean(w)
		if strings.HasPrefix(c, "/dev/shm/") || ((strings.HasPrefix(c, "/tmp/") || strings.HasPrefix(c, "/var/tmp/")) && strings.Contains(c, "/.")) {
			add("temp-run", medium, "starts a program kept in /dev/shm or in a hidden place under /tmp")
			break
		}
	}
	return out
}
