package tempfiles

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// allDots reports whether name consists only of dots and spaces ("...",
// ".. ", ". "): made to look like the "." and ".." entries of a listing.
func allDots(name string) bool {
	return name != "" && strings.Trim(name, ". ") == "" && strings.Contains(name, ".")
}

// deceptive returns the reasons a file or directory name is made to be
// overlooked. Nothing legitimate uses such names, at any depth.
func deceptive(name string) []why {
	var out []why
	invisible := !utf8.ValidString(name)
	for _, c := range name {
		if c != ' ' && !unicode.IsPrint(c) {
			invisible = true
		}
	}
	switch {
	case invisible:
		out = append(out, why{"invisible characters in the name", "Its name contains invisible or control characters, so a listing does not show what it is really called."})
	case allDots(name):
		out = append(out, why{"name of only dots", "Its name consists only of dots (and spaces), so in a listing it looks like the . and .. entries every directory has."})
	case name != strings.TrimSpace(name):
		out = append(out, why{"name with a space at the edge", "Its name begins or ends with a space, which cannot be seen in a listing and makes it pass for another file."})
	}
	return out
}

// kthreadName matches file names that copy a kernel thread. Kernel threads
// have no program file, so no software ships a file called like one; a
// program with such a name wants to disappear among them in ps and top.
// "[...]" is how ps prints kernel threads.
var kthreadName = regexp.MustCompile(`^\[.+\]$|^(kworker|ksoftirqd|kswapd|kthreadd|kdevtmpfs|kcompactd|khugepaged|kauditd|kblockd|kintegrityd|khungtaskd|kthrotld|rcu_sched|rcu_bh|rcu_preempt)[a-z0-9:_.+-]{0,8}$`)

// minerName matches the usual names of mining programs and of the malware
// families that install them.
var minerName = regexp.MustCompile(`(?i)^(xmrig|xmr-stak|xmr_stak|cpuminer|ccminer|ethminer|nanominer|kinsing)|^minerd$`)

// disguise returns the reasons a program name imitates something else.
func disguise(name string) []why {
	var out []why
	switch {
	case kthreadName.MatchString(name):
		out = append(out, why{"named like a kernel thread", "It is named like a kernel thread (" + name + "). Kernel threads are not files, so a program with such a name wants to pass for one in the process list."})
	case minerName.MatchString(name):
		out = append(out, why{"named like a cryptocurrency miner", "It is named like a cryptocurrency mining program."})
	}
	return out
}

// daemonNames are system programs that malware likes to be called after.
// The name raises the grade only for a file lying directly in a temporary
// directory (or one already marked for another reason): a source tree
// built under /tmp contains programs called sshd or nginx too. Programs
// that administrators download as single files (kubelet, containerd) are
// deliberately absent.
var daemonNames = map[string]bool{
	"sshd": true, "systemd": true, "systemd-journald": true, "systemd-logind": true, "systemd-udevd": true,
	"systemd-resolved": true, "systemd-networkd": true, "init": true, "udevd": true, "cron": true, "crond": true,
	"atd": true, "rsyslogd": true, "syslogd": true, "dbus-daemon": true, "agetty": true, "getty": true,
	"login": true, "bash": true, "sh": true, "dash": true, "sudo": true, "su": true, "auditd": true,
	"polkitd": true, "NetworkManager": true, "irqbalance": true, "chronyd": true, "ntpd": true,
	"httpd": true, "apache2": true, "nginx": true, "php-fpm": true, "mysqld": true,
}
