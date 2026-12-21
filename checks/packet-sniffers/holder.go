package packetsniffers

import (
	"path"
	"regexp"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// verdict is what is known about the program that holds a socket or a BPF
// object. The holder is judged, not the socket: DHCP clients, network
// managers and monitoring tools hold the same kinds of sockets as a
// backdoor does.
type verdict struct {
	sev check.Severity
	// tag names the rule ("deleted", "temp", "unowned", ...); it goes
	// into the fingerprint.
	tag string
	// what completes "the program ..." in a title.
	what string
	// reason is a sentence about the program; benign the usual harmless
	// cause.
	reason string
	benign string
	pkg    string // owning package, when the file is the package's
	// foreign: the process runs in a container; its path is inside the
	// container's file system and no package database applies.
	foreign bool
	// capture: an unmodified packaged traffic capture tool (see
	// captureRe); graded by the caller, for packet sockets only.
	capture bool
}

var (
	// interpRe matches script interpreters: the program file says
	// nothing about what runs, the script does.
	interpRe = regexp.MustCompile(`^(python[0-9.]*|perl[0-9.]*|php[0-9.]*(-cli)?|ruby[0-9.]*|node(js)?|lua[0-9.]*)$`)
	// captureRe matches the names of traffic capture and password
	// sniffing tools. It is only applied to a file that a package
	// installed and that is unchanged, and only to raise the grade: a
	// running capture is worth knowing about even when the tool is
	// genuine, because intruders use the installed tcpdump to collect
	// passwords. A renamed or copied tool is not a packaged file and is
	// reported anyway.
	//
	// socat (INTERFACE:) and hping3 (--listen) are in the list because
	// they hand what they read from a packet socket to a command: "hping3
	// --listen <signature> | sh" is a passive backdoor made of packaged
	// programs only.
	captureRe = regexp.MustCompile(`^(tcpdump|tshark|dumpcap|wireshark|ngrep|tcpflow|tcpick|dsniff|ettercap|bettercap|netsniff-ng|httpry|justniffer|sngrep|socat1?|hping3?)$`)
	// inlineCode gives, per interpreter, the one-letter options that
	// take the program text or a module name from the command line
	// (python -c, -m; perl -e, -E; node -e, -p; php -r).
	inlineCode = []struct{ prefix, letters string }{
		{"python", "cm"}, {"perl", "eE"}, {"ruby", "e"}, {"node", "ep"}, {"php", "r"}, {"lua", "e"},
	}
)

// oddDirs hold configuration, devices or the boot loader, never programs.
var oddDirs = []string{"/etc/", "/dev/", "/boot/", "/proc/", "/sys/"}

// searchPath is where a bare command name is looked up.
var searchPath = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/libexec", "/usr/lib/systemd"}

// judge grades the program of process p, once per process.
func (r *run) judge(p *sysview.Process) verdict {
	if v, ok := r.verdicts[p.PID]; ok {
		return v
	}
	v := r.judgeProcess(p)
	r.verdicts[p.PID] = v
	return v
}

func (r *run) judgeProcess(p *sysview.Process) verdict {
	exe := p.Exe
	v := verdict{foreign: r.cont.Foreign(p.PID)}
	if exe == "" {
		v.tag = "unreadable"
		return v
	}
	sus := func(tag, what, reason, benign string) verdict {
		v.sev, v.tag, v.what, v.reason, v.benign = check.Suspicious, tag, what, reason, benign
		return v
	}
	rev := func(tag, what, reason, benign string) verdict {
		v.sev, v.tag, v.what, v.reason, v.benign = check.Review, tag, what, reason, benign
		return v
	}
	if strings.HasPrefix(exe, "/memfd:") {
		return sus("memfd", "runs from memory only, without a program file",
			"The program was loaded into an anonymous memory file and has no file on disk, which is how fileless malware runs.",
			"Practically never legitimate for a program that reads raw network traffic.")
	}
	temp := heur.IsTempPath(exe)
	hidden := heur.IsHiddenPath(exe)
	home := !v.foreign && inHome(exe)
	where := "a temporary directory"
	if !temp {
		where = "a hidden directory"
	}
	if p.ExeDeleted {
		if temp || (hidden && !home) {
			return sus("deleted-temp", "was started from "+where+" and its file was deleted: "+exe,
				"The program was started from "+where+" and its file was deleted afterwards, so nothing is left on disk while it keeps running. The BPFDoor backdoor does exactly this (it copies itself to /dev/shm, starts and deletes the copy).",
				"A program you built in a temporary directory and removed while it was still running.")
		}
		exists, owner := r.current(p, v.foreign)
		switch {
		case exists && owner != "":
			v.pkg = owner
			return rev("deleted-upgraded", "still runs an old, deleted copy of "+exe,
				"The program file was replaced on disk after this process started (almost always a package upgrade), so spoor cannot check the copy that is running against the package.",
				"A network service that was not restarted after a package upgrade; restart it (or reboot) and this goes away.")
		case exists:
			return rev("deleted-replaced", "runs a deleted older copy of "+exe,
				"The program file was replaced on disk after this process started, so the copy that is running cannot be examined on disk.",
				"A program updated by hand, by its own updater or inside a container while it kept running; restart it.")
		case home:
			return rev("deleted-home", "runs from a deleted file in a home directory: "+exe,
				"The program file, in a home directory, was deleted while the program keeps running.",
				"A per-user tool that updated itself and removed the old version.")
		}
		return sus("deleted", "runs from a file that was deleted: "+exe,
			"The program file was deleted after the program started and nothing replaced it, so nothing is left on disk to examine. Backdoors delete themselves this way.",
			"A program that was uninstalled while it was still running; stopping it makes this go away.")
	}
	if temp {
		return sus("temp", "runs from a temporary directory: "+exe,
			"The program runs from a temporary directory, where any user can write. Malware dropped through a break-in runs from there.",
			"A capture or network tool you built or unpacked in /tmp and are testing.")
	}
	if hidden {
		if home {
			return rev("hidden-home", "runs from a hidden folder in a home directory: "+exe,
				"The program runs from a hidden folder (its name starts with a dot) inside a home directory. Tools a user installed live in such folders, but intruders hide programs there too.",
				"A network tool you or another user installed into the home directory.")
		}
		return sus("hidden", "runs from a hidden directory: "+exe,
			"The program runs from a hidden directory (a name starting with a dot), which a plain ls does not show.",
			"Rare; a vendor tool that keeps helpers in a hidden directory.")
	}
	if !v.foreign && r.cont.Shadowed(p.PID, exe) {
		return sus("shadowed", "is not the system's file at "+exe,
			"In the process's own mount namespace another file was mounted over this path, so the system's file and its package describe a program that is not the one running.",
			"Very rare: a service whose unit mounts another program over a system path.")
	}
	claimed, masq := r.masquerades(p, v.foreign)
	masqV := func() verdict {
		return sus("masquerade", "calls itself "+quoteShort(claimed)+" but is "+exe,
			"The process shows the name "+quoteShort(claimed)+" in the process list, but the program it runs is "+exe+", which no installed package provides. BPFDoor and similar backdoors rename themselves to look like a system service (\"/sbin/udevd -d\", \"dbus-daemon --system\").",
			"A program started through a wrapper that gives it another name; rare for network tools.")
	}
	if v.foreign {
		if masq {
			return masqV()
		}
		v.tag = "container"
		return v
	}
	if !r.ctx.Pkg.Known() {
		if masq {
			return masqV()
		}
		v.tag = "no-package-database"
		return v
	}
	res := r.verify(exe)
	switch res.Status {
	case pkgdb.NotOwned:
		if masq {
			return masqV()
		}
		for _, d := range oddDirs {
			if strings.HasPrefix(exe, d) {
				return sus("odd-dir", "is in a directory where programs are not kept: "+exe,
					"The program lives in a directory meant for configuration or devices, and no installed package owns it.",
					"Practically never legitimate.")
			}
		}
		return rev("unowned", "was not installed by any package: "+exe,
			"No installed package provides this program, so spoor cannot tell whether it is the tool it appears to be.",
			"A network tool installed by hand or by a vendor installer (a self-built tcpdump, a VPN or monitoring agent, a routing daemon).")
	case pkgdb.Mismatch:
		v.pkg = res.File.Pkg
		return sus("modified", "belongs to package "+res.File.Pkg+" but its file was changed: "+exe,
			"The program file is listed by package "+res.File.Pkg+", but its contents differ from what the package installed. Intruders replace system programs with altered copies.",
			"A program patched or rebuilt by hand in place; reinstall the package to be sure.")
	}
	v.pkg = res.File.Pkg
	base := path.Base(exe)
	if interpRe.MatchString(base) && !r.ownedScript(p) {
		return rev("script", "is a script that no package installed, run by "+exe,
			"The program is a script interpreter, and the script it runs was not installed by any package, so spoor cannot tell what it does with the traffic.",
			"A monitoring or network script of your own (scapy, a ping or ARP monitor).")
	}
	v.tag = "packaged"
	v.capture = captureRe.MatchString(base)
	return v
}

// verify compares exe with the package database once per run.
func (r *run) verify(exe string) pkgdb.Result {
	if res, ok := r.verified[exe]; ok {
		return res
	}
	res := r.ctx.Pkg.Verify(exe)
	r.verified[exe] = res
	return res
}

// current reports whether the deleted path of p exists again and which
// package owns it ("" when unowned, unknown or inside a container).
func (r *run) current(p *sysview.Process, foreign bool) (exists bool, owner string) {
	if foreign {
		_, err := r.ctx.Proc.ProcRoot(p.PID).Stat(p.Exe)
		return err == nil, ""
	}
	if r.cont.Shadowed(p.PID, p.Exe) {
		return true, ""
	}
	st, err := r.ctx.Root.Stat(p.Exe)
	if err != nil || !st.Mode().IsRegular() {
		return false, ""
	}
	if r.ctx.Pkg.Known() {
		if e, ok := r.ctx.Pkg.Lookup(p.Exe); ok {
			return true, e.Pkg
		}
	}
	return true, ""
}

// ownedScript reports whether an interpreter runs a script file that a
// package installed (a packaged daemon written in Python). It does not
// when the program text comes from the command line or from standard
// input ("python3 -c ...", "perl -e... /usr/bin/x", "python3 - /usr/bin/x"):
// the file named after that is only an argument.
func (r *run) ownedScript(p *sysview.Process) bool {
	letters := ""
	for _, ic := range inlineCode {
		if strings.HasPrefix(path.Base(p.Exe), ic.prefix) {
			letters = ic.letters
		}
	}
	for _, a := range p.Cmdline[min(1, len(p.Cmdline)):] {
		switch {
		case a == "-" || a == "--eval" || a == "--print" || strings.HasPrefix(a, "--eval=") || strings.HasPrefix(a, "--print="):
			return false
		case strings.HasPrefix(a, "--"):
			continue
		case strings.HasPrefix(a, "-"):
			if strings.ContainsAny(a[1:], letters) {
				return false
			}
			continue
		}
		return strings.HasPrefix(a, "/") && r.ctx.Pkg.Owned(a) && !r.cont.Shadowed(p.PID, a)
	}
	return false
}

// masquerades reports whether the name process p shows in the process
// list (the first word of argv[0]) is the name of another program than the
// one it runs, and returns that name. BPFDoor overwrites its command line
// with "/sbin/udevd -d", "dbus-daemon --system", "hald-runner" and the
// like while its program is /dev/shm/kdmtmpflush.
//
// The names agree when the file names are equal or one starts with the
// other ("python3" and "python3.11", "nginx:" and "nginx"), or when the
// shown name, looked up as a path or in the usual program directories,
// is a link to the program (/sbin/ping -> /bin/busybox). The caller uses
// the result only for programs it cannot verify against a package.
func (r *run) masquerades(p *sysview.Process, foreign bool) (string, bool) {
	if len(p.Cmdline) == 0 || p.Exe == "" {
		return "", false
	}
	f := strings.Fields(p.Cmdline[0])
	if len(f) == 0 {
		return "", false
	}
	tok := strings.TrimSuffix(strings.TrimPrefix(f[0], "-"), ":")
	shown := path.Base(tok)
	real := path.Base(p.Exe)
	if shown == "" || shown == "." || shown == "/" {
		return "", false
	}
	// A file name of one or two letters is the start of many daemon names
	// ("s" and "sshd:"), so it only agrees with itself.
	if shown == real || (len(real) >= 3 && strings.HasPrefix(shown, real)) || (len(shown) >= 3 && strings.HasPrefix(real, shown)) {
		return "", false
	}
	root := r.ctx.Root
	if foreign {
		root = r.ctx.Proc.ProcRoot(p.PID)
		// Without a view of the container's files a link such as
		// /bin/ping -> busybox cannot be followed.
		if _, err := root.Stat(p.Exe); err != nil {
			return "", false
		}
	}
	var tries []string
	if strings.HasPrefix(tok, "/") {
		tries = []string{tok}
	} else if !strings.Contains(tok, "/") {
		for _, d := range searchPath {
			tries = append(tries, d+"/"+tok)
		}
		if p.Cwd != "" {
			tries = append(tries, p.Cwd+"/"+tok)
		}
	} else if p.Cwd != "" {
		tries = []string{p.Cwd + "/" + tok}
	}
	for _, t := range tries {
		if g, err := root.Resolve(t); err == nil && g == p.Exe {
			return "", false
		}
	}
	return heur.Truncate(p.Cmdline[0], 60), true
}

// inHome reports whether p is below /root or /home.
func inHome(p string) bool {
	return strings.HasPrefix(p, "/root/") || strings.HasPrefix(p, "/home/")
}

// quoteShort quotes a name taken from a process for use in a sentence.
func quoteShort(s string) string { return `"` + strings.Map(printable, s) + `"` }

func printable(r rune) rune {
	if r < 0x20 || r == 0x7f {
		return '?'
	}
	return r
}
