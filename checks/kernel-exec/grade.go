package kernelexec

import (
	"errors"
	"io/fs"
	"path"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// setting is one place that names a program for the kernel to start.
type setting struct {
	k *kind
	// key is the finding key: "live:core_pattern",
	// "/etc/sysctl.d/99-x.conf:kernel.core_pattern".
	key string
	// file is the settings file ("" for a value of the running kernel).
	file string
	// where says where the value is, for people: "the running kernel
	// (/proc/sys/kernel/core_pattern)", "/etc/sysctl.d/99-x.conf".
	where string
	live  bool
	// label is the setting's name as written ("kernel.core_pattern",
	// "init=", the binfmt handler's name).
	label string
	// argv is the command the kernel runs.
	argv []string
	// shown is the value as written, for the title and evidence.
	shown string
	// verify is the command that shows the setting.
	verify string

	// binfmt_misc only.
	flags    string
	cred     bool // flag C: run with the matched file's credentials
	fix      bool // flag F: the kernel keeps the program open
	foreign  bool // the pattern only matches programs of another processor type
	disabled bool
}

// verdict is what was decided about a setting.
type verdict struct {
	sev  check.Severity
	show bool   // false: nothing to report
	why  string // clause that follows "It "
	prog string // the program or script the verdict is about
	pkg  string
	// emulator: a live handler for another processor type whose program is
	// not on disk; reported once for all of them.
	emulator bool
}

// worse reports whether a is a stronger verdict than b.
func (a verdict) worse(b verdict) bool {
	if a.show != b.show {
		return a.show
	}
	return a.sev > b.sev
}

// containerDirs are where container engines keep the files of containers.
// A kernel setting naming a program there is how a process that got out of
// a privileged container makes the server run the container's program.
var containerDirs = []string{"/var/lib/docker/", "/var/lib/containers/", "/var/lib/containerd/", "/run/containerd/",
	"/var/lib/kubelet/", "/var/lib/lxc/", "/var/lib/lxd/", "/var/lib/rancher/", "/var/lib/crio/", "/run/docker/", "/var/run/docker/",
	"/var/snap/docker/", "/var/snap/lxd/", "/var/lib/machines/"}

func containerDir(p string) string {
	p = path.Clean(p)
	for _, d := range containerDirs {
		if strings.HasPrefix(p, d) {
			return strings.TrimSuffix(d, "/")
		}
	}
	if strings.HasPrefix(p, "/proc/") && strings.Contains(p, "/root/") {
		return "/proc/<pid>/root"
	}
	return ""
}

// builtin are the values compiled into the kernel. On a system without
// the program (a container image, a minimal install without kmod) the
// setting still holds the path; nobody put it there.
var builtin = map[string][]string{
	"modprobe":     {"/sbin/modprobe", "/usr/sbin/modprobe"},
	"poweroff_cmd": {"/sbin/poweroff", "/usr/sbin/poweroff"},
	"rdinit":       {"/init"},
}

func isBuiltin(k *kind, p string) bool {
	for _, b := range builtin[k.id] {
		if p == b {
			return true
		}
	}
	return false
}

func locationWord(p string) string {
	if heur.IsTempPath(path.Clean(p)) {
		return "a temporary directory that every user can write to"
	}
	return "a hidden directory or under a hidden name"
}

// judge grades the program a setting names.
//
// Signs that are in the text of the setting itself (a temporary or hidden
// path, a container's directory, inline code, a download) count
// everywhere. Signs that need the file (does it exist, who installed it)
// count only when the file can be looked at: for a value of the running
// kernel that is when spoor sees the server's own files, not a
// container's.
func (r *run) judge(s *setting) verdict {
	if len(s.argv) == 0 || s.argv[0] == "" {
		return verdict{}
	}
	prog := s.argv[0]
	line := strings.Join(s.argv, " ")
	v := verdict{prog: prog}
	sus := func(why string) verdict {
		v.sev, v.show, v.why = check.Suspicious, true, why
		return v
	}
	rev := func(why string) verdict {
		v.sev, v.show, v.why = check.Review, true, why
		return v
	}
	if hits := heur.Scan(line); heur.Strongest(hits) == heur.Strong {
		d := heur.Describe(hits)
		return sus("has the marks of an intruder's command (" + strings.ToLower(d[:1]) + d[1:] + ")")
	}
	if d := containerDir(prog); d != "" {
		return sus("names a program inside a container's files (" + d + "), which is how a process that broke out of a container makes the server run the container's program as root")
	}
	if systemdunits.BadLocation(prog) {
		return sus("names a program kept in " + locationWord(prog) + " (" + prog + ")")
	}
	targets := []string{prog}
	bare := false
	if !s.k.handler {
		if script, code, _, ok := systemdunits.Interpreted(s.argv); ok {
			switch {
			case code != "":
				return sus("starts a shell or script interpreter with its code written in the setting itself, so no file needs to exist")
			case script != "" && (systemdunits.BadLocation(script) || containerDir(script) != ""):
				v.prog = script
				return sus("runs a script kept in " + locationWord(script) + " (" + script + ")")
			case script != "" && strings.HasPrefix(script, "/") && !strings.ContainsAny(script, "%$"):
				targets = append(targets, script)
			case script == "":
				bare = true
			}
		}
	}
	if !strings.HasPrefix(prog, "/") || strings.ContainsAny(prog, "%$") {
		return rev("names a program by a path that cannot be followed (" + prog + ")")
	}
	if s.k == kRdinit {
		if isBuiltin(s.k, prog) {
			return verdict{}
		}
		return rev("names a start program inside the boot image (" + prog + "), where spoor cannot look; the usual one is /init")
	}
	if s.live && !r.host {
		// The paths are the server's; the files here are a container's.
		if !isBuiltin(s.k, prog) {
			l := s.label
			if s.k == kBinfmt {
				l = "binfmt_misc handler " + l
			}
			r.unchecked = append(r.unchecked, l)
		}
		if s.k.list {
			v.sev, v.show, v.why = check.Info, true, ""
		}
		return v
	}
	var worst verdict
	for _, t := range targets {
		fv := r.file(s, t)
		if fv.emulator {
			return fv
		}
		if fv.worse(worst) {
			fv.pkg, worst = firstOf(fv.pkg, worst.pkg), fv
		} else if worst.pkg == "" {
			worst.pkg = fv.pkg
		}
	}
	if worst.show {
		return worst
	}
	if s.cred && !s.foreign {
		v.pkg = worst.pkg
		return rev("is a handler with flag C for this machine's own kind of programs: it runs with the rights of the file it is started for, so a set-user-ID root file that matches the pattern starts " + prog + " as root")
	}
	if bare {
		if s.k.boot {
			return rev("boots straight into " + prog + " as root, with no login, no services and no firewall")
		}
		return rev("starts a shell or script interpreter (" + prog + ") with nothing to run, which only makes sense if something feeds it commands")
	}
	v.pkg = worst.pkg
	if s.live && s.k.list {
		v.sev, v.show = check.Info, true
	}
	return v
}

// file grades one file a setting names.
func (r *run) file(s *setting, t string) verdict {
	ctx := r.ctx
	v := verdict{prog: t}
	sus := func(why string) verdict {
		v.sev, v.show, v.why = check.Suspicious, true, why
		return v
	}
	rev := func(why string) verdict {
		v.sev, v.show, v.why = check.Review, true, why
		return v
	}
	credNote := ""
	if s.cred {
		credNote = "; the handler has flag C, so the program runs with the rights of the file it is started for, and a set-user-ID root file that matches the pattern gives it root"
	}
	st, err := ctx.Root.Stat(t)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			if errors.Is(err, fs.ErrPermission) {
				r.denied = append(r.denied, t)
			}
			return verdict{}
		}
		if isBuiltin(s.k, t) {
			return verdict{}
		}
		if s.live {
			if s.fix && s.foreign {
				v.emulator = true
				return v
			}
			if s.fix {
				return sus("runs a program that is no longer on disk (" + t + "): the kernel opened it when the handler was registered and keeps it, so the file could be deleted afterwards" + credNote)
			}
			return sus("names a program that is not on disk (" + t + ") although the running kernel is set to start it: the file was deleted after the setting was made, or the setting was made from inside a container")
		}
		return rev("names a program that does not exist (" + t + ")")
	}
	if c, err := ctx.Root.Resolve(t); err == nil && c != path.Clean(t) && (systemdunits.BadLocation(c) || containerDir(c) != "") {
		return sus("names " + t + ", a link to " + c + ", which is kept in " + locationWord(c))
	}
	if !st.Mode().IsRegular() {
		return rev("names " + t + ", which is not a regular file")
	}
	if st.Mode().Perm()&0o002 != 0 {
		return sus("names a program that every user of this server may overwrite (" + t + ")")
	}
	own, pkg := systemdunits.Own(ctx, t)
	v.pkg = pkg
	switch own {
	case systemdunits.OwnSame:
		return v
	case systemdunits.OwnUnknown:
		v.sev, v.show = check.Info, true
		v.why = "names " + t + "; it is not known whether a package installed that program (no package database was found)"
		return v
	case systemdunits.OwnChanged, systemdunits.OwnConfEdit:
		why := "names " + t + ", which differs from what package " + pkg + " installed" + credNote
		if s.cred && !s.foreign {
			return sus(why)
		}
		return rev(why)
	}
	why := "names a program that no package installed (" + t + ")" + credNote
	if s.k.boot || s.cred && !s.foreign {
		return sus(why)
	}
	return rev(why)
}

// report turns a judged setting into a finding (or nothing).
func (r *run) report(s *setting) {
	if r.sink != nil {
		r.sink(s)
		return
	}
	if !s.live && len(s.argv) > 0 {
		m := r.persist[s.k.id]
		if m == nil {
			m = map[string]bool{}
			r.persist[s.k.id] = m
		}
		m[strings.Join(s.argv, " ")] = true
	}
	v := r.judge(s)
	if v.emulator {
		r.emulators = append(r.emulators, s.label)
		return
	}
	if !v.show {
		return
	}
	what := s.k.what
	if s.k == kBinfmt {
		what += " " + s.label
	}
	shown := heur.Truncate(systemdunits.Redact(s.shown), 120)
	f := check.Finding{
		Severity:    v.sev,
		Key:         s.key,
		Path:        s.file,
		Attack:      s.k.attack,
		Benign:      s.k.benign,
		Verify:      s.verify,
		Fingerprint: check.HashString(s.shown, s.flags, v.why),
		Evidence:    map[string]string{"setting": s.label, "value": systemdunits.Evidence(s.shown)},
	}
	if v.prog != "" && v.prog != s.shown {
		f.Evidence["program"] = v.prog
	}
	if v.pkg != "" {
		f.Evidence["package"] = v.pkg
	}
	if s.flags != "" {
		f.Evidence["flags"] = s.flags
	}
	if s.disabled {
		f.Evidence["state"] = "disabled (not used until someone enables it)"
	}
	if s.live {
		f.Evidence["source"] = "running kernel"
	}
	if v.prog != "" && strings.HasPrefix(v.prog, "/") && cleanText(v.prog) == v.prog && !(s.live && !r.host) {
		f.Verify += "; ls -l " + check.Quote(v.prog)
	}
	byHand := ""
	if s.live && r.host && v.sev >= check.Review && !r.persist[s.k.id][strings.Join(s.argv, " ")] {
		byHand = " No settings file on this system sets this value, so it was set by hand or by a program after boot; it is gone after a restart."
		f.Evidence["settings_file"] = "none sets this value"
	}
	switch v.sev {
	case check.Suspicious:
		f.Title = "Suspicious " + what + " in " + s.where + ": " + shown
		f.Reason = "It " + v.why + ". " + s.k.when + ". Intruders set this to come back as root, or to get out of a container, without touching the places that are usually checked." + byHand
		f.Benign = "Rarely legitimate; a test someone forgot to remove."
	case check.Review:
		f.Title = strings.ToUpper(what[:1]) + what[1:] + " in " + s.where + " needs a look: " + shown
		f.Reason = "It " + v.why + ". " + s.k.when + ". Check that you know the program and who set this." + byHand
	default:
		f.Title = strings.ToUpper(what[:1]) + what[1:] + " in " + s.where + ": " + shown
		switch {
		case v.why != "":
			f.Reason = "It " + v.why + ". " + s.k.when + "."
		case s.live && !r.host:
			f.Reason = "Listed so that a change is noticed. " + s.k.when + ". The value is the server's, but spoor runs in a container and sees the container's files, so the program was not looked at."
		default:
			f.Reason = "Listed so that a change is noticed. " + s.k.when + ". The program was installed by a package and is unchanged."
		}
		f.Benign = ""
	}
	r.add(f)
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
