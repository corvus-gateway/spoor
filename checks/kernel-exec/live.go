package kernelexec

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

// maxProc caps what is read from one /proc or /sys file.
const maxProc = 64 << 10

// hostView reports whether the values of the running kernel belong to the
// scanned root, so that a path the kernel holds can be looked up in it.
//
// kernel.core_pattern, kernel.modprobe and the kernel command line are the
// same in every container of a server, and the kernel resolves their
// paths in the server's own file system. A scan that runs inside a
// container therefore reads the server's values next to the container's
// files: "/usr/share/apport/apport" is then simply not there. The view is
// the server's own when the process list shows the kernel's thread parent
// (PID 2, kthreadd, which no container's process list has) and PID 1's
// root directory is the scanned root. When PID 1's root cannot be read
// (no root rights), a live scan of "/" counts unless the root carries a
// container engine's marker file.
func hostView(ctx *check.Context) bool {
	if ctx.Proc == nil {
		return false
	}
	p2, err := ctx.Proc.Process(2)
	if err != nil || p2.Comm != "kthreadd" || p2.PPID != 0 || p2.Exe != "" || len(p2.Cmdline) != 0 {
		return false
	}
	init1, err := os.Stat(ctx.Proc.File("1/root") + "/")
	if err != nil {
		return ctx.Root.IsLive() && !ctx.Root.Exists("/.dockerenv") && !ctx.Root.Exists("/run/.containerenv")
	}
	root, err := os.Stat(ctx.Root.Path())
	return err == nil && os.SameFile(init1, root)
}

// readProc reads a small file of the process view. ok is false when it
// does not exist or cannot be read.
func readProc(h string) (string, bool) {
	f, err := os.Open(h)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxProc))
	if err != nil {
		return "", false
	}
	return strings.TrimRight(string(b), "\n\x00"), true
}

// live reads the values the running kernel holds.
func (r *run) live() {
	p := r.ctx.Proc
	if p == nil {
		return
	}
	if v, ok := readProc(p.File("sys/kernel/core_pattern")); ok {
		r.corePattern(&setting{key: "live:core_pattern", live: true, label: "kernel.core_pattern",
			where:  "the running kernel",
			verify: "cat /proc/sys/kernel/core_pattern; grep -rs core_pattern /etc/sysctl.conf /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d"}, v)
	}
	if v, ok := readProc(p.File("sys/kernel/modprobe")); ok {
		v = strings.TrimSpace(v)
		r.report(&setting{k: kModprobe, key: "live:modprobe", live: true, label: "kernel.modprobe", where: "the running kernel",
			argv: []string{v}, shown: v,
			verify: "cat /proc/sys/kernel/modprobe; grep -rs 'kernel[./]modprobe' /etc/sysctl.conf /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d"})
	}
	// kernel.hotplug and /sys/kernel/uevent_helper are two names of one
	// value; either may be missing (CONFIG_UEVENT_HELPER).
	helper, _ := readProc(p.File("sys/kernel/hotplug"))
	if h2, ok := readProc(filepath.Join(p.SysPath(), "kernel", "uevent_helper")); ok && strings.TrimSpace(helper) == "" {
		helper = h2
	}
	if helper = strings.TrimSpace(helper); helper != "" {
		r.report(&setting{k: kHotplug, key: "live:uevent_helper", live: true, label: "kernel.hotplug", where: "the running kernel",
			argv: []string{helper}, shown: helper,
			verify: "cat /proc/sys/kernel/hotplug /sys/kernel/uevent_helper"})
	}
	if v, ok := readProc(p.File("sys/kernel/poweroff_cmd")); ok {
		v = strings.TrimSpace(v)
		r.report(&setting{k: kPoweroff, key: "live:poweroff_cmd", live: true, label: "kernel.poweroff_cmd", where: "the running kernel",
			argv: strings.Fields(v), shown: v,
			verify: "cat /proc/sys/kernel/poweroff_cmd"})
	}
	r.liveBinfmt()
	if v, ok := readProc(p.File("cmdline")); ok {
		r.cmdline(v, source{live: true, where: "the running kernel's command line (/proc/cmdline)", verify: "cat /proc/cmdline"})
	}
}

// corePattern grades a kernel.core_pattern value. s carries where it was
// found; k, argv and shown are filled here.
func (r *run) corePattern(s *setting, value string) {
	v := strings.TrimSpace(value)
	s.k, s.shown = kCore, v
	if strings.HasPrefix(v, "|") {
		s.argv = strings.Fields(v[1:])
		r.report(s)
		return
	}
	// Not a program: a file name pattern for memory dumps. Dumps written
	// into a directory whose files root runs or reads as settings are an
	// old way to plant a file there with a crafted crash.
	if !strings.HasPrefix(v, "/") {
		return
	}
	dir := path.Clean(v)
	for _, d := range dumpTraps {
		if dir == d || strings.HasPrefix(dir, d+"/") {
			f := check.Finding{
				Severity:    check.Suspicious,
				Key:         s.key,
				Path:        s.file,
				Attack:      kCore.attack,
				Title:       "Crash dumps are written into " + d + " (kernel.core_pattern in " + s.where + "): " + v,
				Reason:      "The kernel writes the memory of every crashed program to this path as root. Files in " + d + " are run or read as settings by root, so a program made to crash on purpose plants a file of the intruder's choosing there.",
				Verify:      s.verify,
				Benign:      "Rarely legitimate; crash dumps belong in /var/crash, /var/lib/systemd/coredump or a data directory.",
				Fingerprint: check.HashString(v),
				Evidence:    map[string]string{"setting": s.label, "value": v},
			}
			if s.live {
				f.Evidence["source"] = "running kernel"
			}
			r.add(f)
			return
		}
	}
}

// dumpTraps are directories in which a memory dump is run or read by
// root.
var dumpTraps = []string{"/etc", "/var/spool/cron", "/var/spool/at", "/root", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot"}

// liveBinfmt reads the registered binfmt_misc handlers.
func (r *run) liveBinfmt() {
	dir := r.ctx.Proc.File("sys/fs/binfmt_misc")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	sort.Slice(ents, func(i, k int) bool { return ents[i].Name() < ents[k].Name() })
	for i, e := range ents {
		n := e.Name()
		if n == "register" || n == "status" || e.IsDir() {
			continue
		}
		if i >= maxEntries {
			r.ctx.Note("kernel-exec: more than %d binfmt_misc handlers are registered; the rest were not checked", maxEntries)
			break
		}
		text, ok := readProc(filepath.Join(dir, n))
		if !ok {
			if _, err := os.Stat(filepath.Join(dir, n)); errors.Is(err, fs.ErrPermission) {
				r.denied = append(r.denied, "/proc/sys/fs/binfmt_misc/"+n)
			}
			continue
		}
		h := parseLiveBinfmt(text)
		if h.interpreter == "" {
			continue
		}
		s := h.setting(nativeArch)
		s.key, s.live, s.label = "live:binfmt:"+n, true, n
		s.where = "the running kernel"
		s.verify = "cat " + check.Quote("/proc/sys/fs/binfmt_misc/"+n)
		r.report(s)
	}
}

// emulatorFinding reports, once, the handlers for other processor types
// whose program the kernel holds open but that is not on disk.
func (r *run) emulatorFinding() {
	if len(r.emulators) == 0 {
		return
	}
	names := append([]string(nil), r.emulators...)
	sort.Strings(names)
	list := strings.Join(names, ", ")
	if len(names) > 12 {
		list = strings.Join(names[:12], ", ") + ", ..."
	}
	r.add(check.Finding{
		Severity: check.Review,
		Key:      "live:binfmt:emulators",
		Attack:   kBinfmt.attack,
		Title:    "Program-format handlers (binfmt_misc) for other processor types run programs that are not on this disk: " + list,
		Reason:   "These handlers were registered with flag F: the kernel opened the emulator when the handler was set and keeps it, and the file is not on this server's disk, so nobody can look at what runs. Container tools that build images for other processor types (docker buildx, qemu-user-static, tonistiigi/binfmt) register handlers like this from inside a container. Their patterns only match programs of another processor type, so they cannot take over this server's own programs; still, check that you set them up.",
		Verify:   "grep -H . /proc/sys/fs/binfmt_misc/* 2>/dev/null | grep -v ':magic\\|:mask\\|:offset'",
		Benign:   "A build server that makes container images for other processor types.",
		Evidence: map[string]string{"handlers": list, "count": strconv.Itoa(len(names)), "source": "running kernel"},
		// The list changes when one is added or removed.
		Fingerprint: check.HashString(names...),
	})
}
