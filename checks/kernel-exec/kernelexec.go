// Package kernelexec implements the "kernel-exec" check: programs the
// kernel itself starts as root, and the settings that name them.
//
// The kernel runs a program of its own accord in a handful of situations:
// when a program crashes (kernel.core_pattern with a pipe), when a module
// is asked for (kernel.modprobe), on device events (kernel.hotplug,
// uevent_helper), when it powers off (kernel.poweroff_cmd), when a file of
// a registered format is run (binfmt_misc) and at boot (init=, rdinit=).
// None of these places is a service, a cron job or a start-up script, so
// tools that list those do not show them; all of them run as root; and two
// (core_pattern, binfmt_misc) are reachable from inside a privileged
// container, which makes them the usual way out of one.
//
// The check reads the values the running kernel holds, and the files that
// set them at boot (sysctl.d, binfmt.d, the boot loader's configuration).
// It never grades a setting by its name: it looks at the program the
// setting names. A program a package installed and that is unchanged is
// normal; anything else is reported.
package kernelexec

import (
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

func init() { check.Register(Check{}) }

// Check is the "kernel-exec" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "kernel-exec",
		Title:  "Programs the kernel starts as root (crash handler, module loader, binfmt_misc, init=)",
		Attack: []string{"T1546", "T1542", "T1611"},
		// A value written to /proc/sys raises no file event, so the check
		// runs every minute like kernel-modules; it reads a few small
		// files.
		Tier: check.TierQuick,
		Watch: []string{"/etc/sysctl.conf", "/etc/sysctl.d", "/run/sysctl.d", "/etc/binfmt.d", "/run/binfmt.d",
			"/etc/default/grub", "/etc/default/grub.d", "/etc/grub.d", "/etc/kernel/cmdline",
			"/boot/loader/entries", "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"},
		NeedsProc: false,
	}
}

// kind is one way the kernel starts a program.
type kind struct {
	id   string // short name used in keys ("core_pattern")
	what string // "crash handler (kernel.core_pattern)"
	// when says, as a sentence without the final stop, when the program
	// runs.
	when   string
	benign string
	attack []string
	// boot: the first program of the system. An unpackaged one is graded
	// Suspicious, not Review.
	boot bool
	// list: a normal live value is still listed as Info, so that the
	// watcher notices when it changes.
	list bool
	// handler: the program is given the matched file to run (binfmt_misc),
	// so an interpreter without a script is normal.
	handler bool
}

var (
	kCore = &kind{id: "core_pattern", what: "crash handler (kernel.core_pattern)", list: true,
		when:   "The kernel starts this program as root every time a program crashes, and any user can make a program crash",
		benign: "A crash reporter installed without a package (a vendor's agent, a tool built from source).",
		attack: []string{"T1546", "T1611"}}
	kModprobe = &kind{id: "modprobe", what: "module loader (kernel.modprobe)",
		when:   "The kernel starts this program as root whenever a kernel module is asked for that is not loaded, which any user can cause (for example by running a file of an unknown format)",
		benign: "A system built without packages, or a wrapper around modprobe that an administrator installed.",
		attack: []string{"T1546", "T1611"}}
	kHotplug = &kind{id: "uevent_helper", what: "device event helper (kernel.hotplug, uevent_helper)",
		when:   "The kernel starts this program as root for every device event (a disk, a network interface or a USB device appearing)",
		benign: "A very old system or an embedded one that uses a hotplug script instead of udev.",
		attack: []string{"T1546", "T1611"}}
	kPoweroff = &kind{id: "poweroff_cmd", what: "power-off command (kernel.poweroff_cmd)",
		when:   "The kernel starts this command as root when it powers the machine off by itself (overheating, a hypervisor's shutdown request)",
		benign: "A shutdown script an administrator set for a UPS or a hypervisor.",
		attack: []string{"T1546"}}
	kBinfmt = &kind{id: "binfmt", what: "program-format handler (binfmt_misc)", handler: true,
		when:   "The kernel starts this program in place of every file that matches the handler's pattern, whoever runs the file",
		benign: "An emulator or language runtime installed by hand (QEMU for another processor type, Wine, Java, Mono).",
		attack: []string{"T1546", "T1548", "T1611"}}
	kInit = &kind{id: "init", what: "first program at boot (init=)", boot: true,
		when:   "The kernel starts this program as root as the very first process at every boot, before any service, firewall or login",
		benign: "A rescue boot (init=/bin/bash to reset a lost password) that was left in the boot settings.",
		attack: []string{"T1542", "T1037"}}
	kRdinit = &kind{id: "rdinit", what: "first program of the boot image (rdinit=)", boot: true,
		when:   "The kernel starts this program as root from the boot image (initramfs) at every boot, before the disk is mounted",
		benign: "An appliance or embedded system whose boot image has its own start program.",
		attack: []string{"T1542", "T1037"}}
	kRun = &kind{id: "systemd.run", what: "boot command (systemd.run=)", boot: true,
		when:   "systemd runs this command as root at boot",
		benign: "An installer or a test run that boots the machine to run one command.",
		attack: []string{"T1542", "T1037"}}
)

// run is the state of one Run.
type run struct {
	ctx *check.Context
	out []check.Finding
	idx map[string]int // finding key -> index in out
	// host is true when the live kernel values belong to the scanned root:
	// spoor sees the server's own process list and file system, not a
	// container's.
	host bool
	// persist holds, per kind, the commands some settings file names.
	persist map[string]map[string]bool
	// emulators are live binfmt_misc handlers for other processor types
	// whose program is held open by the kernel but is not on disk.
	emulators []string
	unchecked []string // live settings whose program could not be looked at
	denied    []string
	claimed   map[string]bool
	// sink, when set, takes every setting instead of grading it, and no
	// finding is made (Settings, export.go).
	sink func(*setting)
}

// Run reads the settings files, then the running kernel.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, idx: map[string]int{}, persist: map[string]map[string]bool{}, claimed: map[string]bool{}}
	r.host = hostView(ctx)
	if !ctx.Pkg.Known() {
		ctx.Note("kernel-exec: no package database found; programs the kernel starts are listed without judging who installed them")
	}
	r.sysctlFiles()
	if ctx.Err() != nil {
		return r.out, ctx.Err()
	}
	r.binfmtFiles()
	r.bootFiles()
	if ctx.Err() != nil {
		return r.out, ctx.Err()
	}
	r.live()
	r.emulatorFinding()
	if n := len(r.unchecked); n > 0 {
		ctx.Note("kernel-exec: spoor runs inside a container or without a view of the server's own files, so the programs named by %d kernel settings of the server (%s) were not checked; scan the server itself to check them", n, strings.Join(r.unchecked, ", "))
	}
	if n := len(r.denied); n > 0 {
		ex := r.denied
		if len(ex) > 5 {
			ex = ex[:5]
		}
		ctx.Note("kernel-exec: could not read %d files (permission denied); run as root to check them: %s", n, strings.Join(ex, ", "))
	}
	sort.SliceStable(r.out, func(i, k int) bool {
		if r.out[i].Severity != r.out[k].Severity {
			return r.out[i].Severity > r.out[k].Severity
		}
		return r.out[i].Key < r.out[k].Key
	})
	return r.out, nil
}

// add records a finding. Of two findings with the same key (a setting
// written twice in one file) the more severe one is kept, and the
// fingerprints are combined.
func (r *run) add(f check.Finding) {
	if r.sink != nil {
		return
	}
	f.Title, f.Reason = cleanText(f.Title), cleanText(f.Reason)
	for k, v := range f.Evidence {
		f.Evidence[k] = cleanText(v)
	}
	if cleanText(f.Path) != f.Path || cleanText(f.Verify) != f.Verify {
		// A name with control characters cannot be pasted safely.
		f.Verify = ""
	}
	if i, ok := r.idx[f.Key]; ok {
		old := r.out[i]
		f.Fingerprint = check.HashString(old.Fingerprint, f.Fingerprint)
		if old.Severity >= f.Severity {
			old.Fingerprint = f.Fingerprint
			r.out[i] = old
			return
		}
		r.out[i] = f
		return
	}
	r.idx[f.Key] = len(r.out)
	r.out = append(r.out, f)
}

// claim reports whether the file at p has not been read yet (by canonical
// path, so a link and its target are read once).
func (r *run) claim(p string) bool {
	c, err := r.ctx.Root.Resolve(p)
	if err != nil {
		c = p
	}
	if r.claimed[c] {
		return false
	}
	r.claimed[c] = true
	return true
}

// cleanText replaces control characters and Unicode direction overrides
// (which could rewrite a terminal line or disguise text) with "?".
func cleanText(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '\t':
			return ' '
		case c < 0x20, c == 0x7f, c >= 0x80 && c < 0xa0, c == 0xfffd:
			return '?'
		case c >= 0x202a && c <= 0x202e, c >= 0x2066 && c <= 0x2069, c == 0x200e, c == 0x200f, c == 0x061c:
			return '?'
		}
		return c
	}, s)
}
