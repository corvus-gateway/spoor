package kernelexec

import (
	"path"

	"github.com/corvus-gateway/spoor/internal/check"
)

// Setting is one place that names a program the kernel starts, for other
// checks that need to know what runs. Nothing is judged here.
type Setting struct {
	// Kind is "core_pattern", "modprobe", "uevent_helper", "poweroff_cmd",
	// "binfmt", "init", "rdinit" or "systemd.run".
	Kind string
	// Name is the setting as written: "kernel.core_pattern", "init=", a
	// binfmt_misc handler's name.
	Name string
	// What says what the program is: "crash handler (kernel.core_pattern)".
	What string
	// File is the settings file; "" for a value of the running kernel.
	File string
	// Live is true for a value read from the running kernel.
	Live bool
	// Argv is the command; Argv[0] is the program.
	Argv []string
	// Verify is a command that shows the setting.
	Verify string
	// Disabled is true for a binfmt_misc handler that is switched off.
	Disabled bool
}

// Settings returns every setting found in the settings files of the
// scanned system and, when there is a process view, in the running kernel.
// host is false when the running kernel's values cannot be compared with
// the scanned files (a scan inside a container reads the server's values
// next to the container's files): the programs of Live settings are then
// not files of the scanned system.
func Settings(ctx *check.Context) (list []Setting, host bool) {
	r := &run{ctx: ctx, idx: map[string]int{}, persist: map[string]map[string]bool{}, claimed: map[string]bool{}}
	r.host = hostView(ctx)
	r.sink = func(s *setting) {
		if len(s.argv) == 0 || s.argv[0] == "" {
			return
		}
		list = append(list, Setting{Kind: s.k.id, Name: s.label, What: s.k.what, File: s.file, Live: s.live,
			Argv: append([]string(nil), s.argv...), Verify: s.verify, Disabled: s.disabled})
	}
	r.sysctlFiles()
	r.binfmtFiles()
	r.bootFiles()
	r.live()
	return list, r.host
}

// SettingFiles returns the files that can hold such settings and the
// directories they are read from: sysctl and binfmt settings, the boot
// loader's settings and generated menu. scripts are the files of
// /etc/grub.d, which grub-mkconfig runs as root.
func SettingFiles(ctx *check.Context) (files, dirs, scripts []string) {
	r := &run{ctx: ctx, idx: map[string]int{}, persist: map[string]map[string]bool{}, claimed: map[string]bool{}, sink: func(*setting) {}}
	dirs = append(dirs, sysctlDirs...)
	dirs = append(dirs, binfmtDirs...)
	dirs = append(dirs, "/var/lib/binfmts", path.Dir(grubShellGlob), grubDir)
	files = append(files, "/etc/sysctl.conf")
	files = append(files, r.confFiles(sysctlDirs, ".conf")...)
	files = append(files, r.confFiles(binfmtDirs, ".conf")...)
	files = append(files, r.confFiles([]string{"/var/lib/binfmts"}, "")...)
	files = append(files, grubShell...)
	files = append(files, cmdlineFiles...)
	for _, pat := range append([]string{grubShellGlob}, cmdlineGlobs...) {
		if g, err := ctx.Root.Glob(pat); err == nil {
			files = append(files, g...)
		}
		dirs = append(dirs, path.Dir(pat))
	}
	if ents, err := ctx.Root.ReadDir(grubDir); err == nil {
		for i, e := range ents {
			if i >= maxEntries {
				break
			}
			if st, err := ctx.Root.Stat(path.Join(grubDir, e.Name())); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
				scripts = append(scripts, path.Join(grubDir, e.Name()))
			}
		}
	}
	return files, dirs, scripts
}
