// Package kernelmodules implements the "kernel-modules" check: loaded
// kernel modules and the configuration that loads modules at boot.
//
// A kernel module runs with full control over the machine; kernel
// rootkits (Diamorphine, Reptile, Drovorub, ...) are modules that hide
// files, processes and themselves. The check has two parts:
//
//   - configuration files (/etc/modules, modules-load.d, modprobe.d), read
//     from the scanned root, so this part also works on an offline disk;
//   - loaded modules (/proc/modules and /sys/module), only when a process
//     view is available: modules hidden from the module list, modules that
//     do not come from the module directory of the running kernel, and
//     module files that no package installed.
package kernelmodules

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/digest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "kernel-modules" check.
type Check struct{}

// Meta describes the check. NeedsProc is false so the configuration part
// also runs on an offline disk; the loaded-module part runs only when a
// process view is available.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "kernel-modules",
		Title:     "Loaded kernel modules",
		Attack:    []string{"T1547.006", "T1014"},
		Tier:      check.TierQuick,
		Watch:     []string{"/etc/modules", "/etc/modules-load.d", "/etc/modprobe.d"},
		NeedsProc: false,
	}
}

const (
	// maxConf caps how much of one configuration file is read.
	maxConf = 1 << 20
	// maxDep caps the size of modules.dep (a few MiB on big kernels).
	maxDep = 32 << 20
	// maxFiles caps the files read from one .d directory.
	maxFiles = 1000
	// maxModHash caps the size of a module file that is hashed.
	maxModHash = 64 << 20
)

// Configuration locations, in the order systemd-modules-load and kmod
// read them.
var (
	loadFiles = []string{"/etc/modules"}
	loadDirs  = []string{"/etc/modules-load.d", "/run/modules-load.d", "/usr/local/lib/modules-load.d", "/usr/lib/modules-load.d", "/lib/modules-load.d"}
	probeFile = []string{"/etc/modprobe.conf"}
	probeDirs = []string{"/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"}
)

// Run checks the configuration and, when possible, the loaded modules.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	r := &run{ctx: ctx, seen: map[string]bool{}, reported: map[string]bool{}}
	if !ctx.Pkg.Known() {
		ctx.Note("kernel-modules: no package database; module files and configuration are not compared with packages")
	}
	r.loadConfig()
	r.probeConfig()
	if ctx.Proc != nil && ctx.Err() == nil {
		r.loaded()
	}
	if ctx.Full && ctx.Pkg.Known() && ctx.Err() == nil {
		r.moduleFiles()
	}
	return r.out, ctx.Err()
}

// run holds the state of one Run.
type run struct {
	ctx  *check.Context
	out  []check.Finding
	seen map[string]bool // resolved configuration files already read
	// reported holds module files already reported as unowned.
	reported map[string]bool
	// dkms caches dkmsModules.
	dkms map[string]bool
}

// confFile is one configuration file to read.
type confFile struct {
	path    string // as found
	real    string // symbolic links resolved
	trusted bool   // owned by a package and unchanged
	listed  bool   // entries should be listed as Info
}

// files returns the configuration files at the given single paths and the
// *.conf files in the given directories, each real file once.
func (r *run) files(single, dirs []string) []confFile {
	var paths []string
	paths = append(paths, single...)
	for _, d := range dirs {
		ents, err := r.ctx.Root.ReadDir(d)
		if err != nil {
			continue
		}
		n := 0
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			if n++; n > maxFiles {
				r.ctx.Note("kernel-modules: more than %d files in %s; the rest were skipped", maxFiles, d)
				break
			}
			paths = append(paths, path.Join(d, e.Name()))
		}
	}
	var out []confFile
	for _, p := range paths {
		real, err := r.ctx.Root.Resolve(p)
		if err != nil {
			continue
		}
		st, err := r.ctx.Root.Stat(real)
		if err != nil || !st.Mode().IsRegular() || r.seen[real] {
			continue
		}
		r.seen[real] = true
		out = append(out, r.classify(p, real))
	}
	return out
}

// classify decides how much a configuration file is trusted.
func (r *run) classify(p, real string) confFile {
	c := confFile{path: p, real: real}
	if !r.ctx.Pkg.Known() {
		// Without a package database only the administrator's locations
		// are listed; vendor directories are assumed to be packaged.
		c.listed = strings.HasPrefix(real, "/etc/") || strings.HasPrefix(real, "/run/")
		return c
	}
	switch res := r.ctx.Pkg.Verify(real); res.Status {
	case pkgdb.Match:
		c.trusted = true
	case pkgdb.NoDigest:
		// Owned, contents not recorded: not listed, but still examined.
	default:
		// Not owned, or changed since installation.
		c.listed = true
	}
	return c
}

// lines returns the logical lines of configuration file c. A file larger
// than maxConf is reported for review (real files are a few kilobytes and
// modprobe reads all of it, so padding must not hide a command) and its
// first maxConf bytes are still examined.
func (r *run) lines(c confFile) []string {
	f, err := r.ctx.Root.Open(c.real)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.ctx.Note("kernel-modules: cannot read %s: %v", c.path, err)
		}
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConf+1))
	if err != nil {
		r.ctx.Note("kernel-modules: cannot read %s: %v", c.path, err)
		return nil
	}
	if len(b) > maxConf {
		b = b[:maxConf]
		if !c.trusted {
			r.out = append(r.out, check.Finding{
				Severity:    check.Review,
				Key:         "oversized:" + c.path,
				Path:        c.path,
				Title:       fmt.Sprintf("Kernel module configuration file %s is unusually large", c.path),
				Reason:      fmt.Sprintf("Files like this normally hold a few lines; this one is over %d KiB, and only the beginning was examined. Padding a file is a way to hide a command from tools that only read the start.", maxConf>>10),
				Verify:      fmt.Sprintf("ls -l %s; grep -nE '^[[:space:]]*(install|remove)' %s | cut -c1-200", check.Quote(c.path), check.Quote(c.path)),
				Benign:      "A generated configuration with very many options or aliases.",
				Evidence:    map[string]string{"file": c.path},
				Fingerprint: check.HashString(string(b)),
			})
		}
	}
	return parseLines(b)
}

// parseLines splits configuration text into logical lines without blank
// lines and comments ("#", and ";" in modules-load.d); a trailing backslash
// continues a line (modprobe.d syntax). CRLF line endings are accepted.
func parseLines(b []byte) []string {
	var out []string
	var cur strings.Builder
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSuffix(l, "\r")
		if cur.Len() == 0 {
			t := strings.TrimSpace(l)
			if t == "" || t[0] == '#' || t[0] == ';' {
				continue
			}
		}
		if strings.HasSuffix(l, "\\") {
			cur.WriteString(strings.TrimSuffix(l, "\\") + " ")
			continue
		}
		cur.WriteString(l)
		if t := strings.TrimSpace(cur.String()); t != "" {
			out = append(out, t)
		}
		cur.Reset()
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, t)
	}
	return out
}

// loadConfig lists modules loaded at boot by files that no package
// installed (or that were changed).
func (r *run) loadConfig() {
	for _, c := range r.files(loadFiles, loadDirs) {
		if c.trusted || !c.listed {
			continue
		}
		for _, l := range r.lines(c) {
			fields := strings.Fields(l)
			if len(fields) == 0 {
				continue
			}
			mod := fields[0]
			r.out = append(r.out, check.Finding{
				Severity: check.Info,
				Key:      "load:" + c.path + ":" + mod,
				Path:     c.path,
				Title:    fmt.Sprintf("Kernel module %s is loaded at every boot (listed in %s)", mod, c.path),
				Reason:   "Modules listed here are loaded automatically at boot. Listed so that a newly added module is noticed.",
				Verify:   fmt.Sprintf("cat %s; modinfo %s", check.Quote(c.path), check.Quote(mod)),
				Benign:   "A driver or feature enabled by an administrator or a setup script (for example overlay and br_netfilter for containers or Kubernetes).",
				Evidence: map[string]string{"module": mod, "file": c.path},
			})
		}
	}
}

// probeConfig examines "install" and "remove" commands in modprobe.d:
// modprobe runs them as root whenever the module is loaded or removed.
func (r *run) probeConfig() {
	for _, c := range r.files(probeFile, probeDirs) {
		if c.trusted {
			continue
		}
		for _, l := range r.lines(c) {
			f := strings.Fields(l)
			if len(f) < 3 || (f[0] != "install" && f[0] != "remove") {
				continue
			}
			kind, mod := f[0], f[1]
			cmd := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(l, kind)), mod))
			if disabling(cmd) {
				continue
			}
			sev, why := judgeCommand(cmd)
			if sev == check.Info {
				if prog := r.unownedProgram(cmd); prog != "" {
					sev = check.Review
					why = fmt.Sprintf("The command runs %s, which no installed package owns.", prog)
				}
			}
			if sev == check.Info && !c.listed {
				continue
			}
			when := "loaded"
			if kind == "remove" {
				when = "removed"
			}
			fd := check.Finding{
				Severity:    sev,
				Key:         "modprobe:" + c.path + ":" + kind + " " + mod,
				Path:        c.path,
				Title:       fmt.Sprintf("%s runs a command when module %s is %s", c.path, mod, when),
				Reason:      "modprobe runs this command as root every time the module is " + when + ". " + why,
				Verify:      fmt.Sprintf("grep -n %s %s", check.Quote(kind+" "+mod), check.Quote(c.path)),
				Benign:      "Hardening or driver workarounds, for example an install line that loads the module with extra options.",
				Evidence:    map[string]string{"command": heur.Truncate(cmd, 160), "module": mod},
				Fingerprint: check.HashString(cmd),
			}
			if sev == check.Info {
				fd.Reason = "modprobe runs this command as root every time the module is " + when + ". Listed so that a new or changed command is noticed."
			}
			r.out = append(r.out, fd)
		}
	}
}

// disabling reports whether an install command only disables the module
// ("install usb-storage /bin/true", CIS hardening).
func disabling(cmd string) bool {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return true
	}
	// Only the system's own true/false/echo count: "/dev/shm/true" is an
	// intruder's program with a harmless name.
	switch f[0] {
	case "true", "false", "/bin/true", "/bin/false", "/usr/bin/true", "/usr/bin/false":
		return len(f) == 1
	case "echo", "/bin/echo", "/usr/bin/echo":
		return !strings.ContainsAny(cmd, ";|&`$><\n")
	case "exit":
		return len(f) <= 2 && !strings.ContainsAny(cmd, ";|&`$><")
	}
	return false
}

// judgeCommand grades an install/remove command with the shared heuristics.
func judgeCommand(cmd string) (check.Severity, string) {
	hits := heur.Scan(cmd)
	for _, tok := range strings.Fields(cmd) {
		tok = strings.Trim(tok, `"'();`)
		if strings.HasPrefix(tok, "/") && (heur.IsTempPath(tok) || heur.IsHiddenPath(tok)) {
			return check.Suspicious, "The command runs a program from a temporary or hidden directory, a known way to start malware (or a rootkit) automatically."
		}
	}
	if heur.Strongest(hits) == heur.Strong {
		return check.Suspicious, heur.Describe(hits) + "."
	}
	for _, h := range hits {
		if h.Rule == "temp-exec" || h.Rule == "hidden-path" {
			return check.Suspicious, heur.Describe(hits) + "."
		}
	}
	if len(hits) > 0 {
		return check.Review, heur.Describe(hits) + "."
	}
	return check.Info, ""
}

// unownedProgram returns the first program file named in cmd that exists,
// is executable and no package owns ("" when none, or without a package
// database).
func (r *run) unownedProgram(cmd string) string {
	if !r.ctx.Pkg.Known() {
		return ""
	}
	for _, tok := range strings.FieldsFunc(cmd, func(c rune) bool { return strings.ContainsRune(" \t\r\"'();|&`<>", c) }) {
		if !strings.HasPrefix(tok, "/") {
			continue
		}
		st, err := r.ctx.Root.Stat(tok)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
			continue
		}
		if !r.ctx.Pkg.Owned(tok) {
			return tok
		}
	}
	return ""
}

// loaded examines the modules loaded in the running kernel.
func (r *run) loaded() {
	ctx := r.ctx
	mods, err := ctx.Proc.Modules()
	if err != nil {
		ctx.Note("kernel-modules: cannot read the loaded modules: %v", err)
		return
	}
	r.hidden(mods)
	r.taint(mods)
	r.mapFiles(mods)
}

// Kernel taint bits (Documentation/admin-guide/tainted-kernels.rst).
const (
	taintOOT      = 1 << 12 // O: out-of-tree module loaded
	taintUnsigned = 1 << 13 // E: unsigned module loaded
)

// taint reports a kernel marked as having loaded an out-of-tree or unsigned
// module while no loaded module carries that mark. The flag stays set until
// reboot, so the module was either removed again or hides itself from the
// module list, which kernel rootkits such as Diamorphine and Reptile do
// (they also remove themselves from /sys/module, so hidden() cannot see
// them).
func (r *run) taint(mods []sysview.Module) {
	k := r.ctx.Proc.TaintedKernel()
	if k&(taintOOT|taintUnsigned) == 0 {
		return
	}
	var flags []string
	for _, t := range []struct {
		bit  int
		flag rune
		what string
	}{{taintOOT, 'O', "out-of-tree"}, {taintUnsigned, 'E', "unsigned"}} {
		if k&t.bit == 0 {
			continue
		}
		shown := false
		for _, m := range mods {
			if strings.ContainsRune(m.Taint, t.flag) {
				shown = true
				break
			}
		}
		if !shown {
			flags = append(flags, string(t.flag)+" ("+t.what+")")
		}
	}
	if len(flags) == 0 {
		return
	}
	list := strings.Join(flags, ", ")
	r.out = append(r.out, check.Finding{
		Severity: check.Review,
		Key:      "taint-without-module:" + list,
		Title:    "The kernel loaded an " + strings.Join(taintWords(flags), " and ") + " module that is no longer in the module list",
		Reason:   "The kernel records that such a module was loaded since boot, but no loaded module shows that mark. Either it was unloaded again, or it hides itself from the module list, as kernel rootkits (Diamorphine, Reptile) do.",
		Verify:   "cat /proc/sys/kernel/tainted; grep -E '\\([A-Z]+\\)$' /proc/modules; sudo dmesg | grep -iE 'taint|module verification|out-of-tree'",
		Benign:   "A third-party driver (for example VirtualBox, a DKMS or vendor driver, or a livepatch) that was loaded and later removed; a reboot clears the mark.",
		Evidence: map[string]string{"tainted": strconv.Itoa(k), "flags_without_module": list},
	})
}

// taintWords turns "O (out-of-tree)" entries into "out-of-tree".
func taintWords(flags []string) []string {
	out := make([]string, len(flags))
	for i, f := range flags {
		out[i] = strings.TrimSuffix(f[strings.IndexByte(f, '(')+1:], ")")
	}
	return out
}

// norm makes module names comparable: the kernel treats "-" and "_" alike.
func norm(name string) string { return strings.ReplaceAll(name, "-", "_") }

// hidden reports modules present in /sys/module but missing from
// /proc/modules (what lsmod shows). Both lists are read twice so a module
// being loaded or removed at the moment is not reported.
func (r *run) hidden(mods []sysview.Module) {
	missing := func(mods []sysview.Module) ([]string, error) {
		sys, err := r.ctx.Proc.SysModules()
		if err != nil {
			return nil, err
		}
		listed := map[string]bool{}
		for _, m := range mods {
			listed[norm(m.Name)] = true
		}
		var out []string
		for _, s := range sys {
			if !listed[norm(s)] {
				out = append(out, s)
			}
		}
		return out, nil
	}
	first, err := missing(mods)
	if err != nil {
		r.ctx.Note("kernel-modules: cannot read /sys/module: %v", err)
		return
	}
	if len(first) == 0 {
		return
	}
	mods2, err := r.ctx.Proc.Modules()
	if err != nil {
		return
	}
	second, err := missing(mods2)
	if err != nil {
		return
	}
	again := map[string]bool{}
	for _, s := range second {
		again[s] = true
	}
	for _, name := range first {
		if !again[name] {
			continue
		}
		r.out = append(r.out, check.Finding{
			Severity: check.Suspicious,
			Key:      "hidden-module:" + norm(name),
			Title:    fmt.Sprintf("Kernel module %s is loaded but hidden from the module list", name),
			Reason:   "The module appears in /sys/module but not in /proc/modules, which lsmod reads. Kernel rootkits remove themselves from the module list to stay invisible.",
			Verify:   fmt.Sprintf("ls %s; grep -w %s /proc/modules; lsmod | grep -w %s", check.Quote("/sys/module/"+name), check.Quote(name), check.Quote(name)),
			Benign:   "Practically never legitimate; a module that was being loaded or removed during the scan is filtered out by checking twice.",
			Evidence: map[string]string{"module": name},
		})
	}
}

// depIndex maps normalized module names to their files.
type depIndex struct {
	dir     string            // /lib/modules/<release>
	files   map[string]string // name -> guest path
	builtin map[string]bool
}

// readDep parses modules.dep and modules.builtin of the running kernel.
func (r *run) readDep() (*depIndex, error) {
	rel, err := readProc(r.ctx.Proc.File("sys/kernel/osrelease"))
	if err != nil || rel == "" || strings.ContainsAny(rel, "/ \x00") || rel == "." || rel == ".." {
		return nil, fmt.Errorf("kernel release unknown")
	}
	dir := "/lib/modules/" + rel
	b, err := r.ctx.Root.ReadFileLimit(dir+"/modules.dep", maxDep)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s/modules.dep does not exist (normal inside a container or when the host supplies the kernel)", dir)
	}
	if err != nil {
		return nil, fmt.Errorf("%s/modules.dep: %w", dir, err)
	}
	idx := &depIndex{dir: dir, files: map[string]string{}, builtin: map[string]bool{}}
	for _, line := range strings.Split(string(b), "\n") {
		p, _, ok := strings.Cut(line, ":")
		if !ok || p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = dir + "/" + p
		}
		idx.files[modName(p)] = p
	}
	if b, err := r.ctx.Root.ReadFileLimit(dir+"/modules.builtin", maxDep); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				idx.builtin[modName(line)] = true
			}
		}
	}
	return idx, nil
}

// modName returns the normalized module name of a module file path
// ("kernel/net/wireguard/wireguard.ko.zst" -> "wireguard").
func modName(p string) string {
	b := path.Base(p)
	for _, ext := range []string{".zst", ".xz", ".gz"} {
		b = strings.TrimSuffix(b, ext)
	}
	return norm(strings.TrimSuffix(b, ".ko"))
}

// dkmsModules lists module names built by DKMS (/var/lib/dkms).
func (r *run) dkmsModules() map[string]bool {
	out := map[string]bool{}
	pkgs, err := r.ctx.Root.ReadDir("/var/lib/dkms")
	if err != nil {
		return out
	}
	for _, p := range pkgs {
		if p.IsDir() {
			out[norm(p.Name())] = true
		}
	}
	files, _ := r.ctx.Root.Glob("/var/lib/dkms/*/*/*/*/module/*.ko*")
	for _, f := range files {
		out[modName(f)] = true
	}
	return out
}

// mapFiles maps each loaded module to its file and checks the file.
func (r *run) mapFiles(mods []sysview.Module) {
	ctx := r.ctx
	idx, err := r.readDep()
	if err != nil {
		ctx.Note("kernel-modules: cannot map loaded modules to files: %v", err)
		return
	}
	ctx.Note("kernel-modules: mapping %d loaded modules through %s/modules.dep", len(mods), idx.dir)
	var dkms map[string]bool
	for _, m := range mods {
		if ctx.Err() != nil {
			return
		}
		name := norm(m.Name)
		ev := map[string]string{"module": m.Name, "state": m.State}
		if m.Taint != "" {
			ev["taint"] = m.Taint + " " + taintMeaning(m.Taint)
		}
		file, ok := idx.files[name]
		if !ok {
			if idx.builtin[name] {
				continue
			}
			if dkms == nil {
				dkms = r.dkmsNames()
			}
			r.unmapped(m, idx, dkms[name], ev)
			continue
		}
		r.checkFile(m, file, ev)
	}
}

// unmapped reports a loaded module without a file in the kernel's module
// directory: it was loaded with insmod from somewhere else.
func (r *run) unmapped(m sysview.Module, idx *depIndex, dkms bool, ev map[string]string) {
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      "unmapped-module:" + norm(m.Name),
		Title:    fmt.Sprintf("Kernel module %s is loaded but is not part of the installed kernel modules", m.Name),
		Reason:   fmt.Sprintf("No file for this module is registered in %s/modules.dep, so it was loaded directly from another place (insmod). Kernel rootkits are usually loaded this way.", idx.dir),
		Verify:   fmt.Sprintf("modinfo %s; grep -w %s /proc/modules; sudo dmesg | grep -i %s", check.Quote(m.Name), check.Quote(m.Name), check.Quote(m.Name)),
		Benign:   "A driver built by hand and loaded with insmod, or a module installed without running depmod afterwards.",
		Evidence: ev,
	}
	if dkms {
		f.Severity = check.Review
		f.Reason = "No file for this module is registered in modules.dep, but DKMS (/var/lib/dkms) has built a module with this name. It was probably loaded before depmod ran or from the DKMS build directory."
		f.Benign = "A DKMS driver (nvidia, zfs, virtualbox, wireguard on old kernels) installed or rebuilt without a reboot."
	}
	r.out = append(r.out, f)
}

// dkmsNames returns dkmsModules, read once per run.
func (r *run) dkmsNames() map[string]bool {
	if r.dkms == nil {
		r.dkms = r.dkmsModules()
	}
	return r.dkms
}

// checkFile reports a loaded module whose file no package installed.
func (r *run) checkFile(m sysview.Module, file string, ev map[string]string) {
	ctx := r.ctx
	real, err := ctx.Root.Resolve(file)
	if err != nil {
		real = file
	}
	st, err := ctx.Root.Stat(real)
	if err != nil || !st.Mode().IsRegular() {
		// Removed after loading (a DKMS module uninstalled while loaded).
		ev["file"] = file + " (missing)"
		r.out = append(r.out, check.Finding{
			Severity: check.Review,
			Key:      "missing-module-file:" + norm(m.Name),
			Path:     file,
			Title:    fmt.Sprintf("The file of loaded kernel module %s no longer exists", m.Name),
			Reason:   "The module is loaded, but its file was removed afterwards, so it cannot be inspected on disk.",
			Verify:   fmt.Sprintf("modinfo %s; ls -l %s", check.Quote(m.Name), check.Quote(file)),
			Benign:   "A driver package removed or upgraded while its module stayed loaded; a reboot clears this.",
			Evidence: ev,
		})
		return
	}
	if !ctx.Pkg.Known() || ctx.Pkg.Owned(real) || ctx.Pkg.Owned(file) {
		return
	}
	r.reported[real] = true
	ev["file"] = real
	sum := hashFile(ctx, real)
	f := check.Finding{
		Severity:    placeSeverity(real),
		Key:         "unowned-module:" + real,
		Path:        real,
		Title:       fmt.Sprintf("Loaded kernel module %s comes from a file no package installed", m.Name),
		Reason:      "The module file is in the kernel's module directory, but no installed package owns it. Kernel code has full control over the system, so its origin should be known.",
		Verify:      fmt.Sprintf("modinfo %s; %s", check.Quote(m.Name), ownerCmd(ctx.Pkg.Kind(), real)),
		Benign:      "Drivers built by DKMS or installed by a vendor script, such as nvidia, zfs, virtualbox or wireguard on old kernels.",
		Evidence:    ev,
		Fingerprint: sum,
	}
	if sum != "" {
		ev["sha256"] = sum
		if h, ok := ctx.IOC.LookupHash(sum); ok {
			f.Severity = check.Malicious
			ev["known_malware"] = h.Family
			f.Title = fmt.Sprintf("Loaded kernel module %s is known malware (%s)", m.Name, h.Family)
			f.Reason = fmt.Sprintf("The module file matches a known malicious file (%s). A malicious kernel module (rootkit) controls the whole system.", h.Family)
			f.Benign = "None known."
		}
	}
	r.out = append(r.out, f)
}

// Limits of the module directory walk (full scans only).
const (
	maxModEntries = 400000
	maxModDepth   = 10
)

// moduleFiles reports kernel module files under /lib/modules that no
// package installed, whether or not they are loaded. This also works on an
// offline disk and finds a rootkit copied into the module directory to be
// loaded at boot (PANIX's LKM persistence copies its module to
// /lib/modules/<release>/kernel/drivers/). Modules built by DKMS are not
// reported here; when loaded they are reported by checkFile.
func (r *run) moduleFiles() {
	ctx := r.ctx
	if _, err := ctx.Root.Stat("/lib/modules"); err != nil {
		return
	}
	dkms := r.dkmsNames()
	n := 0
	var found []string
	err := ctx.Root.Walk("/lib/modules", sysview.WalkOptions{MaxDepth: maxModDepth}, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if n++; n > maxModEntries {
			ctx.Note("kernel-modules: more than %d entries under /lib/modules; the rest were not examined", maxModEntries)
			return fs.SkipAll
		}
		if n&1023 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() || !isModuleFile(d.Name()) {
			return nil
		}
		real := p
		if d.Type()&fs.ModeSymlink != 0 {
			// RHEL weak-updates links point to another kernel's module,
			// which is examined in its own place.
			t, err := ctx.Root.Resolve(p)
			if err != nil || underModules(t) {
				return nil
			}
			real = t
		} else if !d.Type().IsRegular() {
			return nil
		}
		if r.reported[real] || dkms[modName(real)] || ctx.Pkg.Owned(real) || ctx.Pkg.Owned(p) {
			return nil
		}
		r.reported[real] = true
		found = append(found, real)
		return nil
	})
	if err != nil && ctx.Err() == nil {
		ctx.Note("kernel-modules: cannot walk /lib/modules: %v", err)
	}
	for _, real := range found {
		if ctx.Err() != nil {
			return
		}
		st, err := ctx.Root.Stat(real)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		name := modName(real)
		sum := hashFile(ctx, real)
		ev := map[string]string{"module": name, "file": real}
		f := check.Finding{
			Severity:    placeSeverity(real),
			Key:         "unowned-module:" + real,
			Path:        real,
			Title:       fmt.Sprintf("Kernel module file %s was not installed by any package", real),
			Reason:      "Kernel modules in the module directory can be loaded at boot or on demand and then have full control over the system. No installed package owns this one, so check where it came from; kernel rootkits are installed this way.",
			Verify:      fmt.Sprintf("modinfo %s; ls -l %s; %s", check.Quote(real), check.Quote(real), ownerCmd(ctx.Pkg.Kind(), real)),
			Benign:      "A driver installed by a vendor installer (for example the NVIDIA .run installer or VirtualBox guest additions) instead of a package.",
			Evidence:    ev,
			Fingerprint: sum,
		}
		if sum != "" {
			ev["sha256"] = sum
			if h, ok := ctx.IOC.LookupHash(sum); ok {
				f.Severity = check.Malicious
				ev["known_malware"] = h.Family
				f.Title = fmt.Sprintf("Kernel module file %s is known malware (%s)", real, h.Family)
				f.Reason = fmt.Sprintf("The module file matches a known malicious file (%s). A malicious kernel module (rootkit) controls the whole system once loaded.", h.Family)
				f.Benign = "None known."
			}
		}
		r.out = append(r.out, f)
	}
}

// placeSeverity grades an unowned module file by where it really lives:
// Suspicious in a temporary or hidden directory, or under a hidden or
// blank name (a module linked from the module directory to /dev/shm/.rk,
// "/lib/modules/<release>/kernel/drivers/.x.ko"), Review otherwise.
func placeSeverity(p string) check.Severity {
	if heur.IsTempPath(p) || heur.IsHiddenPath(p) {
		return check.Suspicious
	}
	for _, c := range strings.Split(p, "/") {
		if c != "" && strings.TrimSpace(c) == "" {
			return check.Suspicious
		}
	}
	return check.Review
}

// isModuleFile reports whether a file name is a kernel module.
func isModuleFile(name string) bool {
	for _, ext := range []string{".ko", ".ko.xz", ".ko.zst", ".ko.gz"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// underModules reports whether a guest path is inside a module directory.
func underModules(p string) bool {
	return strings.HasPrefix(p, "/lib/modules/") || strings.HasPrefix(p, "/usr/lib/modules/")
}

// taintMeaning explains module taint flags.
func taintMeaning(t string) string {
	var parts []string
	for _, c := range strings.Trim(t, "()") {
		switch c {
		case 'O':
			parts = append(parts, "out-of-tree")
		case 'E':
			parts = append(parts, "unsigned")
		case 'P':
			parts = append(parts, "proprietary")
		case 'F':
			parts = append(parts, "force-loaded")
		case 'C':
			parts = append(parts, "staging")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func ownerCmd(kind, p string) string {
	switch kind {
	case "rpm":
		return "rpm -qf " + check.Quote(p)
	case "apk":
		return "apk info --who-owns " + check.Quote(p)
	}
	return "dpkg -S " + check.Quote(p)
}

func hashFile(ctx *check.Context, p string) string {
	f, err := ctx.Root.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > maxModHash {
		return ""
	}
	sum, err := digest.Reader("sha256", io.LimitReader(f, maxModHash))
	if err != nil {
		return ""
	}
	return sum
}

// readProc reads a small procfs file.
func readProc(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256))
	return strings.TrimSpace(string(b)), err
}
