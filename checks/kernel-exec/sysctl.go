package kernelexec

import (
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

const (
	// maxConf caps one settings file (sysctl, binfmt). They are a few
	// kilobytes; a larger one is reported instead of being skipped.
	maxConf = 1 << 20
	// maxEntries caps the files read per directory.
	maxEntries = 2000
)

// sysctlDirs are read by systemd-sysctl and `sysctl --system`.
var sysctlDirs = []string{"/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"}

// sysctlKinds are the settings that name a program, by their dotted name.
var sysctlKinds = map[string]*kind{
	"kernel.core_pattern": kCore,
	"kernel.modprobe":     kModprobe,
	"kernel.hotplug":      kHotplug,
	"kernel.poweroff_cmd": kPoweroff,
	// Writing a rule to this file registers a handler, and a sysctl file
	// can do that as well as binfmt.d.
	"fs.binfmt_misc.register": kBinfmt,
}

// sysctlKey returns the dotted names among sysctlKinds that a key as
// written sets. sysctl takes "kernel/core_pattern" for
// "kernel.core_pattern", and systemd-sysctl takes patterns
// ("kernel.core_p*").
func sysctlKey(k string) []string {
	k = strings.ReplaceAll(strings.TrimSpace(k), "/", ".")
	if _, ok := sysctlKinds[k]; ok {
		return []string{k}
	}
	if !strings.ContainsAny(k, "*?[") {
		return nil
	}
	var out []string
	for name := range sysctlKinds {
		// path.Match only stops "*" at a slash, so on dotted names it
		// crosses the separators, as the pattern does for systemd-sysctl.
		if ok, _ := path.Match(k, name); ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// confFiles lists the *.conf files of dirs (not hidden ones), by path.
func (r *run) confFiles(dirs []string, suffix string) []string {
	var out []string
	for _, d := range dirs {
		ents, err := r.ctx.Root.ReadDir(d)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				r.denied = append(r.denied, d)
			}
			continue
		}
		for i, e := range ents {
			if i >= maxEntries {
				r.ctx.Note("kernel-exec: %s has more than %d entries; the rest were not checked", d, maxEntries)
				break
			}
			n := e.Name()
			if e.IsDir() || strings.HasPrefix(n, ".") || !strings.HasSuffix(n, suffix) {
				continue
			}
			out = append(out, path.Join(d, n))
		}
	}
	return out
}

// readConf reads a settings file. ok is false when there is nothing to
// look at; a file that is too large is reported.
func (r *run) readConf(p, what string, max int64) ([]byte, bool) {
	if !r.claim(p) {
		return nil, false
	}
	b, err := r.ctx.Root.ReadFileLimit(p, max)
	if errors.Is(err, sysview.ErrTooLarge) {
		r.add(systemdunits.TooLarge(p, p, what, ""))
		return nil, false
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			r.denied = append(r.denied, p)
		}
		return nil, false
	}
	return b, true
}

// sysctlFiles reads the files that set kernel values at boot. Every
// assignment is graded, also one that a later file overrides: it is
// applied for a moment at boot, and it is a trace either way.
func (r *run) sysctlFiles() {
	files := append([]string{"/etc/sysctl.conf"}, r.confFiles(sysctlDirs, ".conf")...)
	for _, p := range files {
		b, ok := r.readConf(p, "kernel settings file (sysctl)", maxConf)
		if !ok {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if t == "" || t[0] == '#' || t[0] == ';' {
				continue
			}
			k, v, ok := strings.Cut(t, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), "-"))
			v = unquote(strings.TrimSpace(v))
			for _, name := range sysctlKey(k) {
				s := &setting{key: p + ":" + name, file: p, where: p, label: name,
					verify: "grep -n " + check.Quote(strings.TrimPrefix(name[strings.IndexByte(name, '.')+1:], "binfmt_misc.")) + " " + check.Quote(p)}
				switch kd := sysctlKinds[name]; kd {
				case kCore:
					r.corePattern(s, v)
				case kBinfmt:
					h, ok := parseRule(v)
					if !ok {
						continue
					}
					hs := h.setting(nativeArch)
					hs.key, hs.file, hs.where, hs.verify = p+":binfmt:"+h.name, p, p, s.verify
					r.report(hs)
				case kPoweroff:
					s.k, s.argv, s.shown = kd, strings.Fields(v), v
					r.report(s)
				default:
					if v == "" {
						continue
					}
					s.k, s.argv, s.shown = kd, []string{v}, v
					r.report(s)
				}
			}
		}
	}
}

// unquote removes one pair of quotes around a value.
func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}
