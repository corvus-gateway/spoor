package kernelexec

import (
	"bytes"
	"path"
	"regexp"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// source says where a kernel command line was found.
type source struct {
	file   string // "" for /proc/cmdline
	live   bool
	where  string
	verify string
}

var (
	// paramRe finds the kernel parameters that name a program. It runs on
	// text whose quotes were removed, so it also finds them inside a shell
	// assignment (GRUB_CMDLINE_LINUX="quiet init=/x", X=init=/x).
	paramRe = regexp.MustCompile(`(?:^|[\s=;:,])(init|rdinit|systemd\.run)=([^\s;]+)`)
	// debugShellRe: systemd.debug_shell gives a root shell on a console
	// without a password.
	debugShellRe = regexp.MustCompile(`(?:^|[\s=;:,])systemd\.debug[-_]shell(?:=([^\s;]+))?(?:[\s;]|$)`)

	paramKinds = map[string]*kind{"init": kInit, "rdinit": kRdinit, "systemd.run": kRun}
)

// logical joins lines continued with a backslash, drops comment lines and
// removes quote characters, so that a parameter split or wrapped by shell
// quoting ("in""it=/x") reads as the shell and GRUB read it.
func logical(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\\\n", "")
	var out []string
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			continue
		}
		t = strings.NewReplacer(`"`, "", `'`, "", `\`, "", "\x00", " ").Replace(t)
		out = append(out, t)
	}
	return out
}

// cmdline looks for program-naming parameters in a kernel command line,
// or in a file that holds or builds one.
func (r *run) cmdline(text string, src source) {
	for _, l := range logical(text) {
		for _, m := range paramRe.FindAllStringSubmatch(l, -1) {
			name, val := m[1], m[2]
			s := &setting{k: paramKinds[name], file: src.file, live: src.live, where: src.where, verify: src.verify,
				label: name + "=", argv: []string{val}, shown: name + "=" + val}
			if src.live {
				s.key = "live:cmdline:" + name
			} else {
				s.key = src.file + ":" + name
			}
			r.report(s)
		}
		if m := debugShellRe.FindStringSubmatch(l); m != nil {
			switch strings.ToLower(m[1]) {
			case "0", "no", "false", "off":
				continue
			}
			f := check.Finding{
				Severity:    check.Review,
				Key:         src.file + ":systemd.debug_shell",
				Path:        src.file,
				Attack:      kInit.attack,
				Title:       "Root shell without a password on a console (systemd.debug_shell) in " + src.where,
				Reason:      "With this boot parameter systemd opens a root shell on a console (tty9) at every boot, with no login. Anyone who reaches the console, also a hosting panel's remote console, is root.",
				Verify:      src.verify,
				Benign:      "Left over from debugging a boot problem.",
				Fingerprint: check.HashString(m[0]),
				Evidence:    map[string]string{"setting": "systemd.debug_shell"},
			}
			if src.live {
				f.Key = "live:cmdline:systemd.debug_shell"
				f.Evidence["source"] = "running kernel"
			}
			r.add(f)
		}
	}
}

// Boot loader files. grubShell are sourced by grub-mkconfig as shell
// (their commands run as root at every kernel update); cmdlineFiles hold
// kernel command lines as text.
var (
	grubShell     = []string{"/etc/default/grub", "/etc/sysconfig/grub"}
	grubShellGlob = "/etc/default/grub.d/*.cfg"
	cmdlineFiles  = []string{
		"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/etc/grub2.cfg", "/etc/grub2-efi.cfg",
		"/boot/grub/custom.cfg", "/boot/grub2/custom.cfg", "/boot/grub/grubenv", "/boot/grub2/grubenv",
		"/etc/kernel/cmdline", "/usr/lib/kernel/cmdline", "/boot/cmdline.txt", "/boot/firmware/cmdline.txt",
		"/boot/extlinux/extlinux.conf", "/boot/syslinux/syslinux.cfg",
	}
	cmdlineGlobs = []string{"/boot/efi/EFI/*/grub.cfg", "/boot/loader/entries/*.conf", "/boot/efi/loader/entries/*.conf",
		"/efi/loader/entries/*.conf", "/etc/kernel/cmdline.d/*.conf"}
)

const grubDir = "/etc/grub.d"

// bootFiles reads the boot loader's settings.
func (r *run) bootFiles() {
	shell := append([]string(nil), grubShell...)
	if g, err := r.ctx.Root.Glob(grubShellGlob); err == nil {
		shell = append(shell, g...)
	}
	for _, p := range shell {
		r.shellFile(p, "boot loader settings file", "grub-mkconfig reads this file as a shell script, as root, every time the boot menu is rebuilt (at each kernel update)", false)
	}
	r.grubScripts()
	files := append([]string(nil), cmdlineFiles...)
	for _, pat := range cmdlineGlobs {
		if g, err := r.ctx.Root.Glob(pat); err == nil {
			files = append(files, g...)
		}
	}
	for _, p := range files {
		b, ok := r.readConf(p, "boot loader file", sysview.DefaultMaxRead)
		if !ok {
			continue
		}
		r.cmdline(string(b), source{file: p, where: p, verify: "sudo grep -n -E 'init=|systemd\\.' " + check.Quote(p)})
	}
}

// shellFile reads a file of shell text that builds the kernel command
// line: its parameters are graded, and, unless a package installed the
// file unchanged, its commands are run past the shared heuristics.
// script is true for the generator scripts in /etc/grub.d, which are also
// reported for what they are.
func (r *run) shellFile(p, what, when string, script bool) {
	st, err := r.ctx.Root.Stat(p)
	if err != nil || st.IsDir() {
		return
	}
	if script && st.Mode()&0o111 == 0 {
		return // grub-mkconfig only runs executable files
	}
	own, pkg := systemdunits.Own(r.ctx, p)
	if own == systemdunits.OwnSame {
		return
	}
	b, ok := r.readConf(p, what, sysview.DefaultMaxRead)
	if !ok {
		return
	}
	f := check.Finding{
		Key:         p,
		Path:        p,
		Attack:      kInit.attack,
		Verify:      "sudo cat " + check.Quote(p),
		Fingerprint: check.HashString(string(b)),
		Evidence:    map[string]string{},
	}
	if pkg != "" {
		f.Evidence["package"] = pkg
	}
	binary := bytes.HasPrefix(b, []byte("\x7fELF"))
	if !binary {
		r.cmdline(string(b), source{file: p, where: p, verify: "sudo grep -n -E 'init=|systemd\\.' " + check.Quote(p)})
		var hits []heur.Hit
		line := ""
		n := 0
		for _, t := range systemdunits.ScriptLines(b) {
			if n += len(t); n > systemdunits.MaxScanText {
				break
			}
			if h := heur.Scan(t); heur.Strongest(h) == heur.Strong {
				if line == "" {
					line = t
				}
				hits = append(hits, h...)
			}
		}
		if line != "" {
			f.Severity = check.Suspicious
			f.Title = "Suspicious command in " + what + " " + p
			f.Reason = heur.Describe(hits) + ". " + strings.ToUpper(when[:1]) + when[1:] + ". Intruders plant commands like this to come back as root without touching the places that are usually checked."
			f.Benign = "Rarely legitimate; a test someone forgot to remove."
			f.Evidence["command"] = systemdunits.Evidence(line)
			r.add(f)
			return
		}
	}
	if !script {
		return
	}
	switch own {
	case systemdunits.OwnNone:
		f.Severity = check.Review
		if !binary && printsOnly(b) {
			f.Severity = check.Info
			f.Title = "Boot menu generator script that no package installed (only prints menu text): " + p
			f.Reason = "Listed so that new or changed scripts are noticed: no package installed this file. It runs no program; it only prints text into the boot menu, and that text names no start program."
			f.Benign = "A script added by the image the server was installed from, or a custom boot entry."
			r.add(f)
			return
		}
		f.Title = "Boot menu generator script that no package installed: " + p
		f.Reason = "No package installed this file. " + strings.ToUpper(when[:1]) + when[1:] + ", and what it prints becomes part of the boot menu, so it can also add parameters to the kernel command line. Check that you know what put it there."
		if binary {
			f.Reason = "It is a compiled program, which cannot be read, and no package installed it. " + strings.ToUpper(when[:1]) + when[1:] + "."
		}
		f.Benign = "A custom boot entry added by an administrator or by a hosting provider's image."
	case systemdunits.OwnChanged:
		f.Severity = check.Review
		f.Title = "Packaged boot menu generator script was changed: " + p
		f.Reason = "The file differs from what package " + pkg + " installed. " + strings.ToUpper(when[:1]) + when[1:] + "."
		f.Verify = systemdunits.VerifyPkgCmd(r.ctx, p, pkg) + "; sudo cat " + check.Quote(p)
		f.Benign = "A manual edit by an administrator; reinstalling the package restores it."
	case systemdunits.OwnConfEdit:
		f.Severity = check.Info
		f.Title = "Boot menu generator script edited after installation: " + p
		f.Reason = "Listed so that further changes are noticed: this settings file of package " + pkg + " was edited (custom boot entries are added this way). " + strings.ToUpper(when[:1]) + when[1:] + "."
	default:
		return
	}
	r.add(f)
}

// grubScripts reads /etc/grub.d, whose executable files grub-mkconfig
// runs as root. The names it leaves out are left out here too.
func (r *run) grubScripts() {
	ents, err := r.ctx.Root.ReadDir(grubDir)
	if err != nil {
		return
	}
	for i, e := range ents {
		if i >= maxEntries {
			r.ctx.Note("kernel-exec: %s has more than %d entries; the rest were not checked", grubDir, maxEntries)
			break
		}
		n := e.Name()
		if strings.HasPrefix(n, ".") || strings.HasSuffix(n, "~") || strings.HasPrefix(n, "#") && strings.HasSuffix(n, "#") ||
			strings.Contains(n, ".dpkg-") || strings.HasSuffix(n, ".rpmsave") || strings.HasSuffix(n, ".rpmnew") ||
			strings.HasPrefix(n, "README") || strings.HasSuffix(n, ".sig") {
			continue
		}
		r.shellFile(path.Join(grubDir, n), "boot menu generator script", "grub-mkconfig runs this script as root every time the boot menu is rebuilt (at each kernel update)", true)
	}
}

var (
	hereRe  = regexp.MustCompile(`^cat\s*<<(-?)\s*(["']?)([A-Za-z_][A-Za-z0-9_]*)["']?$`)
	plainRe = regexp.MustCompile(`^(set [-+][a-zA-Z]+|exit( [0-9]+)?|:|true|exec tail -n \+[0-9]+ \$0)$`)
	printRe = regexp.MustCompile("^(echo|printf)( [^;&|`$()<>]*)?$")
)

// printsOnly reports whether a generator script does nothing but print
// fixed text: "set -e", "cat <<EOF ... EOF", echo and printf without
// substitutions, "exit", and the "exec tail -n +3 $0" of GRUB's own
// 40_custom. Anything it does not recognise counts as running something.
// The printed text is not judged here; the caller looks for start
// programs in the whole file.
func printsOnly(b []byte) bool {
	delim, tabs, quoted := "", false, false
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if delim != "" {
			t := l
			if tabs {
				t = strings.TrimLeft(t, "\t")
			}
			if t == delim {
				delim = ""
			} else if !quoted && (strings.Contains(l, "$(") || strings.Contains(l, "`")) {
				return false
			}
			continue
		}
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			continue
		}
		t = strings.Join(strings.Fields(t), " ")
		if m := hereRe.FindStringSubmatch(t); m != nil {
			tabs, quoted, delim = m[1] == "-", m[2] != "", m[3]
			continue
		}
		if strings.HasPrefix(t, "exec tail ") {
			// The rest of the file is printed as it is.
			return plainRe.MatchString(t)
		}
		if !plainRe.MatchString(t) && !printRe.MatchString(t) {
			return false
		}
	}
	return delim == ""
}
