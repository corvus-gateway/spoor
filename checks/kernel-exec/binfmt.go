package kernelexec

import (
	"encoding/hex"
	"path"
	"runtime"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

// nativeArch is the processor type of the running kernel. Offline disks
// are judged as if they were of the same type.
var nativeArch = runtime.GOARCH

// nativeMachines lists, per Go architecture, the ELF machine numbers the
// kernel runs by itself (the 32-bit sibling included).
var nativeMachines = map[string]map[uint16]bool{
	"amd64":   {62: true, 3: true},
	"386":     {3: true},
	"arm64":   {183: true, 40: true},
	"arm":     {40: true},
	"riscv64": {243: true},
	"ppc64le": {21: true, 20: true},
	"ppc64":   {21: true, 20: true},
	"s390x":   {22: true},
	"loong64": {258: true},
	"mips64":  {8: true}, "mips64le": {8: true}, "mips": {8: true}, "mipsle": {8: true},
}

// handler is one binfmt_misc rule.
type handler struct {
	name        string
	extension   bool // matches a file name extension, not content
	offset      int
	magic, mask []byte
	interpreter string
	flags       string
	disabled    bool
}

// foreignELF reports whether a handler can only match ELF programs of
// another processor type than arch: its pattern fixes the ELF signature,
// the byte order and the machine number, and that number is not one the
// kernel runs natively. Such a handler (an emulator's) cannot be started
// for this machine's own programs, so it cannot borrow the rights of the
// server's set-user-ID files. Anything else (a pattern that leaves the
// machine open, a script signature, an extension) may match them.
func (h handler) foreignELF(arch string) bool {
	if h.extension || h.offset != 0 || len(h.magic) < 20 {
		return false
	}
	fixed := func(i int) bool { return len(h.mask) == 0 || i < len(h.mask) && h.mask[i] == 0xff }
	for i, c := range []byte("\x7fELF") {
		if h.magic[i] != c || !fixed(i) {
			return false
		}
	}
	if !fixed(5) || !fixed(18) || !fixed(19) {
		return false
	}
	var m uint16
	switch h.magic[5] {
	case 1:
		m = uint16(h.magic[18]) | uint16(h.magic[19])<<8
	case 2:
		m = uint16(h.magic[18])<<8 | uint16(h.magic[19])
	default:
		return false
	}
	native, ok := nativeMachines[arch]
	return ok && !native[m]
}

// setting turns a handler into a setting to grade. The caller fills key,
// where and verify.
func (h handler) setting(arch string) *setting {
	return &setting{k: kBinfmt, label: h.name, argv: []string{h.interpreter}, shown: h.interpreter,
		flags: h.flags, cred: strings.Contains(h.flags, "C"), fix: strings.Contains(h.flags, "F"),
		foreign: h.foreignELF(arch), disabled: h.disabled}
}

// parseRule parses a registration rule as binfmt.d and the kernel's
// register file take it: ":name:type:offset:magic:mask:interpreter:flags",
// where the first character is the separator.
func parseRule(line string) (handler, bool) {
	line = strings.TrimSpace(line)
	if len(line) < 2 {
		return handler{}, false
	}
	f := strings.Split(line[1:], line[:1])
	if len(f) < 6 || f[5] == "" {
		return handler{}, false
	}
	h := handler{name: f[0], extension: f[1] == "E", interpreter: f[5]}
	h.offset, _ = strconv.Atoi(f[2])
	if !h.extension {
		h.magic, h.mask = unescape(f[3]), unescape(f[4])
	}
	if len(f) > 6 {
		h.flags = strings.TrimSpace(f[6])
	}
	return h, true
}

// unescape decodes the \xHH escapes of a magic or mask.
func unescape(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if b, err := hex.DecodeString(s[i+2 : i+4]); err == nil {
				out = append(out, b[0])
				i += 3
				continue
			}
		}
		out = append(out, s[i])
	}
	return out
}

// parseLiveBinfmt parses /proc/sys/fs/binfmt_misc/<name>:
//
//	enabled
//	interpreter /usr/bin/qemu-x86_64
//	flags: OCF
//	offset 0
//	magic 7f454c4602010100000000000000000002003e00
//	mask fffffffffffefefcfffffffffffffffffeffffff
func parseLiveBinfmt(text string) handler {
	var h handler
	for _, line := range strings.Split(text, "\n") {
		k, v, _ := strings.Cut(line, " ")
		switch k {
		case "disabled":
			h.disabled = true
		case "interpreter":
			h.interpreter = v
		case "flags:":
			h.flags = strings.TrimSpace(v)
		case "offset":
			h.offset, _ = strconv.Atoi(strings.TrimSpace(v))
		case "magic":
			h.magic, _ = hex.DecodeString(strings.TrimSpace(v))
		case "mask":
			h.mask, _ = hex.DecodeString(strings.TrimSpace(v))
		case "extension":
			h.extension = true
		}
	}
	return h
}

// binfmtDirs are read by systemd-binfmt at boot.
var binfmtDirs = []string{"/etc/binfmt.d", "/run/binfmt.d", "/usr/local/lib/binfmt.d", "/usr/lib/binfmt.d"}

// binfmtFiles reads the files that register handlers at boot: binfmt.d
// and Debian's update-binfmts database.
func (r *run) binfmtFiles() {
	for _, p := range r.confFiles(binfmtDirs, ".conf") {
		b, ok := r.readConf(p, "program-format settings file (binfmt.d)", maxConf)
		if !ok {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if t == "" || t[0] == '#' || t[0] == ';' {
				continue
			}
			h, ok := parseRule(t)
			if !ok {
				continue
			}
			s := h.setting(nativeArch)
			s.key, s.file, s.where = p+":"+h.name, p, p
			s.verify = "cat " + check.Quote(p)
			r.report(s)
		}
	}
	// update-binfmts keeps one file per handler: package, type, offset,
	// magic, mask, interpreter, detector, credentials, preserve,
	// fix-binary, one per line.
	for _, p := range r.confFiles([]string{"/var/lib/binfmts"}, "") {
		b, ok := r.readConf(p, "program-format settings file (update-binfmts)", maxConf)
		if !ok {
			continue
		}
		l := strings.Split(string(b), "\n")
		if len(l) < 6 || strings.TrimSpace(l[5]) == "" {
			continue
		}
		h := handler{name: path.Base(p), extension: strings.TrimSpace(l[1]) == "extension", interpreter: strings.TrimSpace(l[5])}
		h.offset, _ = strconv.Atoi(strings.TrimSpace(l[2]))
		if !h.extension {
			h.magic, h.mask = unescape(strings.TrimSpace(l[3])), unescape(strings.TrimSpace(l[4]))
		}
		if len(l) > 7 && strings.TrimSpace(l[7]) == "yes" {
			h.flags += "C"
		}
		if len(l) > 9 && strings.TrimSpace(l[9]) == "yes" {
			h.flags += "F"
		}
		s := h.setting(nativeArch)
		s.key, s.file, s.where = p+":"+h.name, p, p
		s.verify = "cat " + check.Quote(p) + "; update-binfmts --display " + check.Quote(h.name)
		r.report(s)
	}
}
