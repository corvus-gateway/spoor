package eventhooks

import (
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// udevDirs are the rule directories in udev's order of priority: a file
// in an earlier directory replaces every file of the same name in a later
// one. /lib/udev/rules.d is the same directory as /usr/lib/udev/rules.d on
// merged systems and is read last where it is not.
var udevDirs = []string{"/etc/udev/rules.d", "/run/udev/rules.d", "/usr/local/lib/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d"}

// udevLibexec is where udev looks for a program named without a path.
var udevLibexec = []string{"/usr/lib/udev", "/lib/udev"}

var kindUdev = &kind{
	what:   "device event rule file (udev)",
	when:   "udev runs the programs named by RUN, PROGRAM and IMPORT{program} in its rule files as root whenever a matching device appears, changes or goes away, which happens for every device at each boot and each time a network interface or disk is added",
	benign: "A rule written by an administrator, a hypervisor's guest tools or a hardware vendor's installer that sets a device option or loads a driver.",
	attack: []string{"T1546.017", "T1546"},
}

// udevPair is one KEY{attr}op"value" of a rule line.
type udevPair struct {
	key, attr, op, value string
}

// udevLines joins the physical lines of a rules file the way udev does:
// white space at the start of each line is dropped, lines starting with
// "#" are ignored (also in the middle of a continued line), and a line
// ending in a backslash is continued by the next one.
func udevLines(b []byte) []string {
	var out []string
	var cont strings.Builder
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimLeft(strings.TrimSuffix(l, "\r"), " \t\r")
		if strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasSuffix(l, "\\") {
			cont.WriteString(l[:len(l)-1])
			continue
		}
		if cont.Len() > 0 {
			cont.WriteString(l)
			l = cont.String()
			cont.Reset()
		}
		if l != "" {
			out = append(out, l)
		}
	}
	if cont.Len() > 0 {
		out = append(out, cont.String())
	}
	return out
}

// parseUdevLine splits one rule line into its key/value pairs. Parsing
// stops at the first thing udev would reject; udev then ignores the whole
// line, so reading the pairs before it errs on the side of reporting.
func parseUdevLine(l string) []udevPair {
	var out []udevPair
	// udev takes lines of up to 16384 bytes, which is fewer pairs than this.
	for len(out) < 4096 {
		l = strings.TrimLeft(l, " \t\r,")
		if l == "" {
			break
		}
		// The key ends at white space, "{", "=" or an operator.
		i := 0
		for ; i < len(l); i++ {
			c := l[i]
			if c == ' ' || c == '\t' || c == '=' || c == '{' {
				break
			}
			if (c == '+' || c == '-' || c == '!' || c == ':') && i+1 < len(l) && l[i+1] == '=' {
				break
			}
		}
		if i == len(l) {
			break
		}
		p := udevPair{key: l[:i]}
		l = l[i:]
		if l[0] == '{' {
			j := strings.IndexByte(l, '}')
			if j < 0 {
				break
			}
			p.attr, l = l[1:j], l[j+1:]
		}
		l = strings.TrimLeft(l, " \t\r")
		switch {
		case strings.HasPrefix(l, "=="), strings.HasPrefix(l, "!="), strings.HasPrefix(l, "+="), strings.HasPrefix(l, "-="), strings.HasPrefix(l, ":="):
			p.op, l = l[:2], l[2:]
		case strings.HasPrefix(l, "="):
			p.op, l = "=", l[1:]
		default:
			return out
		}
		l = strings.TrimLeft(l, " \t\r")
		escaped := strings.HasPrefix(l, `e"`)
		if escaped {
			l = l[1:]
		}
		if !strings.HasPrefix(l, `"`) {
			break
		}
		l = l[1:]
		var val strings.Builder
		i = 0
		for ; i < len(l) && l[i] != '"'; i++ {
			if l[i] == '\\' && i+1 < len(l) {
				if escaped {
					// e"...": C-style escapes, undone below.
					val.WriteByte(l[i])
					i++
				} else if l[i+1] == '"' {
					i++ // \" is a quote; every other backslash stays
				}
			}
			val.WriteByte(l[i])
		}
		p.value = val.String()
		if escaped {
			p.value = cUnescape(p.value)
		}
		out = append(out, p)
		if i >= len(l) {
			break
		}
		l = l[i+1:]
	}
	return out
}

// cUnescape undoes C-style escapes (\n, \x2f, \057, \u002f), as udev does
// for e"..." values.
func cUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		num := func(digits, base int) bool {
			if i+digits >= len(s) {
				return false
			}
			n, err := strconv.ParseUint(s[i+1:i+1+digits], base, 32)
			if err != nil {
				return false
			}
			if n > utf8.MaxRune {
				return false
			}
			if digits <= 2 && n <= 0xff {
				b.WriteByte(byte(n))
			} else {
				var buf [utf8.UTFMax]byte
				b.Write(buf[:utf8.EncodeRune(buf[:], rune(n))])
			}
			i += digits
			return true
		}
		switch c := s[i]; c {
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'f':
			b.WriteByte(12)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte(11)
		case 's':
			b.WriteByte(' ')
		case 'x':
			if !num(2, 16) {
				b.WriteString(`\x`)
			}
		case 'u':
			if !num(4, 16) {
				b.WriteString(`\u`)
			}
		case 'U':
			if !num(8, 16) {
				b.WriteString(`\U`)
			}
		default:
			if c >= '0' && c <= '7' && i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i:i+3], 8, 16); err == nil && n < 256 {
					b.WriteByte(byte(n))
					i += 2
					continue
				}
			}
			b.WriteByte(c) // \\, \", \'
		}
	}
	return b.String()
}

// udevRule is what one rules file makes udev run.
type udevRule struct {
	cmds []command
	// wants are the systemd units the file's rules start
	// (ENV{SYSTEMD_WANTS}).
	wants []string
	// more is set when the file holds more commands than are judged.
	more bool
}

// maxUdevCmds caps the commands judged per rules file. The rule files of
// a whole distribution hold a few hundred together.
const maxUdevCmds = 2000

// parseUdev reads a rules file. env collects the values the file gives to
// device properties (ENV{name}="value"), which a later RUN can use as its
// program ("$env{name}").
func parseUdev(b []byte, env map[string][]string) udevRule {
	var r udevRule
	for _, l := range udevLines(b) {
		if len(r.cmds) > maxUdevCmds {
			r.cmds, r.more = r.cmds[:maxUdevCmds], true
			break
		}
		for _, p := range parseUdevLine(l) {
			match := p.op == "==" || p.op == "!="
			switch p.key {
			case "RUN":
				// "-=" takes a command off the list; RUN{builtin} names
				// one of udev's own functions, not a program.
				if match || p.op == "-=" || p.attr != "" && p.attr != "program" {
					continue
				}
				r.cmds = append(r.cmds, command{label: "RUN", text: p.value})
			case "PROGRAM":
				// Run to test its result, whatever the operator.
				if p.op != "-=" && p.op != "+=" {
					r.cmds = append(r.cmds, command{label: "PROGRAM", text: p.value})
				}
			case "IMPORT":
				if p.attr == "program" {
					r.cmds = append(r.cmds, command{label: "IMPORT{program}", text: p.value})
				}
			case "ENV":
				if match || p.op == "-=" || p.attr == "" {
					continue
				}
				if (p.attr == "SYSTEMD_WANTS" || p.attr == "SYSTEMD_USER_WANTS") && len(r.wants) < 64 {
					r.wants = append(r.wants, strings.Fields(p.value)...)
				}
				if len(env[p.attr]) < 4 && len(env) < 4096 {
					env[p.attr] = append(env[p.attr], p.value)
				}
			}
		}
	}
	return r
}

// udevEnvRe matches the two ways a rule value names a device property.
var udevEnvRe = regexp.MustCompile(`\$env\{([^}]*)\}|%E\{([^}]*)\}`)

// udevExpand returns the texts a command can become when the device
// properties set in rule files are filled in: one text for each mix of
// the values the properties were given (16 at most; beyond that the
// first values, then the second ones, and so on). A property that no rule
// file read here sets becomes a shell variable, which the analyzer treats
// as unknown.
func udevExpand(text string, env map[string][]string) []string {
	refs := udevEnvRe.FindAllStringSubmatch(text, -1)
	if refs == nil {
		return []string{text}
	}
	// The properties named, and how many values each has.
	var names []string
	mixes, most := 1, 1
	for _, m := range refs {
		n := m[1] + m[2]
		if c := len(env[n]); c > 0 && !contains(names, n) && len(names) < 64 {
			names = append(names, n)
			mixes *= c
			if c > most {
				most = c
			}
			if mixes > 16 {
				mixes = 17
			}
		}
	}
	diagonal := mixes > 16
	if diagonal {
		mixes = most
	}
	var out []string
	for mix := 0; mix < mixes; mix++ {
		pick := map[string]string{}
		k := mix
		for _, n := range names {
			vals := env[n]
			if diagonal {
				pick[n] = vals[min(mix, len(vals)-1)]
			} else {
				pick[n] = vals[k%len(vals)]
				k /= len(vals)
			}
		}
		t := text
		// Twice: a property's value may name another property.
		for range [2]struct{}{} {
			budget := 64 << 10 // udev's own lines are 16 KiB at most
			t = udevEnvRe.ReplaceAllStringFunc(t, func(m string) string {
				n := strings.TrimSuffix(m[strings.IndexByte(m, '{')+1:], "}")
				v, ok := pick[n]
				if vals := env[n]; !ok && len(vals) > 0 {
					v, ok = vals[0], true // named by another property's value
				}
				if budget -= len(v); !ok || budget < 0 {
					return "$UDEV_ENV_" + safeName(n)
				}
				return v
			})
		}
		if !contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func safeName(s string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
			return c
		}
		return '_'
	}, s)
}

// udevResolve gives a program named without a path the directory udev
// runs it from (/usr/lib/udev; never the program search path).
func (r *run) udevResolve(text string) string { return udevResolveIn(r.ctx.Root, text) }

func udevResolveIn(root *sysview.Root, text string) string {
	t := strings.TrimLeft(text, " \t")
	i := strings.IndexAny(t, " \t")
	if i < 0 {
		i = len(t)
	}
	prog := strings.Trim(t[:i], `'"`)
	if prog == "" || strings.HasPrefix(prog, "/") || strings.ContainsAny(prog, "$%`\\'\"") {
		return text
	}
	dir := udevLibexec[0]
	for _, d := range udevLibexec {
		if _, err := root.Stat(path.Join(d, prog)); err == nil {
			dir = d
			break
		}
	}
	return path.Join(dir, prog) + t[i:]
}

// udevCommand judges one program line of a rule. udev splits the line
// into words itself and starts the program without a shell; reading it as
// shell text sees the same program and arguments, and more where a value
// holds shell punctuation.
func (r *run) udevCommand(text string, env map[string][]string) verdict {
	var v verdict
	for _, t := range udevExpand(text, env) {
		t = r.udevResolve(t)
		one := r.an.shell(t, 0)
		if one.commands == 0 && strings.TrimSpace(t) != "" {
			one.commands = 1
		}
		// A program chosen by a device property or by the output of
		// another program (%c, $result, $attr{...}) cannot be judged by
		// its name.
		if argv := systemdunits.SplitCommand(t); len(argv) > 0 && strings.ContainsAny(argv[0], "%$") {
			if one.active == "" {
				one.active = t
			}
			if one.foreign == "" {
				one.foreign = t
			}
		}
		v.merge(one)
	}
	// Shown as written in the file, not with the stand-in variable.
	for _, l := range []*string{&v.active, &v.foreign, &v.badLine, &v.weakLine} {
		*l = udevMarkRe.ReplaceAllString(*l, "$$env{$1}")
	}
	return v
}

var udevMarkRe = regexp.MustCompile(`\$UDEV_ENV_([A-Za-z0-9_]*)`)

// udevFile is a rules file that was read.
type udevFile struct {
	h    hook
	rule udevRule
}

func (r *run) udev() {
	// The file udev reads for each name is the one in the first directory
	// that has it; a link to /dev/null or an empty file there switches the
	// name off.
	first := map[string]string{}
	var files []udevFile
	env := map[string][]string{}
	for _, d := range udevDirs {
		ents, err := r.ctx.Root.ReadDir(d)
		if err != nil {
			r.noteErr(d, err)
			continue
		}
		if c, err := r.ctx.Root.Resolve(d); err == nil && c != d && contains(udevDirs, c) {
			continue // /lib -> /usr/lib: read under its real name
		}
		for i, e := range ents {
			if i >= maxFiles {
				r.ctx.Note("event-hooks: %s has more than %d entries; the rest were skipped", d, maxFiles)
				break
			}
			n := e.Name()
			// udev reads names ending in ".rules" that are not hidden.
			if skipHidden(n) || !strings.HasSuffix(n, ".rules") {
				continue
			}
			p := path.Join(d, n)
			st, err := r.ctx.Root.Stat(p)
			by, replaced := first[n]
			if !replaced {
				first[n] = p
			}
			if err != nil || !st.Mode().IsRegular() {
				continue // a mask (/dev/null), a dangling link or a directory
			}
			h, ok := r.read(p, kindUdev)
			if !ok {
				continue
			}
			if replaced {
				h.notRun = "udev reads " + by + " instead, a file of the same name in a directory that comes first"
			}
			files = append(files, udevFile{h: h, rule: parseUdev(h.data, env)})
		}
	}
	for _, f := range files {
		if r.ctx.Err() != nil {
			return
		}
		h := f.h
		h.v.incomplete = f.rule.more
		for _, c := range f.rule.cmds {
			v := r.udevCommand(c.text, env)
			if h.v.bad == "" && v.bad != "" || h.v.bad == "" && h.v.active == "" && v.active != "" || h.label == "" {
				h.label = c.label
			}
			h.v.merge(v)
		}
		// ENV{SYSTEMD_WANTS}="x.service" makes systemd start the unit when
		// the device appears: a rule that runs something without RUN.
		for _, u := range f.rule.wants {
			u = unitName(u)
			line := `ENV{SYSTEMD_WANTS}="` + u + `"`
			var v verdict
			v.commands = 1
			file, why := r.an.unitBad(u, 0)
			if why != "" {
				v.bad, v.badLine, v.badProgram = "makes systemd start the unit "+u+" ("+file+"), whose command "+why, line, file
			} else if file != "" {
				// A unit that no package installed.
				v.active, v.foreign = line, line
			}
			if h.v.bad == "" && v.bad != "" || h.v.bad == "" && h.v.active == "" && v.active != "" || h.label == "" {
				h.label = "ENV{SYSTEMD_WANTS}"
			}
			h.v.merge(v)
		}
		h.listed = "its rules only print, signal a service or start units that packages installed"
		r.report(h)
	}
}
