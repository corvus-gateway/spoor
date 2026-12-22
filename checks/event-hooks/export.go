package eventhooks

import (
	"path"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// Command is one command that a settings file makes a root program run
// when something happens, for other checks that need to know what runs.
// Nothing is judged here: files that packages installed are included.
type Command struct {
	File  string // the settings file that holds the command
	Label string // the setting: "RUN", "Exec", "install usb-storage", "service ftp"
	Text  string // the command line
	User  string // the account it runs as, where the file says ("" when it does not)
}

// listPlain returns the regular files (or links to them) directly in dir
// whose names end in suffix and that skip does not match.
func listPlain(root *sysview.Root, dir, suffix string, skip nameFilter) []string {
	if skip == nil {
		skip = skipHidden
	}
	ents, err := root.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for i, e := range ents {
		if i >= maxFiles {
			break
		}
		n := e.Name()
		if skip(n) || !strings.HasSuffix(n, suffix) {
			continue
		}
		p := path.Join(dir, n)
		if st, err := root.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}

// UdevDirs are the directories udev reads rule files from.
func UdevDirs() []string { return append([]string(nil), udevDirs...) }

// UdevCommands returns the programs the udev rule files of root make udev
// run (RUN, PROGRAM, IMPORT{program}), and the rule files udev reads. A
// file replaced or switched off by one of the same name in a directory
// that comes first is left out, as udev leaves it out. Device properties
// set in the rule files are filled in, and a program named without a path
// gets the directory udev runs it from.
func UdevCommands(root *sysview.Root) (cmds []Command, files []string) {
	type parsed struct {
		path string
		rule udevRule
	}
	var rules []parsed
	first := map[string]bool{}
	env := map[string][]string{}
	for _, d := range udevDirs {
		ents, err := root.ReadDir(d)
		if err != nil {
			continue
		}
		if c, err := root.Resolve(d); err == nil && c != d && contains(udevDirs, c) {
			continue
		}
		for i, e := range ents {
			if i >= maxFiles {
				break
			}
			n := e.Name()
			if skipHidden(n) || !strings.HasSuffix(n, ".rules") || first[n] {
				continue
			}
			first[n] = true
			p := path.Join(d, n)
			if st, err := root.Stat(p); err != nil || !st.Mode().IsRegular() {
				continue
			}
			files = append(files, p)
			b, err := root.ReadFileLimit(p, maxFile)
			if err != nil {
				continue
			}
			rules = append(rules, parsed{p, parseUdev(b, env)})
		}
	}
	for _, f := range rules {
		for _, c := range f.rule.cmds {
			for _, t := range udevExpand(c.text, env) {
				cmds = append(cmds, Command{File: f.path, Label: c.label, Text: udevResolveIn(root, t)})
			}
		}
	}
	return cmds, files
}

// DBusCommands returns the programs the system message bus starts when a
// bus name is called (Exec= of its service files, with the User= they
// run as) and the helper program a bus settings file names; the service
// files; and the directories the bus reads service files from, including
// those a <servicedir> line adds.
func DBusCommands(root *sysview.Root) (cmds []Command, files, dirs []string) {
	dirs = append(dirs, dbusServiceDirs...)
	confs := append([]string(nil), dbusConfFiles...)
	for _, d := range dbusConfDirs {
		confs = append(confs, listPlain(root, d, ".conf", noAll)...)
	}
	for _, c := range confs {
		b, err := root.ReadFileLimit(c, 1<<20)
		if err != nil {
			continue
		}
		text := dbusCommentRe.ReplaceAllString(string(b), "")
		for _, m := range dbusServiceDirRe.FindAllStringSubmatch(text, 16) {
			if d := path.Clean(m[1]); strings.HasPrefix(d, "/") && !contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
		for _, m := range dbusHelperRe.FindAllStringSubmatch(text, 4) {
			if p := path.Clean(m[1]); strings.HasPrefix(p, "/") {
				cmds = append(cmds, Command{File: c, Label: "servicehelper", Text: p})
			}
		}
	}
	seen := map[string]bool{}
	for _, d := range dirs {
		for _, p := range listPlain(root, d, ".service", noAll) {
			if c, err := root.Resolve(p); err == nil {
				if seen[c] {
					continue
				}
				seen[c] = true
			}
			files = append(files, p)
			b, err := root.ReadFileLimit(p, maxFile)
			if err != nil {
				continue
			}
			user := ""
			var execs []string
			for _, e := range systemdunits.Parse(b) {
				switch e.Key {
				case "User":
					user = e.Value
				case "Exec":
					execs = append(execs, e.Value)
				}
			}
			for _, x := range execs {
				if !noop[strings.TrimSpace(x)] {
					cmds = append(cmds, Command{File: p, Label: "Exec", Text: x, User: user})
				}
			}
		}
	}
	return cmds, files, dirs
}

// ModprobeDirs are the directories modprobe reads settings from.
func ModprobeDirs() []string { return append([]string(nil), modprobeDirs...) }

// ModprobeCommands returns the commands of "install" and "remove" lines,
// which modprobe runs as root in place of loading or unloading the
// module, and the settings files read.
func ModprobeCommands(root *sysview.Root) (cmds []Command, files []string) {
	seen := map[string]bool{}
	for _, d := range modprobeDirs {
		for _, p := range listPlain(root, d, ".conf", nil) {
			if c, err := root.Resolve(p); err == nil {
				if seen[c] {
					continue
				}
				seen[c] = true
			}
			files = append(files, p)
			b, err := root.ReadFileLimit(p, maxFile)
			if err != nil {
				continue
			}
			for _, l := range systemdunits.ScriptLines(b) {
				f := strings.Fields(l)
				if len(f) < 3 || f[0] != "install" && f[0] != "remove" {
					continue
				}
				if text := strings.Join(f[2:], " "); !noop[text] {
					cmds = append(cmds, Command{File: p, Label: f[0] + " " + f[1], Text: text})
				}
			}
		}
	}
	return cmds, files
}

// InetdCommands returns the server programs of inetd and xinetd services
// that are not switched off, with the user each runs as, and the settings
// files read.
func InetdCommands(root *sysview.Root) (cmds []Command, files []string) {
	type src struct {
		path  string
		parse func([]byte) []service
	}
	srcs := []src{{"/etc/inetd.conf", parseInetd}, {"/etc/xinetd.conf", parseXinetd}}
	for _, p := range listPlain(root, "/etc/xinetd.d", "", skipXinetd) {
		srcs = append(srcs, src{p, parseXinetd})
	}
	for _, s := range srcs {
		b, err := root.ReadFileLimit(s.path, maxFile)
		if err != nil {
			continue
		}
		files = append(files, s.path)
		for _, svc := range s.parse(b) {
			cmds = append(cmds, Command{File: s.path, Label: "service " + svc.name, Text: strings.TrimSpace(svc.server + " " + svc.args), User: svc.user})
		}
	}
	return cmds, files
}

// DpkgCommands returns the commands of pre-invoke, post-invoke and
// status-logger lines in dpkg's settings, which dpkg runs as root at
// every package operation, and the settings files read.
func DpkgCommands(root *sysview.Root) (cmds []Command, files []string) {
	list := append([]string{"/etc/dpkg/dpkg.cfg"}, listPlain(root, "/etc/dpkg/dpkg.cfg.d", "", skipRunParts)...)
	for _, p := range list {
		b, err := root.ReadFileLimit(p, maxFile)
		if err != nil {
			continue
		}
		files = append(files, p)
		for _, l := range systemdunits.ScriptLines(b) {
			if name, cmd, ok := dpkgOptionHook(l); ok {
				cmds = append(cmds, Command{File: p, Label: name, Text: cmd})
			}
		}
	}
	return cmds, files
}
