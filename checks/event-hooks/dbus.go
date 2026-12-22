package eventhooks

import (
	"path"
	"regexp"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
)

// dbusServiceDirs are the directories the system message bus reads
// service files from.
var dbusServiceDirs = []string{"/etc/dbus-1/system-services", "/run/dbus-1/system-services", "/usr/local/share/dbus-1/system-services", "/usr/share/dbus-1/system-services", "/lib/dbus-1/system-services"}

// dbusConfDirs hold the bus's settings and the policy files that say who
// may call which name.
var dbusConfDirs = []string{"/etc/dbus-1/system.d", "/run/dbus-1/system.d", "/usr/local/share/dbus-1/system.d", "/usr/share/dbus-1/system.d"}

var dbusConfFiles = []string{"/etc/dbus-1/system.conf", "/etc/dbus-1/system-local.conf", "/usr/share/dbus-1/system.conf"}

var kindDbus = &kind{
	what:   "D-Bus service file",
	when:   "The system message bus starts the program a service file names, as the user the file names (usually root), the moment any program asks for the file's bus name; it needs no boot entry, timer or running process until then",
	benign: "A service installed by hand or by a vendor's install script.",
	attack: []string{"T1543", "T1546"},
}

var (
	dbusServiceDirRe = regexp.MustCompile(`(?s)<servicedir>\s*([^<]+?)\s*</servicedir>`)
	dbusHelperRe     = regexp.MustCompile(`(?s)<servicehelper>\s*([^<]+?)\s*</servicehelper>`)
	dbusCommentRe    = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// noAll is a name filter that leaves nothing out: the bus reads every
// "*.service" name, hidden ones too.
func noAll(string) bool { return false }

func (r *run) dbus() {
	dirs := append([]string(nil), dbusServiceDirs...)
	// Bus settings that no package installed (or that were changed) can
	// add service directories and replace the program that starts
	// services.
	var confs, policies []string
	confs = append(confs, dbusConfFiles...)
	for _, d := range dbusConfDirs {
		confs = append(confs, r.list(d, 0, ".conf", noAll)...)
	}
	for _, c := range confs {
		if r.ctx.Err() != nil {
			return
		}
		own, _ := systemdunits.Own(r.ctx, c)
		if own == systemdunits.OwnSame {
			continue
		}
		b, err := r.ctx.Root.ReadFileLimit(c, 1<<20)
		if err != nil {
			continue
		}
		policies = append(policies, c)
		text := dbusCommentRe.ReplaceAllString(string(b), "")
		for _, m := range dbusServiceDirRe.FindAllStringSubmatch(text, 16) {
			d := path.Clean(m[1])
			if !strings.HasPrefix(d, "/") {
				continue
			}
			if !contains(dirs, d) {
				dirs = append(dirs, d)
			}
			if systemdunits.BadLocation(d) {
				r.add(check.Finding{
					Severity:    check.Suspicious,
					Key:         c + ":servicedir:" + d,
					Path:        c,
					Attack:      kindDbus.attack,
					Title:       "System message bus reads service files from " + locationWord(d) + ": " + d,
					Reason:      "A servicedir line in " + c + " makes the system message bus (D-Bus) start programs, as root, from the service files in " + d + ". Service files belong in the system's own directories; " + locationWord(d) + " is where intruders keep their files.",
					Verify:      "grep -n servicedir " + check.Quote(c) + "; ls -la " + check.Quote(d),
					Benign:      "Rarely legitimate; a service under development.",
					Evidence:    map[string]string{"setting": "servicedir", "directory": d},
					Fingerprint: check.HashString(d),
				})
			}
		}
		for _, m := range dbusHelperRe.FindAllStringSubmatch(text, 4) {
			p := path.Clean(m[1])
			if !strings.HasPrefix(p, "/") || r.an.isPackaged(p) {
				continue
			}
			f := check.Finding{
				Severity:    check.Review,
				Key:         c + ":servicehelper:" + p,
				Path:        c,
				Attack:      kindDbus.attack,
				Title:       "System message bus starts services through a program that is not from a package: " + p,
				Reason:      "A servicehelper line in " + c + " names the program the system message bus (D-Bus) runs, as root, every time it starts a service. Normally this is the bus's own packaged helper (dbus-daemon-launch-helper); " + p + " is not a file of any installed package.",
				Verify:      "grep -n servicehelper " + check.Quote(c) + "; ls -l " + check.Quote(p),
				Benign:      "A D-Bus built from source and installed outside the package manager.",
				Evidence:    map[string]string{"setting": "servicehelper", "program": p},
				Fingerprint: check.HashString(p),
			}
			if systemdunits.BadLocation(p) {
				f.Severity = check.Suspicious
				f.Benign = "Rarely legitimate."
			}
			r.add(f)
		}
	}
	for _, d := range dirs {
		for _, p := range r.list(d, 0, ".service", noAll) {
			if r.ctx.Err() != nil {
				return
			}
			r.dbusService(p, policies)
		}
	}
}

// dbusService grades one service file.
func (r *run) dbusService(p string, policies []string) {
	h, ok := r.read(p, kindDbus)
	if !ok {
		return
	}
	var name, user, unit string
	var execs []string
	for _, e := range systemdunits.Parse(h.data) {
		// Keys of every section are read: the bus wants "[D-BUS Service]",
		// and a file that spells it another way should not pass unread.
		switch e.Key {
		case "Name":
			name = e.Value
		case "User":
			user = e.Value
		case "SystemdService":
			unit = e.Value
		case "Exec":
			execs = append(execs, e.Value)
		}
	}
	h.extra = map[string]string{}
	if name != "" {
		h.extra["bus_name"] = name
	}
	if user != "" {
		h.extra["user"] = user
	}
	for _, text := range execs {
		if noop[strings.TrimSpace(text)] {
			continue // "Exec=/bin/false": the unit below is what runs
		}
		v := r.an.shell(text, 0)
		if v.commands == 0 {
			v.commands = 1
		}
		argv := systemdunits.SplitCommand(text)
		if v.bad == "" && v.active != "" && len(argv) > 0 && strings.HasPrefix(argv[0], "/") && r.an.isPackaged(path.Clean(argv[0])) && !systemdunits.IsInterpreter(path.Base(argv[0])) {
			if inner, wrapped := unwrap(argv); !wrapped && len(inner) == len(argv) {
				v.active = "" // a packaged program: listed
			}
		}
		if h.v.bad == "" && v.bad != "" || h.label == "" {
			h.label = "Exec"
		}
		h.v.merge(v)
	}
	if unit != "" {
		// With systemd the bus asks for this unit instead of running Exec.
		u := unitName(unit)
		line := "SystemdService=" + u
		var v verdict
		v.commands = 1
		file, why := r.an.unitBad(u, 0)
		if why != "" {
			v.bad, v.badLine, v.badProgram = "makes systemd start the unit "+u+" ("+file+"), whose command "+why, line, file
		} else if file != "" {
			v.active, v.foreign = line, line
		}
		if h.v.bad == "" && v.bad != "" || h.v.bad == "" && h.v.active == "" && v.active != "" {
			h.label = "SystemdService"
		}
		h.v.merge(v)
	}
	// Who may call the name: a policy file that no package installed and
	// that names this service was written together with it.
	if name != "" && (h.v.bad != "" || h.v.active != "") {
		for _, c := range policies {
			b, err := r.ctx.Root.ReadFileLimit(c, 1<<20)
			if err != nil || !strings.Contains(string(b), `"`+name+`"`) {
				continue
			}
			h.extra["policy_file"] = c
			if strings.Contains(string(b), `context="default"`) && strings.Contains(string(b), "send_destination") {
				h.extra["policy"] = "lets every local user call this name, which starts the program"
			}
			break
		}
	}
	h.listed = "the program it starts is one a package installed"
	r.report(h)
}
