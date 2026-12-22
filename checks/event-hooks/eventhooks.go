// Package eventhooks implements the "event-hooks" check: places where root
// runs a script or a command when something happens (a package is
// installed, someone logs in, a network connection comes up, a log is
// rotated, a kernel module is loaded, a connection reaches inetd, a device
// appears, a D-Bus name is called).
//
// Intruders like these places because nothing lists them: a line in an APT
// configuration file runs at every package operation, a script in
// /etc/update-motd.d at every SSH login. Files a package installed and
// that are unchanged are skipped. For the others the commands are read:
// a reverse shell, a download that is run, or a program kept in a temporary
// or hidden directory is Suspicious; a hook that runs something else and
// that no package installed is Needs review; hooks that only print, signal
// a service or tidy a cache are listed as Info.
package eventhooks

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "event-hooks" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "event-hooks",
		Title:  "Scripts root runs on events (package, login, network, log rotation, device and D-Bus hooks)",
		Attack: []string{"T1546", "T1546.016", "T1546.017", "T1037", "T1059"},
		Tier:   check.TierFile,
		Watch: []string{
			"/etc/apt/apt.conf", "/etc/apt/apt.conf.d", "/etc/dpkg/dpkg.cfg", "/etc/dpkg/dpkg.cfg.d",
			"/etc/dnf/dnf.conf", "/etc/dnf/plugins", "/etc/dnf/plugins/post-transaction-actions.d", "/etc/dnf/libdnf5-plugins/actions.d", "/etc/yum/post-actions",
			"/usr/lib/python3*/site-packages/dnf-plugins", "/usr/lib/yum-plugins",
			"/etc/update-motd.d",
			"/etc/NetworkManager/dispatcher.d", "/etc/NetworkManager/dispatcher.d/*.d", "/etc/networkd-dispatcher/*.d",
			"/etc/network/interfaces", "/etc/network/interfaces.d", "/etc/network/if-up.d", "/etc/network/if-pre-up.d", "/etc/network/if-down.d", "/etc/network/if-post-down.d",
			"/etc/dhcp", "/etc/dhcp/dhclient-enter-hooks.d", "/etc/dhcp/dhclient-exit-hooks.d",
			"/etc/ppp", "/etc/ppp/ip-up.d", "/etc/ppp/ip-down.d",
			"/etc/logrotate.conf", "/etc/logrotate.d",
			"/etc/xinetd.conf", "/etc/xinetd.d", "/etc/inetd.conf",
			"/etc/modprobe.d",
			"/etc/initramfs-tools/hooks", "/etc/initramfs-tools/scripts/*",
			"/etc/systemd/system-sleep", "/usr/lib/systemd/system-sleep", "/usr/lib/systemd/system-shutdown",
			"/etc/rc.modules", "/etc/sysconfig/modules",
			"/etc/udev/rules.d", "/run/udev/rules.d", "/usr/lib/udev/rules.d", "/usr/local/lib/udev/rules.d",
			"/etc/dbus-1/system-services", "/run/dbus-1/system-services", "/usr/share/dbus-1/system-services", "/usr/local/share/dbus-1/system-services",
			"/etc/dbus-1/system.d", "/etc/dbus-1/system.conf", "/etc/dbus-1/system-local.conf",
		},
	}
}

const (
	// maxFile caps the size of a hook file that is read. The cap is high
	// so that padding a file does not hide a command; larger files are
	// reported as such.
	maxFile = sysview.DefaultMaxRead
	// maxFiles caps the files looked at per directory.
	maxFiles = 2000
	// maxFindings caps the findings of one run.
	maxFindings = 300
)

// kind describes one family of hooks for the finding texts.
type kind struct {
	// what names one hook ("login message script").
	what string
	// when is a full sentence saying who runs it and on which event.
	when string
	// benign is the most common harmless cause.
	benign string
	// needExec is set when files without an execute bit are not run.
	needExec bool
	// adminFile is set for files that no package ever owns (they are
	// written by the installer or the administrator), so "not from a
	// package" says nothing about them.
	adminFile bool
	// skip says which file names the program that runs these hooks
	// ignores (nil: hidden names only).
	skip   nameFilter
	attack []string
}

// nameFilter reports whether a file name is ignored by the program that
// reads a hook directory. Only names that program really ignores may be
// left out: "99-x.bak" is not run from /etc/update-motd.d, but it is run
// from a NetworkManager dispatcher directory.
type nameFilter func(name string) bool

func hasAnySuffix(n string, suffixes ...string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

func skipHidden(n string) bool { return strings.HasPrefix(n, ".") }

// skipRunParts: run-parts (and APT) take no hidden names and no package
// manager or editor leftovers.
func skipRunParts(n string) bool { return skipHidden(n) || backupName(n) }

// skipNM is NetworkManager's own list.
func skipNM(n string) bool {
	return skipHidden(n) || hasAnySuffix(n, "~", ".rpmsave", ".rpmorig", ".rpmnew", ".swp")
}

// skipSystemd is systemd's list of hidden and backup files.
func skipSystemd(n string) bool {
	return skipHidden(n) || hasAnySuffix(n, "~", ".rpmnew", ".rpmsave", ".rpmorig", ".dpkg-old", ".dpkg-new", ".dpkg-tmp", ".dpkg-dist", ".dpkg-bak", ".dpkg-backup", ".dpkg-remove", ".ucf-new", ".ucf-old", ".ucf-dist", ".swp")
}

// skipLogrotate is logrotate's default "tabooext" list. Hidden files are
// read.
func skipLogrotate(n string) bool {
	return hasAnySuffix(n, ",v", ".bak", ".cfsaved", ".disabled", ".dpkg-bak", ".dpkg-del", ".dpkg-dist", ".dpkg-new", ".dpkg-old", ".dpkg-tmp", ".rpmnew", ".rpmorig", ".rpmsave", ".swp", ".ucf-dist", ".ucf-new", ".ucf-old", "~")
}

// skipXinetd: xinetd reads no name with a dot in it or a "~" at its end.
func skipXinetd(n string) bool { return strings.Contains(n, ".") || strings.HasSuffix(n, "~") }

var (
	kindMotd = &kind{
		what:   "login message script",
		when:   "Scripts in /etc/update-motd.d are run as root every time someone logs in (they print the welcome text), so a command hidden in one runs again at every login",
		benign: "A hand-written welcome banner or system summary.", needExec: true, skip: skipRunParts,
		attack: []string{"T1546", "T1037"},
	}
	kindNM = &kind{
		what:   "network event script",
		when:   "NetworkManager and networkd-dispatcher run these scripts as root whenever a network connection goes up or down, which also happens at every boot",
		benign: "A script that sets routes, DNS or firewall rules for a VPN or a second network card.", needExec: true, skip: skipNM,
		attack: []string{"T1546"},
	}
	kindIfupdown = &kind{
		what:   "network interface script",
		when:   "ifupdown runs these scripts as root whenever a network interface is brought up or down, which also happens at every boot",
		benign: "A script that sets routes or firewall rules for an interface.", needExec: true, skip: skipRunParts,
		attack: []string{"T1546"},
	}
	kindInterfaces = &kind{
		what:   "network interface settings file",
		when:   "The pre-up, up, post-up, down and post-down lines of this file are commands that ifupdown runs as root whenever the interface is brought up or down, which also happens at every boot",
		benign: "Routes, firewall rules or network card settings added by the administrator or the hosting provider.", adminFile: true,
		attack: []string{"T1546"},
	}
	kindDhclient = &kind{
		what:   "DHCP client hook",
		when:   "The DHCP client runs these scripts as root every time the server gets or renews its network address, typically several times a day",
		benign: "A script that updates DNS, time servers or the host name from DHCP.", skip: skipRunParts,
		attack: []string{"T1546"},
	}
	kindPPP = &kind{
		what:   "dial-up (PPP) connection script",
		when:   "pppd runs these scripts as root whenever a PPP connection goes up or down",
		benign: "A script that sets routes or restarts a mail queue for a PPP or VPN link.", needExec: true, skip: skipRunParts,
		attack: []string{"T1546"},
	}
	kindSleep = &kind{
		what:   "suspend and shutdown hook",
		when:   "systemd runs these programs as root when the machine suspends, resumes or shuts down",
		benign: "A script that stops a service or unloads a driver around suspend.", needExec: true, skip: skipSystemd,
		attack: []string{"T1546"},
	}
	kindInitramfs = &kind{
		what:   "boot image (initramfs) script",
		when:   "These scripts are run as root whenever the boot image is rebuilt (at every kernel update) and can put files into it that then run at every boot, before the system and any security tool starts",
		benign: "A hook that adds a driver, a disk unlock tool or a firmware file to the boot image.", needExec: true,
		attack: []string{"T1542", "T1037"},
	}
	kindBoot = &kind{
		what:   "legacy boot script",
		when:   "Old-style boot scripts like this are run as root at every boot or when a network interface comes up",
		benign: "A script left from an older installation that loads kernel modules or sets up a network card.", needExec: true,
		attack: []string{"T1037"},
	}
	kindDnfPlugin = &kind{
		what:   "package manager plugin",
		when:   "dnf and yum load every plugin in this directory as root each time they run, also from the automatic update timer",
		benign: "A plugin installed by hand or by a vendor's install script (a repository mirror selector, a subscription tool).",
		attack: []string{"T1546.016"},
	}
	kindApt = &kind{
		what:   "APT settings file",
		when:   "APT runs the commands of its Pre-Invoke, Post-Invoke and Pre-Install-Pkgs settings as root at every apt-get update, install or automatic upgrade",
		benign: "A hook added by a backup, snapshot or restart-notification tool that was installed without a package.",
		attack: []string{"T1546.016"},
	}
	kindDpkgCfg = &kind{
		what:   "dpkg settings file",
		when:   "dpkg runs the commands of its pre-invoke, post-invoke and status-logger settings as root at every package installation, upgrade or removal, also from automatic upgrades",
		benign: "A hook written by an administrator to snapshot or record package changes.", skip: skipRunParts,
		attack: []string{"T1546.016"},
	}
	kindDnfAction = &kind{
		what:   "package manager action file",
		when:   "The dnf actions plugins run the commands in these files as root when packages are installed, updated or removed",
		benign: "An action that rebuilds a cache or restarts a service after an update.",
		attack: []string{"T1546.016"},
	}
	kindLogrotate = &kind{
		what:   "log rotation settings file",
		when:   "logrotate runs the prerotate, postrotate, firstaction and lastaction commands of its settings files as root, normally once a day",
		benign: "A rule for an application's own logs that tells the application to reopen its log file.",
		attack: []string{"T1546", "T1053"},
	}
	kindModprobe = &kind{
		what:   "kernel module settings file",
		when:   "An \"install\" or \"remove\" line makes the kernel module loader run a command as root instead of loading or removing the module, which happens at boot and when a device appears",
		benign: "A rule that loads a second module or sets a kernel setting together with a module.",
		attack: []string{"T1546", "T1547.006"},
	}
	kindInetd = &kind{
		what:   "network service entry (inetd)",
		when:   "inetd and xinetd start the named program, as the named user, for every connection that reaches the service's port",
		benign: "An old service such as TFTP, a monitoring agent (check_mk, NRPE) or a backup client.", adminFile: true,
		attack: []string{"T1546", "T1543"},
	}
)

// kindNetworkd is kindNM for networkd-dispatcher, which runs every file
// that is not hidden.
var kindNetworkd = func() *kind { k := *kindNM; k.skip = nil; return &k }()

// kindDracut is kindInitramfs for dracut modules, whose scripts dracut
// reads into its own shell: they need no execute permission.
var kindDracut = func() *kind { k := *kindInitramfs; k.needExec = false; return &k }()

// place is a directory (or one file) of hook scripts.
type place struct {
	pattern string // directory or file; may be a glob
	depth   int    // levels of sub-directories that are read too
	kind    *kind
	suffix  string // only names with this suffix ("" = all)
}

var places = []place{
	{"/etc/update-motd.d", 0, kindMotd, ""},
	{"/etc/NetworkManager/dispatcher.d", 1, kindNM, ""},
	{"/usr/lib/NetworkManager/dispatcher.d", 1, kindNM, ""},
	{"/etc/networkd-dispatcher", 1, kindNetworkd, ""},
	{"/usr/lib/networkd-dispatcher", 1, kindNetworkd, ""},
	{"/etc/network/if-pre-up.d", 0, kindIfupdown, ""},
	{"/etc/network/if-up.d", 0, kindIfupdown, ""},
	{"/etc/network/if-down.d", 0, kindIfupdown, ""},
	{"/etc/network/if-post-down.d", 0, kindIfupdown, ""},
	{"/etc/dhcp/dhclient-enter-hooks.d", 0, kindDhclient, ""},
	{"/etc/dhcp/dhclient-exit-hooks.d", 0, kindDhclient, ""},
	{"/etc/dhcp/dhclient-enter-hooks", 0, kindDhclient, ""},
	{"/etc/dhcp/dhclient-exit-hooks", 0, kindDhclient, ""},
	{"/etc/dhclient-enter-hooks", 0, kindDhclient, ""},
	{"/etc/dhclient-exit-hooks", 0, kindDhclient, ""},
	{"/etc/dhcp/dhclient.d", 0, kindDhclient, ".sh"},
	{"/etc/ppp/ip-up.d", 0, kindPPP, ""},
	{"/etc/ppp/ip-down.d", 0, kindPPP, ""},
	{"/etc/ppp/ipv6-up.d", 0, kindPPP, ""},
	{"/etc/ppp/ipv6-down.d", 0, kindPPP, ""},
	{"/etc/ppp/ip-up", 0, kindPPP, ""},
	{"/etc/ppp/ip-down", 0, kindPPP, ""},
	{"/etc/ppp/ip-up.local", 0, kindPPP, ""},
	{"/etc/ppp/ip-down.local", 0, kindPPP, ""},
	{"/etc/systemd/system-sleep", 0, kindSleep, ""},
	{"/usr/lib/systemd/system-sleep", 0, kindSleep, ""},
	{"/lib/systemd/system-sleep", 0, kindSleep, ""},
	{"/etc/systemd/system-shutdown", 0, kindSleep, ""},
	{"/usr/lib/systemd/system-shutdown", 0, kindSleep, ""},
	{"/lib/systemd/system-shutdown", 0, kindSleep, ""},
	{"/etc/initramfs-tools/hooks", 0, kindInitramfs, ""},
	{"/etc/initramfs-tools/scripts", 2, kindInitramfs, ""},
	{"/usr/share/initramfs-tools/hooks", 0, kindInitramfs, ""},
	{"/usr/share/initramfs-tools/scripts", 2, kindInitramfs, ""},
	{"/usr/lib/dracut/modules.d", 1, kindDracut, ".sh"},
	{"/etc/rc.modules", 0, kindBoot, ""},
	{"/etc/sysconfig/modules", 0, kindBoot, ".modules"},
	{"/sbin/ifup-local", 0, kindBoot, ""},
	{"/sbin/ifup-pre-local", 0, kindBoot, ""},
	{"/sbin/ifdown-local", 0, kindBoot, ""},
}

// run is the state of one Run.
type run struct {
	ctx   *check.Context
	an    *analyzer
	out   []check.Finding
	seen  map[string]bool // finding keys
	files map[string]bool // canonical paths already read
	// included holds the logrotate files whose include lines were followed.
	included map[string]bool
	denied   []string
}

// Run reads every hook place.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	if !ctx.Pkg.Known() {
		ctx.Note("event-hooks: no package database found; hooks are listed without judging who installed them")
	}
	r := &run{ctx: ctx, an: newAnalyzer(ctx), seen: map[string]bool{}, files: map[string]bool{}, included: map[string]bool{}}
	for _, pl := range places {
		if ctx.Err() != nil {
			return r.out, ctx.Err()
		}
		r.place(pl)
	}
	steps := []func(){r.apt, r.dpkgCfg, r.dnf, r.logrotate, r.modprobe, r.inetd, r.interfaces, r.udev, r.dbus, r.dpkgScripts}
	for _, step := range steps {
		if ctx.Err() != nil {
			return r.out, ctx.Err()
		}
		step()
	}
	if n := len(r.denied); n > 0 {
		ex := r.denied
		if len(ex) > 5 {
			ex = ex[:5]
		}
		ctx.Note("event-hooks: could not read %d files or directories (permission denied); run as root to check them: %s", n, strings.Join(ex, ", "))
	}
	sort.SliceStable(r.out, func(i, k int) bool { return r.out[i].Severity > r.out[k].Severity })
	if len(r.out) > maxFindings {
		ctx.Note("event-hooks: %d findings, only the first %d are reported", len(r.out), maxFindings)
		r.out = r.out[:maxFindings]
	}
	return r.out, ctx.Err()
}

// add records a finding once per key.
func (r *run) add(f check.Finding) {
	if r.seen[f.Key] {
		return
	}
	r.seen[f.Key] = true
	if cleanText(f.Path) != f.Path {
		// A name with control characters cannot be pasted, and a line
		// break in it would put a line of the intruder's choosing into
		// the report: show the directory with the names escaped instead.
		f.Verify = "sudo ls -lab " + check.Quote(cleanDir(f.Path))
		if f.Evidence == nil {
			f.Evidence = map[string]string{}
		}
		f.Evidence["note_name"] = "the file name holds control characters, shown as ? here"
	}
	f.Title, f.Reason = cleanText(f.Title), cleanText(f.Reason)
	for k, v := range f.Evidence {
		f.Evidence[k] = cleanText(v)
	}
	r.out = append(r.out, f)
}

// claim reports whether p has not been read yet (by canonical path).
func (r *run) claim(p string) bool {
	c, err := r.ctx.Root.Resolve(p)
	if err != nil {
		c = p
	}
	if r.files[c] {
		return false
	}
	r.files[c] = true
	return true
}

// noteErr remembers a path that could not be read for lack of rights.
func (r *run) noteErr(p string, err error) {
	if errors.Is(err, fs.ErrPermission) {
		r.denied = append(r.denied, p)
	}
}

// backupName reports whether n is a package manager or editor leftover
// that the programs reading these directories ignore.
func backupName(n string) bool {
	for _, s := range []string{".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-bak", ".dpkg-tmp", ".dpkg-del", ".ucf-old", ".ucf-dist", ".ucf-new", ".rpmsave", ".rpmnew", ".rpmorig", "~", ".bak", ".orig", ".swp", ".disabled", ",v", ".cfsaved"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// list returns the files in dir (and depth levels below it), leaving out
// the names skip matches (nil: hidden names). Links are followed to
// regular files.
func (r *run) list(dir string, depth int, suffix string, skip nameFilter) []string {
	if skip == nil {
		skip = skipHidden
	}
	ents, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		r.noteErr(dir, err)
		return nil
	}
	var out []string
	for i, e := range ents {
		if i >= maxFiles {
			r.ctx.Note("event-hooks: %s has more than %d entries; the rest were skipped", dir, maxFiles)
			break
		}
		n := e.Name()
		if skip(n) {
			continue
		}
		p := path.Join(dir, n)
		st, err := r.ctx.Root.Stat(p)
		if err != nil {
			continue
		}
		switch {
		case st.IsDir():
			if depth > 0 && e.IsDir() { // real directories only: no link loops
				out = append(out, r.list(p, depth-1, suffix, skip)...)
			}
		case st.Mode().IsRegular() && strings.HasSuffix(n, suffix):
			out = append(out, p)
		}
	}
	return out
}

// place reads the scripts of one hook place.
func (r *run) place(pl place) {
	paths := []string{pl.pattern}
	if strings.ContainsAny(pl.pattern, "*?[") {
		paths, _ = r.ctx.Root.Glob(pl.pattern)
	}
	for _, p := range paths {
		st, err := r.ctx.Root.Stat(p)
		if err != nil {
			continue
		}
		if st.IsDir() {
			for _, f := range r.list(p, pl.depth, pl.suffix, pl.kind.skip) {
				if r.ctx.Err() != nil {
					return
				}
				r.scriptFile(f, pl.kind)
			}
		} else if st.Mode().IsRegular() {
			r.scriptFile(p, pl.kind)
		}
	}
}

// hook is one file that was read, ready to be graded.
type hook struct {
	path  string
	kind  *kind
	own   systemdunits.Ownership
	pkg   string
	data  []byte
	v     verdict
	label string // the setting or section the shown command is in
	// notRun says why the file is probably not run at all ("" if it is).
	notRun string
	binary bool
	extra  map[string]string
	// listed replaces the words of the Info listing for hooks whose
	// harmless commands are not "prints, signals a service or tidies up".
	listed string
}

// read reads a hook file and its package state. ok is false when the file
// is to be skipped (already read, unreadable, or exactly as packaged).
func (r *run) read(p string, k *kind) (hook, bool) {
	h := hook{path: p, kind: k}
	if !r.claim(p) {
		return h, false
	}
	h.own, h.pkg = systemdunits.Own(r.ctx, p)
	if h.own == systemdunits.OwnSame {
		return h, false
	}
	b, err := r.ctx.Root.ReadFileLimit(p, maxFile)
	if errors.Is(err, sysview.ErrTooLarge) {
		f := systemdunits.TooLarge(p, p, k.what, "")
		f.Attack = k.attack
		r.add(f)
		return h, false
	}
	if err != nil {
		r.noteErr(p, err)
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			r.ctx.Note("event-hooks: cannot read %s: %v", p, err)
		}
		return h, false
	}
	h.data = b
	return h, true
}

// scriptFile grades one script of a hook directory.
func (r *run) scriptFile(p string, k *kind) {
	h, ok := r.read(p, k)
	if !ok {
		return
	}
	if k.needExec {
		if st, err := r.ctx.Root.Stat(p); err == nil && st.Mode()&0o111 == 0 {
			h.notRun = "it has no execute permission"
		}
	}
	if bytes.HasPrefix(h.data, []byte("\x7fELF")) {
		h.binary = true
	} else {
		h.v = r.an.script(h.data)
	}
	// A hook that is a link to a file in a temporary or hidden directory.
	if t, err := r.ctx.Root.Resolve(p); err == nil && t != p && h.v.bad == "" && systemdunits.BadLocation(t) && !systemdunits.BadLocation(p) {
		h.v.bad, h.v.badLine, h.v.badProgram = "is a link to "+t+", a file kept in "+locationWord(t), p+" -> "+t, t
	}
	r.report(h)
}

// report turns a graded hook into a finding (or nothing).
func (r *run) report(h hook) {
	k, p, v := h.kind, h.path, h.v
	f := check.Finding{
		Key:         p,
		Path:        p,
		Attack:      k.attack,
		Verify:      "sudo cat " + check.Quote(p),
		Benign:      k.benign,
		Fingerprint: check.HashString(string(h.data)),
		Evidence:    map[string]string{},
	}
	for key, val := range h.extra {
		f.Evidence[key] = val
	}
	if h.pkg != "" {
		f.Evidence["package"] = h.pkg
	}
	if h.label != "" {
		f.Evidence["setting"] = h.label
	}
	if h.notRun != "" {
		f.Evidence["note"] = "probably not run: " + h.notRun
	}
	line := v.badLine
	if line == "" {
		line = v.active
	}
	if line == "" {
		line = v.weakLine
	}
	if line != "" {
		f.Evidence["command"] = systemdunits.Evidence(line)
	}
	if v.bad != "" && v.badProgram != "" && v.badProgram != p {
		f.Evidence["program"] = v.badProgram
	}
	unowned := "no package installed this file"
	switch h.own {
	case systemdunits.OwnUnknown:
		unowned = "it is not known whether a package installed this file (no package database was found)"
	case systemdunits.OwnConfEdit:
		unowned = "this settings file of package " + h.pkg + " was edited after installation"
	case systemdunits.OwnChanged:
		unowned = "the file differs from what package " + h.pkg + " installed"
	}
	if k.adminFile && h.own == systemdunits.OwnNone {
		unowned = "this file is written by the administrator, not by a package"
	}
	switch {
	case v.bad != "":
		f.Severity = check.Suspicious
		f.Title = "Suspicious command in " + k.what + " " + p
		f.Reason = "It " + v.bad + ". " + k.when + ". Intruders plant commands like this to get back in, or to become root again, without touching the places that are usually checked."
		f.Benign = "Rarely legitimate; a test someone forgot to remove."
	case v.incomplete:
		f = systemdunits.TooLarge(p, p, k.what, "")
		f.Attack = k.attack
	case h.own == systemdunits.OwnChanged:
		f.Severity = check.Review
		f.Title = "Packaged " + k.what + " " + p + " was changed after installation"
		f.Reason = "The file differs from what package " + h.pkg + " installed, and packages do not expect it to be edited. " + k.when + ", so a change may hide an intruder's command."
		f.Verify = systemdunits.VerifyPkgCmd(r.ctx, p, h.pkg) + "; sudo cat " + check.Quote(p)
		f.Benign = "A manual edit by an administrator, or a damaged package; reinstalling the package restores it."
	case h.binary:
		f.Severity = check.Review
		if h.own != systemdunits.OwnNone || h.notRun != "" {
			f.Severity = check.Info
		}
		f.Title = "Compiled program as " + k.what + ": " + p
		f.Reason = "Hooks are normally short scripts. This one is a compiled program that cannot be read, and " + unowned + ". " + k.when + "."
		f.Verify = "ls -l " + check.Quote(p) + "; sha256sum " + check.Quote(p)
	case v.commands == 0:
		return // comments only, or settings that run nothing
	case v.active != "":
		f.Severity = check.Review
		// Files nobody can tell apart from the administrator's own work,
		// and files that are not run, are listed instead.
		if h.own != systemdunits.OwnNone || k.adminFile || h.notRun != "" {
			f.Severity = check.Info
			if (len(v.weak) > 0 || v.foreign != "" && r.ctx.Pkg.Known()) && h.notRun == "" {
				f.Severity = check.Review
			}
		}
		f.Title = strings.ToUpper(k.what[:1]) + k.what[1:] + " runs commands and is not from a package: " + p
		if h.own != systemdunits.OwnNone || k.adminFile {
			f.Title = strings.ToUpper(k.what[:1]) + k.what[1:] + " runs commands: " + p
		}
		f.Reason = "It runs commands (for example: " + heur.Truncate(systemdunits.Redact(v.active), 100) + "), and " + unowned + ". " + k.when + ". Check that you know what put it there."
		if f.Severity == check.Review && v.foreign != "" && (h.own != systemdunits.OwnNone || k.adminFile) {
			f.Evidence["command"] = systemdunits.Evidence(v.foreign)
			f.Reason = "It starts a program or script that no installed package provides (" + heur.Truncate(systemdunits.Redact(v.foreign), 100) + "), and " + unowned + ". " + k.when + ". Check that you know the program and who added the line."
		}
		if len(v.weak) > 0 {
			f.Reason = heur.Describe(v.weak) + ". " + f.Reason
		}
	case len(v.weak) > 0 && h.notRun == "":
		// Nothing in it starts a program, but a line has one of the weaker
		// warning signs (a path in a temporary or hidden directory, a
		// detached background command).
		f.Severity = check.Review
		f.Title = "Unusual command in " + k.what + " " + p
		f.Reason = heur.Describe(v.weak) + ", and " + unowned + ". " + k.when + ". Check that you know what it is."
	default:
		f.Severity = check.Info
		f.Title = strings.ToUpper(k.what[:1]) + k.what[1:] + " " + p + " (only prints, signals a service or tidies up)"
		f.Reason = "Listed so that new or changed hooks are noticed: " + unowned + ". Its commands only print text, tell a service to reload or remove cached files."
		if h.listed != "" {
			f.Title = strings.ToUpper(k.what[:1]) + k.what[1:] + " " + p + " (not from a package)"
			f.Reason = "Listed so that new or changed hooks are noticed: " + unowned + ", and " + h.listed + "."
		}
	}
	r.add(f)
}

// cleanDir returns the closest directory above p whose path has no
// control characters.
func cleanDir(p string) string {
	d := path.Dir(p)
	for d != "/" && d != "." && cleanText(d) != d {
		d = path.Dir(d)
	}
	return d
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
