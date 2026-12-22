package writableexec

import (
	"os"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// Programs named by udev rules, D-Bus service files, the kernel's own
// settings, queued at jobs and other event hooks.

func TestUdevPrograms(t *testing.T) {
	fs := newFS(t)
	// A rule a package installed counts as much as one written by hand:
	// what matters is who can change the program.
	fs.File("/usr/lib/udev/rules.d/60-vendor.rules", "# vendor\nACTION==\"add\", SUBSYSTEM==\"net\", \\\n  RUN+=\"/opt/dev/hook.sh %k\"\n"+
		"SUBSYSTEM==\"block\", PROGRAM=\"/opt/owned/probe\", IMPORT{program}=\"/opt/grp/import.sh $devnode\"\n"+
		"SUBSYSTEM==\"usb\", RUN+=\"/bin/sh -c '/opt/wrapped/x.sh'\", RUN+=\"helper --flag\", RUN{builtin}+=\"kmod load\"\n"+
		"SUBSYSTEM==\"tty\", RUN+=\"/usr/lib/udev/fine\"\n", 0o644)
	fs.Owned("/usr/lib/udev/rules.d/60-vendor.rules", "vendor-tools", "")
	for _, p := range []string{"/opt/dev/hook.sh", "/opt/owned/probe", "/opt/grp/import.sh", "/opt/wrapped/x.sh", "/usr/lib/udev/helper", "/usr/lib/udev/fine", "/bin/sh"} {
		fs.File(p, "#!/bin/sh\n", 0o755)
	}
	chmod(t, fs, "/opt/dev", 0o777)
	chmod(t, fs, "/opt/grp/import.sh", 0o775)
	chmod(t, fs, "/opt/wrapped/x.sh", 0o757)
	uid := os.Getuid()
	got := run(t, fs, map[string]owner{
		"/opt/owned/probe":     {wwwUID, wwwUID},
		"/opt/grp/import.sh":   {uid, webGID},
		"/usr/lib/udev/helper": {deployUID, deployUID},
	})
	f := checktest.Want(t, got, check.Suspicious, "/opt/dev/hook.sh")
	if !strings.Contains(f.Title, "udev runs as root whenever a matching device appears") || !strings.Contains(f.Evidence["run_by"], "udev RUN in /usr/lib/udev/rules.d/60-vendor.rules") {
		t.Errorf("title %q run_by %q", f.Title, f.Evidence["run_by"])
	}
	if !strings.Contains(f.Evidence["via"], "/opt/dev is writable by everyone") {
		t.Errorf("via %q", f.Evidence["via"])
	}
	f = checktest.Want(t, got, check.Review, "/opt/owned/probe")
	if !strings.Contains(f.Evidence["who_can_write"], "www-data") || !strings.Contains(f.Evidence["run_by"], "udev PROGRAM") {
		t.Errorf("%+v", f.Evidence)
	}
	f = checktest.Want(t, got, check.Review, "/opt/grp/import.sh")
	if !strings.Contains(f.Evidence["who_can_write"], "group web") || !strings.Contains(f.Evidence["run_by"], "IMPORT{program}") {
		t.Errorf("%+v", f.Evidence)
	}
	// The script behind "sh -c".
	checktest.Want(t, got, check.Suspicious, "/opt/wrapped/x.sh")
	// A program named without a path is run from udev's own directory.
	checktest.Want(t, got, check.Review, "/usr/lib/udev/helper")
	checktest.NoneAbout(t, got, check.Info, "/usr/lib/udev/fine")
	checktest.NoneAbout(t, got, check.Info, "kmod")
	checktest.NoneAbout(t, got, check.Info, "60-vendor.rules|")
}

func TestUdevRuleFilesAndDirectories(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/udev/rules.d/70-net.rules", "SUBSYSTEM==\"net\", NAME=\"lan0\"\n", 0o666)
	fs.File("/usr/lib/udev/rules.d/50-default.rules", "SUBSYSTEM==\"tty\", MODE=\"0666\"\n", 0o644)
	fs.Mkdir("/run/udev/rules.d")
	chmod(t, fs, "/run/udev/rules.d", 0o777)
	got := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/etc/udev/rules.d/70-net.rules")
	if !strings.Contains(f.Title, "whose RUN, PROGRAM and IMPORT lines name the programs udev runs as root") {
		t.Errorf("title %q", f.Title)
	}
	checktest.Want(t, got, check.Suspicious, "/run/udev/rules.d")
	checktest.NoneAbout(t, got, check.Info, "50-default.rules")
}

func TestUdevReplacedAndLinked(t *testing.T) {
	fs := newFS(t)
	// The /etc file of the same name replaces the /usr/lib one: its
	// program is not run.
	fs.File("/usr/lib/udev/rules.d/80-x.rules", "RUN+=\"/opt/old/run.sh\"\n", 0o644)
	fs.File("/etc/udev/rules.d/80-x.rules", "RUN+=\"/usr/local/bin/devhook\"\n", 0o644)
	fs.File("/opt/old/run.sh", "x", 0o777)
	// The program is a link into a directory someone else owns.
	fs.File("/srv/tools/devhook", "x", 0o755)
	fs.Symlink("/srv/tools/devhook", "/usr/local/bin/devhook")
	// A device property set by one rule names the program of another.
	fs.File("/etc/udev/rules.d/81-env.rules", "ENV{HELPER}=\"/opt/env/helper\"\nRUN+=\"$env{HELPER} start\"\n", 0o644)
	fs.File("/opt/env/helper", "x", 0o755)
	got := run(t, fs, map[string]owner{"/srv/tools": {bobUID, bobUID}, "/opt/env/helper": {aliceUID, aliceUID}})
	f := checktest.Want(t, got, check.Review, "/usr/local/bin/devhook")
	if f.Evidence["resolves_to"] != "/srv/tools/devhook" {
		t.Errorf("resolves_to %q", f.Evidence["resolves_to"])
	}
	checktest.Want(t, got, check.Review, "/opt/env/helper")
	checktest.NoneAbout(t, got, check.Info, "/opt/old/run.sh")
}

func TestDBusServices(t *testing.T) {
	fs := newFS(t)
	svc := func(name, exec, user string) string {
		s := "[D-BUS Service]\nName=" + name + "\nExec=" + exec + "\n"
		if user != "" {
			s += "User=" + user + "\n"
		}
		return s
	}
	fs.File("/usr/share/dbus-1/system-services/org.vendor.Agent.service", svc("org.vendor.Agent", "/opt/vendor/agent --system", "root"), 0o644)
	fs.Owned("/usr/share/dbus-1/system-services/org.vendor.Agent.service", "vendor-agent", "")
	fs.File("/usr/share/dbus-1/system-services/org.web.Helper.service", svc("org.web.Helper", "/var/www/helper", "www-data"), 0o644)
	fs.File("/usr/share/dbus-1/system-services/org.fine.service", svc("org.fine", "/usr/libexec/fine", "root"), 0o644)
	fs.File("/usr/share/dbus-1/system-services/org.sh.service", svc("org.sh", "/bin/sh /opt/vendor/start.sh", "root"), 0o644)
	fs.File("/etc/dbus-1/system-services/org.loose.service", svc("org.loose", "/usr/libexec/fine", "root"), 0o666)
	fs.File("/etc/dbus-1/system.d/extra.conf", "<busconfig>\n<!-- <servicedir>/tmp/no</servicedir> -->\n<servicedir>/srv/bus/services</servicedir>\n</busconfig>\n", 0o644)
	fs.File("/srv/bus/services/org.extra.service", svc("org.extra", "/usr/libexec/fine", "root"), 0o644)
	for _, p := range []string{"/opt/vendor/agent", "/opt/vendor/start.sh", "/var/www/helper", "/usr/libexec/fine", "/bin/sh"} {
		fs.File(p, "x", 0o755)
	}
	got := run(t, fs, map[string]owner{"/opt/vendor": {deployUID, deployUID}, "/var/www/helper": {wwwUID, wwwUID}, "/srv/bus": {bobUID, bobUID}})
	f := checktest.Want(t, got, check.Review, "/opt/vendor/agent")
	if !strings.Contains(f.Title, "the system message bus (D-Bus) starts as root") || !strings.Contains(f.Evidence["run_by"], "D-Bus Exec in /usr/share/dbus-1/system-services/org.vendor.Agent.service") {
		t.Errorf("title %q run_by %q", f.Title, f.Evidence["run_by"])
	}
	checktest.Want(t, got, check.Review, "/opt/vendor/start.sh")
	// A service that runs as another user is not root's.
	checktest.NoneAbout(t, got, check.Info, "/var/www/helper")
	// The service file itself, and a directory a settings file adds.
	checktest.Want(t, got, check.Suspicious, "/etc/dbus-1/system-services/org.loose.service")
	checktest.Want(t, got, check.Review, "/srv/bus/services")
	checktest.NoneAbout(t, got, check.Info, "/tmp/no")
	checktest.NoneAbout(t, got, check.Info, "/usr/libexec/fine")
}

func TestKernelSettingsFiles(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/sysctl.d/50-coredump.conf", "kernel/core_pattern = |/opt/crash/h %p %e\nkernel.modprobe=/opt/mod/loader\nvm.swappiness=10\n", 0o644)
	fs.File("/etc/sysctl.d/60-interp.conf", "kernel.core_pattern=|/bin/sh /opt/crash/wrap.sh %p\n", 0o644)
	fs.File("/etc/sysctl.d/99-loose.conf", "vm.swappiness=1\n", 0o666)
	fs.File("/etc/binfmt.d/app.conf", ":app:E::app::/opt/fmt/runner:\n", 0o644)
	fs.File("/etc/default/grub", "GRUB_CMDLINE_LINUX=\"quiet init=/opt/boot/init.sh\"\n", 0o644)
	fs.File("/etc/default/grub.d/90-x.cfg", "GRUB_TIMEOUT=1\n", 0o646)
	fs.File("/etc/grub.d/10_linux", "#!/bin/sh\necho menu\n", 0o755)
	fs.File("/etc/grub.d/40_custom", "#!/bin/sh\nexec tail -n +3 $0\n", 0o755)
	fs.File("/boot/grub/grub.cfg", "linux /vmlinuz root=/dev/sda1 ro\n", 0o644)
	for _, p := range []string{"/opt/crash/h", "/opt/crash/wrap.sh", "/opt/mod/loader", "/opt/fmt/runner", "/opt/boot/init.sh", "/bin/sh"} {
		fs.File(p, "x", 0o755)
	}
	chmod(t, fs, "/opt/fmt", 0o777)
	got := run(t, fs, map[string]owner{
		"/opt/crash/h":          {wwwUID, wwwUID},
		"/opt/crash/wrap.sh":    {wwwUID, wwwUID},
		"/opt/mod":              {deployUID, deployUID},
		"/opt/boot/init.sh":     {bobUID, bobUID},
		"/etc/grub.d/40_custom": {aliceUID, aliceUID},
		"/boot/grub/grub.cfg":   {aliceUID, aliceUID},
	})
	f := checktest.Want(t, got, check.Review, "/opt/crash/h")
	if !strings.Contains(f.Title, "the kernel runs as root every time a program crashes") || !strings.Contains(f.Title, "kernel.core_pattern in /etc/sysctl.d/50-coredump.conf") {
		t.Errorf("title %q", f.Title)
	}
	if !strings.Contains(f.Evidence["who_can_write"], "www-data") {
		t.Errorf("who %q", f.Evidence["who_can_write"])
	}
	checktest.Want(t, got, check.Review, "/opt/crash/wrap.sh")
	f = checktest.Want(t, got, check.Review, "/opt/mod/loader")
	if !strings.Contains(f.Title, "whenever a module is asked for") {
		t.Errorf("title %q", f.Title)
	}
	f = checktest.Want(t, got, check.Suspicious, "/opt/fmt/runner")
	if !strings.Contains(f.Evidence["run_by"], "binfmt_misc handler app in /etc/binfmt.d/app.conf") {
		t.Errorf("run_by %q", f.Evidence["run_by"])
	}
	f = checktest.Want(t, got, check.Review, "/opt/boot/init.sh")
	if !strings.Contains(f.Title, "first program at every boot") {
		t.Errorf("title %q", f.Title)
	}
	// The files that hold the settings.
	checktest.Want(t, got, check.Suspicious, "/etc/sysctl.d/99-loose.conf")
	checktest.Want(t, got, check.Suspicious, "/etc/default/grub.d/90-x.cfg")
	f = checktest.Want(t, got, check.Review, "/etc/grub.d/40_custom")
	if !strings.Contains(f.Title, "grub-mkconfig runs as root") {
		t.Errorf("title %q", f.Title)
	}
	checktest.Want(t, got, check.Review, "/boot/grub/grub.cfg")
	for _, p := range []string{"50-coredump.conf", "10_linux", "/etc/default/grub|", "/bin/sh"} {
		checktest.NoneAbout(t, got, check.Info, p)
	}
}

func liveKernel(fs *checktest.FS, core string) {
	fs.Process(checktest.FakeProcess{PID: 2, Comm: "kthreadd"})
	fs.ProcFile("sys/kernel/core_pattern", core+"\n")
	fs.ProcFile("sys/kernel/modprobe", "/sbin/modprobe\n")
	fs.ProcFile("sys/fs/binfmt_misc/status", "enabled\n")
	fs.ProcFile("sys/fs/binfmt_misc/jar", "enabled\ninterpreter /opt/java/jarwrapper\nflags: \nextension .jar\n")
	fs.ProcFile("sys/fs/binfmt_misc/off", "disabled\ninterpreter /opt/java/off\nflags: \nextension .off\n")
	fs.ProcFile("cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro init=/opt/live/init rdinit=/opt/live/rdinit\n")
}

func TestKernelLiveValues(t *testing.T) {
	fs := newFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd", Root: "/"})
	liveKernel(fs, "|/opt/live/core %p")
	for _, p := range []string{"/opt/live/core", "/opt/live/init", "/opt/live/rdinit", "/opt/java/jarwrapper", "/opt/java/off", "/sbin/modprobe"} {
		fs.File(p, "x", 0o755)
	}
	got := run(t, fs, map[string]owner{"/opt/live": {deployUID, deployUID}, "/opt/java": {bobUID, bobUID}})
	f := checktest.Want(t, got, check.Review, "/opt/live/core")
	if !strings.Contains(f.Title, "kernel.core_pattern in the running kernel") {
		t.Errorf("title %q", f.Title)
	}
	checktest.Want(t, got, check.Review, "/opt/live/init")
	checktest.Want(t, got, check.Review, "/opt/java/jarwrapper")
	// rdinit= names a file inside the boot image; a switched-off handler
	// runs nothing.
	checktest.NoneAbout(t, got, check.Info, "/opt/live/rdinit")
	checktest.NoneAbout(t, got, check.Info, "/opt/java/off")
	checktest.NoneAbout(t, got, check.Info, "/sbin/modprobe")
}

// Inside a container the running kernel's values name files of the
// server; the container's files of the same name say nothing.
func TestKernelLiveValuesInContainer(t *testing.T) {
	fs := newFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Cmdline: []string{"/bin/sh"}, Exe: "/bin/sh", Root: "/"})
	liveKernel(fs, "|/opt/live/core %p")
	// No PID 2 kthreadd: replace the one liveKernel added by a plain one.
	fs.Process(checktest.FakeProcess{PID: 2, Comm: "sleep", PPID: 1, Exe: "/bin/sleep", Cmdline: []string{"sleep", "1"}})
	for _, p := range []string{"/opt/live/core", "/opt/live/init", "/opt/java/jarwrapper"} {
		fs.File(p, "x", 0o777)
	}
	got := run(t, fs, nil)
	checktest.NoneAbout(t, got, check.Info, "/opt/live")
	checktest.NoneAbout(t, got, check.Info, "/opt/java")
}

const atHead = "#!/bin/sh\n# atrun uid=0 gid=0\n# mail root 0\numask 22\nHOME=/root; export HOME\n"

const atCd = "cd /opt/jobs || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n"

func TestAtJobsOfRoot(t *testing.T) {
	fs := newFS(t)
	fs.File("/usr/bin/nightly", "x", 0o755)
	fs.File("/var/spool/cron/atjobs/a0000102000000", atHead+"PATH=/opt/atbin:/usr/bin:/bin; export PATH\n"+atCd+"/opt/at/run.sh --once\n./rel.sh\nnightly\n", 0o700)
	// RHEL wraps the commands in a here-document.
	fs.File("/var/spool/at/a0000202000000", atHead+atCd+"${SHELL:-/bin/sh} << 'marcinDELIMITER1a2b3c4d'\n/opt/at/rhel.sh\nmarcinDELIMITER1a2b3c4d\n", 0o700)
	// bob's job runs as bob; a file atd does not take for a job runs as nobody.
	fs.File("/var/spool/cron/atjobs/a0000302000000", strings.Replace(atHead, "uid=0 gid=0", "uid=51002 gid=52000", 1)+"/opt/at/bob.sh\n", 0o700)
	fs.File("/var/spool/cron/atjobs/a0000402000000", atHead+"/opt/at/notexec.sh\n", 0o600)
	fs.File("/var/spool/cron/atjobs/.SEQ", "4\n", 0o600)
	for _, p := range []string{"/opt/at/run.sh", "/opt/at/rhel.sh", "/opt/at/bob.sh", "/opt/at/notexec.sh", "/opt/jobs/rel.sh"} {
		fs.File(p, "x", 0o755)
	}
	fs.Mkdir("/opt/atbin")
	chmod(t, fs, "/opt/atbin", 0o777)
	got := run(t, fs, map[string]owner{
		"/opt/at":                               {deployUID, deployUID},
		"/opt/jobs":                             {wwwUID, wwwUID},
		"/var/spool/cron/atjobs/a0000302000000": {bobUID, webGID},
	})
	f := checktest.Want(t, got, check.Review, "/opt/at/run.sh")
	if !strings.Contains(f.Title, "which atd runs as root when a queued at job comes due (/var/spool/cron/atjobs/a0000102000000)") {
		t.Errorf("title %q", f.Title)
	}
	checktest.Want(t, got, check.Review, "/opt/at/rhel.sh")
	// A relative name is looked up in the directory the job changes to.
	checktest.Want(t, got, check.Review, "/opt/jobs/rel.sh")
	// A directory of the job's PATH that everyone can write to, before
	// the one that holds the program.
	f = checktest.Want(t, got, check.Suspicious, "/opt/atbin")
	if !strings.Contains(f.Title, "PATH of a queued at job of root") {
		t.Errorf("title %q", f.Title)
	}
	checktest.NoneAbout(t, got, check.Info, "bob.sh")
	checktest.NoneAbout(t, got, check.Info, "notexec.sh")
	// The job file of root is root's own: not a finding.
	checktest.NoneAbout(t, got, check.Info, "/var/spool/cron/atjobs/a0000102000000|")
	checktest.NoneAbout(t, got, check.Info, "/usr/bin/nightly")
}

func TestMoreEventHooks(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/modprobe.d/usb.conf", "install usb-storage /opt/mod/on-usb.sh; /sbin/modprobe --ignore-install usb-storage\nblacklist floppy\ninstall cramfs /bin/true\n", 0o644)
	fs.File("/etc/modprobe.d/loose.conf", "blacklist pcspkr\n", 0o666)
	fs.File("/etc/xinetd.d/backup", "service backup\n{\n\tdisable = no\n\tuser = root\n\tserver = /opt/inet/backupd\n\tserver_args = -i\n}\n", 0o644)
	fs.File("/etc/xinetd.d/web", "service web\n{\n\tuser = www-data\n\tserver = /opt/inet/webd\n}\n", 0o644)
	fs.File("/etc/xinetd.d/off", "service off\n{\n\tdisable = yes\n\tuser = root\n\tserver = /opt/inet/offd\n}\n", 0o644)
	fs.File("/etc/inetd.conf", "ident stream tcp wait root /opt/inet/identd identd -i\nftp stream tcp nowait nobody /opt/inet/ftpd ftpd\n", 0o644)
	fs.File("/etc/dpkg/dpkg.cfg.d/hook", "post-invoke=/opt/dpkg/after.sh\n", 0o644)
	fs.File("/etc/dhcp/dhclient-exit-hooks", "/opt/dhcp/lease.sh\n", 0o644)
	fs.File("/etc/NetworkManager/dispatcher.d/pre-up.d/10-x", "#!/bin/sh\n", 0o757)
	fs.File("/etc/networkd-dispatcher/routable.d/50-up", "#!/bin/sh\n/opt/net/up.sh\n", 0o755)
	fs.File("/etc/systemd/system-sleep/resume", "#!/bin/sh\n", 0o755)
	for _, p := range []string{"/opt/mod/on-usb.sh", "/opt/inet/backupd", "/opt/inet/webd", "/opt/inet/offd", "/opt/inet/identd", "/opt/inet/ftpd", "/opt/dpkg/after.sh", "/opt/dhcp/lease.sh", "/opt/net/up.sh", "/sbin/modprobe", "/bin/true"} {
		fs.File(p, "x", 0o755)
	}
	got := run(t, fs, map[string]owner{
		"/opt/mod":                         {deployUID, deployUID},
		"/opt/inet":                        {bobUID, bobUID},
		"/opt/dpkg":                        {aliceUID, aliceUID},
		"/opt/dhcp":                        {wwwUID, wwwUID},
		"/opt/net":                         {wwwUID, wwwUID},
		"/etc/systemd/system-sleep/resume": {deployUID, deployUID},
	})
	f := checktest.Want(t, got, check.Review, "/opt/mod/on-usb.sh")
	if !strings.Contains(f.Evidence["run_by"], "modprobe install usb-storage in /etc/modprobe.d/usb.conf") {
		t.Errorf("run_by %q", f.Evidence["run_by"])
	}
	checktest.Want(t, got, check.Suspicious, "/etc/modprobe.d/loose.conf")
	checktest.Want(t, got, check.Review, "/opt/inet/backupd")
	checktest.Want(t, got, check.Review, "/opt/inet/identd")
	checktest.Want(t, got, check.Review, "/opt/dpkg/after.sh")
	checktest.Want(t, got, check.Review, "/opt/dhcp/lease.sh")
	checktest.Want(t, got, check.Review, "/opt/net/up.sh")
	checktest.Want(t, got, check.Suspicious, "/etc/NetworkManager/dispatcher.d/pre-up.d/10-x")
	checktest.Want(t, got, check.Review, "/etc/systemd/system-sleep/resume")
	for _, p := range []string{"webd", "offd", "ftpd", "/sbin/modprobe", "/bin/true", "usb.conf|"} {
		checktest.NoneAbout(t, got, check.Info, p)
	}
}

// A system with these files as packages install them, all root's: nothing
// to report.
func TestEventSourcesQuiet(t *testing.T) {
	fs := newFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd", Root: "/"})
	liveKernel(fs, "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h")
	fs.File("/usr/lib/udev/rules.d/60-block.rules", "SUBSYSTEM==\"block\", IMPORT{builtin}=\"blkid\", RUN+=\"/usr/lib/udev/hdparm\", PROGRAM=\"scsi_id --export $devnode\", RUN+=\"/bin/sh -c 'echo 1 > /sys$devpath/x'\"\nENV{DM}==\"1\", RUN+=\"$env{DM_SBIN_PATH}/dmsetup info\"\n", 0o644)
	fs.File("/usr/share/dbus-1/system-services/org.freedesktop.hostname1.service", "[D-BUS Service]\nName=org.freedesktop.hostname1\nExec=/bin/false\nUser=root\nSystemdService=dbus-org.freedesktop.hostname1.service\n", 0o644)
	fs.File("/usr/lib/sysctl.d/50-coredump.conf", "kernel.core_pattern=|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n", 0o644)
	fs.File("/usr/lib/binfmt.d/python3.conf", ":python3:M::\\xcb\\x0d\\x0d\\x0a::/usr/bin/python3:\n", 0o644)
	fs.File("/etc/default/grub", "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n", 0o644)
	fs.File("/etc/grub.d/00_header", "#!/bin/sh\n. /usr/share/grub/grub-mkconfig_lib\n", 0o755)
	fs.File("/boot/grub/grub.cfg", "linux /vmlinuz ro quiet\n", 0o600)
	fs.File("/etc/modprobe.d/blacklist.conf", "install cramfs /bin/true\n", 0o644)
	fs.File("/var/spool/cron/atjobs/a0000102000000", atHead+"/usr/bin/systemctl restart nginx\n", 0o700)
	for _, p := range []string{"/usr/lib/udev/hdparm", "/usr/lib/udev/scsi_id", "/bin/sh", "/bin/false", "/bin/true", "/usr/lib/systemd/systemd-coredump", "/usr/bin/python3", "/usr/share/grub/grub-mkconfig_lib", "/usr/bin/systemctl", "/opt/java/jarwrapper", "/opt/java/off", "/opt/live/init", "/sbin/modprobe"} {
		fs.File(p, "x", 0o755)
	}
	chmod(t, fs, "/var/spool/cron/atjobs", 0o770|os.ModeSticky)
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	if len(got) != 0 {
		t.Errorf("want no finding; got:\n%s", checktest.Dump(got))
	}
}
