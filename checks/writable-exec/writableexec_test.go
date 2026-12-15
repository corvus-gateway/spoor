package writableexec

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// In the fake root every file belongs to the test user, which the check
// treats as root (the owner of "/" of an offline tree). Other owners are
// simulated with Check.owners.
const (
	deployUID = 51001
	bobUID    = 51002
	aliceUID  = 51003
	wwwUID    = 33
	webGID    = 52000
	emptyGID  = 53000
)

const passwd = "root:x:0:0:root:/root:/bin/bash\n" +
	"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
	"deploy:x:51001:51001::/home/deploy:/bin/bash\n" +
	"bob:x:51002:52000::/home/bob:/bin/bash\n" +
	"alice:x:51003:51003::/home/alice:/bin/bash\n"

const group = "root:x:0:\nwww-data:x:33:\ndeploy:x:51001:\nweb:x:52000:alice\nempty:x:53000:\nalice:x:51003:\n"

func newFS(t *testing.T) *checktest.FS {
	t.Helper()
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", passwd, 0o644)
	fs.File("/etc/group", group, 0o644)
	fs.Mkdir("/root")
	return fs
}

func chmod(t *testing.T, fs *checktest.FS, p string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(fs.Host(p), m); err != nil {
		t.Fatal(err)
	}
}

// me is the owner the fake root's files really have (counted as root).
func me() owner { return owner{os.Getuid(), os.Getgid()} }

func run(t *testing.T, fs *checktest.FS, owners map[string]owner) []check.Finding {
	t.Helper()
	return checktest.Run(t, Check{owners: owners}, fs.Context())
}

const unit = "[Unit]\nDescription=x\n[Service]\n"

func TestSpringService(t *testing.T) {
	// The case that motivated the check: a hosting panel ran
	// chmod -R 777 on the directory of a root service's script.
	fs := newFS(t)
	fs.File("/etc/systemd/system/spring_x.service", unit+"ExecStart=/bin/bash /var/tmp/springboot/vhost/scripts/x.sh\n[Install]\nWantedBy=multi-user.target\n", 0o644)
	fs.File("/var/tmp/springboot/vhost/scripts/x.sh", "#!/bin/sh\njava -jar app.jar\n", 0o777)
	chmod(t, fs, "/var/tmp", 0o777|os.ModeSticky)
	for _, d := range []string{"/var/tmp/springboot", "/var/tmp/springboot/vhost", "/var/tmp/springboot/vhost/scripts"} {
		chmod(t, fs, d, 0o777)
	}
	got := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/var/tmp/springboot/vhost/scripts/x.sh")
	if !strings.Contains(f.Evidence["run_by"], "spring_x.service ExecStart") {
		t.Errorf("run_by = %q", f.Evidence["run_by"])
	}
	if !strings.Contains(f.Evidence["via"], "/var/tmp/springboot is writable by everyone (drwxrwxrwx)") {
		t.Errorf("via = %q", f.Evidence["via"])
	}
	if !strings.Contains(f.Verify, "namei -l /var/tmp/springboot/vhost/scripts/x.sh") || !strings.Contains(f.Verify, "systemctl cat spring_x.service") {
		t.Errorf("verify = %q", f.Verify)
	}
	if !strings.HasPrefix(f.Title, "Anyone can change /var/tmp/springboot/vhost/scripts/x.sh, which systemd runs as root (spring_x.service)") {
		t.Errorf("title = %q", f.Title)
	}
	if !hasAttack(f, "T1574.010") || !hasAttack(f, "T1543.002") {
		t.Errorf("attack = %v", f.Attack)
	}
	// /var/tmp itself is sticky and the unit file is root's: nothing else.
	if len(got) != 1 {
		t.Errorf("want 1 finding:\n%s", checktest.Dump(got))
	}
}

func hasAttack(f check.Finding, id string) bool {
	for _, a := range f.Attack {
		if a == id {
			return true
		}
	}
	return false
}

func TestAllRootOwnedIsQuiet(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/app.service", unit+"ExecStart=/opt/app/bin/app --serve\nEnvironmentFile=-/etc/default/app\n", 0o644)
	fs.File("/opt/app/bin/app", "x", 0o755)
	fs.File("/etc/default/app", "A=1\n", 0o644)
	fs.File("/etc/crontab", "PATH=/usr/bin:/bin\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n", 0o644)
	fs.File("/etc/cron.daily/logrotate", "#!/bin/sh\n", 0o755)
	fs.File("/etc/profile", "", 0o644)
	fs.File("/etc/profile.d/a.sh", "", 0o644)
	fs.File("/root/.bashrc", "", 0o644)
	fs.File("/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n", 0o644)
	fs.File("/etc/ld.so.conf.d/x.conf", "/usr/local/lib\n", 0o644)
	fs.Mkdir("/usr/local/lib")
	fs.File("/etc/pam.d/sshd", "auth required /lib/security/pam_x.so\n", 0o644)
	fs.File("/lib/security/pam_x.so", "x", 0o644)
	fs.File("/etc/init.d/app", "#!/bin/sh\n", 0o755)
	fs.File("/etc/rc.local", "#!/bin/sh\n/opt/app/bin/app &\nexit 0\n", 0o755)
	fs.File("/usr/bin/run-parts", "x", 0o755)
	got := run(t, fs, nil)
	checktest.None(t, got, check.Info)
}

func TestStickyDirectory(t *testing.T) {
	fs := newFS(t)
	fs.Mkdir("/tmp")
	fs.File("/etc/cron.d/jobs", "* * * * * root /tmp/rootjob.sh\n* * * * * root /tmp/missing.sh\n* * * * * root /tmp/bobs.sh\n", 0o644)
	fs.File("/tmp/rootjob.sh", "x", 0o755)
	fs.File("/tmp/bobs.sh", "x", 0o755)
	chmod(t, fs, "/tmp", 0o777|os.ModeSticky)
	got := run(t, fs, map[string]owner{"/tmp/bobs.sh": {bobUID, bobUID}})
	checktest.NoneAbout(t, got, check.Review, "/tmp/rootjob.sh")
	f := checktest.Want(t, got, check.Suspicious, "/tmp/missing.sh")
	if !strings.HasPrefix(f.Title, "Anyone can create /tmp/missing.sh") || f.Evidence["missing"] != "/tmp/missing.sh" {
		t.Errorf("missing file: %q %v", f.Title, f.Evidence)
	}
	f = checktest.Want(t, got, check.Review, "/tmp/bobs.sh")
	if !strings.Contains(f.Evidence["who_can_write"], "user bob") || strings.Contains(f.Evidence["who_can_write"], "everyone") {
		t.Errorf("who = %q", f.Evidence["who_can_write"])
	}
	if !strings.Contains(f.Evidence["run_by"], "cron /etc/cron.d/jobs line 3") {
		t.Errorf("run_by = %q", f.Evidence["run_by"])
	}
}

func TestSymlinkChain(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/tool.service", unit+"ExecStart=/usr/local/bin/tool\n", 0o644)
	fs.Symlink("/opt/tool/current/tool", "/usr/local/bin/tool")
	fs.Symlink("releases/v2", "/opt/tool/current")
	fs.File("/opt/tool/releases/v2/tool", "x", 0o755)
	got := run(t, fs, map[string]owner{"/opt/tool/releases": {deployUID, deployUID}})
	f := checktest.Want(t, got, check.Review, "/opt/tool/releases/v2/tool")
	if f.Path != "/usr/local/bin/tool" || f.Evidence["resolves_to"] != "/opt/tool/releases/v2/tool" {
		t.Errorf("path %q evidence %v", f.Path, f.Evidence)
	}
	if !strings.Contains(f.Reason, "/opt/tool/releases is owned by deploy") || !strings.HasPrefix(f.Title, "User deploy can change /usr/local/bin/tool") {
		t.Errorf("title %q reason %q", f.Title, f.Reason)
	}

	// A link owned by another user in a shared sticky directory can be
	// replaced by that user.
	fs2 := newFS(t)
	fs2.File("/etc/cron.d/x", "* * * * * root /var/tmp/run\n", 0o644)
	fs2.File("/usr/bin/real", "x", 0o755)
	fs2.Symlink("/usr/bin/real", "/var/tmp/run")
	chmod(t, fs2, "/var/tmp", 0o777|os.ModeSticky)
	got = run(t, fs2, map[string]owner{"/var/tmp/run": {aliceUID, aliceUID}})
	f = checktest.Want(t, got, check.Review, "/usr/bin/real")
	if !strings.Contains(f.Reason, "the link /var/tmp/run is owned by alice") {
		t.Errorf("reason %q", f.Reason)
	}
	// The same link owned by root is safe.
	got = run(t, fs2, nil)
	checktest.None(t, got, check.Info)
}

func TestGroupMembership(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/crontab", "0 * * * * root /srv/app/run.sh\n0 * * * * root /srv/other/run.sh\n", 0o644)
	fs.File("/srv/app/run.sh", "x", 0o755)
	fs.File("/srv/other/run.sh", "x", 0o755)
	chmod(t, fs, "/srv/app", 0o775)
	chmod(t, fs, "/srv/other", 0o775)
	uid := os.Getuid()
	got := run(t, fs, map[string]owner{"/srv/app": {uid, webGID}, "/srv/other": {uid, emptyGID}})
	f := checktest.Want(t, got, check.Review, "/srv/app/run.sh")
	if f.Evidence["who_can_write"] != "group web (members: alice, bob)" {
		t.Errorf("who = %q", f.Evidence["who_can_write"])
	}
	if !strings.HasPrefix(f.Title, "Group web can change /srv/app/run.sh") {
		t.Errorf("title %q", f.Title)
	}
	// A group nobody is in gives nobody anything.
	checktest.NoneAbout(t, got, check.Info, "/srv/other")
}

func TestOwnerInTheMiddle(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/app.service", unit+"ExecStart=/usr/bin/python3 /opt/app/bin/run.py\nExecStartPre=+/opt/pre.sh\n", 0o644)
	fs.File("/opt/app/bin/run.py", "x", 0o644)
	fs.File("/usr/bin/python3", "x", 0o755)
	got := run(t, fs, map[string]owner{"/opt/app": {deployUID, deployUID}})
	f := checktest.Want(t, got, check.Review, "/opt/app/bin/run.py")
	if !strings.Contains(f.Evidence["via"], "/opt/app is owned by deploy") {
		t.Errorf("via %q", f.Evidence["via"])
	}
	if strings.Contains(f.Evidence["via"], "/opt/app/bin ") {
		t.Errorf("only the topmost component should be named: %q", f.Evidence["via"])
	}
	checktest.NoneAbout(t, got, check.Info, "/usr/bin/python3")
}

func TestNonRootUnitsOutOfScope(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/web.service", unit+"User=www-data\nExecStart=/var/www/app/run.sh\nEnvironmentFile=/var/www/app/env\n", 0o644)
	fs.File("/etc/systemd/system/dyn.service", unit+"DynamicUser=yes\nExecStart=/var/www/app/dyn.sh\n", 0o644)
	fs.File("/etc/systemd/system/plus.service", unit+"User=www-data\nExecStartPre=+/var/www/app/pre.sh\nExecStart=/var/www/app/main.sh\n", 0o644)
	for _, p := range []string{"/var/www/app/run.sh", "/var/www/app/env", "/var/www/app/dyn.sh", "/var/www/app/pre.sh", "/var/www/app/main.sh"} {
		fs.File(p, "x", 0o755)
	}
	got := run(t, fs, map[string]owner{"/var/www/app": {wwwUID, wwwUID}})
	for _, p := range []string{"run.sh", "/env", "dyn.sh", "main.sh"} {
		checktest.NoneAbout(t, got, check.Info, p)
	}
	// "+" runs the command with full privileges despite User=.
	f := checktest.Want(t, got, check.Review, "/var/www/app/pre.sh")
	if !strings.Contains(f.Evidence["who_can_write"], "user www-data") {
		t.Errorf("who %q", f.Evidence["who_can_write"])
	}

	// A drop-in that sets User=root brings the unit back in scope.
	fs.File("/etc/systemd/system/web.service.d/override.conf", "[Service]\nUser=root\n", 0o644)
	got = run(t, fs, map[string]owner{"/var/www/app": {wwwUID, wwwUID}})
	checktest.Want(t, got, check.Review, "/var/www/app/run.sh")
	checktest.Want(t, got, check.Review, "/var/www/app/env")
}

func TestUnitFileAndDropinWritable(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/web.service", unit+"User=www-data\nExecStart=/usr/bin/web\n", 0o666)
	got := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/etc/systemd/system/web.service")
	if !strings.Contains(f.Title, "which systemd reads to start web.service") {
		t.Errorf("title %q", f.Title)
	}
}

func TestRootCrontabs(t *testing.T) {
	fs := newFS(t)
	fs.File("/var/spool/cron/crontabs/root", "# DO NOT EDIT\n0 3 * * * /opt/x/backup.sh >/var/log/backup.log 2>&1\n", 0o600)
	fs.File("/var/spool/cron/crontabs/alice", "0 3 * * * /opt/x/alice.sh\n", 0o600)
	fs.File("/opt/x/backup.sh", "x", 0o755)
	fs.File("/opt/x/alice.sh", "x", 0o755)
	fs.File("/etc/cron.d/app", "*/5 * * * * www-data /opt/x/web.sh\n@daily root nice /usr/bin/python3 /opt/x/clean.py %arg\n", 0o644)
	fs.File("/opt/x/web.sh", "x", 0o755)
	fs.File("/opt/x/clean.py", "x", 0o644)
	fs.File("/usr/bin/python3", "x", 0o755)
	chmod(t, fs, "/opt/x", 0o777)
	got := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/opt/x/backup.sh")
	if !strings.Contains(f.Evidence["run_by"], "/var/spool/cron/crontabs/root") || !strings.Contains(f.Verify, "crontab -l -u root") {
		t.Errorf("run_by %q verify %q", f.Evidence["run_by"], f.Verify)
	}
	checktest.Want(t, got, check.Suspicious, "/opt/x/clean.py")
	checktest.NoneAbout(t, got, check.Info, "alice.sh")
	checktest.NoneAbout(t, got, check.Info, "web.sh")
	checktest.NoneAbout(t, got, check.Info, "/var/log")
}

func TestCronScriptDir(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/cron.daily/backup", "#!/bin/sh\n", 0o777)
	fs.File("/etc/cron.daily/old~", "#!/bin/sh\n", 0o777)
	got := run(t, fs, nil)
	checktest.Want(t, got, check.Suspicious, "/etc/cron.daily/backup")
	checktest.NoneAbout(t, got, check.Info, "old~")
	chmod(t, fs, "/etc/cron.daily", 0o777)
	chmod(t, fs, "/etc/cron.daily/backup", 0o755)
	got = run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/etc/cron.daily|")
	if !strings.Contains(f.Title, "whose scripts cron runs as root daily") {
		t.Errorf("title %q", f.Title)
	}
}

func TestLinkerAndLibraryDirs(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n", 0o644)
	fs.File("/etc/ld.so.conf.d/app.conf", "# app\n/opt/applib\n", 0o644)
	fs.Mkdir("/opt/applib")
	chmod(t, fs, "/opt/applib", 0o777)
	fs.File("/etc/ld.so.preload", "/usr/lib/libfast.so\n", 0o644)
	fs.File("/usr/lib/libfast.so", "x", 0o644)
	got := run(t, fs, map[string]owner{"/usr/lib/libfast.so": {deployUID, deployUID}})
	f := checktest.Want(t, got, check.Suspicious, "/opt/applib")
	if !strings.Contains(f.Reason, "Root uses what is in this directory automatically (library directory in /etc/ld.so.conf.d/app.conf)") || !hasAttack(f, "T1574.006") {
		t.Errorf("reason %q attack %v", f.Reason, f.Attack)
	}
	checktest.Want(t, got, check.Review, "/usr/lib/libfast.so")
}

func TestShellFilesAndRootHome(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/profile.d/proxy.sh", "export A=1\n", 0o666)
	chmod(t, fs, "/root", 0o777)
	got := run(t, fs, nil)
	checktest.Want(t, got, check.Suspicious, "/etc/profile.d/proxy.sh")
	f := checktest.Want(t, got, check.Suspicious, "/root/.bashrc")
	if !strings.Contains(f.Title, "can create /root/.bashrc") {
		t.Errorf("title %q", f.Title)
	}
}

func TestInitPamSudo(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/init.d/legacy", "#!/bin/sh\n", 0o757)
	fs.File("/etc/rc.local", "#!/bin/sh -e\n/usr/local/sbin/boot.sh start\nexit 0\n", 0o755)
	fs.File("/usr/local/sbin/boot.sh", "x", 0o755)
	fs.File("/etc/pam.d/sshd", "auth required /opt/pam/pam_corp.so\nsession optional pam_exec.so /bin/sh /opt/pam/login.sh\n", 0o644)
	fs.File("/opt/pam/pam_corp.so", "x", 0o644)
	fs.File("/opt/pam/login.sh", "x", 0o755)
	fs.File("/etc/sudoers", "root ALL=(ALL) ALL\ndeploy ALL=(root) NOPASSWD: /home/deploy/restart.sh\n", 0o440)
	fs.File("/home/deploy/restart.sh", "x", 0o755)
	got := run(t, fs, map[string]owner{
		"/usr/local/sbin/boot.sh": {aliceUID, aliceUID},
		"/opt/pam":                {bobUID, bobUID},
		"/home/deploy":            {deployUID, deployUID},
	})
	checktest.Want(t, got, check.Suspicious, "/etc/init.d/legacy")
	f := checktest.Want(t, got, check.Review, "/usr/local/sbin/boot.sh")
	if !strings.Contains(f.Title, "which /etc/rc.local runs as root at every boot") {
		t.Errorf("title %q", f.Title)
	}
	checktest.Want(t, got, check.Review, "/opt/pam/pam_corp.so")
	checktest.Want(t, got, check.Review, "/opt/pam/login.sh")
	f = checktest.Want(t, got, check.Review, "/home/deploy/restart.sh")
	if !strings.Contains(f.Title, "which deploy may run as root with sudo without a password") || !hasAttack(f, "T1548.003") {
		t.Errorf("title %q attack %v", f.Title, f.Attack)
	}
}

func TestModifiedAfterSource(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/cron.d/job", "* * * * * root /opt/job.sh\n", 0o644)
	fs.File("/opt/job.sh", "x", 0o755)
	fs.Chtime("/etc/cron.d/job", time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	fs.Chtime("/opt/job.sh", time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	got := run(t, fs, map[string]owner{"/opt/job.sh": {deployUID, deployUID}})
	f := checktest.Want(t, got, check.Review, "/opt/job.sh")
	if f.Evidence["modified"] != "2026-06-01T00:00:00Z" || f.Evidence["modified_after"] != "/etc/cron.d/job" || !strings.Contains(f.Reason, "after /etc/cron.d/job") {
		t.Errorf("evidence %v reason %q", f.Evidence, f.Reason)
	}
}

func TestPackageMentioned(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/cron.d/job", "* * * * * root /usr/lib/tool/job\n", 0o644)
	fs.File("/usr/lib/tool/job", "x", 0o777)
	fs.Owned("/usr/lib/tool/job", "tool", "")
	got := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/usr/lib/tool/job")
	if f.Evidence["package"] != "tool" || !strings.Contains(f.Reason, "belongs to package tool") {
		t.Errorf("evidence %v reason %q", f.Evidence, f.Reason)
	}
}

func TestUnreadableIsNotClean(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	fs := newFS(t)
	fs.File("/etc/cron.d/job", "* * * * * root /srv/locked/job.sh\n", 0o644)
	fs.File("/srv/locked/job.sh", "x", 0o777)
	chmod(t, fs, "/srv/locked", 0)
	defer chmod(t, fs, "/srv/locked", 0o755)
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	checktest.None(t, got, check.Info)
	found := false
	for _, n := range ctx.Notes() {
		if strings.Contains(n, "could not look at") && strings.Contains(n, "/srv/locked/job.sh") {
			found = true
		}
	}
	if !found {
		t.Errorf("want a note about the unreadable path; notes: %v", ctx.Notes())
	}
}

func TestVerifyQuoted(t *testing.T) {
	fs := newFS(t)
	weird := "/opt/a b;id/run.sh"
	fs.File("/etc/systemd/system/w.service", unit+"ExecStart=\"/opt/a b;id/run.sh\"\n", 0o644)
	fs.File(weird, "x", 0o777)
	got := run(t, fs, nil)
	checktest.Want(t, got, check.Suspicious, weird)
	if checktest.VerifyQuoted(t, got, "a b;id") == 0 {
		t.Error("Verify does not mention the path")
	}
}

func TestParseACL(t *testing.T) {
	entry := func(tag, perm uint16, id uint32) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint16(b, tag)
		binary.LittleEndian.PutUint16(b[2:], perm)
		binary.LittleEndian.PutUint32(b[4:], id)
		return b
	}
	b := []byte{2, 0, 0, 0}
	b = append(b, entry(aclUserObj, 7, 0xffffffff)...)
	b = append(b, entry(aclUser, 7, 1001)...)
	b = append(b, entry(aclGroupObj, 5, 0xffffffff)...)
	b = append(b, entry(aclGroup, 2, 2000)...)
	b = append(b, entry(aclMask, 7, 0xffffffff)...)
	b = append(b, entry(aclOther, 5, 0xffffffff)...)
	a := parseACL(b)
	if a == nil || len(a.users) != 1 || a.users[0].id != 1001 || len(a.groups) != 1 || a.groupObj != 5 || !a.maskAllows() {
		t.Fatalf("parseACL = %+v", a)
	}
	b[len(b)-16+2] = 5 // mask r-x: named entries cannot write
	if a := parseACL(b); a == nil || a.maskAllows() {
		t.Errorf("mask r-x: %+v", a)
	}
	if parseACL([]byte{2, 0, 0, 0, 1}) != nil || parseACL(nil) != nil {
		t.Error("malformed ACL accepted")
	}
}

func TestSplitShell(t *testing.T) {
	fs := newFS(t)
	fs.File("/usr/bin/run-parts", "x", 0o755)
	c := newCollector(fs.Context())
	got := c.programs(`test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; } 2>&1 >/var/log/x; /bin/sh -c '/opt/inline --x' | /usr/bin/logger "a;b"`, []string{"/usr/bin"})
	want := []string{"/usr/bin/run-parts", "/bin/sh", "/opt/inline", "/usr/bin/logger"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("programs = %q, want %q", got, want)
	}
}

func TestGroupOfOnlyRootIsQuiet(t *testing.T) {
	// A group whose only member is root (or another uid 0 account) gives
	// nobody but root anything.
	fs := newFS(t)
	fs.File("/etc/group", group+"ops:x:54000:root\nmixed:x:54001:root,alice\n", 0o644)
	fs.File("/etc/crontab", "0 * * * * root /opt/ops/run.sh\n0 * * * * root /opt/mixed/run.sh\n", 0o644)
	fs.File("/opt/ops/run.sh", "x", 0o755)
	fs.File("/opt/mixed/run.sh", "x", 0o755)
	chmod(t, fs, "/opt/ops", 0o775)
	chmod(t, fs, "/opt/mixed", 0o775)
	uid := os.Getuid()
	got := run(t, fs, map[string]owner{"/opt/ops": {uid, 54000}, "/opt/mixed": {uid, 54001}})
	checktest.NoneAbout(t, got, check.Info, "/opt/ops")
	f := checktest.Want(t, got, check.Review, "/opt/mixed/run.sh")
	if f.Evidence["who_can_write"] != "group mixed (members: alice)" {
		t.Errorf("who = %q", f.Evidence["who_can_write"])
	}
}

func TestOwnerWithoutAccount(t *testing.T) {
	// An archive unpacked as root keeps the uid of whoever built it; no
	// account has that uid, so nobody can use it today. Say so plainly
	// and keep it below Review.
	fs := newFS(t)
	fs.File("/etc/systemd/system/node.service", unit+"ExecStart=/opt/node-v20/bin/node /opt/app/app.js\n", 0o644)
	fs.File("/opt/node-v20/bin/node", "x", 0o755)
	fs.File("/opt/app/app.js", "x", 0o644)
	got := run(t, fs, map[string]owner{"/opt/node-v20": {4242, 4242}})
	checktest.NoneAbout(t, got, check.Review, "/opt/node-v20")
	f := checktest.Want(t, got, check.Info, "/opt/node-v20/bin/node")
	if !strings.HasPrefix(f.Title, "Uid 4242 (no account) can change /opt/node-v20/bin/node") {
		t.Errorf("title %q", f.Title)
	}
	if !strings.Contains(f.Reason, "No account on this server has uid 4242") {
		t.Errorf("reason %q", f.Reason)
	}
	if !strings.Contains(f.Benign, "archive") {
		t.Errorf("benign %q", f.Benign)
	}
}

func TestMissingFileWording(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/app.service", unit+"ExecStart=/usr/bin/true\nEnvironmentFile=-/tmp/app.conf\n", 0o644)
	fs.File("/usr/bin/true", "x", 0o755)
	fs.Mkdir("/tmp")
	chmod(t, fs, "/tmp", 0o777|os.ModeSticky)
	got := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/tmp/app.conf")
	if !strings.Contains(f.Reason, "if it existed") || !strings.Contains(f.Reason, "whoever can create it") {
		t.Errorf("reason %q", f.Reason)
	}
}

func TestVerifyShowsACL(t *testing.T) {
	// namei and ls do not show ACL entries; the check command must, or
	// the admin cannot see why the finding was made.
	fs := newFS(t)
	ctx := fs.Context()
	nm := loadNames(ctx.Root)
	tg := &target{path: "/opt/acl/a.sh", srcs: []source{{role: ", which cron runs as root", desc: "cron /etc/cron.d/acl line 1", verify: "cat /etc/cron.d/acl"}}}
	r := result{final: "/opt/acl/a.sh", grants: []grant{{kind: kindUser, id: deployUID, via: "/opt/acl/a.sh", how: "/opt/acl/a.sh has an ACL entry letting user deploy write", acl: true}}}
	f := finding(ctx, nm, tg, r)
	if !strings.Contains(f.Verify, "getfacl /opt/acl/a.sh") {
		t.Errorf("verify = %q", f.Verify)
	}
	if f.Severity != check.Review {
		t.Errorf("severity = %v", f.Severity)
	}
}

func TestWritableDirIsOneFinding(t *testing.T) {
	// One "chmod 777 /etc/cron.daily" is one thing to fix: the scripts in
	// it are named in the directory's finding, not reported one by one.
	fs := newFS(t)
	fs.File("/etc/cron.daily/apt", "#!/bin/sh\n", 0o755)
	fs.File("/etc/cron.daily/logrotate", "#!/bin/sh\n", 0o755)
	fs.File("/etc/cron.daily/own", "#!/bin/sh\n", 0o755)
	fs.Owned("/etc/cron.daily/apt", "apt", "")
	chmod(t, fs, "/etc/cron.daily", 0o777)
	// a script that is also writable on its own keeps its own finding
	got := run(t, fs, map[string]owner{"/etc/cron.daily/own": {deployUID, deployUID}})
	f := checktest.Want(t, got, check.Suspicious, "/etc/cron.daily|")
	if f.Evidence["files_inside"] != "/etc/cron.daily/apt, /etc/cron.daily/logrotate" || !strings.Contains(f.Reason, "Root also uses 2 file(s) in it") {
		t.Errorf("evidence %v reason %q", f.Evidence, f.Reason)
	}
	checktest.NoneAbout(t, got, check.Info, "/etc/cron.daily/apt")
	checktest.NoneAbout(t, got, check.Info, "/etc/cron.daily/logrotate")
	checktest.Want(t, got, check.Suspicious, "/etc/cron.daily/own")
	if len(got) != 2 {
		t.Errorf("want 2 findings:\n%s", checktest.Dump(got))
	}
}

func TestPackageSentenceOnlyForTheFilesOwnMode(t *testing.T) {
	// When a directory above a package file is what is writable, the
	// package did nothing wrong: do not suggest reporting it.
	fs := newFS(t)
	fs.File("/etc/cron.d/job", "* * * * * root /opt/tool/job\n", 0o644)
	fs.File("/opt/tool/job", "x", 0o755)
	fs.Owned("/opt/tool/job", "tool", "")
	chmod(t, fs, "/opt/tool", 0o777)
	got := run(t, fs, nil)
	f := checktest.Want(t, got, check.Suspicious, "/opt/tool/job")
	if f.Evidence["package"] != "tool" || strings.Contains(f.Reason, "maintainers") {
		t.Errorf("evidence %v reason %q", f.Evidence, f.Reason)
	}
}
