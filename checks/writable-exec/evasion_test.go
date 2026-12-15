package writableexec

import (
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// Root-run paths an intruder with a non-root foothold would look for, and
// that a simple "program of the Exec line" reading misses.

func TestInlineShellRunsEveryCommand(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/a.service", unit+"ExecStart=/bin/sh -c \"/usr/bin/true && /opt/app/run.sh; /opt/app/after.sh\"\n", 0o644)
	fs.File("/etc/cron.d/b", "* * * * * root bash -c 'cd /tmp; /opt/app/cron.sh'\n", 0o644)
	fs.File("/usr/bin/true", "x", 0o755)
	fs.File("/usr/bin/bash", "x", 0o755)
	for _, p := range []string{"/opt/app/run.sh", "/opt/app/after.sh", "/opt/app/cron.sh"} {
		fs.File(p, "x", 0o755)
	}
	got := run(t, fs, map[string]owner{"/opt/app": {deployUID, deployUID}})
	for _, p := range []string{"/opt/app/run.sh", "/opt/app/after.sh", "/opt/app/cron.sh"} {
		checktest.Want(t, got, check.Review, p)
	}
}

func TestWrappers(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/crontab", "PATH=/usr/bin:/bin\n"+
		"* * * * * root flock -n /run/x.lock /opt/job/flock.sh\n"+
		"* * * * * root /usr/bin/flock -w 10 /run/y.lock -c '/opt/job/flockc.sh --now'\n"+
		"* * * * * root timeout -k 5 1h /opt/job/timeout.sh\n"+
		"* * * * * root nice -n 10 ionice -c3 /opt/job/nice.sh\n"+
		"* * * * * root sudo -u deploy /opt/job/asdeploy.sh\n"+
		"* * * * * root su -c '/opt/job/su.sh' root\n"+
		"* * * * * root runuser -u www-data -- /opt/job/asweb.sh\n"+
		"* * * * * root . /opt/job/env.sh; /usr/bin/true\n"+
		"* * * * * root run-parts --report /opt/job/parts\n", 0o644)
	for _, p := range []string{"/usr/bin/flock", "/usr/bin/timeout", "/usr/bin/nice", "/usr/bin/ionice", "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/runuser", "/usr/bin/true", "/usr/bin/run-parts"} {
		fs.File(p, "x", 0o755)
	}
	for _, p := range []string{"flock.sh", "flockc.sh", "timeout.sh", "nice.sh", "asdeploy.sh", "su.sh", "asweb.sh", "env.sh", "parts/hourly"} {
		fs.File("/opt/job/"+p, "#!/bin/sh\n", 0o755)
	}
	got := run(t, fs, map[string]owner{"/opt/job": {bobUID, bobUID}})
	for _, p := range []string{"flock.sh", "flockc.sh", "timeout.sh", "nice.sh", "su.sh", "env.sh", "parts"} {
		checktest.Want(t, got, check.Review, "/opt/job/"+p)
	}
	// Commands run as another user are not root's.
	checktest.NoneAbout(t, got, check.Info, "asdeploy.sh")
	checktest.NoneAbout(t, got, check.Info, "asweb.sh")
	// The lock files are not programs.
	checktest.NoneAbout(t, got, check.Info, ".lock")
}

func TestRelativeScripts(t *testing.T) {
	fs := newFS(t)
	// WorkingDirectory= plus an interpreter with a relative script.
	fs.File("/etc/systemd/system/node.service", unit+"WorkingDirectory=/srv/web\nExecStart=/usr/bin/node server.js\n", 0o644)
	fs.File("/srv/web/server.js", "x", 0o644)
	// The Laravel scheduler line, as root.
	fs.File("/etc/cron.d/laravel", "PATH=/usr/bin:/bin\n* * * * * root cd /var/www/app && php artisan schedule:run >> /dev/null 2>&1\n", 0o644)
	fs.File("/usr/bin/php", "x", 0o755)
	fs.File("/usr/bin/node", "x", 0o755)
	fs.File("/var/www/app/artisan", "x", 0o644)
	got := run(t, fs, map[string]owner{"/srv/web": {deployUID, deployUID}, "/var/www/app": {wwwUID, wwwUID}})
	checktest.Want(t, got, check.Review, "/srv/web/server.js")
	f := checktest.Want(t, got, check.Review, "/var/www/app/artisan")
	if !strings.Contains(f.Evidence["who_can_write"], "user www-data") {
		t.Errorf("who %q", f.Evidence["who_can_write"])
	}
}

func TestFollowsShellScripts(t *testing.T) {
	fs := newFS(t)
	// A root-owned cron script that calls a script someone else owns.
	fs.File("/etc/cron.daily/backup", "#!/bin/sh\nset -e\n/opt/backup/do.sh --all\n", 0o755)
	fs.File("/opt/backup/do.sh", "x", 0o755)
	// An init script that starts a daemon named in a variable.
	fs.File("/etc/init.d/appd", "#!/bin/sh\nNAME=appd\nDAEMON=/opt/$NAME/bin/$NAME\n. /lib/lsb/init-functions\ncase \"$1\" in\nstart)\n  start-stop-daemon --start --quiet --exec $DAEMON -- -d\n  ;;\nesac\n", 0o755)
	fs.File("/lib/lsb/init-functions", "log_x() { :; }\n", 0o644)
	fs.File("/opt/appd/bin/appd", "x", 0o755)
	// A root service whose root-owned script sources an env file the
	// deploy user owns.
	fs.File("/etc/systemd/system/s.service", unit+"ExecStart=/usr/local/sbin/start-s\n", 0o644)
	fs.File("/usr/local/sbin/start-s", "#!/bin/bash\nsource /home/deploy/s.env\nexec /usr/bin/s\n", 0o755)
	fs.File("/home/deploy/s.env", "A=1\n", 0o644)
	// Heredoc bodies are data, not commands.
	fs.File("/etc/cron.daily/report", "#!/bin/sh\ncat <<EOF\n/opt/backup/notrun.sh\nEOF\n", 0o755)
	fs.File("/opt/backup/notrun.sh", "x", 0o755)
	// Python is not shell: not followed.
	fs.File("/etc/cron.daily/py", "#!/usr/bin/python3\nimport os\n/opt/backup/python.sh\n", 0o755)
	fs.File("/opt/backup/python.sh", "x", 0o755)
	got := run(t, fs, map[string]owner{"/opt/backup": {deployUID, deployUID}, "/opt/appd": {deployUID, deployUID}, "/home/deploy": {deployUID, deployUID}})
	f := checktest.Want(t, got, check.Review, "/opt/backup/do.sh")
	if !strings.Contains(f.Evidence["run_by"], "/etc/cron.daily/backup") {
		t.Errorf("run_by %q", f.Evidence["run_by"])
	}
	checktest.Want(t, got, check.Review, "/opt/appd/bin/appd")
	checktest.Want(t, got, check.Review, "/home/deploy/s.env")
	checktest.NoneAbout(t, got, check.Info, "notrun.sh")
	checktest.NoneAbout(t, got, check.Info, "python.sh")
}

func TestCrontabShellAndPath(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/crontab", "SHELL=/opt/sh/mysh\nBASH_ENV=/opt/sh/env\nPATH=/opt/tools:/usr/bin:/bin\n0 * * * * root backup\n", 0o644)
	fs.File("/usr/bin/backup", "x", 0o755)
	fs.File("/opt/sh/mysh", "x", 0o755)
	fs.File("/opt/sh/env", "x", 0o644)
	fs.Mkdir("/opt/tools")
	got := run(t, fs, map[string]owner{"/opt/sh": {deployUID, deployUID}, "/opt/tools": {deployUID, deployUID}})
	checktest.Want(t, got, check.Review, "/opt/sh/mysh")
	checktest.Want(t, got, check.Review, "/opt/sh/env")
	// A directory root's cron jobs search before /usr/bin: whoever owns
	// it can shadow "backup".
	f := checktest.Want(t, got, check.Review, "/opt/tools")
	if !strings.Contains(f.Title, "PATH") {
		t.Errorf("title %q", f.Title)
	}
}

func TestRootPath(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/environment", "PATH=\"/opt/bin:/usr/local/sbin:/usr/bin\"\n", 0o644)
	fs.Mkdir("/opt/bin")
	fs.Mkdir("/usr/local/sbin")
	fs.File("/etc/login.defs", "ENV_SUPATH\tPATH=/opt/su:/usr/sbin:/usr/bin\n", 0o644)
	fs.Mkdir("/opt/su")
	got := run(t, fs, map[string]owner{"/opt/bin": {deployUID, deployUID}, "/opt/su": {aliceUID, aliceUID}})
	checktest.Want(t, got, check.Review, "/opt/bin")
	checktest.Want(t, got, check.Review, "/opt/su")
	checktest.NoneAbout(t, got, check.Info, "/usr/local/sbin")
}

func TestUIDZeroAlias(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/passwd", passwd+"toor:x:0:0::/root:/bin/sh\n", 0o644)
	fs.File("/etc/systemd/system/t.service", unit+"User=toor\nExecStart=/opt/t/run\n", 0o644)
	fs.File("/etc/cron.d/t", "* * * * * toor /opt/t/cron\n", 0o644)
	fs.File("/var/spool/cron/crontabs/toor", "* * * * * /opt/t/user\n", 0o600)
	for _, p := range []string{"/opt/t/run", "/opt/t/cron", "/opt/t/user"} {
		fs.File(p, "x", 0o755)
	}
	got := run(t, fs, map[string]owner{"/opt/t": {deployUID, deployUID}})
	for _, p := range []string{"/opt/t/run", "/opt/t/cron", "/opt/t/user"} {
		checktest.Want(t, got, check.Review, p)
	}
}

func TestUnitEnvironment(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system/e.service", unit+"Environment=\"LD_PRELOAD=/opt/lib/hook.so\" A=1\nEnvironmentFile=/etc/default/e\nExecStart=/usr/bin/e\n", 0o644)
	fs.File("/etc/default/e", "# x\nexport BASH_ENV=/opt/lib/bashenv\nLD_LIBRARY_PATH=/opt/libdir\n", 0o644)
	fs.File("/usr/bin/e", "x", 0o755)
	fs.File("/opt/lib/hook.so", "x", 0o644)
	fs.File("/opt/lib/bashenv", "x", 0o644)
	fs.Mkdir("/opt/libdir")
	got := run(t, fs, map[string]owner{"/opt/lib": {deployUID, deployUID}, "/opt/libdir": {bobUID, bobUID}})
	checktest.Want(t, got, check.Review, "/opt/lib/hook.so")
	checktest.Want(t, got, check.Review, "/opt/lib/bashenv")
	checktest.Want(t, got, check.Review, "/opt/libdir")
}

func TestMoreRootRunDirectories(t *testing.T) {
	fs := newFS(t)
	fs.File("/etc/systemd/system-generators/gen", "#!/bin/sh\n", 0o755)
	fs.Mkdir("/etc/systemd/system/ssh.service.d")
	fs.File("/etc/update-motd.d/50-x", "#!/bin/sh\n", 0o755)
	fs.File("/usr/lib/systemd/system-shutdown/s", "#!/bin/sh\n", 0o755)
	fs.File("/etc/logrotate.d/app", "/var/log/app.log {\n postrotate\n  /opt/rot/hook.sh\n endscript\n}\n", 0o644)
	fs.File("/opt/rot/hook.sh", "x", 0o755)
	got := run(t, fs, map[string]owner{
		"/etc/systemd/system-generators/gen": {deployUID, deployUID},
		"/etc/systemd/system/ssh.service.d":  {deployUID, deployUID},
		"/etc/update-motd.d":                 {wwwUID, wwwUID},
		"/usr/lib/systemd/system-shutdown/s": {bobUID, bobUID},
		"/etc/logrotate.d/app":               {aliceUID, aliceUID},
		"/opt/rot":                           {deployUID, deployUID},
	})
	checktest.Want(t, got, check.Review, "/etc/systemd/system-generators/gen")
	checktest.Want(t, got, check.Review, "/etc/systemd/system/ssh.service.d")
	checktest.Want(t, got, check.Review, "/etc/update-motd.d")
	checktest.Want(t, got, check.Review, "/usr/lib/systemd/system-shutdown/s")
	checktest.Want(t, got, check.Review, "/etc/logrotate.d/app")
	checktest.Want(t, got, check.Review, "/opt/rot/hook.sh")
}

func TestRealisticScriptsQuiet(t *testing.T) {
	// Following scripts must not invent paths: a typical init script and
	// cron script, all root-owned, give nothing.
	fs := newFS(t)
	fs.File("/etc/init.d/nginx", `#!/bin/sh
### BEGIN INIT INFO
# Provides:	  nginx
### END INIT INFO
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
DAEMON=/usr/sbin/nginx
NAME=nginx
[ -x "$DAEMON" ] || exit 0
[ -r /etc/default/nginx ] && . /etc/default/nginx
. /lib/lsb/init-functions
start_nginx() {
	start-stop-daemon --start --quiet --pidfile $PID --exec $DAEMON -- $DAEMON_OPTS 2>/dev/null || return 2
}
case "$1" in
	start)
		log_daemon_msg "Starting $DESC" "$NAME"
		start_nginx
		;;
	*)
		echo "Usage: $NAME {start|stop}" >&2
		exit 3
		;;
esac
`, 0o755)
	fs.File("/usr/sbin/nginx", "x", 0o755)
	fs.File("/lib/lsb/init-functions", "x() { :; }\n", 0o644)
	fs.File("/etc/cron.daily/apt-compat", "#!/bin/sh\nset -e\nif [ -d /run/systemd/system ]; then\n    exit 0\nfi\nexec /usr/lib/apt/apt.systemd.daily\n", 0o755)
	fs.File("/usr/lib/apt/apt.systemd.daily", "#!/bin/sh\n", 0o755)
	got := run(t, fs, nil)
	checktest.None(t, got, check.Info)
}
