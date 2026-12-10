package proclocation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// distroProcesses adds the processes of a typical Debian server with
// nginx, php-fpm, sshd and cron, plus kernel threads.
func distroProcesses(fs *checktest.FS) {
	for _, p := range []struct{ path, pkg string }{
		{"/usr/lib/systemd/systemd", "systemd"},
		{"/usr/lib/systemd/systemd-journald", "systemd"},
		{"/usr/sbin/sshd", "openssh-server"},
		{"/usr/sbin/cron", "cron"},
		{"/usr/sbin/nginx", "nginx-core"},
		{"/usr/sbin/php-fpm8.2", "php8.2-fpm"},
		{"/usr/bin/python3.11", "python3.11-minimal"},
		{"/usr/bin/dash", "dash"},
		{"/usr/bin/bash", "bash"},
		{"/usr/bin/perl", "perl-base"},
		{"/usr/libexec/platform-python3.9", "platform-python"},
		{"/usr/sbin/watchdog", "watchdog"},
	} {
		fs.File(p.path, "ELF", 0o755).Owned(p.path, p.pkg, "")
	}
	fs.File("/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "#!/usr/bin/python3\n", 0o755)
	procs := []checktest.FakeProcess{
		{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd"},
		{PID: 2, Comm: "kthreadd"},
		{PID: 3, PPID: 2, Comm: "rcu_gp"},
		{PID: 10, PPID: 2, Comm: "kworker/0:1-events"},
		{PID: 11, PPID: 2, Comm: "ksoftirqd/0"},
		{PID: 12, PPID: 2, Comm: "migration/0"},
		{PID: 200, PPID: 1, Comm: "systemd-journal", Cmdline: []string{"/lib/systemd/systemd-journald"}, Exe: "/usr/lib/systemd/systemd-journald"},
		{PID: 300, PPID: 1, Comm: "sshd", Cmdline: []string{"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"}, Exe: "/usr/sbin/sshd"},
		{PID: 301, PPID: 1, Comm: "cron", Cmdline: []string{"/usr/sbin/cron", "-f"}, Exe: "/usr/sbin/cron"},
		{PID: 302, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"}, Exe: "/usr/sbin/nginx"},
		{PID: 303, PPID: 302, UID: 33, Comm: "nginx", Cmdline: []string{"nginx: worker process"}, Exe: "/usr/sbin/nginx"},
		{PID: 304, PPID: 1, Comm: "php-fpm8.2", Cmdline: []string{"php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"}, Exe: "/usr/sbin/php-fpm8.2"},
		{PID: 305, PPID: 1, Comm: "unattended-upgr", Cmdline: []string{"/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal"}, Exe: "/usr/bin/python3.11"},
		{PID: 306, PPID: 300, Comm: "bash", Cmdline: []string{"-bash"}, Exe: "/usr/bin/bash", Cwd: "/tmp"},
		{PID: 307, PPID: 306, Comm: "sh", Cmdline: []string{"sh", "-c", "/tmp/build/run.sh"}, Exe: "/usr/bin/dash", Cwd: "/tmp"},
		{PID: 308, PPID: 1, Comm: "tuned", Cmdline: []string{"/usr/libexec/platform-python", "-Es", "/usr/sbin/tuned", "-l", "-P"}, Exe: "/usr/libexec/platform-python3.9"},
		{PID: 309, PPID: 1, Comm: "watchdog", Cmdline: []string{"/usr/sbin/watchdog"}, Exe: "/usr/sbin/watchdog"},
		{PID: 310, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "-W", "ignore", "-m", "http.server"}, Exe: "/usr/bin/python3.11", Cwd: "/tmp"},
		{PID: 311, PPID: 1, Comm: "node", Cmdline: []string{"/root/.vscode-server/bin/abc/node", "/root/.vscode-server/bin/abc/out/server-main.js"}, Exe: "/root/.vscode-server/bin/abc/node"},
		{PID: 312, PPID: 1, Comm: "postgres", Cmdline: []string{"postgres: 15/main: checkpointer "}, Exe: "/usr/lib/postgresql/15/bin/postgres"},
		{PID: 313, PPID: 1, Comm: "celery", Cmdline: []string{"[celeryd: celery@web1:MainProcess] -active- (worker)"}, Exe: "/usr/bin/python3.11"},
	}
	fs.File("/usr/lib/postgresql/15/bin/postgres", "ELF", 0o755).Owned("/usr/lib/postgresql/15/bin/postgres", "postgresql-15", "")
	for _, p := range procs {
		fs.Process(p)
	}
}

func TestDistroDefaultsQuiet(t *testing.T) {
	fs := checktest.NewFS(t)
	distroProcesses(fs)
	got := checktest.Run(t, Check{}, fs.Context())
	if len(got) != 0 {
		t.Errorf("want no findings on a distro process list, got:\n%s", checktest.Dump(got))
	}
}

func TestMalicious(t *testing.T) {
	fs := checktest.NewFS(t)
	distroProcesses(fs)
	fs.File("/tmp/.x/script.py", "import socket", 0o644)
	fs.File("/var/tmp/x.sh", "#!/bin/sh\n", 0o755)
	fs.File("/usr/bin/sysupdate", "ELF miner", 0o755)
	for _, p := range []checktest.FakeProcess{
		{PID: 1000, PPID: 1, Comm: "kdevtmpfsi", Cmdline: []string{"/tmp/kdevtmpfsi"}, Exe: "/tmp/kdevtmpfsi"},
		{PID: 1001, PPID: 1, Comm: "x", Cmdline: []string{"./x"}, Exe: "/dev/shm/x"},
		{PID: 1002, PPID: 1, Comm: "x", Cmdline: []string{"./x"}, Exe: "/dev/shm/x"},
		{PID: 1003, PPID: 1, Comm: "sshd", Cmdline: []string{"/usr/sbin/sshd"}, Exe: "/usr/lib/.sshd/sshd"},
		{PID: 1004, PPID: 1, Comm: "kworker/0:2", Cmdline: []string{"[kworker/0:2]"}, Exe: "/usr/local/lib/libsys"},
		{PID: 1005, PPID: 1, UID: 33, Comm: "python3", Cmdline: []string{"python3", "-u", "script.py"}, Exe: "/usr/bin/python3.11", Cwd: "/tmp/.x"},
		{PID: 1006, PPID: 1, Comm: "bash", Cmdline: []string{"/bin/bash", "/var/tmp/x.sh"}, Exe: "/usr/bin/bash"},
		{PID: 1007, PPID: 1, Comm: "sysupdate", Cmdline: []string{"/usr/bin/sysupdate"}, Exe: "/usr/bin/sysupdate"},
		{PID: 1008, PPID: 1, Comm: "ksoftirqd/1", Cmdline: []string{"ksoftirqd/1"}, Exe: "/usr/bin/sysupdate"},
		{PID: 1009, PPID: 1, Comm: "perl", Cmdline: []string{"perl", "/dev/shm/.p"}, Exe: "/usr/bin/perl"},
		{PID: 1010, PPID: 1, Comm: "bash", Cmdline: []string{"[kthreadd]", "-c", "sleep 300; true"}, Exe: "/usr/bin/bash"},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())

	f := checktest.Want(t, got, check.Suspicious, "exe:/dev/shm/x")
	if !strings.Contains(f.Evidence["pids"], "1001") || !strings.Contains(f.Evidence["pids"], "1002") {
		t.Errorf("PIDs not aggregated: %v", f.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "exe:/tmp/kdevtmpfsi")
	checktest.Want(t, got, check.Suspicious, "exe:/usr/lib/.sshd/sshd")
	checktest.Want(t, got, check.Suspicious, "masquerade:/usr/local/lib/libsys|kworker/0:2")
	checktest.Want(t, got, check.Suspicious, "masquerade:/usr/bin/sysupdate|ksoftirqd/1")
	checktest.Want(t, got, check.Suspicious, "masquerade:/usr/bin/bash|kthreadd")
	checktest.Want(t, got, check.Suspicious, "script:/usr/bin/python3.11 /tmp/.x/script.py")
	checktest.Want(t, got, check.Suspicious, "script:/usr/bin/bash /var/tmp/x.sh")
	checktest.Want(t, got, check.Suspicious, "script:/usr/bin/perl /dev/shm/.p")
	checktest.Want(t, got, check.Review, "unowned:/usr/bin/sysupdate")
	for _, f := range got {
		if f.Verify == "" || f.Benign == "" || f.Evidence["pids"] == "" {
			t.Errorf("incomplete finding %+v", f)
		}
	}
}

func TestUnownedNeedsPackageDB(t *testing.T) {
	fs := checktest.NewFS(t).NoPackageDB()
	fs.File("/usr/bin/sysupdate", "ELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 1007, PPID: 1, Comm: "sysupdate", Cmdline: []string{"/usr/bin/sysupdate"}, Exe: "/usr/bin/sysupdate"})
	got := checktest.Run(t, Check{}, fs.Context())
	if len(got) != 0 {
		t.Errorf("unowned claimed without a package database:\n%s", checktest.Dump(got))
	}
}

func TestPackageManagerScripts(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/bin/bash", "ELF", 0o755).Owned("/usr/bin/bash", "bash", "")
	fs.File("/usr/bin/python3.9", "ELF", 0o755).Owned("/usr/bin/python3.9", "python3", "")
	fs.File("/var/tmp/rpm-tmp.Ab12Cd", "#!/bin/sh\n", 0o644)
	fs.File("/var/tmp/rpm-tmp.Zz99Yy", "#!/bin/sh\n", 0o644)
	for _, p := range []checktest.FakeProcess{
		{PID: 500, PPID: 1, Comm: "dnf", Cmdline: []string{"/usr/bin/python3", "/usr/bin/dnf", "install", "nginx"}, Exe: "/usr/bin/python3.9"},
		{PID: 501, PPID: 500, Comm: "sh", Cmdline: []string{"/bin/sh", "/var/tmp/rpm-tmp.Ab12Cd", "1"}, Exe: "/usr/bin/bash"},
		{PID: 600, PPID: 1, Comm: "sh", Cmdline: []string{"/bin/sh", "/var/tmp/rpm-tmp.Zz99Yy", "1"}, Exe: "/usr/bin/bash"},
		{PID: 700, PPID: 1, Comm: "python3", Cmdline: []string{"/usr/bin/python3", "/root/.ansible/tmp/ansible-tmp-1733-123-456/AnsiballZ_setup.py"}, Exe: "/usr/bin/python3.9"},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.NoneAbout(t, got, check.Info, "rpm-tmp.Ab12Cd")
	f := checktest.Want(t, got, check.Review, "rpm-tmp")
	if strings.Contains(f.Key, "Zz99Yy") {
		t.Errorf("rpm-tmp key must not contain the random name: %q", f.Key)
	}
	f = checktest.Want(t, got, check.Review, "ansible-tmp-*")
	if strings.Contains(f.Key, "1733") {
		t.Errorf("ansible key must not contain the random name: %q", f.Key)
	}
}

// spoor itself may run from /tmp (curl | sh installer) and must never be
// reported; another file at the same path is still examined.
func TestSelfExcluded(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "spoor")
	other := filepath.Join(dir, "other")
	for _, p := range []string{self, other} {
		if err := os.WriteFile(p, []byte(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 77, PPID: 1, Comm: "spoor", Cmdline: []string{self, "scan"}, Exe: self})
	ctx := fs.Context()
	selfSt, _ := os.Stat(self)
	otherSt, _ := os.Stat(other)
	p := &sysview.Process{PID: 77, Exe: self}
	if !(selfID{exe: self, file: selfSt}).is(ctx, p) {
		t.Error("own executable not recognized")
	}
	if (selfID{exe: self, file: otherSt}).is(ctx, p) {
		t.Error("a different file at spoor's path was excluded")
	}
	if !(selfID{pid: 77}).is(ctx, p) {
		t.Error("own PID not recognized")
	}
	// The whole check, with spoor's own process running from /tmp.
	fs2 := checktest.NewFS(t)
	fs2.Process(checktest.FakeProcess{PID: 78, PPID: 1, Comm: "spoor", Cmdline: []string{"/tmp/spoor", "scan"}, Exe: "/tmp/spoor"})
	ctx2 := fs2.Context()
	r := &run{ctx: ctx2, byPID: map[int]*sysview.Process{}, items: map[string]*item{}, self: selfID{pid: 78}}
	if !r.self.is(ctx2, &sysview.Process{PID: 78, Exe: "/tmp/spoor"}) {
		t.Error("own PID not recognized in run")
	}
}

// Inside a container's PID namespace (and for programs the kernel starts,
// such as a core_pattern pipe handler) PID 2 and children of PID 2 are
// ordinary processes; only processes without executable and command line
// are kernel threads.
func TestPIDTwoIsNotAlwaysKernel(t *testing.T) {
	fs := checktest.NewFS(t)
	for _, p := range []checktest.FakeProcess{
		{PID: 1, Comm: "sh", Cmdline: []string{"/bin/sh", "-c", "start"}, Exe: "/usr/bin/dash"},
		{PID: 2, PPID: 1, Comm: "x", Cmdline: []string{"/dev/shm/x"}, Exe: "/dev/shm/x"},
		{PID: 7, PPID: 2, Comm: "kworker/0:1", Cmdline: []string{"/var/tmp/.k/k"}, Exe: "/var/tmp/.k/k"},
		{PID: 8, PPID: 2, Comm: "bash", Cmdline: []string{"[kworker/1:0]"}, Exe: "/usr/bin/bash"},
		{PID: 9, PPID: 2, Comm: "kworker/0:2"}, // a real kernel thread
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "exe:/dev/shm/x")
	checktest.Want(t, got, check.Suspicious, "exe:/var/tmp/.k/k")
	checktest.Want(t, got, check.Suspicious, "masquerade:/var/tmp/.k/k|kworker/0:1")
	checktest.Want(t, got, check.Suspicious, "masquerade:/usr/bin/bash|kworker/1:0")
	checktest.NoneAbout(t, got, check.Info, "kworker/0:2")
}

// Well-known tool directories (.cache, .config, .local) are only harmless
// inside home directories; the same names elsewhere are hidden directories.
func TestBenignHiddenOnlyInHomes(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\njenkins:x:110:110::/var/lib/jenkins:/bin/bash\n", 0o644)
	fs.Mkdir("/root").Mkdir("/var/lib/jenkins").Mkdir("/home/bob")
	for _, p := range []checktest.FakeProcess{
		{PID: 10, PPID: 1, Comm: "kthreadd", Cmdline: []string{"/usr/lib/.cache/kthreadd"}, Exe: "/usr/lib/.cache/kthreadd"},
		{PID: 11, PPID: 1, Comm: "sshd", Cmdline: []string{"/etc/.config/sshd"}, Exe: "/etc/.config/sshd"},
		{PID: 12, PPID: 1, Comm: "rustc", Cmdline: []string{"/root/.cargo/bin/rustc"}, Exe: "/root/.cargo/bin/rustc"},
		{PID: 13, PPID: 1, Comm: "java", Cmdline: []string{"java"}, Exe: "/var/lib/jenkins/.cache/jdk/bin/java"},
		{PID: 14, PPID: 1, Comm: "uv", Cmdline: []string{"uv"}, Exe: "/home/bob/.local/bin/uv"},
		{PID: 15, PPID: 1, Comm: "python", Cmdline: []string{"/srv/app/.venv/bin/python", "app.py"}, Exe: "/srv/app/.venv/bin/python3.11"},
		{PID: 16, PPID: 1, Comm: "x", Cmdline: []string{"/usr/bin/.local/x"}, Exe: "/usr/bin/.local/x"},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "exe:/usr/lib/.cache/kthreadd")
	checktest.Want(t, got, check.Suspicious, "exe:/etc/.config/sshd")
	checktest.Want(t, got, check.Suspicious, "exe:/usr/bin/.local/x")
	for _, ok := range []string{".cargo", "jenkins", "/home/bob", ".venv"} {
		checktest.NoneAbout(t, got, check.Review, ok)
	}
}

// Command lines in evidence must not carry passwords or tokens.
func TestEvidenceRedacted(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 20, PPID: 1, Comm: "x", Cmdline: []string{"/tmp/x", "--password=hunter2", "-u", "admin:S3cret", "https://bob:tok123@example.org/"}, Exe: "/tmp/x"})
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "exe:/tmp/x")
	for _, secret := range []string{"hunter2", "S3cret", "tok123"} {
		if strings.Contains(f.Evidence["command"], secret) {
			t.Errorf("secret %q in evidence %q", secret, f.Evidence["command"])
		}
	}
}

// A BusyBox shell running a script from /tmp.
func TestBusyBoxShell(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/tmp/x.sh", "#!/bin/sh\n", 0o755)
	fs.Process(checktest.FakeProcess{PID: 30, PPID: 1, Comm: "sh", Cmdline: []string{"sh", "/tmp/x.sh"}, Exe: "/bin/busybox"})
	fs.Process(checktest.FakeProcess{PID: 31, PPID: 1, Comm: "ls", Cmdline: []string{"ls", "/tmp/x.sh"}, Exe: "/bin/busybox"})
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "script:/bin/busybox /tmp/x.sh")
	if len(got) != 1 {
		t.Errorf("want one finding:\n%s", checktest.Dump(got))
	}
}

func TestScriptArg(t *testing.T) {
	cases := []struct {
		interp string
		argv   []string
		want   string
	}{
		{"bash", []string{"bash", "/tmp/x.sh"}, "/tmp/x.sh"},
		{"bash", []string{"bash", "-c", "/tmp/x.sh"}, ""},
		{"bash", []string{"bash", "-xc", "echo"}, ""},
		{"bash", []string{"bash", "-ex", "/tmp/x.sh"}, "/tmp/x.sh"},
		{"bash", []string{"bash", "-o", "pipefail", "/tmp/x.sh"}, "/tmp/x.sh"},
		{"bash", []string{"-bash"}, ""},
		{"python3.11", []string{"python3", "-u", "/tmp/a.py"}, "/tmp/a.py"},
		{"python3.11", []string{"python3", "-m", "http.server"}, ""},
		{"python3.11", []string{"python3", "-W", "ignore", "x.py"}, "x.py"},
		{"perl", []string{"perl", "-e", "print 1"}, ""},
		{"perl", []string{"perl", "-w", "/tmp/a.pl"}, "/tmp/a.pl"},
		{"node", []string{"node", "-r", "dotenv/config", "/tmp/a.js"}, "/tmp/a.js"},
		{"php8.2", []string{"php", "-r", "echo 1;"}, ""},
		{"php8.2", []string{"php", "-f", "/tmp/a.php"}, "/tmp/a.php"},
		{"sh", []string{"sh"}, ""},
		{"sh", []string{"sh", "-"}, ""},
		{"bash", []string{"bash", "-s", "--", "/tmp/arg"}, ""},
		{"bash", []string{"bash", "--rcfile", "/tmp/rc", "/tmp/x.sh"}, "/tmp/x.sh"},
		{"bash", []string{"bash", "--", "/tmp/x.sh"}, "/tmp/x.sh"},
		{"bash", []string{"bash", "-Oextglob", "/tmp/x.sh"}, "/tmp/x.sh"},
		{"bash", []string{"bash", "+x", "/tmp/x.sh"}, "/tmp/x.sh"},
		{"python3.11", []string{"python3", "-Wdefault::DeprecationWarning", "/tmp/a.py"}, "/tmp/a.py"},
		{"python3.11", []string{"python3", "-uWignore", "/tmp/a.py"}, "/tmp/a.py"},
		{"python3.11", []string{"python3", "-Xdev", "-m", "pip"}, ""},
		{"python3.11", []string{"python3", "-um", "pip"}, ""},
		{"python3.11", []string{"python3", "--", "/tmp/a.py"}, "/tmp/a.py"},
		{"ruby", []string{"ruby", "-r", "socket", "/tmp/a.rb"}, "/tmp/a.rb"},
		{"ruby", []string{"ruby", "-rsocket", "-e", "x"}, ""},
		{"node", []string{"node", "--require", "x", "/tmp/a.js"}, "/tmp/a.js"},
		{"node", []string{"node", "--eval", "1"}, ""},
		{"node", []string{"node", "--import=x", "/tmp/a.js"}, "/tmp/a.js"},
		{"php8.2", []string{"php", "-d", "x=1", "/tmp/a.php"}, "/tmp/a.php"},
	}
	for _, c := range cases {
		if got := scriptArg(c.interp, c.argv); got != c.want {
			t.Errorf("scriptArg(%s, %q) = %q, want %q", c.interp, c.argv, got, c.want)
		}
	}
}

func FuzzScriptArg(f *testing.F) {
	f.Add("bash", "bash\x00-o\x00pipefail\x00/tmp/x.sh")
	f.Add("python3", "python3\x00-W\x00")
	f.Add("node", "node\x00--require")
	f.Add("sh", "sh\x00--")
	f.Fuzz(func(t *testing.T, interp, cmd string) {
		argv := strings.Split(cmd, "\x00")
		got := scriptArg(interp, argv)
		if got == "" {
			return
		}
		found := false
		for _, a := range argv[1:] {
			if a == got {
				found = true
			}
		}
		if !found {
			t.Fatalf("scriptArg returned %q, not an argument of %q", got, argv)
		}
	})
}

// A tool installed into a hidden folder of a home directory (seen on a real
// host: node running ~/.paseo/terminal-worker/<ver>/terminal-worker.mjs) is
// Review at most; the same in temporary directories or in hidden
// directories outside home directories stays Suspicious.
func TestHiddenHomeIsReview(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nu:x:1000:1000::/home/u:/bin/bash\n", 0o644)
	fs.Mkdir("/root").Mkdir("/home/u").Mkdir("/usr/sbin").Mkdir("/bin")
	fs.File("/usr/bin/node", "ELF", 0o755).Owned("/usr/bin/node", "nodejs", "")
	fs.File("/home/u/.paseo/terminal-worker/1.2.3/terminal-worker.mjs", "x", 0o644)
	fs.File("/root/.x/run.py", "x", 0o644)
	fs.File("/var/.cache/w.js", "x", 0o644)
	for _, p := range []checktest.FakeProcess{
		{PID: 10, PPID: 1, UID: 1000, Comm: "node", Cmdline: []string{"node", "/home/u/.paseo/terminal-worker/1.2.3/terminal-worker.mjs"}, Exe: "/usr/bin/node"},
		{PID: 11, PPID: 1, UID: 1000, Comm: "helper", Cmdline: []string{"/home/u/.paseo/bin/helper"}, Exe: "/home/u/.paseo/bin/helper"},
		{PID: 12, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "/root/.x/run.py"}, Exe: "/usr/bin/python3.11"},
		{PID: 13, PPID: 1, Comm: "node", Cmdline: []string{"node", "/var/.cache/w.js"}, Exe: "/usr/bin/node"},
		{PID: 14, PPID: 1, Comm: "x", Cmdline: []string{"/usr/lib/.x/x"}, Exe: "/usr/lib/.x/x"},
		// "daemon" names /usr/sbin as its home; that is no home directory.
		{PID: 15, PPID: 1, Comm: "y", Cmdline: []string{"/usr/sbin/.cache/y"}, Exe: "/usr/sbin/.cache/y"},
		{PID: 16, PPID: 1, Comm: "z", Cmdline: []string{"/bin/.local/z"}, Exe: "/bin/.local/z"},
		// A miner in a hidden home folder is still Suspicious.
		{PID: 17, PPID: 1, Comm: "xmrig", Cmdline: []string{"/root/.configrc/a/xmrig", "--donate-level", "1"}, Exe: "/root/.configrc/a/xmrig"},
		// Odd folder names only serve to hide, even in a home directory.
		{PID: 18, PPID: 1, Comm: "a", Cmdline: []string{"/root/.../a"}, Exe: "/root/.../a"},
		{PID: 19, PPID: 1, Comm: "b", Cmdline: []string{"/root/. /b"}, Exe: "/root/. /b"},
		{PID: 20, PPID: 1, Comm: "c", Cmdline: []string{"/usr/lib/ /c"}, Exe: "/usr/lib/ /c"},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Review, "script:/usr/bin/node /home/u/.paseo/terminal-worker/1.2.3/terminal-worker.mjs")
	checktest.Want(t, got, check.Review, "exe:/home/u/.paseo/bin/helper")
	checktest.Want(t, got, check.Review, "script:/usr/bin/python3.11 /root/.x/run.py")
	checktest.Want(t, got, check.Suspicious, "script:/usr/bin/node /var/.cache/w.js")
	checktest.Want(t, got, check.Suspicious, "exe:/usr/lib/.x/x")
	checktest.Want(t, got, check.Suspicious, "exe:/usr/sbin/.cache/y")
	checktest.Want(t, got, check.Suspicious, "exe:/bin/.local/z")
	checktest.Want(t, got, check.Suspicious, "exe:/root/.configrc/a/xmrig")
	checktest.Want(t, got, check.Suspicious, "exe:/root/.../a")
	checktest.Want(t, got, check.Suspicious, "exe:/root/. /b")
	checktest.Want(t, got, check.Suspicious, "exe:/usr/lib/ /c")
	for _, f := range got {
		if f.Severity == check.Review && (!strings.Contains(f.Reason, "home directory") || f.Benign == "") {
			t.Errorf("Review finding without a home-folder explanation: %+v", f)
		}
	}
}

// Paths chosen by an intruder are quoted in Verify commands.
func TestVerifyQuoted(t *testing.T) {
	fs := checktest.NewFS(t)
	bad := "/tmp/a b;touch x/run.sh"
	fs.File(bad, "x", 0o644)
	fs.File("/usr/bin/dash", "ELF", 0o755).Owned("/usr/bin/dash", "dash", "")
	fs.Process(checktest.FakeProcess{PID: 40, PPID: 1, Comm: "sh", Cmdline: []string{"sh", bad}, Exe: "/usr/bin/dash"})
	fs.Process(checktest.FakeProcess{PID: 41, PPID: 1, Comm: "x", Cmdline: []string{"x"}, Exe: "/var/tmp/x y;id"})
	got := checktest.Run(t, Check{}, fs.Context())
	s := checktest.Want(t, got, check.Suspicious, "script:/usr/bin/dash "+bad)
	if !strings.Contains(s.Verify, "'"+bad+"'") {
		t.Errorf("script path not quoted: %s", s.Verify)
	}
	e := checktest.Want(t, got, check.Suspicious, "exe:/var/tmp/x y;id")
	if !strings.Contains(e.Verify, "'/var/tmp/x y;id'") {
		t.Errorf("exe path not quoted: %s", e.Verify)
	}
}

// Without a process view the check does nothing (offline disk).
func TestNoProc(t *testing.T) {
	ctx := checktest.NewFS(t).Context()
	ctx.Proc = nil
	got, err := Check{}.Run(ctx)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"/root/.x/y", "/home/u/.paseo/a.mjs", "/usr/lib/ /c", "/tmp/x", "/var/.cache/x", "/root/.../a"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		k := classify(p, []string{"/root/", "/home/"})
		if heur.IsTempPath(p) && k != placeTemp {
			t.Fatalf("temp path %q graded %v", p, k)
		}
		_ = k.where()
	})
}

// A script in a temporary directory started through its "#!" line by an
// interpreter spoor does not know by name; an editor that has such a file
// as an argument is not taken for it.
func TestShebangScript(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/bin/coreutils", "ELF", 0o755).Owned("/usr/bin/coreutils", "coreutils", "")
	fs.File("/usr/bin/gawk", "ELF", 0o755).Owned("/usr/bin/gawk", "gawk", "")
	fs.File("/usr/bin/vim", "ELF", 0o755).Owned("/usr/bin/vim", "vim", "")
	fs.File("/tmp/kdevtmpfsi", "#!/usr/bin/coreutils --coreutils-prog-shebang=sleep\n", 0o755)
	fs.File("/dev/shm/.a", "#!/usr/bin/gawk -f\nBEGIN{}\n", 0o755)
	fs.File("/tmp/edit.sh", "#!/bin/sh\necho\n", 0o644)
	for _, p := range []checktest.FakeProcess{
		{PID: 10, PPID: 1, Comm: "sleep", Cmdline: []string{"/usr/bin/coreutils", "--coreutils-prog-shebang=sleep", "/tmp/kdevtmpfsi", "9999"}, Exe: "/usr/bin/coreutils"},
		{PID: 11, PPID: 1, Comm: "gawk", Cmdline: []string{"/usr/bin/gawk", "-f", "/dev/shm/.a"}, Exe: "/usr/bin/gawk"},
		{PID: 12, PPID: 1, Comm: "vim", Cmdline: []string{"vim", "/tmp/edit.sh"}, Exe: "/usr/bin/vim"},
		{PID: 13, PPID: 1, Comm: "vim", Cmdline: []string{"/usr/bin/vim", "-R", "/tmp/edit.sh"}, Exe: "/usr/bin/vim"},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "script:/usr/bin/coreutils /tmp/kdevtmpfsi")
	checktest.Want(t, got, check.Suspicious, "script:/usr/bin/gawk /dev/shm/.a")
	checktest.NoneAbout(t, got, check.Info, "vim")
	if len(got) != 2 {
		t.Errorf("want 2 findings:\n%s", checktest.Dump(got))
	}
}

// A program file named like a kernel thread (Outlaw's kswapd0) is reported
// even when the process renamed itself.
func TestMasqueradeByFileName(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 10, PPID: 1, Comm: "sleep", Cmdline: []string{"/root/.configrc5/a/kswapd0"}, Exe: "/root/.configrc5/a/kswapd0"})
	fs.Process(checktest.FakeProcess{PID: 11, PPID: 1, Comm: "watchdog", Cmdline: []string{"/usr/sbin/watchdog"}, Exe: "/usr/sbin/watchdog"})
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "masquerade:/root/.configrc5/a/kswapd0|kswapd0")
	checktest.Want(t, got, check.Review, "exe:/root/.configrc5/a/kswapd0")
	checktest.NoneAbout(t, got, check.Info, "watchdog")
}

func FuzzShebangRun(f *testing.F) {
	f.Add("#!/usr/bin/gawk -f", "/usr/bin/gawk\x00-f\x00/dev/shm/.a", 2)
	f.Add("#!/bin/sh", "/bin/sh\x00/tmp/x", 1)
	f.Add("#!", "", 0)
	f.Fuzz(func(t *testing.T, line, cmd string, i int) {
		argv := strings.Split(cmd, "\x00")
		if shebangRun(line, argv, i) && (i < 1 || i > 2 || i >= len(argv)) {
			t.Fatalf("shebangRun(%q, %q, %d) = true", line, argv, i)
		}
	})
}

// A systemd service with PrivateTmp= runs in its own mount namespace but
// on the host's root: it is judged like any host process (an unpackaged
// program in /usr/bin, a "#!" script in /tmp read through its own view). A
// real container's program is not compared with the host's packages.
func TestSandboxedServiceIsHost(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/bin/coreutils", "ELF", 0o755).Owned("/usr/bin/coreutils", "coreutils", "")
	fs.File("/usr/bin/sysupdate", "ELF", 0o755)
	fs.File("/tmp/kdevtmpfsi", "#!/usr/bin/coreutils --coreutils-prog-shebang=sleep\n", 0o755)
	fs.File(checktest.ContainerRoot+"/usr/bin/appd", "ELF", 0o755)
	for _, p := range []checktest.FakeProcess{
		{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS, Root: "/"},
		{PID: 20, PPID: 1, Comm: "sysupdate", Cmdline: []string{"/usr/bin/sysupdate"}, Exe: "/usr/bin/sysupdate", MountNS: checktest.SandboxMountNS, Root: "/"},
		{PID: 21, PPID: 1, Comm: "sleep", Cmdline: []string{"/usr/bin/coreutils", "--coreutils-prog-shebang=sleep", "/tmp/kdevtmpfsi", "9999"}, Exe: "/usr/bin/coreutils", MountNS: checktest.SandboxMountNS, Root: "/"},
		{PID: 30, PPID: 1, Comm: "appd", Cmdline: []string{"/usr/bin/appd"}, Exe: "/usr/bin/appd", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot},
		{PID: 31, PPID: 1, Comm: "x", Cmdline: []string{"/dev/shm/x"}, Exe: "/dev/shm/x", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "unowned:/usr/bin/sysupdate")
	if f.Evidence["container"] != "" {
		t.Errorf("sandboxed service marked as container: %v", f.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "script:/usr/bin/coreutils /tmp/kdevtmpfsi")
	checktest.NoneAbout(t, got, check.Info, "appd")
	// A container's program in /dev/shm stays Suspicious.
	c := checktest.Want(t, got, check.Suspicious, "/dev/shm/x")
	if !strings.HasPrefix(c.Evidence["container"], "yes") {
		t.Errorf("container evidence: %v", c.Evidence)
	}
}

// A process in its own mount namespace on the host root can mount a file
// over a packaged program and run it (unshare -m; mount --bind /tmp/m
// /usr/sbin/cron; rm /tmp/m; exec /usr/sbin/cron): the path and package
// look ordinary, but the program it runs is not the system's. PID 1's root
// is the guest directory /hostview here, standing in for what the
// namespace shows. A sandboxed service that sees the system's own file is
// not reported.
func TestSandboxedShadowedProgram(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/sbin/cron", "ELF cron", 0o755).Owned("/usr/sbin/cron", "cron", "")
	fs.File("/usr/sbin/nginx", "ELF nginx", 0o755).Owned("/usr/sbin/nginx", "nginx-core", "")
	fs.File("/hostview/usr/sbin/cron", "ELF miner", 0o755)
	for _, p := range []checktest.FakeProcess{
		{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS, Root: "/hostview"},
		{PID: 20, PPID: 1, Comm: "cron", Cmdline: []string{"/usr/sbin/cron", "-f"}, Exe: "/usr/sbin/cron", MountNS: checktest.SandboxMountNS, Root: "/hostview"},
		{PID: 21, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx: master process"}, Exe: "/usr/sbin/nginx", MountNS: checktest.SandboxMountNS, Root: "/"},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "shadowed:/usr/sbin/cron")
	if f.PID != 20 {
		t.Errorf("finding %+v", f)
	}
	checktest.NoneAbout(t, got, check.Info, "nginx")
}

// A relative script argument of a container process is looked up inside the
// container: an absolute link there points into the container's root, not
// spoor's.
func TestContainerScriptThroughAbsoluteLink(t *testing.T) {
	fs := checktest.NewFS(t)
	croot := checktest.ContainerRoot
	fs.File(croot+"/srv/spoor-test-payload/run.py", "print(1)\n", 0o644)
	fs.Symlink("/srv/spoor-test-payload/run.py", croot+"/tmp/run.py")
	for _, p := range []checktest.FakeProcess{
		{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS, Root: "/"},
		{PID: 30, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "run.py"}, Exe: "/usr/bin/python3", Cwd: "/tmp", MountNS: checktest.ContainerMountNS, Root: croot},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "script:/usr/bin/python3 /tmp/run.py")
	if !strings.HasPrefix(f.Evidence["container"], "yes") {
		t.Errorf("container evidence: %v", f.Evidence)
	}
}
