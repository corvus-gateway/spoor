package deletedexe

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
	"github.com/corvus-gateway/spoor/internal/sysview"
	"github.com/corvus-gateway/spoor/ioc"
)

func TestDeletedExe(t *testing.T) {
	fs := checktest.NewFS(t)
	// Distro processes that are fine.
	fs.File("/usr/sbin/sshd", "ELF sshd", 0o755).Owned("/usr/sbin/sshd", "openssh-server", "")
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd"})
	fs.Process(checktest.FakeProcess{PID: 2, Comm: "kthreadd"})
	fs.Process(checktest.FakeProcess{PID: 3, PPID: 2, Comm: "kworker/0:0"})
	fs.Process(checktest.FakeProcess{PID: 300, PPID: 1, Comm: "sshd", Cmdline: []string{"sshd: /usr/sbin/sshd -D"}, Exe: "/usr/sbin/sshd"})
	// Service not restarted after an upgrade.
	fs.File("/usr/sbin/nginx", "ELF nginx new", 0o755).Owned("/usr/sbin/nginx", "nginx-core", "")
	fs.Process(checktest.FakeProcess{PID: 400, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx: master process /usr/sbin/nginx"}, Exe: "/usr/sbin/nginx (deleted)"})
	fs.Process(checktest.FakeProcess{PID: 401, PPID: 400, UID: 33, Comm: "nginx", Cmdline: []string{"nginx: worker process"}, Exe: "/usr/sbin/nginx (deleted)"})
	// A self-updated program outside packages.
	fs.File("/opt/agent/bin/agent", "ELF new agent", 0o755)
	fs.Process(checktest.FakeProcess{PID: 500, PPID: 1, Comm: "agent", Cmdline: []string{"/opt/agent/bin/agent", "run"}, Exe: "/opt/agent/bin/agent (deleted)"})
	// Deleted and gone.
	fs.Process(checktest.FakeProcess{PID: 600, PPID: 1, Comm: "httpd", Cmdline: []string{"/usr/local/bin/httpd"}, Exe: "/usr/local/bin/httpd (deleted)"})
	// From temporary and hidden directories.
	fs.Process(checktest.FakeProcess{PID: 700, PPID: 1, Comm: "kdevtmpfsi", Cmdline: []string{"/tmp/kdevtmpfsi"}, Exe: "/tmp/kdevtmpfsi (deleted)"})
	fs.Process(checktest.FakeProcess{PID: 701, PPID: 1, Comm: "x", Cmdline: []string{"/dev/shm/x"}, Exe: "/dev/shm/x (deleted)"})
	fs.Process(checktest.FakeProcess{PID: 702, PPID: 1, Comm: "sshd", Cmdline: []string{"/usr/sbin/sshd"}, Exe: "/var/lib/.cache2/sshd (deleted)"})
	// Fileless.
	fs.Process(checktest.FakeProcess{PID: 800, PPID: 1, Comm: "3", Cmdline: []string{"[kworker/u8:3]"}, Exe: "/memfd: (deleted)"})
	// Container runtime re-exec (benign).
	fs.Process(checktest.FakeProcess{PID: 900, PPID: 1, Comm: "runc:[2:INIT]", Cmdline: []string{"runc", "init"}, Exe: "/memfd:runc_cloned:/proc/self/exe (deleted)"})
	// A zombie-like process without exe.
	fs.Process(checktest.FakeProcess{PID: 950, PPID: 1, Comm: "defunct"})

	got := checktest.Run(t, Check{}, fs.Context())

	f := checktest.Want(t, got, check.Review, "/usr/sbin/nginx")
	if f.Evidence["package"] != "nginx-core" || !strings.Contains(f.Evidence["pids"], "400") || !strings.Contains(f.Evidence["pids"], "401") {
		t.Errorf("nginx evidence: %v", f.Evidence)
	}
	if f.Key != "exe:/usr/sbin/nginx" || !strings.Contains(f.Benign, "restart") {
		t.Errorf("nginx finding: %+v", f)
	}
	if len(checktest.Find(got, "/usr/sbin/nginx")) != 1 {
		t.Errorf("nginx PIDs not aggregated:\n%s", checktest.Dump(got))
	}
	checktest.Want(t, got, check.Review, "/opt/agent/bin/agent")
	checktest.Want(t, got, check.Suspicious, "/usr/local/bin/httpd")
	checktest.Want(t, got, check.Suspicious, "/tmp/kdevtmpfsi")
	checktest.Want(t, got, check.Suspicious, "/dev/shm/x")
	checktest.Want(t, got, check.Suspicious, "/var/lib/.cache2/sshd")
	checktest.Want(t, got, check.Suspicious, "/memfd:")
	checktest.NoneAbout(t, got, check.Info, "runc")
	checktest.NoneAbout(t, got, check.Info, "/usr/sbin/sshd")
	checktest.NoneAbout(t, got, check.Info, "systemd")
	if len(got) != 7 {
		t.Errorf("want 7 findings, got:\n%s", checktest.Dump(got))
	}
	for _, f := range got {
		if f.Verify == "" || f.Benign == "" || f.PID == 0 {
			t.Errorf("incomplete finding %+v", f)
		}
		if strings.Contains(f.Key, "40") && strings.Contains(f.Key, "pid") {
			t.Errorf("key must not contain a PID: %q", f.Key)
		}
	}
}

func TestNoPackageDB(t *testing.T) {
	fs := checktest.NewFS(t).NoPackageDB()
	fs.File("/usr/sbin/nginx", "ELF nginx new", 0o755)
	fs.Process(checktest.FakeProcess{PID: 400, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx: master process"}, Exe: "/usr/sbin/nginx (deleted)"})
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "/usr/sbin/nginx")
	if _, ok := f.Evidence["package"]; ok {
		t.Errorf("package claimed without a package database: %v", f.Evidence)
	}
}

// A deleted image whose hash is on a known-malware list is Malicious, and
// the hash is taken from the running image (through /proc/PID/exe).
func TestKnownMalware(t *testing.T) {
	fs := checktest.NewFS(t)
	content := "\x7fELF fake miner payload"
	host := filepath.Join(t.TempDir(), "kinsing")
	if err := os.WriteFile(host+" (deleted)", []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	hexSum := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.sha256"), []byte(hexSum+"\tKinsing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := ioc.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs.IOC = db
	// The link target names an existing file ending in " (deleted)", so the
	// fake exe both reads as deleted and can be opened for hashing.
	fs.Process(checktest.FakeProcess{PID: 1234, PPID: 1, Comm: "kinsing", Cmdline: []string{"kinsing"}, Exe: host + " (deleted)"})
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Malicious, host)
	if f.Evidence["sha256"] != hexSum || f.Fingerprint != hexSum || f.Evidence["known_malware"] != "Kinsing" {
		t.Errorf("evidence: %v fp %q", f.Evidence, f.Fingerprint)
	}
}

func TestNoProc(t *testing.T) {
	fs := checktest.NewFS(t)
	got := checktest.Run(t, Check{}, fs.Context())
	if len(got) != 0 {
		t.Errorf("findings without a process view:\n%s", checktest.Dump(got))
	}
}

// Container runtimes are recognized by memfd name and argv[0] together;
// look-alikes are still reported.
func TestBenignMemfd(t *testing.T) {
	cases := []struct {
		name, argv0 string
		want        bool
	}{
		{"runc_cloned:/proc/self/exe", "runc", true},
		{"runc_cloned:/proc/self/exe", "/usr/bin/runc", true},
		{"crun", "/usr/bin/crun", true},
		{"youki", "youki", true},
		{"crunchy", "crunchy", false},
		{"crun", "[kworker/0:1]", false},
		{"runc_cloned:/proc/self/exe", "xmrig", false},
		{"", "x", false},
	}
	for _, c := range cases {
		if got := benignMemfd(c.name, c.argv0); got != c.want {
			t.Errorf("benignMemfd(%q, %q) = %v, want %v", c.name, c.argv0, got, c.want)
		}
	}
}

// Inside a container's PID namespace PID 2 and its children are ordinary
// processes; they must not be skipped as kernel threads.
func TestContainerPIDNamespace(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "sh", Cmdline: []string{"/bin/sh"}, Exe: "/usr/bin/dash"})
	fs.Process(checktest.FakeProcess{PID: 2, PPID: 1, Comm: "x", Cmdline: []string{"/tmp/x"}, Exe: "/tmp/x (deleted)"})
	fs.Process(checktest.FakeProcess{PID: 5, PPID: 2, Comm: "y", Cmdline: []string{"/dev/shm/y"}, Exe: "/dev/shm/y (deleted)"})
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "exe:/tmp/x")
	checktest.Want(t, got, check.Suspicious, "exe:/dev/shm/y")
}

// Command lines in evidence must not carry passwords.
func TestEvidenceRedacted(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 40, PPID: 1, Comm: "mysqldump", Cmdline: []string{"/tmp/mysqldump", "-uroot", "-pS3cret", "--token", "abc123"}, Exe: "/tmp/mysqldump (deleted)"})
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "exe:/tmp/mysqldump")
	for _, secret := range []string{"S3cret", "abc123"} {
		if strings.Contains(f.Evidence["command"], secret) {
			t.Errorf("secret %q in evidence %q", secret, f.Evidence["command"])
		}
	}
}

// Another file at spoor's own path is not excluded.
func TestSelfSameFile(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 50, PPID: 1, Comm: "a", Cmdline: []string{a}, Exe: a})
	ctx := fs.Context()
	sa, _ := os.Stat(a)
	sb, _ := os.Stat(b)
	p := &sysview.Process{PID: 50, Exe: a}
	if !(selfID{exe: a, file: sa}).is(ctx, p) {
		t.Error("same file not recognized")
	}
	if (selfID{exe: a, file: sb}).is(ctx, p) {
		t.Error("different file at the same path excluded")
	}
}

// Per-user tools in home directories update themselves and delete the old
// version while it still runs: Review. Temporary directories, hidden
// directories outside home directories, odd names and strong signs stay
// Suspicious.
func TestHomeDirectories(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nu:x:1000:1000::/home/u:/bin/bash\n", 0o644)
	fs.Mkdir("/root").Mkdir("/home/u").Mkdir("/usr/sbin")
	for _, p := range []checktest.FakeProcess{
		{PID: 10, PPID: 1, UID: 1000, Comm: "claude", Cmdline: []string{"claude"}, Exe: "/home/u/.local/share/claude/versions/2.0.1 (deleted)"},
		{PID: 11, PPID: 1, UID: 1000, Comm: "node", Cmdline: []string{"node", "worker.mjs"}, Exe: "/home/u/.paseo/node/bin/node (deleted)"},
		{PID: 12, PPID: 1, Comm: "x", Cmdline: []string{"x"}, Exe: "/usr/sbin/.cache/x (deleted)"},
		{PID: 13, PPID: 1, Comm: "xmrig", Cmdline: []string{"/root/.configrc/a/xmrig", "--donate-level", "1"}, Exe: "/root/.configrc/a/xmrig (deleted)"},
		{PID: 14, PPID: 1, Comm: "a", Cmdline: []string{"a"}, Exe: "/root/.../a (deleted)"},
		{PID: 15, PPID: 1, Comm: "b", Cmdline: []string{"b"}, Exe: "/usr/lib/ /b (deleted)"},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Review, "exe:/home/u/.local/share/claude/versions/2.0.1")
	checktest.Want(t, got, check.Review, "exe:/home/u/.paseo/node/bin/node")
	checktest.Want(t, got, check.Suspicious, "exe:/usr/sbin/.cache/x")
	checktest.Want(t, got, check.Suspicious, "exe:/root/.configrc/a/xmrig")
	checktest.Want(t, got, check.Suspicious, "exe:/root/.../a")
	checktest.Want(t, got, check.Suspicious, "exe:/usr/lib/ /b")
}

// A path chosen by an intruder is quoted in the Verify command.
func TestVerifyQuoted(t *testing.T) {
	fs := checktest.NewFS(t)
	bad := "/opt/a b;touch x/agent"
	fs.File(bad, "new", 0o755)
	fs.Process(checktest.FakeProcess{PID: 20, PPID: 1, Comm: "agent", Cmdline: []string{"agent"}, Exe: bad + " (deleted)"})
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "exe:"+bad)
	if !strings.Contains(f.Verify, "'"+bad+"'") {
		t.Errorf("path not quoted: %s", f.Verify)
	}
}

// spoor's own watcher still running a copy of spoor that the running spoor
// replaced (upgrade or reinstall) is not reported; another program named
// spoor is.
func TestOldSpoorWatcher(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/local/sbin/spoor", "spoor v2", 0o755)
	fs.Process(checktest.FakeProcess{PID: 30, PPID: 1, Comm: "spoor", Cmdline: []string{"/usr/local/sbin/spoor", "watch"}, Exe: "/usr/local/sbin/spoor (deleted)"})
	ctx := fs.Context()
	sum := func(b string) string { h := sha256.Sum256([]byte(b)); return hex.EncodeToString(h[:]) }
	g := &group{exe: "/usr/local/sbin/spoor", sha256: sum("spoor v1")}
	// The file now at the path is the running spoor (same contents).
	self := selfID{sum: func() string { return sum("spoor v2") }}
	if !self.oldSpoor(ctx, g) {
		t.Error("watcher running a replaced spoor was not recognized")
	}
	// Identical image, whatever its path.
	if !(selfID{sum: func() string { return sum("spoor v1") }}).oldSpoor(ctx, &group{exe: "/tmp/x/spoor", sha256: sum("spoor v1")}) {
		t.Error("identical spoor image not recognized")
	}
	// Something else now at the path: reported.
	other := selfID{sum: func() string { return sum("spoor v3") }}
	if other.oldSpoor(ctx, g) {
		t.Error("a different file at spoor's path was excluded")
	}
	// A program merely named spoor elsewhere.
	if self.oldSpoor(ctx, &group{exe: "/tmp/spoor", sha256: sum("miner")}) {
		t.Error("a program named spoor was excluded")
	}
	// The whole check with the real self (the test binary): reported, since
	// the file at the path is not the running program.
	got := checktest.Run(t, Check{}, ctx)
	checktest.Want(t, got, check.Review, "exe:/usr/local/sbin/spoor")
}

// A systemd service with PrivateTmp= runs in its own mount namespace but
// on the host's root: its deleted program is compared with the host's
// files and packages (a service not restarted after an upgrade is Review
// with its package). A real container's deleted program is looked up in
// the container's root; a deleted program from /tmp is Suspicious in both.
func TestSandboxedServiceIsHost(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/sbin/nginx", "ELF nginx new", 0o755).Owned("/usr/sbin/nginx", "nginx-core", "")
	fs.File(checktest.ContainerRoot+"/usr/sbin/appd", "ELF appd new", 0o755)
	for _, p := range []checktest.FakeProcess{
		{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS, Root: "/"},
		{PID: 400, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx: master process /usr/sbin/nginx"}, Exe: "/usr/sbin/nginx (deleted)", MountNS: checktest.SandboxMountNS, Root: "/"},
		{PID: 410, PPID: 1, Comm: "x", Cmdline: []string{"/tmp/x"}, Exe: "/tmp/x (deleted)", MountNS: checktest.SandboxMountNS, Root: "/"},
		{PID: 500, PPID: 1, Comm: "appd", Cmdline: []string{"/usr/sbin/appd"}, Exe: "/usr/sbin/appd (deleted)", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot},
		{PID: 510, PPID: 1, Comm: "y", Cmdline: []string{"/dev/shm/y"}, Exe: "/dev/shm/y (deleted)", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot},
	} {
		fs.Process(p)
	}
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "/usr/sbin/nginx")
	if f.Evidence["package"] != "nginx-core" || f.Evidence["container"] != "" {
		t.Errorf("sandboxed nginx evidence: %v", f.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "/tmp/x")
	c := checktest.Want(t, got, check.Review, "/usr/sbin/appd")
	if c.Evidence["package"] != "" || !strings.HasPrefix(c.Evidence["container"], "yes") {
		t.Errorf("container appd evidence: %v", c.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "/dev/shm/y")
}

// A process in its own mount namespace on the host root that mounted a
// file over a packaged program and deleted the original (unshare -m; mount
// --bind /tmp/m /usr/sbin/cron; rm /tmp/m; exec /usr/sbin/cron) is not
// "a service not restarted after a package upgrade": the file at that path
// in its namespace is not the scanned root's, so no package is named. PID
// 1's root is the guest directory /hostview here, standing in for what the
// namespace shows.
func TestSandboxedShadowedProgram(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/sbin/cron", "ELF cron", 0o755).Owned("/usr/sbin/cron", "cron", "")
	fs.File("/hostview/usr/sbin/cron", "ELF miner", 0o755)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS, Root: "/hostview"})
	fs.Process(checktest.FakeProcess{PID: 400, PPID: 1, Comm: "cron", Cmdline: []string{"/usr/sbin/cron"}, Exe: "/usr/sbin/cron (deleted)", MountNS: checktest.SandboxMountNS, Root: "/hostview"})
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "/usr/sbin/cron")
	if f.Evidence["package"] != "" || strings.Contains(f.Title, "old copy") {
		t.Errorf("shadowed program excused as a package upgrade: %q %v", f.Title, f.Evidence)
	}
}
