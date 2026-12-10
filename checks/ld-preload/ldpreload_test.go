package ldpreload

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// Real default content from Debian 12 / Ubuntu 24.04 (arm64) and Rocky 9.
const (
	debianLdSoConf   = "include /etc/ld.so.conf.d/*.conf\n\n"
	rockyLdSoConf    = "include ld.so.conf.d/*.conf\n"
	debianMultiarch  = "# Multiarch support\n/usr/local/lib/aarch64-linux-gnu\n/lib/aarch64-linux-gnu\n/usr/lib/aarch64-linux-gnu\n"
	debianLibcConf   = "# libc default configuration\n/usr/local/lib\n"
	ubuntuEnv        = "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\"\n"
	systemConf       = "[Manager]\n#LogLevel=info\n#DefaultEnvironment=\n#DefaultLimitNOFILE=1024:524288\n"
	debianPamEnvConf = "# Set the DISPLAY variable if pam_env is used\n#DISPLAY\tDEFAULT=${REMOTEHOST}:0.0 OVERRIDE=${DISPLAY}\n#PAGER\t\tDEFAULT=less\n"
)

func debianFS(t *testing.T) *checktest.FS {
	fs := checktest.NewFS(t)
	fs.File("/etc/ld.so.conf", debianLdSoConf, 0o644).Owned("/etc/ld.so.conf", "libc-bin", "")
	fs.File("/etc/ld.so.conf.d/aarch64-linux-gnu.conf", debianMultiarch, 0o644).Owned("/etc/ld.so.conf.d/aarch64-linux-gnu.conf", "libc6", "")
	fs.File("/etc/ld.so.conf.d/libc.conf", debianLibcConf, 0o644).Owned("/etc/ld.so.conf.d/libc.conf", "libc-bin", "")
	fs.File("/etc/environment", ubuntuEnv, 0o644)
	fs.File("/etc/systemd/system.conf", systemConf, 0o644)
	fs.File("/etc/security/pam_env.conf", debianPamEnvConf, 0o644)
	return fs
}

func TestDistroDefaultsClean(t *testing.T) {
	got := checktest.Run(t, Check{}, debianFS(t).Context())
	checktest.None(t, got, check.Info)

	fs := checktest.NewFS(t)
	fs.File("/etc/ld.so.conf", rockyLdSoConf, 0o644).Owned("/etc/ld.so.conf", "glibc", "")
	fs.Mkdir("/etc/ld.so.conf.d")
	fs.File("/etc/environment", "", 0o644)
	checktest.None(t, checktest.Run(t, Check{}, fs.Context()), check.Info)

	// No package database: no ownership claims, no listings.
	fs2 := debianFS(t).NoPackageDB()
	checktest.None(t, checktest.Run(t, Check{}, fs2.Context()), check.Info)
}

func TestPreloadFile(t *testing.T) {
	cases := []struct {
		name    string
		content string
		setup   func(*checktest.FS)
		want    map[string]check.Severity // key substring -> severity
		reason  string                    // substring of the first finding's reason
	}{
		{"unowned", "/usr/lib/libsystemd-shared.so\n",
			func(fs *checktest.FS) { fs.File("/usr/lib/libsystemd-shared.so", "ELF", 0o755) },
			map[string]check.Severity{"preload:/usr/lib/libsystemd-shared.so": check.Suspicious}, "No package installed it"},
		{"missing", "/lib/x86_64-linux-gnu/libdl.so.3\n", nil,
			map[string]check.Severity{"preload:/lib/x86_64-linux-gnu/libdl.so.3": check.Suspicious}, "does not exist"},
		{"temp", "/dev/shm/.x/l.so", func(fs *checktest.FS) { fs.File("/dev/shm/.x/l.so", "ELF", 0o755) },
			map[string]check.Severity{"preload:/dev/shm/.x/l.so": check.Suspicious}, "temporary"},
		{"owned", "# speed up dpkg\n/usr/lib/aarch64-linux-gnu/libeatmydata.so\n",
			func(fs *checktest.FS) {
				fs.File("/usr/lib/aarch64-linux-gnu/libeatmydata.so", "ELF", 0o644)
				fs.Owned("/usr/lib/aarch64-linux-gnu/libeatmydata.so", "libeatmydata1", "")
			},
			map[string]check.Severity{"preload:/usr/lib/aarch64-linux-gnu/libeatmydata.so": check.Review}, "libeatmydata1"},
		{"owned but changed", "/usr/lib/libjemalloc.so.2\n",
			func(fs *checktest.FS) {
				fs.File("/usr/lib/libjemalloc.so.2", "ELF evil", 0o644)
				fs.Owned("/usr/lib/libjemalloc.so.2", "libjemalloc2", "0123456789abcdef0123456789abcdef")
			},
			map[string]check.Severity{"preload:/usr/lib/libjemalloc.so.2": check.Suspicious}, "differs"},
		{"two libs colon and space", "/tmp/a.so:/tmp/b.so /tmp/a.so\n", nil,
			map[string]check.Severity{"preload:/tmp/a.so": check.Suspicious, "preload:/tmp/b.so": check.Suspicious}, ""},
		{"bare name", "libprocesshider.so\n",
			func(fs *checktest.FS) { fs.File("/usr/local/lib/libprocesshider.so", "ELF", 0o644) },
			map[string]check.Severity{"preload:libprocesshider.so": check.Suspicious}, "No package"},
		{"comments only", "# nothing\n\n   \n", nil, map[string]check.Severity{}, ""},
		{"empty", "", nil, map[string]check.Severity{}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := debianFS(t)
			fs.File("/etc/ld.so.preload", c.content, 0o644)
			if c.setup != nil {
				c.setup(fs)
			}
			got := checktest.Run(t, Check{}, fs.Context())
			if len(got) != len(c.want) {
				t.Fatalf("want %d findings, got:\n%s", len(c.want), checktest.Dump(got))
			}
			for k, sev := range c.want {
				f := checktest.Want(t, got, sev, k)
				if f.Path != "/etc/ld.so.preload" || f.Verify == "" || f.Benign == "" {
					t.Errorf("incomplete finding %+v", f)
				}
				if c.reason != "" && !strings.Contains(f.Reason, c.reason) {
					t.Errorf("reason %q lacks %q", f.Reason, c.reason)
				}
			}
		})
	}
}

func TestPreloadFingerprintFollowsLibrary(t *testing.T) {
	fp := func(content string) string {
		fs := debianFS(t)
		fs.File("/etc/ld.so.preload", "/usr/lib/x.so\n", 0o644)
		fs.File("/usr/lib/x.so", content, 0o644)
		got := checktest.Run(t, Check{}, fs.Context())
		return checktest.Want(t, got, check.Suspicious, "preload:/usr/lib/x.so").Fingerprint
	}
	if a, b := fp("v1"), fp("v2"); a == b || a == "" {
		t.Errorf("fingerprints %q %q", a, b)
	}
}

func TestLdSoConf(t *testing.T) {
	fs := debianFS(t)
	fs.File("/etc/ld.so.conf.d/zz-evil.conf", "/tmp/.lib\n/home/bob/lib\n", 0o644)
	fs.File("/etc/ld.so.conf.d/oracle.conf", "/opt/oracle/instantclient_21_1\n", 0o644)
	fs.File("/etc/ld.so.conf.d/hidden.conf", "/usr/lib/.cache/x # comment\n", 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "libdir:/etc/ld.so.conf.d/zz-evil.conf:/tmp/.lib")
	checktest.Want(t, got, check.Suspicious, "libdir:/etc/ld.so.conf.d/zz-evil.conf:/home/bob/lib")
	checktest.Want(t, got, check.Suspicious, "libdir:/etc/ld.so.conf.d/hidden.conf:/usr/lib/.cache/x")
	f := checktest.Want(t, got, check.Info, "/etc/ld.so.conf.d/oracle.conf")
	if f.Fingerprint == "" {
		t.Error("listing without fingerprint")
	}
	// A file with a finding is not listed again.
	for _, f := range checktest.Find(got, "zz-evil.conf") {
		if f.Severity == check.Info {
			t.Errorf("duplicate listing %q", f.Key)
		}
	}
}

func TestLdSoConfIncludeOutsideDir(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/ld.so.conf", "include /usr/share/.x/*.conf\n", 0o644)
	fs.Owned("/etc/ld.so.conf", "glibc", "0123456789abcdef0123456789abcdef")
	fs.File("/usr/share/.x/a.conf", "/var/tmp/l\n", 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "libdir:/usr/share/.x/a.conf:/var/tmp/l")
}

func TestEnvFiles(t *testing.T) {
	fs := debianFS(t)
	fs.File("/etc/environment", ubuntuEnv+"LD_PRELOAD=/usr/lib/libz.so.9\n", 0o644)
	fs.File("/etc/security/pam_env.conf", debianPamEnvConf+"LD_AUDIT\tDEFAULT=/var/tmp/.a.so\n", 0o644)
	fs.File("/etc/systemd/system.conf.d/10-env.conf", "[Manager]\nDefaultEnvironment=\"FOO=bar baz\" LD_PRELOAD=/lib/.x.so\n", 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "env:/etc/environment:LD_PRELOAD=")
	if !strings.Contains(f.Reason, "does not exist") || f.Evidence["line_number"] != "2" {
		t.Errorf("reason %q evidence %v", f.Reason, f.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "env:/etc/security/pam_env.conf:LD_AUDIT=/var/tmp/.a.so")
	checktest.Want(t, got, check.Suspicious, "env:/etc/systemd/system.conf.d/10-env.conf:LD_PRELOAD=/lib/.x.so")
	if len(got) != 3 {
		t.Errorf("want 3 findings:\n%s", checktest.Dump(got))
	}
}

func TestProcesses(t *testing.T) {
	fs := debianFS(t)
	fs.File("/usr/lib/aarch64-linux-gnu/libjemalloc.so.2", "ELF", 0o644)
	fs.Owned("/usr/lib/aarch64-linux-gnu/libjemalloc.so.2", "libjemalloc2", "")
	fs.File("/usr/lib/.sshd/libhide.so", "ELF", 0o644)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd"})
	fs.ProcFile("1/environ", "HOME=/\x00TERM=linux\x00")
	for _, pid := range []string{"100", "200", "300"} {
		fs.Process(checktest.FakeProcess{PID: atoi(pid), Comm: "sshd", Exe: "/usr/sbin/sshd"})
		fs.ProcFile(pid+"/environ", "PATH=/usr/bin\x00LD_PRELOAD=/usr/lib/.sshd/libhide.so\x00")
	}
	fs.Process(checktest.FakeProcess{PID: 400, Comm: "redis-server", Exe: "/usr/bin/redis-server"})
	fs.ProcFile("400/environ", "LD_PRELOAD=/usr/lib/aarch64-linux-gnu/libjemalloc.so.2\x00")
	fs.Process(checktest.FakeProcess{PID: 500, Comm: "bash", Exe: "/usr/bin/bash"})
	fs.ProcFile("500/environ", "LD_PRELOAD=\x00LD_AUDIT=/tmp/a.so\x00")
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "proc-env:LD_PRELOAD=/usr/lib/.sshd/libhide.so")
	if f.Evidence["pids"] != "100,200,300" || f.Evidence["process_count"] != "3" || f.Evidence["commands"] != "sshd" {
		t.Errorf("evidence %v", f.Evidence)
	}
	if strings.Contains(f.Key, "100") {
		t.Errorf("key contains a PID: %q", f.Key)
	}
	checktest.Want(t, got, check.Review, "proc-env:LD_PRELOAD=/usr/lib/aarch64-linux-gnu/libjemalloc.so.2")
	checktest.Want(t, got, check.Suspicious, "proc-env:LD_AUDIT=/tmp/a.so")
	if len(got) != 3 {
		t.Errorf("want 3 findings:\n%s", checktest.Dump(got))
	}
}

func TestParsers(t *testing.T) {
	if got := parsePreload([]byte("a.so b.so:c.so # d.so\n#e.so\na.so\n")); strings.Join(got, ",") != "a.so,b.so,c.so" {
		t.Errorf("parsePreload %q", got)
	}
	if got := unitWords(`"A=b c" D='e f' G=h`); strings.Join(got, "|") != "A=b c|D=e f|G=h" {
		t.Errorf("unitWords %q", got)
	}
	if got := parseEnvironment([]byte("export LD_PRELOAD=\"/x.so\"\nLD_PRELOAD=\n#LD_AUDIT=/y\n")); len(got) != 1 || got[0].value != "/x.so" {
		t.Errorf("parseEnvironment %+v", got)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func TestNoPackageDB(t *testing.T) {
	fs := debianFS(t).NoPackageDB()
	fs.File("/etc/ld.so.preload", "/usr/lib/libx.so\n", 0o644)
	fs.File("/usr/lib/libx.so", "ELF", 0o644)
	fs.File("/etc/ld.so.conf.d/opt.conf", "/opt/x/lib\n", 0o644)
	fs.Process(checktest.FakeProcess{PID: 10, Comm: "redis-server"})
	fs.ProcFile("10/environ", "LD_PRELOAD=/usr/lib/libx.so\x00")
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "preload:/usr/lib/libx.so")
	if strings.Contains(f.Reason, "package") {
		t.Errorf("ownership claimed without a package database: %q", f.Reason)
	}
	checktest.Want(t, got, check.Review, "proc-env:LD_PRELOAD=/usr/lib/libx.so")
	if len(got) != 2 {
		t.Errorf("want 2 findings:\n%s", checktest.Dump(got))
	}
}

// Padding a file past the read limit must not hide an entry: the dynamic
// linker and pam_env read the whole file.
func TestLargeFiles(t *testing.T) {
	pad := strings.Repeat("#"+strings.Repeat(" ", 1022)+"\n", maxConf/1024+4)
	fs := debianFS(t)
	fs.File("/etc/ld.so.preload", pad+"/usr/lib/libsys.so\n", 0o644)
	fs.File("/etc/environment", ubuntuEnv+pad+"LD_PRELOAD=/usr/lib/libsys.so\n", 0o644)
	fs.File("/etc/ld.so.conf.d/zz.conf", pad+"/tmp/.l\n", 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "large:/etc/ld.so.preload")
	checktest.Want(t, got, check.Suspicious, "large:/etc/environment")
	checktest.Want(t, got, check.Suspicious, "large:/etc/ld.so.conf.d/zz.conf")
	for _, f := range got {
		if f.Severity == check.Info {
			t.Errorf("unexpected listing %q", f.Key)
		}
	}
}

// fakeroot registers its library directory through an alternatives link
// in /etc/ld.so.conf.d that no package owns; its target is packaged.
func TestConfLinkToPackagedFile(t *testing.T) {
	fs := debianFS(t)
	target := "/usr/lib/aarch64-linux-gnu/libfakeroot/fakeroot-aarch64-linux-gnu.conf"
	fs.File(target, "/usr/lib/aarch64-linux-gnu/libfakeroot\n", 0o644).Owned(target, "libfakeroot", "")
	fs.Symlink(target, "/etc/alternatives/libfakeroot-aarch64-linux-gnu.so.conf")
	fs.Symlink("/etc/alternatives/libfakeroot-aarch64-linux-gnu.so.conf", "/etc/ld.so.conf.d/aarch64-linux-gnu_fakeroot.conf")
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.None(t, got, check.Info)
}

func TestEnvironmentD(t *testing.T) {
	fs := debianFS(t)
	fs.Symlink("../../../etc/environment", "/usr/lib/environment.d/99-environment.conf")
	fs.File("/etc/environment.d/50-x.conf", "LD_PRELOAD=/dev/shm/.x.so\n", 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "env:/etc/environment.d/50-x.conf:LD_PRELOAD=/dev/shm/.x.so")
	if len(got) != 1 {
		t.Errorf("want 1 finding:\n%s", checktest.Dump(got))
	}
}

// A process started in its own mount namespace (unshare -m) must not turn
// a temporary or hidden preload into a mere Review item.
func TestOtherNamespaceTempLibrary(t *testing.T) {
	fs := debianFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd"})
	fs.Process(checktest.FakeProcess{PID: 70, Comm: "nginx", Exe: "/usr/sbin/nginx"})
	fs.Process(checktest.FakeProcess{PID: 80, Comm: "kworker", Exe: "/usr/bin/x"})
	fs.ProcFile("70/environ", "LD_PRELOAD=/usr/lib/aarch64-linux-gnu/libjemalloc.so.2\x00")
	fs.ProcFile("80/environ", "LD_PRELOAD=/tmp/.ICE-unix/libx.so\x00")
	for pid, ns := range map[string]string{"1": "mnt:[4026531841]", "70": "mnt:[4026532999]", "80": "mnt:[4026532998]"} {
		if err := os.MkdirAll(filepath.Join(fs.ProcDir, pid, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ns, filepath.Join(fs.ProcDir, pid, "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
	}
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "proc-env:LD_PRELOAD=/tmp/.ICE-unix/libx.so")
	if f.Evidence["container"] != "yes" {
		t.Errorf("evidence %v", f.Evidence)
	}
	// A container's allocator preload stays Review.
	checktest.Want(t, got, check.Review, "proc-env:LD_PRELOAD=/usr/lib/aarch64-linux-gnu/libjemalloc.so.2")
}

func FuzzParsers(f *testing.F) {
	for _, s := range []string{"a.so b.so:c.so # d\n", "export LD_PRELOAD=\"/x.so\"\n", "LD_PRELOAD DEFAULT=/x OVERRIDE=\"/y z\"\n", "[Manager]\nDefaultEnvironment=\"LD_PRELOAD=/a b\" 'X=y\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		b := []byte(s)
		parsePreload(b)
		parseEnvironment(b)
		parsePamEnv(b)
		parseSystemd(b)
		splitLibs(s)
	})
}

// Library names in ld.so.preload are chosen by whoever wrote it; they are
// shell-quoted in Verify.
func TestVerifyQuoted(t *testing.T) {
	fs := debianFS(t)
	lib := "/usr/lib/x;id.so"
	fs.File(lib, "ELF", 0o755)
	fs.File("/etc/ld.so.preload", lib+"\n", 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "preload:"+lib)
	if checktest.VerifyQuoted(t, got, lib) == 0 {
		t.Errorf("Verify does not show %q:\n%+v", lib, got)
	}
}

const (
	hostNS      = checktest.HostMountNS
	sandboxNS   = checktest.SandboxMountNS
	containerNS = checktest.ContainerMountNS
	umaJemalloc = "/opt/unified-monitoring-agent/embedded/lib/libjemalloc.so"
)

// sandboxFS has PID 1 on the scanned root and the given extra processes.
func sandboxFS(t *testing.T) *checktest.FS {
	fs := debianFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", MountNS: hostNS, Root: "/"})
	return fs
}

// Oracle Cloud's unified-monitoring-agent (fluentd) runs with PrivateTmp=
// in its own mount namespace, but on the host's root: its packaged
// jemalloc preload is judged like a host process's, not as "a container
// spoor does not check".
func TestSandboxedServicePackagedPreload(t *testing.T) {
	fs := sandboxFS(t)
	fs.File(umaJemalloc, "ELF", 0o644).Owned(umaJemalloc, "unified-monitoring-agent", "")
	for _, pid := range []int{900, 901} {
		fs.Process(checktest.FakeProcess{PID: pid, Comm: "ruby", Exe: "/opt/unified-monitoring-agent/embedded/bin/ruby", MountNS: sandboxNS, Root: "/"})
		fs.ProcFile(strconv.Itoa(pid)+"/environ", "PATH=/usr/bin\x00LD_PRELOAD="+umaJemalloc+"\x00")
	}
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "proc-env:LD_PRELOAD="+umaJemalloc)
	if f.Evidence["container"] != "" || strings.Contains(f.Reason, "container") {
		t.Errorf("sandboxed host service treated as a container: %q %v", f.Reason, f.Evidence)
	}
	if f.Evidence["package"] != "unified-monitoring-agent" || f.Evidence["process_count"] != "2" {
		t.Errorf("evidence %v", f.Evidence)
	}
}

// The same sandboxed service with a library no package installed is now
// Suspicious: a private mount namespace does not exempt it from host checks.
func TestSandboxedServiceUnownedPreload(t *testing.T) {
	fs := sandboxFS(t)
	lib := "/opt/agent/lib/libhook.so"
	fs.File(lib, "ELF", 0o644)
	fs.Process(checktest.FakeProcess{PID: 900, Comm: "agent", Exe: "/usr/bin/agent", MountNS: sandboxNS, Root: "/"})
	fs.ProcFile("900/environ", "LD_PRELOAD="+lib+"\x00")
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "proc-env:LD_PRELOAD="+lib)
}

// A temporary or hidden preload in a private mount namespace on the host
// root stays Suspicious.
func TestSandboxedServiceTempPreload(t *testing.T) {
	fs := sandboxFS(t)
	fs.Process(checktest.FakeProcess{PID: 900, Comm: "kworker", Exe: "/usr/bin/x", MountNS: sandboxNS, Root: "/"})
	fs.ProcFile("900/environ", "LD_PRELOAD=/tmp/.ICE-unix/libx.so\x00")
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "proc-env:LD_PRELOAD=/tmp/.ICE-unix/libx.so")
	if f.Evidence["container"] != "" {
		t.Errorf("evidence %v", f.Evidence)
	}
}

// A real container (its own root file system) with a library the host does
// not have stays Review with the container explanation; a temporary path
// in it stays Suspicious.
func TestContainerRootPreload(t *testing.T) {
	fs := sandboxFS(t)
	croot := checktest.ContainerRoot
	fs.Process(checktest.FakeProcess{PID: 950, Comm: "redis-server", Exe: "/usr/bin/redis-server", MountNS: containerNS, Root: croot})
	fs.ProcFile("950/environ", "LD_PRELOAD=/usr/lib/libjemalloc.so.2\x00")
	fs.Process(checktest.FakeProcess{PID: 951, Comm: "x", Exe: "/usr/bin/x", MountNS: containerNS, Root: croot})
	fs.ProcFile("951/environ", "LD_PRELOAD=/dev/shm/.x.so\x00")
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "proc-env:LD_PRELOAD=/usr/lib/libjemalloc.so.2")
	if f.Evidence["container"] != "yes" || !strings.Contains(f.Reason, "container") {
		t.Errorf("container process: %q %v", f.Reason, f.Evidence)
	}
	checktest.Want(t, got, check.Suspicious, "proc-env:LD_PRELOAD=/dev/shm/.x.so")
}

// A process in its own mount namespace on the host root can mount its own
// library over a packaged one (unshare -m; mount --bind /tmp/.x.so
// /usr/lib/x86_64-linux-gnu/libz.so.1) and preload that path. The packaged
// file in the scanned root says nothing about what the process loads: the
// finding is Suspicious and names no package. PID 1's root is the guest
// directory /hostview here, standing in for what the namespace shows.
func TestSandboxedShadowedPreload(t *testing.T) {
	fs := debianFS(t)
	lib := "/usr/lib/x86_64-linux-gnu/libz.so.1"
	fs.File(lib, "ELF zlib", 0o644).Owned(lib, "zlib1g", "")
	fs.File("/hostview"+lib, "ELF hook", 0o644)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", MountNS: hostNS, Root: "/hostview"})
	fs.Process(checktest.FakeProcess{PID: 900, Comm: "sshd", Exe: "/usr/sbin/sshd", MountNS: sandboxNS, Root: "/hostview"})
	fs.ProcFile("900/environ", "LD_PRELOAD="+lib+"\x00")
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "proc-env:LD_PRELOAD="+lib)
	if f.Evidence["package"] != "" || !strings.HasPrefix(f.Evidence["shadowed"], "yes") {
		t.Errorf("evidence %v", f.Evidence)
	}
}
