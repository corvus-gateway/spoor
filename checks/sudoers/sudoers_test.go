package sudoers

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// distro builds a fake root from the real default files of a distribution
// (sudo installed), with the package ownership found in the images.
func distro(t *testing.T, name string) *checktest.FS {
	t.Helper()
	fsys := checktest.NewFS(t)
	base := filepath.Join("testdata", name)
	err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, p)
		mode := os.FileMode(0o440)
		if strings.HasSuffix(rel, "passwd") {
			mode = 0o644
		}
		fsys.File("/"+filepath.ToSlash(rel), string(b), mode)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys.Mkdir("/etc/sudoers.d")
	os.Chmod(fsys.Host("/etc/sudoers.d"), 0o750)
	fsys.Owned("/etc/sudoers", "sudo", "")
	if _, err := os.Stat(fsys.Host("/etc/sudoers.d/README")); err == nil {
		fsys.Owned("/etc/sudoers.d/README", "sudo", "")
	}
	return fsys
}

func TestDistroDefaults(t *testing.T) {
	want := map[string]int{"debian12": 2, "ubuntu2404": 3, "rocky9": 2, "alma9": 2}
	for d, n := range want {
		t.Run(d, func(t *testing.T) {
			got := checktest.Run(t, Check{}, distro(t, d).Context())
			checktest.None(t, got, check.Review)
			if len(got) != n {
				t.Errorf("want %d Info rules, got:\n%s", n, checktest.Dump(got))
			}
			checktest.Want(t, got, check.Info, "rule:/etc/sudoers:root ALL=")
		})
	}
}

// cloudInit is /etc/sudoers.d/90-cloud-init-users as written on Ubuntu
// cloud images.
const cloudInit = "# Created by cloud-init v. 24.1.3-0ubuntu3 on Mon, 01 Jul 2024 10:00:00 +0000\n\n# User rules for ubuntu\nubuntu ALL=(ALL) NOPASSWD:ALL\n"

const passwd = "root:x:0:0:root:/root:/bin/bash\n" +
	"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
	"nagios:x:112:120::/var/lib/nagios:/usr/sbin/nologin\n" +
	"postgres:x:110:118::/var/lib/postgresql:/bin/bash\n" +
	"ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n" +
	"alice:x:1001:1001::/home/alice:/bin/bash\n"

const mainSudoers = "Defaults\tenv_reset\nDefaults\tsecure_path=\"/usr/sbin:/usr/bin\"\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"

func TestCases(t *testing.T) {
	cases := []struct {
		name  string
		main  string            // appended to mainSudoers
		files map[string]string // sudoers.d files
		sev   check.Severity
		about string
		none  bool
	}{
		{name: "cloud-init nopasswd", files: map[string]string{"90-cloud-init-users": cloudInit}, sev: check.Review, about: "rule:/etc/sudoers.d/90-cloud-init-users:ubuntu ALL=(ALL) NOPASSWD:ALL"},
		{name: "nopasswd shell", main: "alice ALL=(root) NOPASSWD: /bin/bash\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd python via alias", main: "Cmnd_Alias PY = /usr/bin/python3.11 -c *\nalice ALL = NOPASSWD: PY\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd vim with args", main: "alice ALL=(ALL) NOPASSWD: /usr/bin/vim /etc/hosts\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd wildcard", main: "alice ALL=(ALL) NOPASSWD: /usr/bin/*\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd specific command is info", main: "alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx\n", sev: check.Info, about: "rule:/etc/sudoers:alice"},
		{name: "password all is info", main: "alice ALL=(ALL) ALL\n", sev: check.Info, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd inherits", main: "alice ALL=(ALL) NOPASSWD: /usr/bin/ls, /bin/sh\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "passwd tag resets", main: "alice ALL=(ALL) NOPASSWD: /usr/bin/ls, PASSWD: /bin/sh\n", sev: check.Info, about: "rule:/etc/sudoers:alice"},
		{name: "negated all ignored", main: "alice ALL=(ALL) NOPASSWD: /usr/bin/ls, !ALL\n", sev: check.Info, about: "rule:/etc/sudoers:alice"},
		{name: "missing user", main: "mallory ALL=(ALL) ALL\n", sev: check.Suspicious, about: "rule:/etc/sudoers:mallory"},
		{name: "missing user via alias", main: "User_Alias OPS = alice, ghost\nOPS ALL=(ALL) ALL\n", sev: check.Suspicious, about: "rule:/etc/sudoers:OPS"},
		{name: "www-data all", files: map[string]string{"www": "www-data ALL=(ALL) NOPASSWD: ALL\n"}, sev: check.Suspicious, about: "rule:/etc/sudoers.d/www:"},
		{name: "system account with shell all", main: "postgres ALL=(ALL) ALL\n", sev: check.Suspicious, about: "rule:/etc/sudoers:postgres"},
		{name: "nagios fixed command", main: "nagios ALL=(root) NOPASSWD: /usr/lib/nagios/plugins/check_raid\n", sev: check.Review, about: "rule:/etc/sudoers:nagios"},
		{name: "every user nopasswd all", main: "ALL ALL=(ALL) NOPASSWD: ALL\n", sev: check.Suspicious, about: "rule:/etc/sudoers:ALL ALL"},
		{name: "env_keep LD_PRELOAD", main: "Defaults env_keep += \"LD_PRELOAD\"\n", sev: check.Suspicious, about: "defaults:/etc/sudoers"},
		{name: "env_keep LD_LIBRARY_PATH scoped", main: "Defaults:alice env_keep=\"HOME LD_LIBRARY_PATH\"\n", sev: check.Suspicious, about: "defaults:/etc/sudoers"},
		{name: "env_check LD_PRELOAD", files: map[string]string{"x": "Defaults env_check += LD_PRELOAD\n"}, sev: check.Suspicious, about: "defaults:/etc/sudoers.d/x"},
		{name: "env_keep removing LD_PRELOAD is fine", main: "Defaults env_keep -= \"LD_PRELOAD\"\n", about: "defaults:", none: true},
		{name: "env_keep harmless", main: "Defaults env_keep += \"SSH_AUTH_SOCK\"\n", about: "defaults:", none: true},
		{name: "not env_reset", main: "Defaults !env_reset\n", sev: check.Suspicious, about: "defaults:/etc/sudoers"},
		{name: "not authenticate", main: "Defaults:alice !authenticate\n", sev: check.Review, about: "defaults:/etc/sudoers"},
		{name: "continuation line", main: "alice ALL=(ALL) \\\n   NOPASSWD: \\\n   ALL\n", sev: check.Review, about: "rule:/etc/sudoers:alice ALL=(ALL) NOPASSWD: ALL"},
		{name: "includedir skips dotted files", files: map[string]string{"evil.bak": "www-data ALL=(ALL) NOPASSWD: ALL\n", "old~": "www-data ALL=(ALL) NOPASSWD: ALL\n"}, about: "www-data", none: true},
		{name: "include relative", main: "#include extra\n", files: map[string]string{"../extra": "www-data ALL=(ALL) NOPASSWD: ALL\n"}, sev: check.Suspicious, about: "rule:/etc/extra:"},
		{name: "unowned file info", files: map[string]string{"50-alice": "alice ALL=(root) /usr/bin/systemctl\n"}, sev: check.Info, about: "file:/etc/sudoers.d/50-alice"},
		{name: "unowned file with finding not listed", files: map[string]string{"90-cloud-init-users": cloudInit}, about: "file:/etc/sudoers.d/90-cloud-init-users", none: true},
		{name: "host separator", main: "alice ALL = /usr/bin/ls : db1 = NOPASSWD: /bin/bash\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		// PANIX --sudoers-backdoor writes exactly this file.
		{name: "panix sudoers backdoor", files: map[string]string{"alice": "alice ALL=(ALL) NOPASSWD:ALL\n"}, sev: check.Review, about: "rule:/etc/sudoers.d/alice:"},
		// PANIX malicious container: nsenter gives a root shell on the host.
		{name: "nopasswd nsenter", main: "alice ALL=(ALL) NOPASSWD: /usr/bin/nsenter\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd docker with any args", main: "alice ALL=(root) NOPASSWD: /usr/bin/docker *\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd systemctl fixed args is info", main: "alice ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx\n", sev: check.Info, about: "rule:/etc/sudoers:alice"},
		{name: "nopasswd directory", main: "alice ALL=(root) NOPASSWD: /usr/local/bin/\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "www-data tar any args", main: "www-data ALL=(root) NOPASSWD: /bin/tar\n", sev: check.Suspicious, about: "rule:/etc/sudoers:www-data"},
		{name: "root nopasswd all is info", main: "root ALL=(ALL) NOPASSWD: ALL\n", sev: check.Info, about: "rule:/etc/sudoers:root ALL=(ALL) NOPASSWD"},
		{name: "deploy as www-data is info", main: "alice ALL=(www-data) NOPASSWD: ALL\n", sev: check.Info, about: "rule:/etc/sudoers:alice"},
		{name: "runas alias to root", main: "Runas_Alias ADMINS = root, admin\nalice ALL=(ADMINS) NOPASSWD: ALL\n", sev: check.Review, about: "rule:/etc/sudoers:alice"},
		{name: "runas alias without root", main: "Runas_Alias WEB = www-data, nginx\nalice ALL=(WEB) NOPASSWD: ALL\n", sev: check.Info, about: "rule:/etc/sudoers:alice"},
		{name: "env_keep wildcard", main: "Defaults env_keep += \"LD_*\"\n", sev: check.Suspicious, about: "defaults:/etc/sudoers"},
		{name: "env_keep star", main: "Defaults env_keep = \"*\"\n", sev: check.Suspicious, about: "defaults:/etc/sudoers"},
		{name: "env_keep PYTHONPATH", main: "Defaults env_keep += \"PYTHONPATH\"\n", sev: check.Review, about: "defaults:/etc/sudoers"},
		{name: "uid comment not stripped", main: "#1001 ALL=(ALL) NOPASSWD: ALL\n", sev: check.Review, about: "rule:/etc/sudoers:#1001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := checktest.NewFS(t)
			fsys.File("/etc/passwd", passwd, 0o644)
			fsys.File("/etc/sudoers", mainSudoers+tc.main, 0o440)
			fsys.Owned("/etc/sudoers", "sudo", "")
			fsys.Mkdir("/etc/sudoers.d")
			for n, c := range tc.files {
				fsys.File(filepath.Join("/etc/sudoers.d", n), c, 0o440)
			}
			got := checktest.Run(t, Check{}, fsys.Context())
			for _, x := range checktest.Find(got, tc.about) {
				if x.Severity > tc.sev && !tc.none {
					t.Errorf("finding graded higher than %s: %s %s", tc.sev, x.Severity, x.Title)
				}
			}
			if tc.none {
				if tc.about == "www-data" || strings.HasPrefix(tc.about, "file:") || strings.HasPrefix(tc.about, "defaults:") {
					if fs := checktest.Find(got, tc.about); len(fs) > 0 {
						t.Errorf("unexpected:\n%s", checktest.Dump(fs))
					}
				}
				return
			}
			f := checktest.Want(t, got, tc.sev, tc.about)
			if f.Verify == "" || f.Fingerprint == "" || (f.Severity > check.Info && f.Benign == "") {
				t.Errorf("incomplete finding %+v", f)
			}
		})
	}
}

func TestDirectoryUsers(t *testing.T) {
	fsys := checktest.NewFS(t)
	fsys.File("/etc/passwd", passwd, 0o644)
	// RHEL 9 default: sss listed but SSSD not configured.
	fsys.File("/etc/nsswitch.conf", "passwd:     sss files systemd\ngroup: sss files systemd\n", 0o644)
	fsys.File("/etc/sudoers", mainSudoers+"jdoe ALL=(ALL) ALL\n", 0o440)
	got := checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Suspicious, "rule:/etc/sudoers:jdoe")
	fsys.File("/etc/sssd/sssd.conf", "[sssd]\ndomains = example.com\n", 0o600)
	got = checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Review, "rule:/etc/sudoers:jdoe")
	fsys.File("/etc/nsswitch.conf", "passwd: files ldap\n", 0o644)
	got = checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Review, "rule:/etc/sudoers:jdoe")
	// Debian/Ubuntu/RHEL default nsswitch.conf ("files systemd") is local.
	fsys.File("/etc/nsswitch.conf", "passwd:         files systemd\n", 0o644)
	got = checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Suspicious, "rule:/etc/sudoers:jdoe")
}

func TestPermissions(t *testing.T) {
	fsys := checktest.NewFS(t)
	fsys.File("/etc/sudoers", mainSudoers, 0o440)
	fsys.File("/etc/sudoers.d/x", "alice ALL=(ALL) ALL\n", 0o666)
	got := checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Suspicious, "perm:/etc/sudoers.d/x")
	if n := len(checktest.Find(got, "perm:")); n != 1 {
		t.Errorf("want 1 perm finding:\n%s", checktest.Dump(got))
	}
	os.Chmod(fsys.Host("/etc/sudoers.d"), 0o777)
	got = checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Suspicious, "perm:/etc/sudoers.d")
}

func TestNoPackageDBNoListing(t *testing.T) {
	fsys := checktest.NewFS(t)
	fsys.File("/etc/sudoers", mainSudoers, 0o440)
	fsys.File("/etc/sudoers.d/x", "root ALL=(ALL) ALL\n", 0o440)
	fsys.NoPackageDB()
	got := checktest.Run(t, Check{}, fsys.Context())
	if len(checktest.Find(got, "file:")) != 0 {
		t.Error("unowned listing without a package database")
	}
}

func TestNoSudo(t *testing.T) {
	got := checktest.Run(t, Check{}, checktest.NewFS(t).Context())
	if len(got) != 0 {
		t.Error("findings without sudoers")
	}
}

func TestParseRule(t *testing.T) {
	r, ok := parseRule("alice, %ops  web1,web2 = (root : wheel) NOPASSWD: SETENV: /usr/bin/ls -l, PASSWD: sha256:abc /bin/x, CWD=/tmp !/bin/su")
	if !ok {
		t.Fatal("not parsed")
	}
	if !reflect.DeepEqual(r.Users, []string{"alice", "%ops"}) || r.Hosts != "web1,web2" {
		t.Errorf("users %q hosts %q", r.Users, r.Hosts)
	}
	want := []Cmnd{
		{Runas: "(root : wheel)", NoPasswd: true, Command: "/usr/bin/ls -l"},
		{Runas: "(root : wheel)", NoPasswd: false, Command: "/bin/x"},
		{Runas: "(root : wheel)", NoPasswd: false, Negated: true, Command: "/bin/su"},
	}
	if !reflect.DeepEqual(r.Cmnds, want) {
		t.Errorf("got %+v", r.Cmnds)
	}
}

func TestParseText(t *testing.T) {
	s := ParseText("x", "# comment\nDefaults\tenv_keep += \"A B # not comment\", !lecture # c\nCmnd_Alias SH = /bin/sh, /bin/bash : ED = /usr/bin/vi\n")
	if len(s.Defaults) != 2 || s.Defaults[0].Value != "A B # not comment" || !s.Defaults[1].Negated || s.Defaults[1].Name != "lecture" {
		t.Errorf("defaults %+v", s.Defaults)
	}
	if !reflect.DeepEqual(s.Aliases["Cmnd:SH"], []string{"/bin/sh", "/bin/bash"}) || !reflect.DeepEqual(s.Aliases["Cmnd:ED"], []string{"/usr/bin/vi"}) {
		t.Errorf("aliases %+v", s.Aliases)
	}
}

func TestIncludeLoop(t *testing.T) {
	fsys := checktest.NewFS(t)
	fsys.File("/etc/sudoers", "@include /etc/sudoers\n@include /etc/a\n", 0o440)
	fsys.File("/etc/a", "@include /etc/a\nroot ALL=(ALL) ALL\n", 0o440)
	s := Load(fsys.Context().Root)
	if len(s.Files) != 2 || len(s.Rules) != 1 {
		t.Errorf("files %v rules %d", s.Files, len(s.Rules))
	}
}

// TestSudoConf covers sudo.conf: a policy file other than /etc/sudoers is
// read instead, and plugins from odd places are reported.
func TestSudoConf(t *testing.T) {
	fsys := checktest.NewFS(t)
	fsys.File("/etc/passwd", passwd, 0o644)
	fsys.File("/etc/sudoers", mainSudoers, 0o440)
	fsys.File("/var/tmp/.s", "www-data ALL=(ALL) NOPASSWD: ALL\n", 0o440)
	fsys.File("/etc/sudo.conf", "Plugin sudoers_policy sudoers.so sudoers_file=/var/tmp/.s\nPlugin sudoers_io sudoers.so\n", 0o644)
	got := checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Suspicious, "sudo.conf:sudoers_file:/var/tmp/.s")
	checktest.Want(t, got, check.Suspicious, "rule:/var/tmp/.s:www-data")

	fsys = checktest.NewFS(t)
	fsys.File("/etc/sudoers", mainSudoers, 0o440)
	fsys.File("/dev/shm/.p.so", "x", 0o755)
	fsys.File("/usr/lib/x/approve.so", "x", 0o755)
	fsys.File("/etc/sudo.conf", "Plugin approval /usr/lib/x/approve.so\nPath noexec /dev/shm/.p.so\n", 0o644)
	got = checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Suspicious, "sudo.conf:Path:noexec:/dev/shm/.p.so")
	checktest.Want(t, got, check.Review, "sudo.conf:Plugin:approval:/usr/lib/x/approve.so")

	// RHEL's default sudo.conf lists the stock plugins: nothing to report.
	fsys = checktest.NewFS(t)
	fsys.File("/etc/sudoers", mainSudoers, 0o440)
	fsys.File("/etc/sudo.conf", "Plugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\nPlugin sudoers_audit sudoers.so\nSet disable_coredump false\n", 0o644)
	got = checktest.Run(t, Check{}, fsys.Context())
	if n := len(checktest.Find(got, "sudo.conf")); n != 0 {
		t.Errorf("default sudo.conf reported:\n%s", checktest.Dump(got))
	}
}

// TestTooLarge: sudo reads files of any size, so padding must not hide a
// rule.
func TestTooLarge(t *testing.T) {
	fsys := checktest.NewFS(t)
	fsys.File("/etc/sudoers", mainSudoers, 0o440)
	pad := strings.Repeat("# padding padding padding padding padding padding\n", maxFileBytes/50+10)
	fsys.File("/etc/sudoers.d/00-big", pad+"www-data ALL=(ALL) NOPASSWD: ALL\n", 0o440)
	got := checktest.Run(t, Check{}, fsys.Context())
	checktest.Want(t, got, check.Suspicious, "too-large:/etc/sudoers.d/00-big")
}

// TestVerifyQuoting: a file name chosen by an intruder must not run as a
// command when a person pastes the Verify line.
func TestVerifyQuoting(t *testing.T) {
	fsys := checktest.NewFS(t)
	fsys.File("/etc/passwd", passwd, 0o644)
	fsys.File("/etc/sudoers", mainSudoers, 0o440)
	fsys.File("/etc/sudoers.d/a;id", "alice ALL=(ALL) NOPASSWD: ALL\n", 0o440)
	got := checktest.Run(t, Check{}, fsys.Context())
	f := checktest.Want(t, got, check.Review, "rule:/etc/sudoers.d/a;id")
	if !strings.Contains(f.Verify, "'/etc/sudoers.d/a;id'") {
		t.Errorf("verify not quoted: %s", f.Verify)
	}
}

func FuzzParseText(f *testing.F) {
	for _, d := range []string{"debian12", "rocky9"} {
		b, err := os.ReadFile(filepath.Join("testdata", d, "etc/sudoers"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b))
	}
	f.Add("User_Alias A = b, c : D = e\nA ALL = (ALL : ALL) NOPASSWD: SETENV: /bin/sh, !/bin/su : h = (x) /y\\\n z\nDefaults:%g !env_reset, env_keep += \"LD_*\"\n")
	f.Fuzz(func(t *testing.T, text string) {
		s := ParseText("x", text)
		e := &env{users: map[string]sysview.User{}}
		for _, r := range s.Rules {
			e.judgeRule(s, r)
			for _, c := range r.Cmnds {
				runasTarget(s, c.Runas)
			}
		}
		for _, d := range s.Defaults {
			judgeDefault(d)
		}
	})
}

// Oracle Cloud's Ubuntu images ship an agent sudoers file granting the
// snap_daemon service account root commands without a password. It is a
// platform default: Review, not Suspicious. The same rule in another file,
// or for another service account, stays Suspicious.
func TestVendorAgentSudoers(t *testing.T) {
	const rule = "snap_daemon ALL=(root) NOPASSWD: SETENV: /usr/bin/systemctl, /usr/bin/cp, /usr/bin/apt-get\n"
	setup := func(t *testing.T, file, content string) []check.Finding {
		fsys := distro(t, "ubuntu2404")
		pw, _ := os.ReadFile(fsys.Host("/etc/passwd"))
		fsys.File("/etc/passwd", string(pw)+"snap_daemon:x:584788:584788::/nonexistent:/usr/bin/false\nwww-data2:x:34:34::/var/www:/usr/sbin/nologin\n", 0o644)
		fsys.File(file, content, 0o440)
		return checktest.Run(t, Check{}, fsys.Context())
	}
	got := setup(t, "/etc/sudoers.d/100-oracle-cloud-agent-users", rule)
	f := checktest.Want(t, got, check.Review, "100-oracle-cloud-agent-users")
	if f.Evidence["vendor"] != "Oracle Cloud Agent" {
		t.Errorf("vendor evidence: %v", f.Evidence)
	}
	checktest.NoneAbout(t, got, check.Suspicious, "100-oracle-cloud-agent-users")

	got = setup(t, "/etc/sudoers.d/99-x", rule)
	checktest.Want(t, got, check.Suspicious, "99-x")

	got = setup(t, "/etc/sudoers.d/100-oracle-cloud-agent-users", "www-data2 ALL=(ALL) NOPASSWD: ALL\n")
	checktest.Want(t, got, check.Suspicious, "100-oracle-cloud-agent-users")
}
