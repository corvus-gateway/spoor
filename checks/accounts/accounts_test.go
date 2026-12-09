package accounts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// distroFS loads the real default account files of a distribution from
// testdata (copied from the official container images with openssh-server,
// sudo, nginx and php-fpm installed).
func distroFS(t *testing.T, distro string) *checktest.FS {
	t.Helper()
	fs := checktest.NewFS(t)
	for _, name := range []string{"passwd", "shadow", "group", "login.defs", "shells"} {
		b, err := os.ReadFile(filepath.Join("testdata", distro, name))
		if err != nil {
			t.Fatal(err)
		}
		fs.File("/etc/"+name, string(b), 0o644)
	}
	return fs
}

func TestDistroDefaults(t *testing.T) {
	for _, d := range []string{"debian12", "ubuntu2404", "rocky9", "alma9"} {
		t.Run(d, func(t *testing.T) {
			got := checktest.Run(t, Check{}, distroFS(t, d).Context())
			checktest.None(t, got, check.Review)
			// root is always listed as a login account.
			f := checktest.Want(t, got, check.Info, "user:root")
			if f.Evidence["password"] != "locked" {
				t.Errorf("root password state = %q, want locked", f.Evidence["password"])
			}
			for _, f := range got {
				if strings.Contains(f.Key, "sync") || strings.Contains(f.Key, "shutdown") || strings.Contains(f.Key, "halt") {
					t.Errorf("non-login account listed: %s", f.Key)
				}
			}
		})
	}
	// Ubuntu's default user is in the sudo group.
	got := checktest.Run(t, Check{}, distroFS(t, "ubuntu2404").Context())
	f := checktest.Want(t, got, check.Info, "user:ubuntu")
	if f.Evidence["admin_groups"] != "sudo" {
		t.Errorf("ubuntu admin_groups = %q", f.Evidence["admin_groups"])
	}
}

const basePasswd = "root:x:0:0:root:/root:/bin/bash\n" +
	"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
	"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
	"alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\n"

const baseShadow = "root:$6$abc$SECRETHASHROOT:19000:0:99999:7:::\n" +
	"daemon:*:19000:0:99999:7:::\n" +
	"www-data:*:19000:0:99999:7:::\n" +
	"alice:$6$def$SECRETHASHALICE:19500:0:99999:7:::\n"

const baseGroup = "root:x:0:\nsudo:x:27:alice\nwheel:x:10:\nalice:x:1000:\n"

func TestCases(t *testing.T) {
	cases := []struct {
		name   string
		passwd string
		shadow string // "" = no shadow file
		defs   string
		group  string // "" = baseGroup
		sev    check.Severity
		about  string
		none   bool // expect no finding about `about` at Review or above
	}{
		{name: "second uid 0", passwd: basePasswd + "toor:x:0:0::/root:/bin/bash\n",
			shadow: baseShadow + "toor:!:19000::::::\n", sev: check.Suspicious, about: "uid0:toor"},
		{name: "uid 0 with nologin is still root", passwd: basePasswd + "svc:x:0:0::/:/usr/sbin/nologin\n",
			shadow: baseShadow + "svc:*:19000::::::\n", sev: check.Suspicious, about: "uid0:svc"},
		{name: "empty shadow password", passwd: basePasswd + "bob:x:1001:1001::/home/bob:/bin/bash\n",
			shadow: baseShadow + "bob::19000:0:99999:7:::\n", sev: check.Suspicious, about: "empty-password:bob"},
		{name: "empty passwd field", passwd: basePasswd + "eve::1002:1002::/home/eve:/bin/sh\n",
			shadow: baseShadow, sev: check.Suspicious, about: "empty-password:eve"},
		{name: "empty password on nologin is fine", passwd: basePasswd + "svc:x:998:998::/:/usr/sbin/nologin\n",
			shadow: baseShadow + "svc::19000::::::\n", about: "svc", none: true},
		{name: "system account with password and shell", passwd: basePasswd + "postgres:x:110:118::/var/lib/postgresql:/bin/bash\n",
			shadow: baseShadow + "postgres:$6$x$HASH:19000::::::\n", sev: check.Review, about: "system-password:postgres"},
		{name: "system account with locked password and shell is fine", passwd: basePasswd + "postgres:x:110:118::/var/lib/postgresql:/bin/bash\n",
			shadow: baseShadow + "postgres:*:19000::::::\n", about: "system-password:postgres", none: true},
		{name: "login.defs UID_MIN 500", passwd: basePasswd + "old:x:600:600::/home/old:/bin/bash\n",
			shadow: baseShadow + "old:$6$x$HASH:19000::::::\n", defs: "UID_MIN 500\nUID_MAX 60000\n", about: "system-password:old", none: true},
		{name: "login.defs UID_MIN 1000", passwd: basePasswd + "old:x:600:600::/home/old:/bin/bash\n",
			shadow: baseShadow + "old:$6$x$HASH:19000::::::\n", defs: "UID_MIN\t\t\t 1000\n", sev: check.Review, about: "system-password:old"},
		{name: "missing from shadow", passwd: basePasswd + "mallory:x:1003:1003::/home/mallory:/bin/bash\n",
			shadow: baseShadow, sev: check.Review, about: "no-shadow:mallory"},
		{name: "missing from shadow but nologin", passwd: basePasswd + "svc2:x:997:997::/:/sbin/nologin\n",
			shadow: baseShadow, about: "svc2", none: true},
		{name: "no shadow file at all", passwd: basePasswd + "mallory:x:1003:1003::/home/mallory:/bin/bash\n",
			shadow: "", about: "no-shadow", none: true},
		{name: "duplicate uid", passwd: basePasswd + "alice2:x:1000:1000::/home/alice:/bin/bash\n",
			shadow: baseShadow + "alice2:!:19000::::::\n", sev: check.Review, about: "dup-uid:1000"},
		{name: "duplicate name", passwd: basePasswd + "alice:x:1005:1005::/home/alice:/bin/bash\n",
			shadow: baseShadow, sev: check.Review, about: "dup-name:alice"},
		{name: "listing", passwd: basePasswd, shadow: baseShadow, sev: check.Info, about: "user:alice"},
		// PANIX --passwd-user: a line with a crypt hash appended to /etc/passwd.
		{name: "hash in passwd", passwd: basePasswd + "svc:$1$xyz$SECRETHASHPASSWD:1004:1004::/home/svc:/bin/bash\n",
			shadow: baseShadow, sev: check.Suspicious, about: "passwd-hash:svc"},
		{name: "locked marker in passwd is fine", passwd: basePasswd + "svc:*:1004:1004::/home/svc:/bin/bash\n",
			shadow: baseShadow + "svc:!:19000::::::\n", about: "passwd-hash:svc", none: true},
		{name: "hash in passwd on nologin is fine", passwd: basePasswd + "svc:$1$xyz$SECRETHASH:998:998::/:/usr/sbin/nologin\n",
			shadow: baseShadow, about: "passwd-hash:svc", none: true},
		// glibc reads the UID with strtoul, which skips spaces and "+".
		{name: "uid 0 written with a space", passwd: basePasswd + "toor:x: 0:0::/root:/bin/bash\n",
			shadow: baseShadow, sev: check.Suspicious, about: "uid0-odd:toor"},
		{name: "broken line", passwd: basePasswd + "garbage-line-without-fields\n",
			shadow: baseShadow, sev: check.Review, about: "passwd-odd:garbage"},
		{name: "NIS compat lines are fine", passwd: basePasswd + "+@admins::::::\n+\n",
			shadow: baseShadow, about: "passwd-odd", none: true},
		// PANIX --backdoor-system-user: "/usr/sbin/nologin " (trailing space)
		// is a copy of dash.
		{name: "nologin with trailing space", passwd: basePasswd + "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin \n",
			shadow: baseShadow + "news:*:19000::::::\n", sev: check.Suspicious, about: "shell:news"},
		{name: "shell in tmp", passwd: basePasswd + "bob:x:1001:1001::/home/bob:/tmp/.x/sh\n",
			shadow: baseShadow + "bob:!:19000::::::\n", sev: check.Suspicious, about: "shell:bob"},
		{name: "fake nologin elsewhere", passwd: basePasswd + "svc:x:998:998::/:/opt/x/nologin\n",
			shadow: baseShadow + "svc:!:19000::::::\n", sev: check.Review, about: "shell:svc"},
		{name: "shell not in /etc/shells", passwd: basePasswd + "bob:x:1001:1001::/home/bob:/usr/local/bin/menu\n",
			shadow: baseShadow + "bob:!:19000::::::\n", sev: check.Review, about: "shell:bob"},
		{name: "merged-usr spelling of a listed shell is fine", passwd: basePasswd + "bob:x:1001:1001::/home/bob:/usr/bin/bash\n",
			shadow: baseShadow + "bob:!:19000::::::\n", about: "shell:bob", none: true},
		{name: "service account in sudo group", passwd: basePasswd, group: "root:x:0:\nsudo:x:27:alice,www-data\n",
			shadow: baseShadow, sev: check.Review, about: "service-admin:www-data"},
		{name: "RHEL operator in root group is fine", passwd: basePasswd + "operator:x:11:0:operator:/root:/sbin/nologin\n",
			shadow: baseShadow, about: "service-admin", none: true},
		{name: "nologin not listed", passwd: basePasswd, shadow: baseShadow, about: "user:www-data", none: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := checktest.NewFS(t)
			fs.File("/etc/passwd", tc.passwd, 0o644)
			group := baseGroup
			if tc.group != "" {
				group = tc.group
			}
			fs.File("/etc/group", group, 0o644)
			fs.File("/etc/shells", "/bin/sh\n/bin/bash\n/usr/bin/sh\n", 0o644)
			fs.Symlink("usr/bin", "/bin")
			fs.File("/usr/bin/bash", "", 0o755)
			if tc.shadow != "" {
				fs.File("/etc/shadow", tc.shadow, 0o640)
			}
			if tc.defs != "" {
				fs.File("/etc/login.defs", tc.defs, 0o644)
			}
			got := checktest.Run(t, Check{}, fs.Context())
			if tc.none {
				checktest.NoneAbout(t, got, check.Review, tc.about)
				if strings.HasPrefix(tc.about, "user:") && len(checktest.Find(got, tc.about)) > 0 {
					t.Errorf("unexpected listing %s", tc.about)
				}
				return
			}
			checktest.Want(t, got, tc.sev, tc.about)
			noSecrets(t, got)
		})
	}
}

func TestListingEvidence(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", basePasswd, 0o644)
	fs.File("/etc/shadow", baseShadow, 0o640)
	fs.File("/etc/group", baseGroup, 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Info, "user:alice")
	want := map[string]string{"uid": "1000", "shell": "/bin/bash", "home": "/home/alice", "password": "set", "admin_groups": "sudo", "password_changed": "2023-05-23"}
	for k, v := range want {
		if f.Evidence[k] != v {
			t.Errorf("evidence[%s] = %q, want %q", k, f.Evidence[k], v)
		}
	}
	r := checktest.Want(t, got, check.Info, "user:root")
	if r.Evidence["admin_groups"] != "root" {
		t.Errorf("root admin_groups = %q", r.Evidence["admin_groups"])
	}
	noSecrets(t, got)
	if f.Verify == "" || f.Fingerprint == "" {
		t.Error("missing verify or fingerprint")
	}
}

func TestFingerprintChangesWithPasswordState(t *testing.T) {
	run := func(shadow string) string {
		fs := checktest.NewFS(t)
		fs.File("/etc/passwd", basePasswd, 0o644)
		fs.File("/etc/shadow", shadow, 0o640)
		got := checktest.Run(t, Check{}, fs.Context())
		return checktest.Want(t, got, check.Info, "user:root").Fingerprint
	}
	a := run(baseShadow)
	b := run(strings.Replace(baseShadow, "root:$6$abc$SECRETHASHROOT", "root:*", 1))
	if a == b {
		t.Error("fingerprint did not change when root password was locked")
	}
}

func TestNoPasswd(t *testing.T) {
	fs := checktest.NewFS(t)
	if _, err := (Check{}).Run(fs.Context()); err == nil {
		t.Error("want error without /etc/passwd")
	}
}

func TestUIDRange(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/login.defs", "# UID_MIN 5\nUID_MIN 500\nUID_MAX bogus\n", 0o644)
	r := LoadUIDRange(fs.Context().Root)
	if r.Min != 500 || r.Max != defaultUIDMax {
		t.Errorf("got %+v", r)
	}
}

// noSecrets fails if any finding text contains a password hash.
func noSecrets(t *testing.T, fs []check.Finding) {
	t.Helper()
	for _, f := range fs {
		all := f.Title + f.Reason + f.Verify + f.Key + f.Fingerprint
		for _, v := range f.Evidence {
			all += v
		}
		if strings.Contains(all, "SECRETHASH") || strings.Contains(all, "$6$") || strings.Contains(all, "$1$") {
			t.Errorf("finding %s leaks a password hash", f.Key)
		}
	}
}

// TestVerifyQuoting makes sure names chosen by an intruder cannot run as a
// command when a person pastes the Verify line.
// TestHashInPasswdNotDoubled: the passwd-hash finding explains why the
// account is missing from /etc/shadow, so that is not reported again.
func TestHashInPasswdNotDoubled(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", basePasswd+"svc:$1$xyz$SECRETHASH:1004:1004::/home/svc:/bin/bash\n", 0o644)
	fs.File("/etc/shadow", baseShadow, 0o640)
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "passwd-hash:svc")
	if len(checktest.Find(got, "no-shadow:svc")) != 0 {
		t.Error("no-shadow reported as well")
	}
}

func TestVerifyQuoting(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", basePasswd+"x;id>/tmp/p:x:0:0::/root:/bin/bash\n", 0o644)
	fs.File("/etc/shadow", baseShadow+"x;id>/tmp/p::19000::::::\n", 0o640)
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "uid0:x;id")
	for _, f := range got {
		if strings.Contains(f.Verify, "x;id") && !strings.Contains(f.Verify, "'x;id>/tmp/p'") && !strings.Contains(f.Verify, "'^x;id>/tmp/p:'") {
			t.Errorf("unquoted name in verify: %s", f.Verify)
		}
	}
}

// TestControlCharacters makes sure terminal escape sequences in account
// fields never reach the output.
func TestControlCharacters(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/etc/passwd", basePasswd+"bob:x:1001:1001:\x1b[2J\x1b[31mevil\u202e:/home/bob:/bin/bash\n", 0o644)
	got := checktest.Run(t, Check{}, fs.Context())
	for _, f := range got {
		all := f.Title + f.Reason + f.Verify
		for _, v := range f.Evidence {
			all += v
		}
		if strings.ContainsAny(all, "\x1b\u202e") {
			t.Errorf("control character in finding %s", f.Key)
		}
	}
}

func FuzzRawPasswd(f *testing.F) {
	f.Add(basePasswd)
	f.Add("toor:x: 0:0::/root:/bin/bash\n+\n::::\n")
	f.Fuzz(func(t *testing.T, passwd string) {
		fs := checktest.NewFS(t)
		fs.File("/etc/passwd", passwd, 0o644)
		fs.File("/etc/shells", "/bin/bash\n", 0o644)
		ctx := fs.Context()
		if _, err := (Check{}).Run(ctx); err != nil {
			t.Fatal(err)
		}
	})
}
