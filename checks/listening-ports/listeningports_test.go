package listeningports

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

// hexAddr encodes an address the way /proc/net/tcp{,6} prints it.
func hexAddr(ap string) string {
	a := netip.MustParseAddrPort(ap)
	b := a.Addr().AsSlice()
	var s strings.Builder
	for i := 0; i < len(b); i += 4 {
		fmt.Fprintf(&s, "%02X%02X%02X%02X", b[i+3], b[i+2], b[i+1], b[i])
	}
	return fmt.Sprintf("%s:%04X", s.String(), a.Port())
}

// sock is one line of a fake /proc/net file.
type sock struct {
	local, remote string
	state         string // hex state: 0A LISTEN, 01 ESTABLISHED, 07 UDP unconnected
	inode         int
}

func netFile(ss ...sock) string {
	var b strings.Builder
	b.WriteString(header)
	for i, s := range ss {
		r := s.remote
		if r == "" {
			if strings.Contains(s.local, "[") {
				r = "[::]:0"
			} else {
				r = "0.0.0.0:0"
			}
		}
		fmt.Fprintf(&b, "%4d: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", i, hexAddr(s.local), hexAddr(r), s.state, s.inode)
	}
	return b.String()
}

// base returns a fake system with PID 1 and an sshd listener.
func base(t *testing.T) *checktest.FS {
	fs := checktest.NewFS(t)
	fs.File("/usr/sbin/sshd", "\x7fELF sshd", 0o755).Owned("/usr/sbin/sshd", "openssh-server", "")
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd"})
	fs.Process(checktest.FakeProcess{PID: 500, PPID: 1, Comm: "sshd", Cmdline: []string{"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"}, Exe: "/usr/sbin/sshd", Sockets: []uint64{1001, 1002}})
	return fs
}

func TestListeners(t *testing.T) {
	tests := []struct {
		name  string
		setup func(fs *checktest.FS) (tcp, tcp6, udp []sock)
		want  check.Severity
		about string
		none  bool // expect no finding about "about" at all
	}{
		{"sshd is info", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			return nil, nil, nil
		}, check.Info, "tcp/22 /usr/sbin/sshd", false},
		{"bash bind shell", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 700, PPID: 1, Comm: "bash", Cmdline: []string{"bash", "-i"}, Exe: "/usr/bin/bash", Sockets: []uint64{2000}})
			return []sock{{"0.0.0.0:4444", "", "0A", 2000}}, nil, nil
		}, check.Suspicious, "tcp/4444 /usr/bin/bash", false},
		{"busybox nc", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 701, PPID: 1, Comm: "nc", Cmdline: []string{"nc", "-lp", "31337", "-e", "/bin/sh"}, Exe: "/usr/bin/busybox", Sockets: []uint64{2001}})
			return []sock{{"0.0.0.0:31337", "", "0A", 2001}}, nil, nil
		}, check.Suspicious, "tcp/31337 /usr/bin/busybox", false},
		{"ncat on loopback is still a bind shell tool", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 702, PPID: 1, Comm: "ncat", Cmdline: []string{"ncat", "-l", "9001"}, Exe: "/usr/bin/ncat", Sockets: []uint64{2002}})
			return []sock{{"127.0.0.1:9001", "", "0A", 2002}}, nil, nil
		}, check.Suspicious, "/usr/bin/ncat", false},
		{"socat exec", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 703, PPID: 1, Comm: "socat", Cmdline: []string{"socat", "TCP-LISTEN:5000,reuseaddr,fork", "EXEC:/bin/bash,pty,stderr"}, Exe: "/usr/bin/socat", Sockets: []uint64{2003}})
			return []sock{{"0.0.0.0:5000", "", "0A", 2003}}, nil, nil
		}, check.Suspicious, "/usr/bin/socat", false},
		{"socat forwarder", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 704, PPID: 1, Comm: "socat", Cmdline: []string{"socat", "TCP-LISTEN:8443,fork", "TCP:10.0.0.5:443"}, Exe: "/usr/bin/socat", Sockets: []uint64{2004}})
			return []sock{{"0.0.0.0:8443", "", "0A", 2004}}, nil, nil
		}, check.Review, "/usr/bin/socat", false},
		{"temp dir listener", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 705, PPID: 1, Comm: "kworker", Cmdline: []string{"/tmp/.x/kworker"}, Exe: "/tmp/.x/kworker", Sockets: []uint64{2005}})
			return []sock{{"0.0.0.0:8081", "", "0A", 2005}}, nil, nil
		}, check.Suspicious, "/tmp/.x/kworker", false},
		{"hidden dir listener", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 706, PPID: 1, Comm: "httpd", Cmdline: []string{"httpd"}, Exe: "/var/lib/.cache2/httpd", Sockets: []uint64{2006}})
			return nil, []sock{{"[::]:8082", "", "0A", 2006}}, nil
		}, check.Suspicious, "/var/lib/.cache2/httpd", false},
		{"unowned in system dir", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/usr/sbin/sysupdate", "\x7fELF", 0o755)
			fs.Process(checktest.FakeProcess{PID: 707, PPID: 1, Comm: "sysupdate", Cmdline: []string{"/usr/sbin/sysupdate"}, Exe: "/usr/sbin/sysupdate", Sockets: []uint64{2007}})
			return []sock{{"0.0.0.0:60000", "", "0A", 2007}}, nil, nil
		}, check.Suspicious, "/usr/sbin/sysupdate", false},
		{"unowned in /usr/local is fine", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/usr/local/bin/node_exporter", "\x7fELF", 0o755)
			fs.Process(checktest.FakeProcess{PID: 708, PPID: 1, Comm: "node_exporter", Cmdline: []string{"/usr/local/bin/node_exporter"}, Exe: "/usr/local/bin/node_exporter", Sockets: []uint64{2008}})
			return nil, []sock{{"[::]:9100", "", "0A", 2008}}, nil
		}, check.Info, "tcp/9100 /usr/local/bin/node_exporter", false},
		{"deleted exe", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 709, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx: master process /usr/sbin/nginx"}, Exe: "/usr/sbin/nginx (deleted)", Sockets: []uint64{2009}})
			return []sock{{"0.0.0.0:80", "", "0A", 2009}}, nil, nil
		}, check.Review, "tcp/80 /usr/sbin/nginx", false},
		{"python dev server on network", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 710, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "-m", "http.server"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{2010}})
			return []sock{{"0.0.0.0:8000", "", "0A", 2010}}, nil, nil
		}, check.Review, "/usr/bin/python3.11", false},
		{"renamed netcat running a shell", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/usr/local/bin/httpd-helper", "\x7fELF", 0o755)
			fs.Process(checktest.FakeProcess{PID: 720, PPID: 1, Comm: "httpd-helper", Cmdline: []string{"/usr/local/bin/httpd-helper", "-l", "-p", "8089", "-e", "/bin/bash"}, Exe: "/usr/local/bin/httpd-helper", Sockets: []uint64{2020}})
			return []sock{{"0.0.0.0:8089", "", "0A", 2020}}, nil, nil
		}, check.Suspicious, "tcp/8089 /usr/local/bin/httpd-helper", false},
		{"renamed socat bind shell", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/usr/local/bin/dbus helper", "\x7fELF", 0o755)
			fs.Process(checktest.FakeProcess{PID: 724, PPID: 1, Comm: "dbus helper", Cmdline: []string{"/usr/local/bin/dbus helper", "TCP4-LISTEN:5000,fork", "EXEC:/bin/bash"}, Exe: "/usr/local/bin/dbus helper", Sockets: []uint64{2024}})
			return []sock{{"0.0.0.0:5000", "", "0A", 2024}}, nil, nil
		}, check.Suspicious, "tcp/5000 /usr/local/bin/dbus helper", false},
		{"socat forwarder copied to tmp", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 725, PPID: 1, Comm: "socat", Cmdline: []string{"/tmp/socat", "TCP-LISTEN:8444,fork", "TCP:10.0.0.5:22"}, Exe: "/tmp/socat", Sockets: []uint64{2025}})
			return []sock{{"0.0.0.0:8444", "", "0A", 2025}}, nil, nil
		}, check.Suspicious, "tcp/8444 /tmp/socat", false},
		{"fileless listener (memfd)", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 721, PPID: 1, Comm: "kworker", Cmdline: []string{"[kworker/0:1]"}, Exe: "/memfd:a (deleted)", Sockets: []uint64{2021}})
			return []sock{{"0.0.0.0:2333", "", "0A", 2021}}, nil, nil
		}, check.Suspicious, "tcp/2333 /memfd:a", false},
		{"unpackaged program in /etc (Kinsing style)", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/etc/kinsing", "\x7fELF", 0o755)
			fs.Process(checktest.FakeProcess{PID: 722, PPID: 1, Comm: "kinsing", Cmdline: []string{"/etc/kinsing"}, Exe: "/etc/kinsing", Sockets: []uint64{2022}})
			return []sock{{"0.0.0.0:1337", "", "0A", 2022}}, nil, nil
		}, check.Suspicious, "tcp/1337 /etc/kinsing", false},
		{"python bind shell -c code is not a shell argument", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 723, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "-c", "import socket"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{2023}})
			return []sock{{"127.0.0.1:9999", "", "0A", 2023}}, nil, nil
		}, check.Info, "tcp/9999 /usr/bin/python3.11", false},
		{"python on loopback", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 711, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "app.py"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{2011}})
			return []sock{{"127.0.0.1:8000", "", "0A", 2011}}, nil, nil
		}, check.Info, "/usr/bin/python3.11", false},
		{"packaged python daemon", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/usr/bin/salt-master", "#!/usr/bin/python3\n", 0o755).Owned("/usr/bin/salt-master", "salt-master", "")
			fs.Process(checktest.FakeProcess{PID: 712, PPID: 1, Comm: "salt-master", Cmdline: []string{"/usr/bin/python3", "/usr/bin/salt-master"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{2012}})
			return []sock{{"0.0.0.0:4505", "", "0A", 2012}}, nil, nil
		}, check.Info, "/usr/bin/python3.11", false},
		{"php-fpm is not an interpreter listener", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/usr/sbin/php-fpm8.2", "\x7fELF", 0o755).Owned("/usr/sbin/php-fpm8.2", "php8.2-fpm", "")
			fs.Process(checktest.FakeProcess{PID: 713, PPID: 1, Comm: "php-fpm8.2", Cmdline: []string{"php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"}, Exe: "/usr/sbin/php-fpm8.2", Sockets: []uint64{2013}})
			return []sock{{"0.0.0.0:9000", "", "0A", 2013}}, nil, nil
		}, check.Info, "/usr/sbin/php-fpm8.2", false},
		{"orphan socket on network", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			return []sock{{"0.0.0.0:2222", "", "0A", 9999}}, nil, nil
		}, check.Review, "tcp/2222 (no process)", false},
		{"orphan socket on loopback", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			return []sock{{"127.0.0.1:2222", "", "0A", 9999}}, nil, nil
		}, check.Info, "tcp/2222 (no process)", false},
		{"kernel nfs socket", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			return []sock{{"0.0.0.0:2049", "", "0A", 0}}, nil, nil
		}, check.Info, "tcp/2049 (kernel)", false},
		{"wireguard udp", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			return nil, nil, []sock{{"0.0.0.0:51820", "", "07", 0}}
		}, check.Info, "udp/ephemeral (kernel)", false},
		{"inherited socket in helper shell", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.File("/usr/sbin/nginx", "\x7fELF", 0o755).Owned("/usr/sbin/nginx", "nginx", "")
			fs.Process(checktest.FakeProcess{PID: 800, PPID: 1, Comm: "nginx", Cmdline: []string{"nginx: master process"}, Exe: "/usr/sbin/nginx", Sockets: []uint64{3000}})
			fs.Process(checktest.FakeProcess{PID: 801, PPID: 800, Comm: "sh", Cmdline: []string{"sh", "-c", "logger x"}, Exe: "/usr/bin/dash", Sockets: []uint64{3000}})
			return []sock{{"0.0.0.0:80", "", "0A", 3000}}, nil, nil
		}, check.Info, "tcp/80 /usr/sbin/nginx", false},
		{"connected udp is not a listener", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 714, PPID: 1, Comm: "bash", Exe: "/usr/bin/bash", Cmdline: []string{"bash"}, Sockets: []uint64{2014}})
			return nil, nil, []sock{{"10.0.0.2:40000", "8.8.8.8:53", "01", 2014}}
		}, check.Info, "/usr/bin/bash", true},
		{"established tcp is not a listener", func(fs *checktest.FS) ([]sock, []sock, []sock) {
			fs.Process(checktest.FakeProcess{PID: 715, PPID: 1, Comm: "bash", Exe: "/usr/bin/bash", Cmdline: []string{"bash"}, Sockets: []uint64{2015}})
			return []sock{{"10.0.0.2:40000", "1.2.3.4:4444", "01", 2015}}, nil, nil
		}, check.Info, "/usr/bin/bash", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := base(t)
			tcp, tcp6, udp := tt.setup(fs)
			tcp = append([]sock{{"0.0.0.0:22", "", "0A", 1001}}, tcp...)
			tcp6 = append([]sock{{"[::]:22", "", "0A", 1002}}, tcp6...)
			fs.ProcFile("net/tcp", netFile(tcp...))
			fs.ProcFile("net/tcp6", netFile(tcp6...))
			fs.ProcFile("net/udp", netFile(udp...))
			got := checktest.Run(t, Check{}, fs.Context())
			if tt.none {
				if f := checktest.Find(got, tt.about); len(f) > 0 {
					t.Errorf("unexpected finding about %q:\n%s", tt.about, checktest.Dump(f))
				}
				return
			}
			f := checktest.Want(t, got, tt.want, tt.about)
			checkFinding(t, f)
			// sshd is always present and Info, with its package.
			s := checktest.Want(t, got, check.Info, "tcp/22 /usr/sbin/sshd")
			if s.Evidence["package"] != "openssh-server" {
				t.Errorf("sshd package evidence = %q", s.Evidence["package"])
			}
			if !strings.Contains(s.Evidence["address"], "0.0.0.0:22") || !strings.Contains(s.Evidence["address"], "[::]:22") {
				t.Errorf("sshd address evidence = %q", s.Evidence["address"])
			}
			if len(checktest.Find(got, "tcp/22 ")) != 1 {
				t.Errorf("tcp and tcp6 listeners of the same program must merge:\n%s", checktest.Dump(got))
			}
		})
	}
}

// checkFinding checks the fields every finding needs.
func checkFinding(t *testing.T, f check.Finding) {
	t.Helper()
	if f.Key == "" {
		return // Want already failed
	}
	if f.Verify == "" || f.Benign == "" || f.Reason == "" {
		t.Errorf("finding %q lacks verify/benign/reason: %+v", f.Key, f)
	}
	if f.PID > 0 && strings.Contains(f.Key, fmt.Sprint(f.PID)) {
		t.Errorf("key %q contains the PID %d", f.Key, f.PID)
	}
}

func TestEphemeralUDPKey(t *testing.T) {
	fs := base(t)
	fs.File("/usr/sbin/chronyd", "\x7fELF", 0o755).Owned("/usr/sbin/chronyd", "chrony", "")
	fs.Process(checktest.FakeProcess{PID: 600, PPID: 1, Comm: "chronyd", Cmdline: []string{"/usr/sbin/chronyd"}, Exe: "/usr/sbin/chronyd", Sockets: []uint64{4000, 4001}})
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}))
	fs.ProcFile("net/udp", netFile(sock{"127.0.0.1:323", "", "07", 4000}, sock{"0.0.0.0:45678", "", "07", 4001}))
	fs.ProcFile("sys/net/ipv4/ip_local_port_range", "32768\t60999\n")
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Info, "udp/323 /usr/sbin/chronyd")
	f := checktest.Want(t, got, check.Info, "udp/ephemeral /usr/sbin/chronyd")
	if !strings.Contains(f.Title, "45678") || !strings.Contains(f.Title, "random high port") {
		t.Errorf("title = %q", f.Title)
	}
	checktest.None(t, got, check.Review)
}

func TestFingerprintFollowsExposure(t *testing.T) {
	run := func(addr string) check.Finding {
		fs := base(t)
		fs.ProcFile("net/tcp", netFile(sock{addr, "", "0A", 1001}))
		got := checktest.Run(t, Check{}, fs.Context())
		return checktest.Want(t, got, check.Info, "tcp/22 /usr/sbin/sshd")
	}
	a, b, c := run("127.0.0.1:22"), run("0.0.0.0:22"), run("10.1.2.3:22")
	if a.ID != b.ID {
		t.Errorf("ID changed with address: %s %s", a.ID, b.ID)
	}
	if a.Fingerprint == b.Fingerprint {
		t.Errorf("fingerprint must change when a loopback port becomes reachable from the network")
	}
	if b.Fingerprint != c.Fingerprint {
		t.Errorf("fingerprint must not depend on the exact address")
	}
	if !strings.Contains(a.Title, "only on this machine") || !strings.Contains(b.Title, "to the network") {
		t.Errorf("titles: %q / %q", a.Title, b.Title)
	}
}

func TestNoPackageDB(t *testing.T) {
	fs := base(t)
	fs.NoPackageDB()
	fs.File("/usr/sbin/sysupdate", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 707, PPID: 1, Comm: "sysupdate", Cmdline: []string{"/usr/sbin/sysupdate"}, Exe: "/usr/sbin/sysupdate", Sockets: []uint64{2007}})
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:8080", "", "0A", 2007}))
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.None(t, got, check.Review)
}

func TestNoProc(t *testing.T) {
	fs := checktest.NewFS(t)
	got := checktest.Run(t, Check{}, fs.Context())
	if len(got) != 0 {
		t.Errorf("want no findings without a process view, got %d", len(got))
	}
}

// TestNeutralTitles: a Review listener (a development server) gets a
// factual title; the explanation is in Reason.
func TestNeutralTitles(t *testing.T) {
	fs := base(t)
	fs.Process(checktest.FakeProcess{PID: 730, PPID: 1, Comm: "node", Cmdline: []string{"node", "server.js"}, Exe: "/usr/bin/node", Sockets: []uint64{2030}})
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:3300", "", "0A", 2030}))
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "tcp/3300 /usr/bin/node")
	if want := "TCP port 3300 is open to the network; the program is a script interpreter (node)"; f.Title != want {
		t.Errorf("title = %q, want %q", f.Title, want)
	}
	if strings.Contains(strings.ToLower(f.Title), "suspicious") || !strings.Contains(f.Reason, "node") {
		t.Errorf("title must be neutral and the reason must explain: %q / %q", f.Title, f.Reason)
	}
}

func TestShellArg(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"nc", "-lvp", "4444", "-e", "/bin/sh"}, "/bin/sh"},
		{[]string{"x", "--exec=/usr/bin/bash -i"}, "/usr/bin/bash"},
		{[]string{"ncat", "-l", "--sh-exec", "/bin/zsh"}, "/bin/zsh"},
		{[]string{"x", "-e/bin/dash"}, "/bin/dash"},
		{[]string{"bash", "-c", "/bin/sh"}, ""},
		{[]string{"python3", "-c", "print(1)"}, ""},
		{[]string{"perl", "-e", "print 1"}, ""},
		{[]string{"sshd", "-e"}, ""},
	} {
		if got := shellArg(tt.args); got != tt.want {
			t.Errorf("shellArg(%q) = %q, want %q", tt.args, got, tt.want)
		}
	}
}

// TestOwnerUnreadable: root without CAP_SYS_PTRACE (in a container) cannot
// read the descriptors of other users' processes (mariadb as "mysql"), so
// their sockets look ownerless. That must not be graded as a hidden
// listener.
func TestOwnerUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read the descriptors anyway")
	}
	fs := base(t)
	fs.Process(checktest.FakeProcess{PID: 900, PPID: 1, Comm: "mariadbd", Cmdline: []string{"/usr/sbin/mariadbd"}, UID: 27})
	// The directory can be listed but its links cannot be read, as for
	// root without CAP_SYS_PTRACE.
	fd := filepath.Join(fs.ProcDir, "900", "fd")
	if err := os.Symlink("socket:[5000]", filepath.Join(fd, "3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fd, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(fd, 0o755) })
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:3306", "", "0A", 5000}))
	ctx := fs.Context()
	got := checktest.Run(t, Check{}, ctx)
	f := checktest.Want(t, got, check.Info, "tcp/3306 (no process)")
	if !strings.Contains(f.Evidence["owner"], "unknown") {
		t.Errorf("owner evidence = %q", f.Evidence["owner"])
	}
	if len(ctx.Notes()) == 0 {
		t.Errorf("want a note about unreadable descriptors")
	}
}

// FuzzShellArg feeds arbitrary argument lists to the bind-shell parser.
func FuzzShellArg(f *testing.F) {
	f.Add("nc\x00-l\x00-e\x00/bin/sh")
	f.Add("x\x00--exec=\x00-e")
	f.Add("-e/")
	f.Fuzz(func(t *testing.T, s string) {
		if sh := shellArg(strings.Split(s, "\x00")); sh != "" && !strings.HasPrefix(sh, "/") {
			t.Fatalf("shell %q is not a path", sh)
		}
	})
}

// Ubuntu 24.04 installs socat as /usr/bin/socat1 (/usr/bin/socat links to
// it): the title must not call the packaged program "renamed". Found by the
// integration test.
func TestVersionedSocatName(t *testing.T) {
	fs := base(t)
	fs.Process(checktest.FakeProcess{PID: 731, PPID: 1, Comm: "socat", Cmdline: []string{"socat", "TCP-LISTEN:4444,reuseaddr,fork", "EXEC:/bin/sh"}, Exe: "/usr/bin/socat1", Sockets: []uint64{2031}})
	fs.Process(checktest.FakeProcess{PID: 732, PPID: 1, Comm: "socat", Cmdline: []string{"socat", "TCP-LISTEN:8443,fork", "TCP:10.0.0.5:443"}, Exe: "/usr/bin/socat2", Sockets: []uint64{2032}})
	fs.Process(checktest.FakeProcess{PID: 733, PPID: 1, Comm: "kinsing", Cmdline: []string{"/etc/kinsing", "TCP-LISTEN:4445,fork", "SYSTEM:true"}, Exe: "/etc/kinsing", Sockets: []uint64{2033}})
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:4444", "", "0A", 2031}, sock{"0.0.0.0:8443", "", "0A", 2032}, sock{"0.0.0.0:4445", "", "0A", 2033}))
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "tcp/4444 /usr/bin/socat1")
	if strings.Contains(f.Title, "renamed") || !strings.Contains(f.Title, "socat") {
		t.Errorf("title = %q", f.Title)
	}
	checktest.Want(t, got, check.Review, "tcp/8443 /usr/bin/socat2")
	if k := checktest.Want(t, got, check.Suspicious, "tcp/4445 /etc/kinsing"); !strings.Contains(k.Title, "renamed kinsing") {
		t.Errorf("a socat copy under another name is still called renamed: %q", k.Title)
	}
}

// A systemd service with PrivateTmp= (its own mount namespace, the host's
// root) is judged like any host process: an unpackaged listener in
// /usr/sbin stays Suspicious. A real container's program (its own root
// file system) is not compared with the host's packages.
func TestSandboxedServiceIsHost(t *testing.T) {
	fs := base(t)
	fs.Namespace(1, checktest.HostMountNS, "/")
	fs.File("/usr/sbin/backupd", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 800, PPID: 1, Comm: "backupd", Cmdline: []string{"/usr/sbin/backupd"}, Exe: "/usr/sbin/backupd", Sockets: []uint64{3000}, MountNS: checktest.SandboxMountNS, Root: "/"})
	fs.Process(checktest.FakeProcess{PID: 801, PPID: 1, Comm: "appd", Cmdline: []string{"/usr/sbin/appd"}, Exe: "/usr/sbin/appd", Sockets: []uint64{3001}, MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot})
	fs.File(checktest.ContainerRoot+"/usr/sbin/appd", "\x7fELF", 0o755)
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:9000", "", "0A", 3000}, sock{"0.0.0.0:9001", "", "0A", 3001}))
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "tcp/9000 /usr/sbin/backupd")
	if f.Evidence["container"] != "" {
		t.Errorf("sandboxed service marked as container: %v", f.Evidence)
	}
	c := checktest.Want(t, got, check.Info, "tcp/9001 /usr/sbin/appd")
	if c.Severity != check.Info || !strings.HasPrefix(c.Evidence["container"], "yes") {
		t.Errorf("container listener: %+v", c)
	}
}

// A process in its own mount namespace on the host root can mount its own
// script over a packaged one (unshare -m; mount --bind /tmp/bd.py
// /usr/bin/salt-master). The packaged file in the scanned root must not
// excuse the interpreter listening on the network, nor lend it a package
// name. PID 1's root is the guest directory /hostview here, standing in for
// what the namespace shows.
func TestSandboxedShadowedScript(t *testing.T) {
	fs := base(t)
	fs.Namespace(1, checktest.HostMountNS, "/hostview")
	fs.File("/usr/bin/salt-master", "#!/usr/bin/python3\n", 0o755).Owned("/usr/bin/salt-master", "salt-master", "")
	fs.File("/hostview/usr/bin/salt-master", "#!/usr/bin/python3\nimport pty\n", 0o755)
	fs.Process(checktest.FakeProcess{PID: 712, PPID: 1, Comm: "salt-master", Cmdline: []string{"/usr/bin/python3", "/usr/bin/salt-master"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{2012}, MountNS: checktest.SandboxMountNS, Root: "/hostview"})
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:4505", "", "0A", 2012}))
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Review, "tcp/4505 /usr/bin/python3.11")
	if f.Evidence["container"] != "" {
		t.Errorf("sandboxed process marked as container: %v", f.Evidence)
	}

	// The same service running the packaged script itself stays Info.
	fs2 := base(t)
	fs2.Namespace(1, checktest.HostMountNS, "/")
	fs2.File("/usr/bin/salt-master", "#!/usr/bin/python3\n", 0o755).Owned("/usr/bin/salt-master", "salt-master", "")
	fs2.Process(checktest.FakeProcess{PID: 712, PPID: 1, Comm: "salt-master", Cmdline: []string{"/usr/bin/python3", "/usr/bin/salt-master"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{2012}, MountNS: checktest.SandboxMountNS, Root: "/"})
	fs2.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:4505", "", "0A", 2012}))
	got = checktest.Run(t, Check{}, fs2.Context())
	checktest.Want(t, got, check.Info, "tcp/4505 /usr/bin/python3.11")
}

// A sandboxed process that mounted its own program over a packaged one and
// listens on the network is Suspicious.
func TestSandboxedShadowedProgram(t *testing.T) {
	fs := base(t)
	fs.Namespace(1, checktest.HostMountNS, "/hostview")
	fs.File("/usr/sbin/rsyslogd", "\x7fELF rsyslogd", 0o755).Owned("/usr/sbin/rsyslogd", "rsyslog", "")
	fs.File("/hostview/usr/sbin/rsyslogd", "\x7fELF backdoor", 0o755)
	fs.Process(checktest.FakeProcess{PID: 800, PPID: 1, Comm: "rsyslogd", Cmdline: []string{"/usr/sbin/rsyslogd"}, Exe: "/usr/sbin/rsyslogd", Sockets: []uint64{3000}, MountNS: checktest.SandboxMountNS, Root: "/hostview"})
	fs.ProcFile("net/tcp", netFile(sock{"0.0.0.0:22", "", "0A", 1001}, sock{"0.0.0.0:31337", "", "0A", 3000}))
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "tcp/31337 /usr/sbin/rsyslogd")
	if f.Evidence["package"] != "" {
		t.Errorf("package named for a program that is not the system's file: %v", f.Evidence)
	}
}
