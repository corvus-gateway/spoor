package outboundconn

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func hexAddr(ap string) string {
	a := netip.MustParseAddrPort(ap)
	b := a.Addr().AsSlice()
	var s strings.Builder
	for i := 0; i < len(b); i += 4 {
		fmt.Fprintf(&s, "%02X%02X%02X%02X", b[i+3], b[i+2], b[i+1], b[i])
	}
	return fmt.Sprintf("%s:%04X", s.String(), a.Port())
}

type sock struct {
	local, remote, state string
	inode                int
}

func netFile(ss ...sock) string {
	var b strings.Builder
	b.WriteString(header)
	for i, s := range ss {
		fmt.Fprintf(&b, "%4d: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", i, hexAddr(s.local), hexAddr(s.remote), s.state, s.inode)
	}
	return b.String()
}

func base(t *testing.T) *checktest.FS {
	fs := checktest.NewFS(t)
	fs.File("/usr/bin/curl", "\x7fELF", 0o755).Owned("/usr/bin/curl", "curl", "")
	fs.File("/usr/bin/python3.11", "\x7fELF", 0o755).Owned("/usr/bin/python3.11", "python3.11-minimal", "")
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd"})
	return fs
}

func TestOutbound(t *testing.T) {
	tests := []struct {
		name  string
		setup func(fs *checktest.FS) []sock
		want  check.Severity
		about string
	}{
		{"owned program to mining port is review", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 100, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "client.py"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{10}})
			return []sock{{"10.0.0.2:51000", "203.0.113.5:4444", "01", 10}}
		}, check.Review, "conn:/usr/bin/python3.11 port 4444"},
		{"miner in tmp", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 101, PPID: 1, Comm: "kdevtmpfsi", Cmdline: []string{"/tmp/kdevtmpfsi"}, Exe: "/tmp/kdevtmpfsi", Sockets: []uint64{11}})
			return []sock{{"10.0.0.2:51001", "198.51.100.7:3333", "01", 11}}
		}, check.Suspicious, "conn:/tmp/kdevtmpfsi port 3333"},
		{"syn_sent counts", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 102, PPID: 1, Comm: "x", Cmdline: []string{"./x"}, Exe: "/dev/shm/.x/x", Sockets: []uint64{12}})
			return []sock{{"10.0.0.2:51002", "198.51.100.7:14444", "02", 12}}
		}, check.Suspicious, "conn:/dev/shm/.x/x port 14444"},
		{"unowned program", func(fs *checktest.FS) []sock {
			fs.File("/usr/sbin/sysupdate", "\x7fELF", 0o755)
			fs.Process(checktest.FakeProcess{PID: 103, PPID: 1, Comm: "sysupdate", Cmdline: []string{"sysupdate"}, Exe: "/usr/sbin/sysupdate", Sockets: []uint64{13}})
			return []sock{{"10.0.0.2:51003", "198.51.100.7:13333", "01", 13}}
		}, check.Suspicious, "conn:/usr/sbin/sysupdate port 13333"},
		{"pool in environment", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 104, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "m.py"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{14}})
			fs.ProcFile("104/environ", "PATH=/usr/bin\x00POOL=gulf.moneroocean.stream:10128\x00")
			return []sock{{"10.0.0.2:51004", "198.51.100.7:10128", "01", 14}}
		}, check.Suspicious, "conn:/usr/bin/python3.11 port 10128"},
		{"no owner is review", func(fs *checktest.FS) []sock {
			return []sock{{"10.0.0.2:51005", "198.51.100.7:3333", "01", 99}}
		}, check.Review, "conn:(no process) port 3333"},
		{"pool on command line without connection", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 105, PPID: 1, Comm: "[kworker/0:2]", Cmdline: []string{"/usr/bin/python3.11", "-o", "pool.supportxmr.com", "-u", "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"}, Exe: "/usr/bin/python3.11"})
			return nil
		}, check.Suspicious, "cmd:/usr/bin/python3.11 pool supportxmr.com"},
		{"stratum url", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 106, PPID: 1, Comm: "sh", Cmdline: []string{"sh", "-c", "/var/tmp/.k/sys -o stratum+tcp://203.0.113.9:80 -k"}, Exe: "/usr/bin/dash"})
			return nil
		}, check.Suspicious, "cmd:/usr/bin/dash stratum+tcp URL"},
		{"wallet with a bare IP pool (XMRig dropper)", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 108, PPID: 1, Comm: "kswapd0", Cmdline: []string{"/var/tmp/.ICE-unix/kswapd0", "-o", "45.9.148.35:80", "-u", wallet1, "-p", "x", "-k"}, Exe: "/var/tmp/.ICE-unix/kswapd0"})
			return nil
		}, check.Suspicious, "cmd:/var/tmp/.ICE-unix/kswapd0 a Monero wallet address"},
		{"xmrig options with config file", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 109, PPID: 1, Comm: "system-update", Cmdline: []string{"/root/.config/cron/perfcc", "-c", "config.json", "--donate-level=1", "--cpu-max-threads-hint", "75"}, Exe: "/root/.config/cron/perfcc"})
			return nil
		}, check.Suspicious, "cmd:/root/.config/cron/perfcc miner option --donate-level"},
		{"pool with port", func(fs *checktest.FS) []sock {
			fs.Process(checktest.FakeProcess{PID: 107, PPID: 1, Comm: "xmrig", Cmdline: []string{"./xmrig", "--url=xmr-eu1.nanopool.org:14433", "--tls"}, Exe: "/opt/x/xmrig"})
			return nil
		}, check.Suspicious, "cmd:/opt/x/xmrig pool nanopool.org"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := base(t)
			socks := tt.setup(fs)
			fs.ProcFile("net/tcp", netFile(append([]sock{{"0.0.0.0:22", "0.0.0.0:0", "0A", 1}}, socks...)...))
			got := checktest.Run(t, Check{}, fs.Context())
			f := checktest.Want(t, got, tt.want, tt.about)
			if f.Key != "" && (f.Verify == "" || f.Benign == "" || f.Reason == "") {
				t.Errorf("incomplete finding: %+v", f)
			}
			if len(got) != 1 {
				t.Errorf("want exactly one finding:\n%s", checktest.Dump(got))
			}
		})
	}
}

// wallet1 is a syntactically valid Monero address (the XMRig developers'
// published donation address).
const wallet1 = "48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD"

func TestBenign(t *testing.T) {
	fs := base(t)
	fs.File("/usr/sbin/sshd", "\x7fELF", 0o755).Owned("/usr/sbin/sshd", "openssh-server", "")
	fs.Process(checktest.FakeProcess{PID: 200, PPID: 1, Comm: "curl", Cmdline: []string{"curl", "https://deb.debian.org/"}, Exe: "/usr/bin/curl", Sockets: []uint64{20}})
	fs.Process(checktest.FakeProcess{PID: 201, PPID: 1, Comm: "sshd", Cmdline: []string{"sshd: alice"}, Exe: "/usr/sbin/sshd", Sockets: []uint64{21, 22}})
	fs.Process(checktest.FakeProcess{PID: 202, PPID: 1, Comm: "grep", Cmdline: []string{"grep", "-r", "supportxmr.com", "/var/log"}, Exe: "/usr/bin/grep"})
	fs.Process(checktest.FakeProcess{PID: 203, PPID: 1, Comm: "vim", Cmdline: []string{"vim", "notes-nanopool.org.txt"}, Exe: "/usr/bin/vim.basic"})
	fs.Process(checktest.FakeProcess{PID: 204, PPID: 1, Comm: "python3", Cmdline: []string{"python3", "app.py"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{23}})
	fs.ProcFile("net/tcp", netFile(
		sock{"0.0.0.0:22", "0.0.0.0:0", "0A", 1},
		sock{"0.0.0.0:3333", "0.0.0.0:0", "0A", 21},
		// HTTPS download.
		sock{"10.0.0.2:51000", "151.101.2.132:443", "01", 20},
		// An SSH client that happens to use source port 4444, and a client
		// of our own service on 3333 whose source port is 5555.
		sock{"10.0.0.2:22", "203.0.113.1:4444", "01", 22},
		sock{"10.0.0.2:3333", "203.0.113.2:5555", "01", 21},
		// Local traffic to a mining port number.
		sock{"127.0.0.1:52000", "127.0.0.1:4444", "01", 23},
		// Closed connection.
		sock{"10.0.0.2:51001", "203.0.113.3:3333", "06", 0},
	))
	got := checktest.Run(t, Check{}, fs.Context())
	if len(got) != 0 {
		t.Errorf("want no findings:\n%s", checktest.Dump(got))
	}
}

func TestStableKeyAcrossPIDs(t *testing.T) {
	var ids []string
	for _, pid := range []int{300, 301} {
		fs := base(t)
		fs.Process(checktest.FakeProcess{PID: pid, PPID: 1, Comm: "x", Cmdline: []string{"/tmp/x"}, Exe: "/tmp/x", Sockets: []uint64{30}})
		fs.ProcFile("net/tcp", netFile(sock{"10.0.0.2:51000", fmt.Sprintf("198.51.100.%d:3333", pid-290), "01", 30}))
		got := checktest.Run(t, Check{}, fs.Context())
		f := checktest.Want(t, got, check.Suspicious, "/tmp/x")
		ids = append(ids, f.ID)
	}
	if ids[0] != ids[1] {
		t.Errorf("finding ID depends on PID or remote address: %v", ids)
	}
}

func TestPoolRefs(t *testing.T) {
	fs := base(t)
	r := &run{ctx: fs.Context()}
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"xmrig", "-o", "pool.supportxmr.com:443"}, "pool supportxmr.com"},
		{[]string{"xmrig", "-o", "pool.supportxmr.com"}, "pool supportxmr.com"},
		{[]string{"x", "--url", "stratum+ssl://rx.unmineable.com:443"}, "stratum+ssl URL, pool unmineable.com"},
		{[]string{"x", "https://c3pool.com/xmrig_setup.sh"}, "pool c3pool.com"},
		{[]string{"grep", "supportxmr.com", "/var/log/syslog"}, ""},
		{[]string{"curl", "https://example.com:8443/"}, ""},
		{[]string{"less", "pool.supportxmr.com.txt"}, ""},
		{[]string{"nginx", "-g", "daemon off;"}, ""},
		{[]string{"x", "-u", wallet1 + ".worker1"}, "a Monero wallet address"},
		{[]string{"x", "--user=" + wallet1}, "a Monero wallet address"},
		{[]string{"xmrig", "--donate-level", "1"}, "miner option --donate-level"},
		{[]string{"xmrig", "--donate-level=0"}, "miner option --donate-level"},
		{[]string{"x", "-a", "rx/0", "-o", "1.2.3.4:443"}, "miner option -a rx/0"},
		{[]string{"x", "--coin=XMR"}, "miner option --coin xmr"},
		{[]string{"tar", "-a", "-cf", "x.tar.xz", "monero"}, ""},
		// Long hex and base64 tokens are not wallets.
		{[]string{"app", "--key", "4" + strings.Repeat("abcdef123456789", 7)}, ""},
		{[]string{"app", "--token=48" + strings.Repeat("ABCDEF123456789", 7)}, ""},
		{[]string{"app", "--token=" + strings.Repeat("a", 30) + "/" + wallet1[:60]}, ""},
	}
	for _, tt := range tests {
		if got := strings.Join(r.poolRefs(tt.args), ", "); got != tt.want {
			t.Errorf("poolRefs(%q) = %q, want %q", tt.args, got, tt.want)
		}
	}
}

// FuzzPoolRefs feeds arbitrary command lines to the pool parser.
func FuzzPoolRefs(f *testing.F) {
	f.Add("xmrig\x00-o\x00pool.supportxmr.com:443\x00-u\x00" + wallet1)
	f.Add("x\x00--url=stratum+ssl://rx.unmineable.com:443/x?y#z")
	f.Add("x\x00-a\x00rx/0\x00--donate-level=1")
	fs := checktest.NewFS(f)
	r := &run{ctx: fs.Context()}
	f.Fuzz(func(t *testing.T, s string) {
		r.poolRefs(strings.Split(s, "\x00"))
	})
}

// A systemd service with PrivateTmp= (its own mount namespace, the host's
// root) is judged like a host process: an unpackaged program connected to
// a mining port is Suspicious. The same in a real container (its own root
// file system) stays Review.
func TestSandboxedServiceIsHost(t *testing.T) {
	fs := base(t)
	fs.Namespace(1, checktest.HostMountNS, "/")
	fs.File("/usr/local/bin/syncd", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 300, PPID: 1, Comm: "syncd", Cmdline: []string{"/usr/local/bin/syncd"}, Exe: "/usr/local/bin/syncd", Sockets: []uint64{30}, MountNS: checktest.SandboxMountNS, Root: "/"})
	fs.File(checktest.ContainerRoot+"/usr/local/bin/appd", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 301, PPID: 1, Comm: "appd", Cmdline: []string{"/usr/local/bin/appd"}, Exe: "/usr/local/bin/appd", Sockets: []uint64{31}, MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot})
	fs.ProcFile("net/tcp", netFile(sock{"10.0.0.2:51000", "203.0.113.5:3333", "01", 30}, sock{"10.0.0.2:51001", "203.0.113.5:3333", "01", 31}))
	got := checktest.Run(t, Check{}, fs.Context())
	f := checktest.Want(t, got, check.Suspicious, "conn:/usr/local/bin/syncd port 3333")
	if f.Evidence["container"] != "" {
		t.Errorf("sandboxed service marked as container: %v", f.Evidence)
	}
	c := checktest.Want(t, got, check.Review, "conn:/usr/local/bin/appd port 3333")
	if !strings.HasPrefix(c.Evidence["container"], "yes") {
		t.Errorf("container evidence: %v", c.Evidence)
	}
}

// A process in its own mount namespace on the host root that mounted its
// own program over a packaged one (unshare -m; mount --bind /tmp/xmrig
// /usr/bin/rsync) and connects to a mining port looks like a miner: the
// packaged path does not vouch for what it runs. PID 1's root is the guest
// directory /hostview here, standing in for what the namespace shows.
func TestSandboxedShadowedProgram(t *testing.T) {
	fs := base(t)
	fs.Namespace(1, checktest.HostMountNS, "/hostview")
	fs.File("/usr/bin/rsync", "\x7fELF rsync", 0o755).Owned("/usr/bin/rsync", "rsync", "")
	fs.File("/hostview/usr/bin/rsync", "\x7fELF xmrig", 0o755)
	fs.Process(checktest.FakeProcess{PID: 300, PPID: 1, Comm: "rsync", Cmdline: []string{"/usr/bin/rsync"}, Exe: "/usr/bin/rsync", Sockets: []uint64{30}, MountNS: checktest.SandboxMountNS, Root: "/hostview"})
	fs.ProcFile("net/tcp", netFile(sock{"10.0.0.2:51000", "203.0.113.5:3333", "01", 30}))
	got := checktest.Run(t, Check{}, fs.Context())
	checktest.Want(t, got, check.Suspicious, "conn:/usr/bin/rsync port 3333")
}
