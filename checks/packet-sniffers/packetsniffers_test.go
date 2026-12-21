package packetsniffers

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/checktest"
)

// packetHeader and rawHeader are the first lines of the kernel's tables.
const (
	packetHeader = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n"
	rawHeader    = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
)

// pk is one line of a fake /proc/net/packet.
type pk struct {
	typ   int
	proto string // hex, as printed
	uid   int
	inode uint64
}

func packetFile(rows ...pk) string {
	var b strings.Builder
	b.WriteString(packetHeader)
	for _, r := range rows {
		fmt.Fprintf(&b, "0000000000000000 3      %-4d %s   2     1 0      %-6d %d\n", r.typ, r.proto, r.uid, r.inode)
	}
	return b.String()
}

// rawFile fakes /proc/net/raw: IP protocol -> inode.
func rawFile(v6 bool, rows map[int]uint64) string {
	var b strings.Builder
	b.WriteString(rawHeader)
	addr := "00000000"
	if v6 {
		addr = strings.Repeat("0", 32)
	}
	for proto, ino := range rows {
		fmt.Fprintf(&b, "%4d: %s:%04X %s:0000 07 00000000:00000000 00:00000000 00000000     0        0 %d 2 0000000000000000 0\n", proto, addr, proto, addr, ino)
	}
	return b.String()
}

// bpfFD adds a BPF descriptor with its fdinfo to a fake process.
func bpfFD(t *testing.T, fs *checktest.FS, pid, fd int, kind, info string) {
	t.Helper()
	dir := filepath.Join(fs.ProcDir, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(dir, "fdinfo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("anon_inode:"+kind, filepath.Join(dir, "fd", strconv.Itoa(fd))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fdinfo", strconv.Itoa(fd)), []byte(info), 0o644); err != nil {
		t.Fatal(err)
	}
}

// progInfo is the fdinfo text of a loaded program, as the kernel prints it.
func progInfo(typ, id int) string {
	return fmt.Sprintf("pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t1057\nprog_type:\t%d\nprog_jited:\t1\nprog_tag:\t6deef7357e7b4530\nmemlock:\t4096\nprog_id:\t%d\nrun_time_ns:\t0\nrun_cnt:\t0\nrecursion_misses:\t0\nverified_insns:\t7\n", typ, id)
}

const mapInfo = "pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t1057\nmap_type:\t1\nkey_size:\t4\nvalue_size:\t8\nmax_entries:\t64\nmap_flags:\t0x0\nmap_extra:\t0x0\nmemlock:\t8192\nmap_id:\t12\nfrozen:\t0\n"

func linkInfo(typ string) string {
	return "pos:\t0\nflags:\t02000000\nmnt_id:\t16\nino:\t1057\nlink_type:\t" + typ + "\nlink_id:\t4\nprog_tag:\t6deef7357e7b4530\nprog_id:\t40\n"
}

// initNS marks the fake /proc as the machine's first PID namespace.
func initNS(t *testing.T, fs *checktest.FS) {
	t.Helper()
	d := filepath.Join(fs.ProcDir, "self", "ns")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(initPIDNS, filepath.Join(d, "pid")); err != nil {
		t.Fatal(err)
	}
}

// server is an ordinary server: systemd with the BPF programs it loads for
// its services, systemd-networkd (LLDP, IPv6 router discovery) and a DHCP
// client, all from packages.
func server(t *testing.T) *checktest.FS {
	t.Helper()
	fs := checktest.NewFS(t)
	for p, pkg := range map[string]string{
		"/usr/lib/systemd/systemd":          "systemd",
		"/usr/lib/systemd/systemd-networkd": "systemd",
		"/usr/sbin/dhclient":                "isc-dhcp-client",
		"/usr/bin/dash":                     "dash",
		"/usr/bin/tcpdump":                  "tcpdump",
		"/usr/bin/python3.11":               "python3.11-minimal",
		"/usr/sbin/keepalived":              "keepalived",
	} {
		fs.File(p, "\x7fELF "+p, 0o755).Owned(p, pkg, "")
	}
	fs.Symlink("/usr/lib/systemd/systemd", "/sbin/init")
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Cmdline: []string{"/sbin/init"}, Exe: "/usr/lib/systemd/systemd"})
	bpfFD(t, fs, 1, 40, "bpf-prog", progInfo(15, 30)) // cgroup_device
	bpfFD(t, fs, 1, 41, "bpf-prog", progInfo(8, 31))  // cgroup_skb
	bpfFD(t, fs, 1, 42, "bpf-prog", progInfo(29, 32)) // lsm (RestrictFileSystems=)
	bpfFD(t, fs, 1, 43, "bpf-map", mapInfo)
	bpfFD(t, fs, 1, 44, "bpf_link", linkInfo("tracing"))
	fs.Process(checktest.FakeProcess{PID: 400, PPID: 1, Comm: "systemd-network", Cmdline: []string{"/usr/lib/systemd/systemd-networkd"}, Exe: "/usr/lib/systemd/systemd-networkd", UID: 998, Sockets: []uint64{5001, 5002}})
	fs.Process(checktest.FakeProcess{PID: 410, PPID: 1, Comm: "dhclient", Cmdline: []string{"/sbin/dhclient", "-4", "-v", "eth0"}, Exe: "/usr/sbin/dhclient", Sockets: []uint64{5003}})
	// dhclient's hook script inherited the socket.
	fs.Process(checktest.FakeProcess{PID: 411, PPID: 410, Comm: "dhclient-script", Cmdline: []string{"/bin/sh", "/sbin/dhclient-script"}, Exe: "/usr/bin/dash", Sockets: []uint64{5003}})
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}))
	fs.ProcFile("net/raw", rawFile(false, nil))
	fs.ProcFile("net/raw6", rawFile(true, map[int]uint64{58: 5002}))
	initNS(t, fs)
	return fs
}

func scan(t *testing.T, fs *checktest.FS) ([]check.Finding, *check.Context) {
	t.Helper()
	ctx := fs.Context()
	return checktest.Run(t, Check{}, ctx), ctx
}

func TestOrdinaryServerIsQuiet(t *testing.T) {
	fs := server(t)
	// A failover daemon (VRRP raw socket) and a packaged Python daemon.
	fs.Process(checktest.FakeProcess{PID: 420, PPID: 1, Comm: "keepalived", Cmdline: []string{"/usr/sbin/keepalived", "--dont-fork"}, Exe: "/usr/sbin/keepalived", Sockets: []uint64{5010}})
	fs.File("/usr/sbin/arpwatcher", "#!/usr/bin/python3\n", 0o755).Owned("/usr/sbin/arpwatcher", "arpwatcher", "")
	fs.Process(checktest.FakeProcess{PID: 430, PPID: 1, Comm: "arpwatcher", Cmdline: []string{"/usr/bin/python3", "/usr/sbin/arpwatcher"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{5011}})
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0806", 0, 5011}))
	fs.ProcFile("net/raw", rawFile(false, map[int]uint64{112: 5010}))
	got, ctx := scan(t, fs)
	checktest.None(t, got, check.Review)
	for _, want := range []string{"sock:/usr/lib/systemd/systemd-networkd", "sock:/usr/sbin/dhclient", "sock:/usr/sbin/keepalived", "sock:/usr/bin/python3.11", "bpf:/usr/lib/systemd/systemd"} {
		checktest.Want(t, got, check.Info, want)
	}
	if f := checktest.Find(got, "dash"); len(f) > 0 {
		t.Errorf("the hook script that inherited dhclient's socket is listed: %s", checktest.Dump(f))
	}
	if n := ctx.Notes(); len(n) > 0 {
		t.Errorf("unexpected notes: %q", n)
	}
	f := checktest.Want(t, got, check.Info, "sock:/usr/lib/systemd/systemd-networkd")
	if !strings.Contains(f.Evidence["sockets"], "LLDP") || !strings.Contains(f.Evidence["sockets"], "ICMPv6") || f.Evidence["package"] != "systemd" {
		t.Errorf("evidence = %v", f.Evidence)
	}
}

func TestBPFDoor(t *testing.T) {
	names := [][]string{
		{"/sbin/udevd -d"},
		{"dbus-daemon --system"},
		{"hald-runner"},
		{"/usr/sbin/console-kit-daemon --no-daemon"},
		{"avahi-daemon: chroot helper"},
		{"/usr/libexec/postfix/master"},
		{"/usr/lib/systemd/systemd-journald"},
	}
	for _, argv := range names {
		t.Run(argv[0], func(t *testing.T) {
			fs := server(t)
			fs.Process(checktest.FakeProcess{PID: 900, PPID: 1, Comm: "udevd", Cmdline: argv, Exe: "/dev/shm/kdmtmpflush (deleted)", Sockets: []uint64{6001}})
			fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6001}))
			got, _ := scan(t, fs)
			f := checktest.Want(t, got, check.Suspicious, "sock:/dev/shm/kdmtmpflush")
			if f.PID != 900 || !strings.Contains(f.Reason, "all network traffic") || !strings.Contains(f.Verify, "/proc/900/exe") {
				t.Errorf("finding = %+v", f)
			}
			checktest.NoneAbout(t, got, check.Review, "dhclient")
			checktest.NoneAbout(t, got, check.Review, "networkd")
		})
	}
}

// Older BPFDoor variants and Symbiote-style tools use raw IP sockets
// (SOCK_RAW with IPPROTO_TCP, UDP or ICMP) instead of packet sockets.
func TestRawIPSocketFromTemp(t *testing.T) {
	fs := server(t)
	fs.File("/var/tmp/.cache/haldrund", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 901, PPID: 1, Comm: "haldrund", Cmdline: []string{"/var/tmp/.cache/haldrund"}, Exe: "/var/tmp/.cache/haldrund", Sockets: []uint64{6002, 6003, 6004}})
	fs.ProcFile("net/raw", rawFile(false, map[int]uint64{6: 6002, 17: 6003, 1: 6004}))
	got, _ := scan(t, fs)
	f := checktest.Want(t, got, check.Suspicious, "/var/tmp/.cache/haldrund")
	for _, w := range []string{"TCP", "UDP", "ICMP"} {
		if !strings.Contains(f.Evidence["sockets"], w) {
			t.Errorf("sockets evidence %q lacks %s", f.Evidence["sockets"], w)
		}
	}
}

func TestHolderGrades(t *testing.T) {
	type tc struct {
		name  string
		setup func(fs *checktest.FS)
		proc  checktest.FakeProcess
		want  check.Severity
		tag   string // expected word in the title
	}
	cases := []tc{
		{name: "memfd", proc: checktest.FakeProcess{Cmdline: []string{"[kworker/1:2]"}, Exe: "/memfd:x (deleted)"}, want: check.Suspicious, tag: "memory"},
		{name: "temp", proc: checktest.FakeProcess{Cmdline: []string{"/tmp/sniff"}, Exe: "/tmp/sniff"}, want: check.Suspicious, tag: "temporary"},
		{name: "hidden", proc: checktest.FakeProcess{Cmdline: []string{"/opt/.x/sniff"}, Exe: "/opt/.x/sniff"}, want: check.Suspicious, tag: "hidden"},
		{name: "hidden-home", proc: checktest.FakeProcess{Cmdline: []string{"/home/bob/.tools/pingmon"}, Exe: "/home/bob/.tools/pingmon"}, want: check.Review, tag: "home"},
		{name: "deleted-gone", proc: checktest.FakeProcess{Cmdline: []string{"/opt/agent/agent"}, Exe: "/opt/agent/agent (deleted)"}, want: check.Suspicious, tag: "deleted"},
		{name: "deleted-upgraded", proc: checktest.FakeProcess{Cmdline: []string{"/usr/sbin/dhclient"}, Exe: "/usr/sbin/dhclient (deleted)"}, want: check.Review, tag: "old, deleted copy"},
		{name: "self-built-tcpdump", setup: func(fs *checktest.FS) { fs.File("/usr/local/sbin/tcpdump", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"tcpdump", "-i", "eth0"}, Exe: "/usr/local/sbin/tcpdump"}, want: check.Review, tag: "not installed by any package"},
		{name: "go-tool-via-link", setup: func(fs *checktest.FS) {
			fs.File("/opt/vpn/bin/vpnd-1.4", "\x7fELF", 0o755)
			fs.Symlink("/opt/vpn/bin/vpnd-1.4", "/usr/local/bin/meshd")
		}, proc: checktest.FakeProcess{Cmdline: []string{"meshd", "--tun"}, Exe: "/opt/vpn/bin/vpnd-1.4"}, want: check.Review, tag: "not installed by any package"},
		{name: "unowned-claims-daemon", setup: func(fs *checktest.FS) { fs.File("/opt/tool/agent", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"dbus-daemon --system"}, Exe: "/opt/tool/agent"}, want: check.Suspicious, tag: "calls itself"},
		{name: "unowned-short-name-claims-daemon", setup: func(fs *checktest.FS) { fs.File("/usr/local/bin/s", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"sshd: root@notty"}, Exe: "/usr/local/bin/s"}, want: check.Suspicious, tag: "calls itself"},
		{name: "unowned-short-name-honest", setup: func(fs *checktest.FS) { fs.File("/usr/local/bin/nd", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"nd", "-i", "eth0"}, Exe: "/usr/local/bin/nd"}, want: check.Review, tag: "not installed by any package"},
		{name: "unowned-claims-path", setup: func(fs *checktest.FS) {
			fs.File("/usr/local/bin/netd", "\x7fELF", 0o755)
			fs.File("/usr/sbin/atd", "\x7fELF atd", 0o755).Owned("/usr/sbin/atd", "at", "")
		}, proc: checktest.FakeProcess{Cmdline: []string{"/usr/sbin/atd", "-f"}, Exe: "/usr/local/bin/netd"}, want: check.Suspicious, tag: "calls itself"},
		{name: "unowned-in-etc", setup: func(fs *checktest.FS) { fs.File("/etc/rc.d/sysmon", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"/etc/rc.d/sysmon"}, Exe: "/etc/rc.d/sysmon"}, want: check.Suspicious, tag: "not kept"},
		{name: "modified-package-file", setup: func(fs *checktest.FS) {
			fs.File("/usr/sbin/lldpd", "\x7fELF changed", 0o755).Owned("/usr/sbin/lldpd", "lldpd", "00000000000000000000000000000000")
		}, proc: checktest.FakeProcess{Cmdline: []string{"lldpd"}, Exe: "/usr/sbin/lldpd"}, want: check.Suspicious, tag: "was changed"},
		{name: "packaged-capture", proc: checktest.FakeProcess{Cmdline: []string{"tcpdump", "-w", "/tmp/.c", "port", "21"}, Exe: "/usr/bin/tcpdump"}, want: check.Review, tag: "capture is running"},
		{name: "script-unowned", setup: func(fs *checktest.FS) { fs.File("/opt/mon.py", "import socket\n", 0o644) },
			proc: checktest.FakeProcess{Cmdline: []string{"python3", "/opt/mon.py"}, Exe: "/usr/bin/python3.11"}, want: check.Review, tag: "script"},
		{name: "script-stdin-then-packaged-file", setup: func(fs *checktest.FS) {
			fs.File("/usr/bin/lsb_release", "#!/usr/bin/python3\n", 0o755).Owned("/usr/bin/lsb_release", "lsb-release", "")
		}, proc: checktest.FakeProcess{Cmdline: []string{"python3", "-", "/usr/bin/lsb_release"}, Exe: "/usr/bin/python3.11"}, want: check.Review, tag: "script"},
		{name: "script-inline-then-packaged-file", setup: func(fs *checktest.FS) {
			fs.File("/usr/bin/lsb_release", "#!/usr/bin/python3\n", 0o755).Owned("/usr/bin/lsb_release", "lsb-release", "")
		}, proc: checktest.FakeProcess{Cmdline: []string{"python3", "-Bcimport socket", "/usr/bin/lsb_release"}, Exe: "/usr/bin/python3.11"}, want: check.Review, tag: "script"},
		{name: "packaged-socat-on-interface", setup: func(fs *checktest.FS) {
			fs.File("/usr/bin/socat", "\x7fELF socat", 0o755).Owned("/usr/bin/socat", "socat", "")
		}, proc: checktest.FakeProcess{Cmdline: []string{"socat", "-u", "INTERFACE:eth0", "EXEC:/bin/sh"}, Exe: "/usr/bin/socat"}, want: check.Review, tag: "capture is running"},
		{name: "script-stdin", proc: checktest.FakeProcess{Cmdline: []string{"/sbin/udevd -d"}, Exe: "/usr/bin/python3.11"}, want: check.Review, tag: "script"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := server(t)
			if c.setup != nil {
				c.setup(fs)
			}
			p := c.proc
			p.PID, p.PPID, p.Sockets = 900, 1, []uint64{6001}
			fs.Process(p)
			fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6001}))
			got, _ := scan(t, fs)
			key := "sock:" + strings.TrimSuffix(p.Exe, " (deleted)")
			f := checktest.Want(t, got, c.want, key)
			if !strings.Contains(f.Title, c.tag) {
				t.Errorf("title %q lacks %q", f.Title, c.tag)
			}
			if f.Benign == "" || f.Verify == "" {
				t.Errorf("finding lacks benign or verify text: %+v", f)
			}
			// Nothing else on the server is graded.
			for _, o := range got {
				if o.Severity >= check.Review && o.Key != key {
					t.Errorf("unexpected %s finding %q", o.Severity, o.Key)
				}
			}
		})
	}
}

// A capture tool that has opened its socket but not bound it to a
// protocol receives nothing yet; and the tool's name counts only for the
// packaged file.
func TestPackagedScriptWithInterpreterOptionsIsQuiet(t *testing.T) {
	fs := server(t)
	fs.File("/usr/sbin/netmond", "#!/usr/bin/python3 -Es\n", 0o755).Owned("/usr/sbin/netmond", "netmond", "")
	fs.Process(checktest.FakeProcess{PID: 900, PPID: 1, Cmdline: []string{"/usr/bin/python3", "-Es", "/usr/sbin/netmond", "--foreground"}, Exe: "/usr/bin/python3.11", Sockets: []uint64{6001}})
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{2, "0806", 0, 6001}))
	got, _ := scan(t, fs)
	checktest.None(t, got, check.Review)
}

func TestCaptureToolOnlyWhenPackaged(t *testing.T) {
	fs := server(t)
	fs.Process(checktest.FakeProcess{PID: 900, PPID: 1, Cmdline: []string{"tcpdump"}, Exe: "/usr/bin/tcpdump", Sockets: []uint64{6001}})
	fs.ProcFile("net/packet", packetFile(pk{3, "0000", 0, 6001}))
	got, _ := scan(t, fs)
	checktest.None(t, got, check.Review)
}

func TestNoPackageDatabase(t *testing.T) {
	fs := server(t).NoPackageDB()
	fs.File("/usr/local/sbin/tcpdump", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 900, PPID: 1, Cmdline: []string{"tcpdump"}, Exe: "/usr/local/sbin/tcpdump", Sockets: []uint64{6001}})
	fs.Process(checktest.FakeProcess{PID: 901, PPID: 1, Cmdline: []string{"/sbin/udevd -d"}, Exe: "/dev/shm/kdmtmpflush (deleted)", Sockets: []uint64{6002}})
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6001}, pk{3, "0003", 0, 6002}))
	got, _ := scan(t, fs)
	checktest.Want(t, got, check.Suspicious, "kdmtmpflush")
	checktest.NoneAbout(t, got, check.Review, "/usr/local/sbin/tcpdump")
	checktest.NoneAbout(t, got, check.Review, "systemd")
	checktest.NoneAbout(t, got, check.Review, "dhclient")
}

func TestContainerProcesses(t *testing.T) {
	fs := server(t)
	fs.Namespace(1, checktest.HostMountNS, "/")
	// A CNI agent with the host's network, and a busybox applet.
	root := checktest.ContainerRoot
	fs.File(root+"/usr/bin/cilium-agent", "\x7fELF", 0o755)
	fs.File(root+"/bin/busybox", "\x7fELF", 0o755)
	fs.Symlink("/bin/busybox", root+"/sbin/udhcpc")
	fs.File(root+"/tmp/x", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 800, PPID: 1, Cmdline: []string{"cilium-agent", "--config-dir=/tmp/cilium/config-map"}, Exe: "/usr/bin/cilium-agent", Sockets: []uint64{6001}, MountNS: checktest.ContainerMountNS, Root: root})
	bpfFD(t, fs, 800, 50, "bpf-prog", progInfo(3, 77))
	fs.Process(checktest.FakeProcess{PID: 801, PPID: 1, Cmdline: []string{"udhcpc", "-i", "eth0"}, Exe: "/bin/busybox", Sockets: []uint64{6002}, MountNS: checktest.ContainerMountNS, Root: root})
	fs.Process(checktest.FakeProcess{PID: 802, PPID: 1, Cmdline: []string{"/tmp/x"}, Exe: "/tmp/x", Sockets: []uint64{6003}, MountNS: checktest.ContainerMountNS, Root: root})
	fs.Process(checktest.FakeProcess{PID: 803, PPID: 1, Cmdline: []string{"/usr/sbin/sshd -D"}, Exe: "/bin/busybox", Sockets: []uint64{6004}, MountNS: "mnt:[4026533111]", Root: root})
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6001}, pk{3, "0800", 0, 6002}, pk{3, "0003", 0, 6003}, pk{3, "0003", 0, 6004}))
	got, _ := scan(t, fs)
	checktest.NoneAbout(t, got, check.Review, "cilium-agent")
	f := checktest.Want(t, got, check.Info, "sock:/usr/bin/cilium-agent")
	if f.Evidence["container"] == "" {
		t.Errorf("no container evidence: %v", f.Evidence)
	}
	checktest.Want(t, got, check.Info, "bpf:/usr/bin/cilium-agent")
	checktest.Want(t, got, check.Suspicious, "sock:/tmp/x")
	// Both busybox processes are one group; the one claiming to be sshd
	// decides.
	f = checktest.Want(t, got, check.Suspicious, "sock:/bin/busybox")
	if f.PID != 803 {
		t.Errorf("PID = %d, want the masquerading process 803", f.PID)
	}
}

func TestBusyboxAppletInContainerIsQuiet(t *testing.T) {
	fs := server(t)
	fs.Namespace(1, checktest.HostMountNS, "/")
	root := checktest.ContainerRoot
	fs.File(root+"/bin/busybox", "\x7fELF", 0o755)
	fs.Symlink("/bin/busybox", root+"/sbin/udhcpc")
	fs.Symlink("busybox", root+"/bin/ping")
	fs.Process(checktest.FakeProcess{PID: 801, PPID: 1, Cmdline: []string{"udhcpc", "-i", "eth0"}, Exe: "/bin/busybox", Sockets: []uint64{6002}, MountNS: checktest.ContainerMountNS, Root: root})
	fs.Process(checktest.FakeProcess{PID: 802, PPID: 1, Cmdline: []string{"ping", "10.0.0.1"}, Exe: "/bin/busybox", Sockets: []uint64{6003}, MountNS: checktest.ContainerMountNS, Root: root})
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0800", 0, 6002}))
	fs.ProcFile("net/raw", rawFile(false, map[int]uint64{1: 6003}))
	got, _ := scan(t, fs)
	checktest.None(t, got, check.Review)
}

// Sockets of a container's own network are read through /proc/PID/net.
func TestOtherNetworkNamespace(t *testing.T) {
	fs := server(t)
	fs.Namespace(1, checktest.HostMountNS, "/")
	root := checktest.ContainerRoot
	fs.Process(checktest.FakeProcess{PID: 700, PPID: 1, Cmdline: []string{"/sbin/udevd -d"}, Exe: "/dev/shm/kdmtmpflush (deleted)", Sockets: []uint64{7001}, MountNS: checktest.ContainerMountNS, Root: root})
	for pid, ns := range map[int]string{1: "net:[4026531840]", 400: "net:[4026531840]", 700: "net:[4026532777]"} {
		if err := os.MkdirAll(filepath.Join(fs.ProcDir, strconv.Itoa(pid), "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ns, filepath.Join(fs.ProcDir, strconv.Itoa(pid), "ns", "net")); err != nil {
			t.Fatal(err)
		}
	}
	fs.ProcFile("700/net/packet", packetFile(pk{3, "0003", 0, 7001}))
	got, _ := scan(t, fs)
	f := checktest.Want(t, got, check.Suspicious, "sock:/dev/shm/kdmtmpflush")
	if !strings.Contains(f.Evidence["sockets"], "container's network") {
		t.Errorf("sockets evidence = %q", f.Evidence["sockets"])
	}
}

func TestOrphanSocket(t *testing.T) {
	rows := packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6666})
	t.Run("host", func(t *testing.T) {
		fs := server(t)
		fs.ProcFile("net/packet", rows)
		got, _ := scan(t, fs)
		f := checktest.Want(t, got, check.Review, "sock:(no process) packet/raw/0003")
		if !strings.Contains(f.Title, "no process holds it") {
			t.Errorf("title = %q", f.Title)
		}
	})
	t.Run("inside a container", func(t *testing.T) {
		fs := server(t)
		fs.ProcFile("net/packet", rows)
		if err := os.Remove(filepath.Join(fs.ProcDir, "self", "ns", "pid")); err != nil {
			t.Fatal(err)
		}
		got, ctx := scan(t, fs)
		checktest.None(t, got, check.Review)
		if n := strings.Join(ctx.Notes(), "\n"); !strings.Contains(n, "outside this container") {
			t.Errorf("notes = %q", n)
		}
	})
	t.Run("not root", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root reads every directory")
		}
		fs := server(t)
		fs.ProcFile("net/packet", rows)
		fd := filepath.Join(fs.ProcDir, "400", "fd")
		if err := os.Chmod(fd, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fd, 0o755) })
		got, ctx := scan(t, fs)
		checktest.None(t, got, check.Review)
		checktest.Want(t, got, check.Info, "sock:/usr/sbin/dhclient")
		if n := strings.Join(ctx.Notes(), "\n"); !strings.Contains(n, "needs root") || !strings.Contains(n, "3 raw or packet socket(s)") {
			t.Errorf("notes = %q", n)
		}
	})
	t.Run("kernel socket without inode", func(t *testing.T) {
		fs := server(t)
		fs.ProcFile("net/raw", rawFile(false, map[int]uint64{1: 0}))
		got, _ := scan(t, fs)
		checktest.None(t, got, check.Review)
	})
}

func TestBPFHolders(t *testing.T) {
	type fd struct{ kind, info string }
	type tc struct {
		name  string
		setup func(fs *checktest.FS)
		proc  checktest.FakeProcess
		fds   []fd
		want  check.Severity
	}
	kprobe, xdp, tc3, dev, skb := progInfo(2, 90), progInfo(6, 91), progInfo(3, 92), progInfo(15, 93), progInfo(8, 94)
	cases := []tc{
		{name: "implant from /dev/shm", proc: checktest.FakeProcess{Cmdline: []string{"[kworker/0:2]"}, Exe: "/dev/shm/.b/boopkit"},
			fds: []fd{{"bpf-prog", progInfo(5, 95)}, {"bpf-map", mapInfo}}, want: check.Suspicious},
		{name: "deleted loader", proc: checktest.FakeProcess{Cmdline: []string{"/usr/sbin/irqbalance"}, Exe: "/usr/lib/.sysd/ld (deleted)"},
			fds: []fd{{"bpf-prog", xdp}, {"bpf-prog", tc3}, {"bpf_link", linkInfo("xdp")}}, want: check.Suspicious},
		{name: "cgroup program from /tmp", proc: checktest.FakeProcess{Cmdline: []string{"/tmp/r"}, Exe: "/tmp/r"},
			fds: []fd{{"bpf-prog", skb}}, want: check.Suspicious},
		{name: "unpackaged agent", setup: func(fs *checktest.FS) { fs.File("/opt/falco/bin/falco", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"/opt/falco/bin/falco", "-o", "engine.kind=modern_ebpf"}, Exe: "/opt/falco/bin/falco"},
			fds:  []fd{{"bpf-prog", kprobe}, {"bpf-prog", progInfo(26, 96)}, {"bpf-map", mapInfo}}, want: check.Review},
		{name: "unpackaged tool, maps only", setup: func(fs *checktest.FS) { fs.File("/usr/local/bin/xctl", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"xctl"}, Exe: "/usr/local/bin/xctl"},
			fds:  []fd{{"bpf-map", mapInfo}}, want: check.Review},
		{name: "unpackaged tool, unreadable type", setup: func(fs *checktest.FS) { fs.File("/usr/local/bin/xctl", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"xctl"}, Exe: "/usr/local/bin/xctl"},
			fds:  []fd{{"bpf-prog", "pos:\t0\n"}}, want: check.Review},
		{name: "k3s runc, device filters only", setup: func(fs *checktest.FS) { fs.File("/var/lib/rancher/k3s/data/current/bin/runc", "\x7fELF", 0o755) },
			proc: checktest.FakeProcess{Cmdline: []string{"runc", "--root", "/run/containerd/runc/k8s.io", "create"}, Exe: "/var/lib/rancher/k3s/data/current/bin/runc"},
			fds:  []fd{{"bpf-prog", dev}, {"bpf-prog", skb}, {"bpf_link", linkInfo("cgroup")}}, want: check.Info},
		{name: "packaged bpftrace", setup: func(fs *checktest.FS) {
			fs.File("/usr/bin/bpftrace", "\x7fELF", 0o755).Owned("/usr/bin/bpftrace", "bpftrace", "")
		}, proc: checktest.FakeProcess{Cmdline: []string{"bpftrace", "-e", "kprobe:do_nanosleep { }"}, Exe: "/usr/bin/bpftrace"},
			fds: []fd{{"bpf-prog", kprobe}, {"bpf-map", mapInfo}}, want: check.Info},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := server(t)
			if c.setup != nil {
				c.setup(fs)
			}
			fs.ProcFile("sys/kernel/unprivileged_bpf_disabled", "2\n")
			p := c.proc
			p.PID, p.PPID = 900, 1
			fs.Process(p)
			for i, d := range c.fds {
				bpfFD(t, fs, 900, 10+i, d.kind, d.info)
			}
			got, _ := scan(t, fs)
			key := "bpf:" + strings.TrimSuffix(p.Exe, " (deleted)")
			f := checktest.Want(t, got, c.want, key)
			if c.want > check.Info && !strings.Contains(f.Evidence["kernel"], "unprivileged_bpf_disabled=2") {
				t.Errorf("kernel evidence = %q", f.Evidence["kernel"])
			}
			if f.Evidence["bpf"] == "" {
				t.Errorf("no bpf evidence: %v", f.Evidence)
			}
			for _, o := range got {
				if o.Severity >= check.Review && o.Key != key {
					t.Errorf("unexpected %s finding %q", o.Severity, o.Key)
				}
			}
		})
	}
}

func TestBPFSummary(t *testing.T) {
	fs := server(t)
	got, _ := scan(t, fs)
	f := checktest.Want(t, got, check.Info, "bpf:/usr/lib/systemd/systemd")
	want := "programs: cgroup_device x1, cgroup_skb x1, lsm x1; links: tracing x1; maps: 1"
	if f.Evidence["bpf"] != want {
		t.Errorf("bpf evidence = %q, want %q", f.Evidence["bpf"], want)
	}
	if f.Evidence["program_ids"] != "30, 31, 32" {
		t.Errorf("program ids = %q", f.Evidence["program_ids"])
	}
}

func TestPinnedObjectsAreListed(t *testing.T) {
	fs := server(t)
	evil := "fire; rm -rf x"
	for _, p := range []string{"snap/snap_lxd_daemon", "tc/globals/cilium_lxc", "tc/globals/cilium_ipcache", evil + "/prog", "empty/dir/.keep-not"} {
		h := filepath.Join(fs.SysDir, "fs", "bpf", p)
		if err := os.MkdirAll(filepath.Dir(h), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(p, "empty") {
			continue
		}
		if err := os.WriteFile(h, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := scan(t, fs)
	checktest.None(t, got, check.Review)
	checktest.Want(t, got, check.Info, "pin:/sys/fs/bpf/snap")
	f := checktest.Want(t, got, check.Info, "pin:/sys/fs/bpf/tc")
	if f.Evidence["objects"] != "2" {
		t.Errorf("objects = %q", f.Evidence["objects"])
	}
	if len(checktest.Find(got, "pin:/sys/fs/bpf/empty")) > 0 {
		t.Error("an empty directory is listed")
	}
	if n := checktest.VerifyQuoted(t, got, evil); n != 1 {
		t.Errorf("%d verify commands mention the pinned name, want 1", n)
	}
}

func TestNoProcessView(t *testing.T) {
	fs := checktest.NewFS(t)
	if !(Check{}).Meta().NeedsProc {
		t.Fatal("the check must be skipped without a process view")
	}
	if got := checktest.Run(t, Check{}, fs.Context()); len(got) != 0 {
		t.Errorf("findings without /proc: %s", checktest.Dump(got))
	}
}

func TestParsePacket(t *testing.T) {
	// From Ubuntu 24.04 (kernel 6.8) with systemd-networkd and a capture.
	text := packetHeader +
		"0000000000000000 3      3    88cc   2     1 0      998    101875870\n" +
		"0000000000000000 3      3    0003   0     1 4352   0      188638428\n" +
		"0000000000000000 3      2    0800   2     1 0      0      7001\n" +
		"0000000000000000 3      10   0003   0     1 0      0      7002\n" +
		"garbage line\n" +
		"0000000000000000 3      3    zzzz   0     1 0      0      7003\n"
	got := parsePacket([]byte(text))
	var kinds []string
	for _, s := range got {
		kinds = append(kinds, s.kind())
	}
	want := "packet/raw/88cc packet/raw/0003 packet/dgram/0800 packet/packet/0003"
	if strings.Join(kinds, " ") != want {
		t.Errorf("kinds = %q, want %q", strings.Join(kinds, " "), want)
	}
	if got[0].uid != 998 || got[0].inode != 101875870 || got[1].all() != true || got[0].all() {
		t.Errorf("rows = %+v", got)
	}
	if d := got[0].describe(); d != "packet socket: LLDP (switch discovery)" {
		t.Errorf("describe = %q", d)
	}
}

func TestParseRaw(t *testing.T) {
	// From the same host: one ICMPv6 socket of systemd-networkd.
	text := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"   19: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   998        0 101874935 2 0000000000000000 0\n"
	got := parseRaw(famRaw6, []byte(text))
	if len(got) != 1 || got[0].proto != 58 || got[0].uid != 998 || got[0].inode != 101874935 || got[0].describe() != "raw IPv6 socket: ICMPv6" {
		t.Errorf("rows = %+v", got)
	}
}

func TestMeta(t *testing.T) {
	m := Check{}.Meta()
	if m.ID != "packet-sniffers" || m.Tier != check.TierQuick || !m.NeedsProc {
		t.Errorf("meta = %+v", m)
	}
}

// A backdoor opens the socket, forks, and the parent turns itself into a
// packaged program (exec of /bin/sleep with the descriptor left open). The
// child must not be dismissed as "only inherited the descriptor".
func TestInheritedSocketDoesNotHideChild(t *testing.T) {
	fs := server(t)
	fs.File("/usr/bin/sleep", "\x7fELF sleep", 0o755).Owned("/usr/bin/sleep", "coreutils", "")
	fs.Process(checktest.FakeProcess{PID: 950, PPID: 1, Comm: "sleep", Cmdline: []string{"sleep", "3600"}, Exe: "/usr/bin/sleep", Sockets: []uint64{6001}})
	fs.Process(checktest.FakeProcess{PID: 951, PPID: 950, Comm: "kdmtmpflush", Cmdline: []string{"/sbin/udevd -d"}, Exe: "/dev/shm/kdmtmpflush (deleted)", Sockets: []uint64{6001}})
	fs.Process(checktest.FakeProcess{PID: 952, PPID: 950, Comm: "netmon", Cmdline: []string{"/usr/local/bin/netmon"}, Exe: "/usr/local/bin/netmon", Sockets: []uint64{6001}})
	fs.File("/usr/local/bin/netmon", "\x7fELF", 0o755)
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6001}))
	got, _ := scan(t, fs)
	checktest.Want(t, got, check.Suspicious, "sock:/dev/shm/kdmtmpflush")
	checktest.Want(t, got, check.Review, "sock:/usr/local/bin/netmon")
	// The packaged hook script of the DHCP client is still not listed.
	for _, f := range got {
		if f.Key == "sock:/usr/bin/dash" {
			t.Errorf("dhclient's hook script was listed: %+v", f)
		}
	}
}

// thread adds a thread with its own view of descriptors, program and
// command line to a fake process.
func thread(t *testing.T, fs *checktest.FS, pid, tid int, exe string, cmdline []string, socks ...uint64) {
	t.Helper()
	dir := filepath.Join(fs.ProcDir, strconv.Itoa(pid), "task", strconv.Itoa(tid))
	if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, ino := range socks {
		if err := os.Symlink(fmt.Sprintf("socket:[%d]", ino), filepath.Join(dir, "fd", strconv.Itoa(3+i))); err != nil {
			t.Fatal(err)
		}
	}
	if exe != "" {
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	if len(cmdline) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.Join(cmdline, "\x00")+"\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The main thread of a process may exit while another thread lives on:
// ps shows "[name] <defunct>", /proc/PID/fd is empty and /proc/PID/exe
// cannot be read, but the thread still holds the socket.
func TestMainThreadExited(t *testing.T) {
	fs := server(t)
	fs.Process(checktest.FakeProcess{PID: 960, PPID: 1, Comm: "kdmtmpflush"})
	stat := filepath.Join(fs.ProcDir, "960", "stat")
	b, err := os.ReadFile(stat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stat, []byte(strings.Replace(string(b), ") S ", ") Z ", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	thread(t, fs, 960, 960, "", nil)
	thread(t, fs, 960, 962, "/dev/shm/kdmtmpflush (deleted)", []string{"/sbin/udevd -d"}, 6001)
	bpfFD(t, fs, 960, 9, "bpf-prog", progInfo(6, 77)) // xdp, in the thread's table only
	for _, d := range []string{"fd", "fdinfo"} {
		if err := os.Rename(filepath.Join(fs.ProcDir, "960", d, "9"), filepath.Join(fs.ProcDir, "960", "task", "962", d+"9")); err != nil {
			t.Fatal(err)
		}
	}
	tdir := filepath.Join(fs.ProcDir, "960", "task", "962")
	if err := os.MkdirAll(filepath.Join(tdir, "fdinfo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(tdir, "fd9"), filepath.Join(tdir, "fd", "9")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(tdir, "fdinfo9"), filepath.Join(tdir, "fdinfo", "9")); err != nil {
		t.Fatal(err)
	}
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6001}))
	// Inside a container too, where a socket without a holder is only noted.
	if err := os.Remove(filepath.Join(fs.ProcDir, "self", "ns", "pid")); err != nil {
		t.Fatal(err)
	}
	got, ctx := scan(t, fs)
	f := checktest.Want(t, got, check.Suspicious, "sock:/dev/shm/kdmtmpflush")
	if f.PID != 960 || !strings.Contains(f.Verify, "/proc/960/task/962/exe") || !strings.Contains(f.Evidence["thread"], "962") {
		t.Errorf("finding = %+v", f)
	}
	b2 := checktest.Want(t, got, check.Suspicious, "bpf:/dev/shm/kdmtmpflush")
	if !strings.Contains(b2.Evidence["bpf"], "xdp") {
		t.Errorf("bpf evidence = %v", b2.Evidence)
	}
	if n := strings.Join(ctx.Notes(), "\n"); strings.Contains(n, "outside this container") {
		t.Errorf("notes = %q", n)
	}
}

// A thread created without CLONE_FILES has its own table of open files;
// /proc/PID/fd shows only the main thread's.
func TestThreadWithOwnFileTable(t *testing.T) {
	fs := server(t)
	fs.File("/usr/local/bin/netmon", "\x7fELF", 0o755)
	fs.Process(checktest.FakeProcess{PID: 970, PPID: 1, Comm: "netmon", Cmdline: []string{"/usr/local/bin/netmon"}, Exe: "/usr/local/bin/netmon"})
	thread(t, fs, 970, 970, "/usr/local/bin/netmon", nil)
	thread(t, fs, 970, 971, "/usr/local/bin/netmon", nil, 6001)
	fs.ProcFile("net/packet", packetFile(pk{3, "88cc", 998, 5001}, pk{3, "0003", 0, 5003}, pk{3, "0003", 0, 6001}))
	got, _ := scan(t, fs)
	f := checktest.Want(t, got, check.Review, "sock:/usr/local/bin/netmon")
	if !strings.Contains(f.Evidence["thread"], "971") {
		t.Errorf("evidence = %v", f.Evidence)
	}
	for _, f := range got {
		if strings.HasPrefix(f.Key, "sock:(no process)") {
			t.Errorf("socket reported without a holder: %+v", f)
		}
	}
}

// Many honest processes of a program must not keep a later one, which
// shows another program's name, from being judged.
func TestEveryProcessOfAProgramIsJudged(t *testing.T) {
	fs := server(t)
	fs.File("/usr/local/bin/netmon", "\x7fELF", 0o755)
	rows := []pk{{3, "88cc", 998, 5001}, {3, "0003", 0, 5003}}
	for i := 0; i < 12; i++ {
		ino := uint64(7000 + i)
		fs.Process(checktest.FakeProcess{PID: 2000 + i, PPID: 1, Comm: "netmon", Cmdline: []string{"netmon", "-i", "eth0"}, Exe: "/usr/local/bin/netmon", Sockets: []uint64{ino}})
		rows = append(rows, pk{2, "0800", 0, ino})
	}
	fs.Process(checktest.FakeProcess{PID: 2100, PPID: 1, Comm: "udevd", Cmdline: []string{"/sbin/udevd -d"}, Exe: "/usr/local/bin/netmon", Sockets: []uint64{7100}})
	rows = append(rows, pk{3, "0003", 0, 7100})
	fs.ProcFile("net/packet", packetFile(rows...))
	got, _ := scan(t, fs)
	f := checktest.Want(t, got, check.Suspicious, "sock:/usr/local/bin/netmon")
	if f.PID != 2100 {
		t.Errorf("PID = %d, want the disguised process 2100", f.PID)
	}
}
