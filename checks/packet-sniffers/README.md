# packet-sniffers — programs reading raw network traffic (packet sockets, eBPF)

**ATT&CK:** T1205 (Traffic Signaling), T1205.002 (Socket Filters), T1040 (Network
Sniffing), T1014 (Rootkit)
**Tier:** quick (live system only)

## Why

A passive backdoor opens no listening port. BPFDoor, Symbiote and the cd00r /
"J-magic" family hold a *packet socket* or *raw socket* with a filter attached and
wake up when a "magic" packet arrives; newer implants (boopkit, ebpfkit,
TripleCross, LinkPro) load *eBPF programs* into the kernel for the same purpose.
The `listening-ports` check reads the TCP and UDP tables, where none of them
appears.

Legitimate holders of the same sockets are on almost every server (DHCP clients,
systemd-networkd, NetworkManager, routing and failover daemons), and systemd and
container runtimes load eBPF programs for every service and container. So the
check does not judge the socket. It judges **the program that holds it**, with
facts spoor can verify and an intruder cannot cheaply fake.

## What it looks at

Everything is read from `/proc` and `/sys`; spoor makes no `bpf()` call, opens no
socket and attaches to nothing.

| Source | What |
|---|---|
| `/proc/net/packet` | Packet sockets (AF_PACKET): type, Ethernet protocol, user, inode. |
| `/proc/net/raw`, `/proc/net/raw6` | Raw IP sockets: IP protocol (ICMP, TCP, VRRP, ...), user, inode. |
| `/proc/PID/net/{packet,raw,raw6}` | The same for every other network namespace a process lives in (containers; root only). |
| `/proc/PID/fd/*` | Which process holds each socket (`socket:[inode]`), and which hold eBPF objects (`anon_inode:bpf-prog`, `bpf-map`, `bpf_link`). |
| `/proc/PID/task/TID/fd/*` | The same per thread, in two cases: the main thread has exited (the process shows as `<defunct>` and `/proc/PID/fd` is empty) - always; and when a socket has no holder, to find a thread that keeps its own table of open files. The program and command line are then read from `/proc/PID/task/TID/`. |
| `/proc/PID/fdinfo/N` | For eBPF descriptors: `prog_type`, `prog_id`, `link_type`. |
| `/sys/fs/bpf` | Pinned eBPF objects (walked to depth 8, at most 4000 entries). |
| `/proc/sys/kernel/unprivileged_bpf_disabled`, `/proc/sys/net/core/bpf_jit_*`, `/proc/sys/kernel/tainted` | Shown as context on a graded eBPF finding. |

Processes are grouped by program (the key is `sock:<path>` or `bpf:<path>`, never
a PID), and every process of a program is judged (up to 1024); the finding shows
the worst one. A process whose parent holds the same socket and runs another
program only inherited the descriptor (a DHCP client's hook script) and is not
listed, but only when nothing is wrong with its own program: a backdoor can open
the socket, fork, and turn the *parent* into `/bin/sleep` with the descriptor
left open.

## Severities

The same rules apply to a program holding a raw/packet socket and to one holding
eBPF programs, links or maps.

| Severity | The holding program ... |
|---|---|
| Suspicious | runs from memory only (`/memfd:`), without a program file. |
| Suspicious | was started from a temporary directory (`/tmp`, `/var/tmp`, `/dev/shm`) or a hidden directory and its file was deleted. This is BPFDoor (`/dev/shm/kdmtmpflush`). |
| Suspicious | was deleted and nothing exists at its path now (outside home directories). |
| Suspicious | runs from a temporary directory, or a hidden directory outside home directories. |
| Suspicious | is not the system's file at its path (another file is mounted over it in the process's own mount namespace). |
| Suspicious | is listed by a package, but the file's contents differ from the package's. |
| Suspicious | is not from any package **and** shows another program's name in the process list (`/sbin/udevd -d`, `dbus-daemon --system`, `hald-runner`, ... while the program is something else). Names agree when the file names are equal or one, of at least three letters, starts with the other (`python3` / `python3.11`, `nginx:` / `nginx`), or when the shown name, as a path or looked up in the usual program directories, is a link to the program (`/sbin/ping -> busybox`). |
| Suspicious | is not from any package and lives in `/etc`, `/dev`, `/boot`, `/proc` or `/sys`. |
| Review | is not from any installed package (a self-built tcpdump, a VPN or monitoring agent installed by hand). For eBPF: not reported when everything it holds is of the control-group kind (`cgroup_device`, `cgroup_skb`, `cgroup_sock`, `cgroup_sock_addr`, `cgroup_sysctl`, `cgroup_sockopt`, links of type `cgroup`), which every container runtime loads, packaged or not. |
| Review | is a script interpreter from a package (python, perl, ruby, node, php, lua) running a script that no package installed, or code given on the command line or standard input (`python3 -c ...`, `perl -e ... /usr/bin/x`, `python3 - /usr/bin/x`: a packaged file named after the code is only an argument). |
| Review | runs from a hidden folder inside a home directory, or its file there was deleted. |
| Review | still runs an old copy whose file was replaced on disk (a package upgrade without a restart): the running copy cannot be checked against the package. |
| Review | is an unmodified packaged capture tool (tcpdump, tshark, dumpcap, ngrep, tcpflow, dsniff, ettercap, ...; also socat with `INTERFACE:` and hping3, whose `--listen` mode piped to a shell is a passive backdoor made of packaged programs) with a packet socket bound to a protocol: **a capture is running right now.** The name is only believed for a file the package database verifies, and only raises the grade. |
| Review | *(no program)* a raw or packet socket that no process holds, when spoor runs as root in the machine's own PID namespace and could read every process's descriptors, after looking twice. A rootkit hiding a process leaves this. |
| Info | is an unmodified file of an installed package (dhclient, systemd-networkd, NetworkManager, keepalived, lldpd, suricata, systemd itself for eBPF, ...): listed, so that a new one is noticed. |
| Info | runs in a container at an ordinary path (the host's package database says nothing about the container's files), or there is no package database. |
| Info | Each entry of `/sys/fs/bpf` that pins something (see limits). |

"From a package" means: the path is in the package database **and** the file's
hash matches it. A path or a name alone never lowers a grade.

Evidence: the sockets in words (`packet socket: all traffic (ETH_P_ALL)`, `raw IP
socket: TCP`), or the eBPF program types with counts and program IDs; process
name, PIDs, user, command line (160 characters), package, container.

## Common false positives

- **A capture you are running** (Review): `tcpdump`, `tshark`. Goes away when the
  capture stops.
- **Network tools installed without a package** (Review): a tailscaled, cloudflared,
  FRR, blackbox_exporter or Falco/Tetragon/Datadog agent unpacked from a tarball
  into `/usr/local` or `/opt`. Check it once, then `sudo spoor accept <ID>`.
- **Your own monitoring script** (Review): a Python/Perl script using scapy or raw
  ICMP that no package installed.
- **A network service not restarted after a package upgrade** (Review, together
  with the `deleted-exe` finding for the same process): restart it.
- **Classic snaps** are files no package of the distribution owns (Review, once).
  Strictly confined snaps and containers run on another root file system and are
  listed as Info.

## What was measured

| System | Raw / packet sockets | eBPF | Findings at Review or above |
|---|---|---|---|
| debian:12, ubuntu:24.04, rockylinux:9, almalinux:9 containers (clean) | none | none held; `/sys/fs/bpf` empty | 0 |
| The same with the server package set started (ssh, cron, nginx, php-fpm, mariadb, fail2ban, postfix, rsyslog) | none | none | 0 |
| Debian 12 container with `dhclient -d eth0` | `packet/raw ETH_P_ALL` held by `/usr/sbin/dhclient` (isc-dhcp-client) | - | 0 (Info) |
| Debian 12 container with `tcpdump -Z root -i eth0` | `packet/raw ETH_P_ALL` held by `/usr/bin/tcpdump` | - | 1 Review (capture running) |
| Debian 12 container running, all from packages: `dhclient`, `lldpd`, `ping`, `ping ::1`, `fping -l`, `arping`, `nmap -sS` in a loop, `socat INTERFACE:lo` | `packet/raw ETH_P_ALL` (dhclient, nmap, socat, arping, lldpd), `raw ICMP` and `raw6 ICMPv6` (fping), `raw 255` (nmap); iputils `ping` holds no raw socket (it uses ICMP datagram sockets) | - | 1 Review (socat on an interface); the rest Info. lldpd and arping drop to their own user, which root in a container without CAP_SYS_PTRACE cannot read (noted) |
| Ubuntu 24.04 Docker host with systemd-networkd, spoor **not** root | `packet/raw 88cc` (LLDP) and `raw6 ICMPv6`, both of user systemd-network | not readable | 0; a note says the holders need root |
| BPFDoor stand-in (below) on all four images | `packet/raw ETH_P_ALL` with a classic BPF filter | - | Suspicious |

Two things follow from this. `ETH_P_ALL` raw packet sockets are **not** a sign by
themselves: the ISC DHCP client holds one all the time. And systemd-networkd holds
an LLDP packet socket and an ICMPv6 raw socket on every Ubuntu cloud server.

Not measured (no such host was available): a root scan on a systemd host (the
eBPF programs PID 1 holds are tested with fixtures of the kernel's fdinfo text),
k3s / Kubernetes nodes with Cilium or Calico, NetworkManager hosts.

## Limits (said plainly)

- **Live only.** With `--root` on a detached disk, or `--proc -`, the check is
  skipped ("no process view"): sockets and loaded programs exist only in memory.
- **Not root:** `/proc/net/packet` is readable, but the open files of other users'
  processes are not. Sockets are attributed where possible; a note says how many
  have no visible holder. Nothing is graded on a guess.
- **Inside a container** (no `--pid=host`), a socket may belong to a process
  outside; such sockets are noted, not reported as ownerless.
- **The filter itself is not shown.** The kernel does not expose a socket's
  attached filter in `/proc`; `sudo ss -0 -n -p --bpf` prints it.
- **eBPF programs nobody holds are not seen.** A program attached to a network
  device (XDP, tc) or pinned in `/sys/fs/bpf` stays loaded after its loader has
  exited. Listing every loaded program needs the `bpf()` system call, which spoor
  does not make; `sudo bpftool prog show` and `sudo bpftool net show` do. The
  loaders of known eBPF rootkits keep running and hold their programs, which is
  what this check sees.
- **Pinned objects are listed, not graded.** Without `bpf()` a pinned file cannot
  be told to be a program or only a table, and directories such as
  `/sys/fs/bpf/snap` (snapd, on every Ubuntu server with snaps) or `tc/globals`
  (Cilium) are normal. Judging them by their name would let an intruder choose a
  good name.
- **BPFDoor inside a container** is graded only by where its program is (deleted,
  memory, temporary, hidden, disguised name); the container's own packages are
  not consulted.
- **Interpreter one-liners.** A packaged `python3` reading its script from
  standard input is Review, not Suspicious, even under a disguised name: spoor
  cannot verify a script it cannot read. Which script an interpreter runs is read
  from its command line, which a process can rewrite: a packaged interpreter that
  rewrites its command line to name a packaged script is listed as Info.
- **Packaged tools used as they are** (nmap, a packaged `socat` or `tcpdump` are
  listed or Review, never Suspicious): spoor verifies the program, not its purpose.
- **A process that builds its own "container"** (its own mount namespace *and*
  another root directory) is treated as a container process: Info at an ordinary
  path. Temporary, hidden, deleted and memory-only programs and disguised names
  are still graded there.
- **Threads.** A thread that keeps its own table of open files is searched for
  only when a socket has no holder (at most 2 million descriptor links per scan;
  a note says when that was not enough). eBPF objects held only by such a thread,
  while the main thread lives, are not seen.
- A rootkit in the kernel can hide the socket from `/proc/net/packet` itself.

## Verify by hand

```sh
sudo ss -0 -w -n -p               # packet and raw sockets with their processes
sudo ss -0 -n -p --bpf            # ... and the attached filters
sudo ls -l /proc/<PID>/exe        # the program really running
sudo cat /proc/<PID>/cmdline | tr '\0' ' '; echo
sudo bpftool prog show; sudo bpftool net show
sudo ls -laR /sys/fs/bpf
```

## Test

`go test ./checks/packet-sniffers/` covers an ordinary server (systemd with its
eBPF programs, systemd-networkd, dhclient with its hook script, keepalived, a
packaged Python daemon: nothing at Review), BPFDoor under seven of its disguises,
raw IP sockets, every grade above, containers and busybox applets, sockets
without a holder, unreadable descriptors, pinned objects and the parsers; and
three ways of hiding the holder: the parent turned into a packaged program, a
main thread that has exited, and a thread with its own table of open files.

`test/integration/plant.sh` starts a stand-in: a copy of `python3` at
`/dev/shm/kdmtmpflush`, started as `/sbin/udevd -d`, which opens
`socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))`, attaches a classic BPF filter
that accepts nothing (`SO_ATTACH_FILTER`) and sleeps; the file is then deleted.
`run.sh` expects it as Suspicious.
