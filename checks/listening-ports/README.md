# listening-ports — listening ports and the programs behind them

**ATT&CK:** T1205 (Traffic Signaling), T1571 (Non-Standard Port)
**Tier:** quick (runs every minute in the watcher; needs the live process view)

## What it looks at

Every listening TCP socket and every bound, unconnected UDP socket of the
host network namespace (`/proc/net/tcp`, `tcp6`, `udp`, `udp6`), and the
processes holding them (found through `/proc/*/fd`). One finding is made
per protocol, port and program; IPv4 and IPv6 sockets of the same program
are merged. The key contains no PIDs, so a restarted service keeps its
finding ID. Ports in the kernel's local (ephemeral) port range
(`/proc/sys/net/ipv4/ip_local_port_range`, usually 32768–60999) change on
every start (RPC services, DHCP/DNS clients), so they share one key per
program ("udp/ephemeral /usr/sbin/chronyd").

Evidence: listening addresses, process name, PIDs, user ID, command line,
owning package. The fingerprint records whether the port is reachable from
the network or only on loopback, so an accepted loopback-only port that is
later opened to the network is reported again.

A process whose parent also holds the socket and runs a different program
only inherited the descriptor (for example a helper script started by a
daemon) and is not counted as a listener.

## Severities

| Severity | When | Why |
|---|---|---|
| Info | Any other listener | A listing, so that the watcher notices new open ports. |
| Review | A script interpreter (python, perl, php, ruby, node, lua) listens on a non-loopback address, unless it runs a script file installed by a package | Web shells and backdoors are often written in scripting languages, but so are many web apps and development servers. |
| Review | The listening program was deleted from disk after it started | Malware deletes itself; but this is also normal after a package update until the service is restarted. |
| Review | socat relays a port to the network without running a program | Used for tunnels by attackers and as a quick port forwarder by administrators. |
| Review | A socket on a non-loopback address that no process holds (only when spoor can read every process's descriptors, i.e. runs as root) | A rootkit can hide the process behind a backdoor. |
| Suspicious | A shell (bash, sh, dash, zsh, ...) holds a listening socket | A bind shell: anyone who connects gets a command prompt. |
| Suspicious | netcat/ncat/telnetd (including busybox applets) listens, or socat listens and runs a program (`EXEC:`/`SYSTEM:`) | Classic bind-shell and backdoor tools. |
| Suspicious | The listening program runs from a temporary (`/tmp`, `/var/tmp`, `/dev/shm`) or hidden directory | Where dropped backdoors live. |
| Suspicious | socat renamed to something else (recognised by its `TCP-LISTEN:` and `EXEC:` addresses), or any listener started with a shell as the program to run for connections (`-e /bin/sh`, `--exec=/bin/bash`, `--sh-exec`) | A bind shell built with a renamed tool. |
| Suspicious | The listening program has no file on disk (`/memfd:…`) | Fileless malware. |
| Suspicious | The listening program is in `/etc`, `/dev` or `/boot` and no package owns it | Programs are never kept there; Kinsing runs as `/etc/kinsing`. |
| Suspicious | A process in its own mount namespace on the host's root listens, and its program is not the system's file at the same path (another file was mounted over it there; compared by device and inode) | The system's file and its package describe a program that is not running; backdoors can hide behind an ordinary name this way. |
| Suspicious | The listening program is in a system directory (`/usr/bin`, `/usr/sbin`, `/usr/lib*`, ...) but no package owns it | Backdoors hide under ordinary names. Only when a package database was found; never for processes inside containers (their paths are not host paths). |

A process counts as in a container only when it has its own mount namespace
and its root directory (`/proc/PID/root`, by device and inode) differs from
PID 1's and the scanned root's. A service that systemd sandboxes
(`PrivateTmp=`, `ProtectSystem=`, ...) runs in its own mount namespace on the
host's root and is judged like any host process (see
[docs/offline.md](../../docs/offline.md#containers-on-the-server)). Such a
process can mount other files over packaged paths in its namespace, so a
script it runs counts as packaged (no Review for an interpreter listening
on the network) only when the file it sees is the scanned root's file at
that path (same device and inode), and the `package` evidence is left out
when its program is not the scanned root's file.

Titles state facts in neutral words ("TCP port 3300 is open to the
network; the program is a script interpreter (node)"); why that may
matter is explained in the reason.

A socket on a non-loopback address without a visible owner is only graded
when spoor can resolve the open files of every process. Root without
CAP_SYS_PTRACE (for example inside a container) can list but not read
other users' descriptors; such sockets are then Info with "owner unknown".

Sockets without an inode belong to the kernel (NFS server, WireGuard) and
are listed as Info.

## Common false positives

- A developer starting `python3 -m http.server` or a Node.js app bound to
  `0.0.0.0` (Review).
- A service still running the old, deleted binary after an upgrade
  (Review). Restart it.
- An administrator using `nc -l` to copy a file (Suspicious for as long as
  it runs).
- Software copied by hand into `/usr/bin` or `/usr/sbin` that serves a port
  (Suspicious). Move such programs to `/usr/local/bin` or install them
  as a package.
- When spoor does not run as root, the owners of most sockets are not
  visible; they are then listed as "no visible process" (Info) and a note
  is shown.

## How to verify by hand

```sh
sudo ss -tulpn                       # all listening sockets with programs
sudo ss -tanp 'sport = :4444'        # one port
sudo ls -l /proc/<PID>/exe           # the program file (shows "(deleted)")
sudo cat /proc/<PID>/cmdline | tr '\0' ' '; echo
dpkg -S /usr/sbin/<prog>             # Debian/Ubuntu: owning package
rpm -qf /usr/sbin/<prog>             # Red Hat family
```
