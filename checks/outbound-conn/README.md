# outbound-conn — connections to mining pools and miner ports

**ATT&CK:** T1496 (Resource Hijacking)
**Tier:** quick (runs every minute in the watcher; needs the live process view)

## What it looks at

Cryptocurrency miners are the most common payload on hacked Linux servers.
They connect out to a mining pool with the stratum protocol, usually on a
few well-known ports, and are started with the pool address on the command
line.

1. **Connections.** Outgoing TCP connections (ESTABLISHED or SYN_SENT) to a
   remote port listed in the built-in mining-port list
   (`ioc/data/mining-ports.txt`: 3333, 4444, 10128, 13333, 14433,
   14444, 15555, 17777, 20128; ports common for ordinary services such as
   5555 and 7777, and ports in the local port range, are left out) or a local list in `/etc/spoor/ioc.d/`. Loopback traffic and
   connections to the server's own listening ports (inbound clients) are
   ignored. One finding per program and remote port; the key holds neither
   PIDs nor remote addresses.
2. **Command lines.** Every process whose command line contains a stratum
   URL (`stratum+tcp://`, `stratum+ssl://`, ...) or uses a known pool domain
   (`ioc/data/mining-pools.txt`) as an address: with a scheme, with a port
   (`pool.supportxmr.com:443`) or as the value of a pool option (`-o`,
   `--url`, `--pool`). A domain merely mentioned (`grep supportxmr.com
   /var/log/syslog`) does not count. Also counted: a Monero wallet address
   (droppers pass the intruder's wallet with `-u` and often a bare IP
   address as pool) and options only XMRig-style miners have
   (`--donate-level`, `--cpu-max-threads-hint`, `--randomx-1gb-pages`,
   `-a rx/0`, `--coin monero`, ...), which also catches miners that read
   their pool from a configuration file.

For processes in containers, "not owned by any package" is not judged
(their files are the container image's). A process counts as in a container only when it has its own mount namespace
and its root directory (`/proc/PID/root`, by device and inode) differs from
PID 1's and the scanned root's. A service that systemd sandboxes
(`PrivateTmp=`, `ProtectSystem=`, ...) runs in its own mount namespace on the
host's root and is judged like any host process (see
[docs/offline.md](../../docs/offline.md#containers-on-the-server)). When
such a process sees another file at its program's path than the scanned
root has (mounted over it in its namespace; compared by device and inode),
that counts as a miner indicator like an unpackaged program.

spoor never resolves pool names: a DNS lookup of a pool domain would itself
trigger abuse alerts at some hosting providers.

Evidence: remote addresses, port and label, process name, PIDs, user ID,
command line (truncated), indicators.

## Severities

| Severity | When | Why |
|---|---|---|
| Review | A connection to a mining port, nothing else unusual | These ports also have rare ordinary uses (4444 is Metasploit's default and used by some app servers). |
| Review | A connection to a mining port held by no visible process | Could be a hidden process; also a connection that was just closing. |
| Suspicious | A connection to a mining port and the program runs from a temporary or hidden directory, was deleted, is not owned by any package, or its command line or environment (first 64 KiB) names a pool or a stratum URL | This combination is what planted miners look like. |
| Suspicious | A command line names a pool, a stratum URL, a Monero wallet address or miner options (even without a connection) | Miners are started exactly like this; legitimate servers do not mine. |

## Common false positives

- An application that talks to a service on 3333 or 4444 (Review).
- Mining software you run on purpose (Suspicious; accept it with
  `spoor accept <ID>`).

## How to verify by hand

```sh
sudo ss -tnp state established '( dport = :3333 or dport = :4444 or dport = :14444 or dport = :13333 )'
sudo ls -l /proc/<PID>/exe
sudo cat /proc/<PID>/cmdline | tr '\0' ' '; echo
top -p <PID>          # miners keep the CPU busy
```
