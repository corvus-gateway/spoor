# spoor

**English** · [한국어](README.ko.md)

**Has this Linux server already been broken into?** spoor answers that with one command.
It looks at the places intruders leave traces (extra root accounts, cron jobs, systemd
services, SSH keys, PAM, preload libraries, changed system programs, hidden or deleted
processes, miners, web shells), explains each finding in plain words, and gives you a command
to check it yourself. Then it can keep watching those places and tell you when something new
shows up.

```sh
sudo npx spoor-cli
```

spoor is for people who run their own servers but are not security experts. It is free and
open source (Apache-2.0), a single static Go program, and it sends nothing anywhere unless
you set up an alert channel.

> **Status: 0.1 pre-release.** The commands below work from the first release (v0.1.0)
> on. Until then, build from source (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## What it does and what it does not do

spoor **does**:

- check a running server once for 22 kinds of intrusion traces, mapped to
  [MITRE ATT&CK](https://attack.mitre.org/matrices/enterprise/linux/);
- grade each finding (Known malicious, Suspicious, Needs review, Info) and say why, how to
  look yourself, and what the common harmless cause is;
- let you accept what is normal for your server, in a signed baseline;
- watch the same places in the background and alert you about **new** findings
  (mail, Telegram, Discord, Slack, ntfy, webhook, system log);
- scan a disk or snapshot that is mounted somewhere else (`--root`).

spoor **does not**:

- **prove a server is clean.** "No traces found" means spoor did not find the traces it knows.
  It never says "clean".
- **see through a compromised kernel.** A kernel rootkit can lie to every program on the
  server, spoor included. If you suspect that, scan the disk from another machine
  ([offline mode](docs/offline.md), `--root`).
- **block attacks.** It finds traces after the fact. Use a firewall, updates and good
  passwords or keys to keep intruders out.
- **look inside containers.** In 0.x, spoor sees containers only from the host: their
  processes and sockets, not the files of their images.
- **change your system.** Checks only read. spoor writes only its own files
  (`/var/lib/spoor`, and `/etc/spoor` plus the service files when you run `spoor enable`).
- **ship a large malware hash list yet.** The known-malware check works with your own lists
  and a self-test entry; the MalwareBazaar list is not bundled yet
  ([details](checks/known-malware/README.md)).

## Quick start

All ways run the same program. spoor needs root to read every account, home directory and
process; see the [FAQ](#faq).

### Once, without installing: npx

On a server with Node.js 16 or later (x86-64 or ARM64):

```sh
sudo npx spoor-cli
sudo npx spoor-cli --json
```

The npm package contains the spoor binary for your CPU. There are no install scripts and
nothing is downloaded at run time.

### Once, without installing: curl

On a server without Node.js:

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh -s -- --json
```

[`run.sh`](scripts/run.sh) downloads the release for your CPU into a temporary directory,
checks its SHA-256 against `checksums.txt` (and the release signature, if
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) is installed), runs
`spoor scan`, deletes the temporary directory and exits with spoor's exit code. Set
`SPOOR_REQUIRE_COSIGN=1` to refuse to run without a signature check, and
`SPOOR_VERSION=0.1.0` to pick a release.

### Install a package (to keep watching)

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/install.sh | sudo sh
sudo spoor                 # check the server
sudo spoor enable          # keep watching it
```

[`install.sh`](scripts/install.sh) installs the `.deb` or `.rpm` from
[GitHub Releases](https://github.com/corvus-gateway/spoor/releases), after the same checksum
and signature checks. On systems without dpkg or rpm it installs the binary to
`/usr/local/sbin/spoor`. Options: `sh -s -- --version 0.1.0`, `sh -s -- --binary`.
Installing starts nothing. Our own APT and RPM repositories (so `apt upgrade` and
`dnf upgrade` update spoor) are planned for 0.3.

You can also download the package yourself and install it with `sudo apt install ./spoor_<version>_amd64.deb`
or `sudo dnf install ./spoor-<version>-1.x86_64.rpm`.

### Docker: scan the host read-only

```sh
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor scan --root /host --proc /proc --json
```

The host's file system is mounted read-only at `/host`. `--pid=host` lets spoor see the host's
processes; without it, use `scan --root /host --proc -` to skip the process checks. Nothing is
installed on the host. Background watching is not available from the container.

### Release binary, verified by hand

```sh
V=0.1.0; A=amd64    # or arm64
B=https://github.com/corvus-gateway/spoor/releases/download/v$V
curl -fsSLO "$B/spoor_${V}_linux_$A.tar.gz"
curl -fsSLO "$B/checksums.txt"
curl -fsSLO "$B/checksums.txt.sigstore.json"
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/corvus-gateway/spoor/\.github/workflows/release\.yml@refs/tags/v' \
  checksums.txt
tar -xzf "spoor_${V}_linux_$A.tar.gz" spoor
sudo ./spoor
```

`checksums.txt` covers every archive, package and SBOM of the release, and its signature
shows it was made by this repository's release workflow. Releases also carry GitHub build
provenance (`gh attestation verify spoor_${V}_linux_$A.tar.gz --repo corvus-gateway/spoor`).

## What the output looks like

A Debian 12 test container with two planted traces (a second UID 0 account and a cron job
that downloads and runs a script):

```text
$ sudo spoor
spoor 0.1.0 — 05d1563c8319 · Debian GNU/Linux 12 (bookworm) · packages dpkg
22 checks · 900ms

  Known malicious    0
  Suspicious         2
  Needs review       0
  Info               2

SUSPICIOUS
  [accounts-3333bf9d] Account "toor" has UID 0 (full root rights) but is not named root  T1136
      why:      Any account with UID 0 is root. A second root account under another name is a classic backdoor that survives a change of the root password.
      check:    awk -F: '$3 == 0 {print $1, $3, $6, $7}' /etc/passwd
      normal if: Very rare: some old appliances add a second root login (for example "toor") on purpose.
  [cron-164d30de] Suspicious cron job in cron file /etc/cron.d/php-update  T1053.003
      why:      Downloads a script and runs it immediately. Intruders add jobs like this so their program comes back on a schedule or after a reboot.
      check:    sudo cat /etc/cron.d/php-update
      normal if: Rarely legitimate; a few install scripts are run this way by hand-written jobs.

2 info items hidden (--all to show)

Accept items you have checked and found normal with `sudo spoor accept <ID>`; they are hidden from then on.
Not finding traces does not prove the server is clean. If the kernel itself is compromised, any tool running on the server can be fooled (scan a detached disk with --root).
$ echo $?
2
```

On a freshly installed Debian 12, Ubuntu 24.04, Rocky Linux 9 or AlmaLinux 9 server, spoor
should report no Suspicious or Known malicious findings and few or no Needs review items. If
it flags something normal on your server, please [tell us](#faq).

## Reading the results

| Grade | Meaning | What to do |
| --- | --- | --- |
| **Known malicious** | Matches a known malware indicator (for example the file's SHA-256). | Treat the server as compromised. |
| **Suspicious** | Rarely seen on a normally run server. | Look now with the `check:` command. If you cannot explain it, get help. |
| **Needs review** | Can be normal, but a person should look. | Check it once; accept it if it is yours. |
| **Info** | A listing without judgement: open ports, login accounts, cron jobs. Hidden unless you pass `--all`. | Nothing. The watcher uses these to notice new entries. |

Each finding has a stable ID such as `cron-164d30de`. Every finding shows:

- **why**: why it can be a trace;
- **check**: a command to look yourself (paths an intruder chose are shell-quoted, so pasting is safe);
- **normal if**: the most common harmless cause.

**Exit codes** (useful in scripts and CI): `0` nothing found (or only info), `1` needs review,
`2` suspicious or known malicious, `3` spoor could not run.

**Accepting what is normal.** After you have checked a finding, accept it and it is hidden
from later scans and alerts:

```sh
sudo spoor accept cron-164d30de --note "our backup job"
sudo spoor accept --all-info          # every info item of the last scan
sudo spoor accept --all-review        # every info and needs-review item
sudo spoor accept --list              # what is accepted
sudo spoor accept --revoke cron-164d30de
sudo spoor scan --no-baseline         # show accepted findings too
```

`accept` works on the last scan of this server (`/var/lib/spoor/last-scan.json`). The baseline
(`/var/lib/spoor/baseline.json`) is signed with a key in `/etc/spoor/spoor.key`. If someone
edits it outside spoor, the next scan reports that as Suspicious and shows everything again;
`sudo spoor accept --reset` starts a new baseline. An accepted finding comes back when the
trace changes (for example the file's content).

Useful options of `spoor scan`: `--all` (show info items), `-v` (notes, skipped checks,
timings), `--check cron,ssh-keys` / `--skip webshell`, `--lang ko` (Korean interface; finding
texts are English for now), `--no-color`, `--no-save` (do not keep the result for `accept`),
`--timeout 10m` (per check), `--workers N`. See `spoor scan -h`.

## Watching in the background

```sh
sudo spoor scan                        # look first, accept what is normal
sudo spoor accept --all-info
sudo spoor enable --daily 03:00 --notify mail:ops@example.com
spoor status                           # on/off, last and next scan, channels
sudo spoor notify test                 # send a test alert to every channel
sudo spoor disable                     # stop; settings and baseline stay
sudo spoor uninstall                   # remove service, settings and baseline
```

`enable` installs a systemd service (the watcher) and a daily timer, or a cron entry on
systems without systemd. Use `--dry-run` to see the files it would write.

- **What triggers an alert:** a **new** finding of any grade that is not accepted. A new SSH
  key or a new cron line is alerted even though it is only Info or Needs review. Each finding
  is alerted once.
- **How fast:** changes to accounts, cron, systemd units, SSH keys and settings, sudoers, PAM,
  preload, init scripts, shell start files and user autostart are checked within about
  2 seconds (inotify). Processes, ports, outbound connections and kernel modules are checked
  every minute (`--quick-interval`). The expensive checks (package file hashes, SUID, unowned
  files, web shells, known malware) run in the daily scan.
- **Package updates are filtered:** checks wait while apt, dnf, yum, rpm or
  unattended-upgrade runs, then reload the package database, so updated files do not cause
  alerts.
- **Channels:** `mail:ADDR`, `telegram:TOKEN@CHAT`, `discord:URL`, `slack:URL`, `ntfy:TOPIC`,
  `webhook:URL`; the system log always gets every alert. See [docs/notify.md](docs/notify.md).
- **Resource use:** the watcher uses about 10–40 MB of memory and well under 1% CPU on average.
  It runs with low CPU and I/O priority and a 200 MB memory limit.
- If the watcher is stopped while watching is enabled, the daily scan alerts about that too.

Details: [docs/watch.md](docs/watch.md).

## Checks

`spoor checks` lists them. Each check has a README with what it reads, what it reports, known
false positives and how to verify by hand ([index](docs/checks.md)).

| ID | What it looks at | ATT&CK | Grades it can give |
| --- | --- | --- | --- |
| [accounts](checks/accounts/README.md) | Extra UID 0 accounts, empty passwords, new login accounts | T1136 | Info – Suspicious |
| [cron](checks/cron/README.md) | Cron jobs that download and run code, base64 payloads, programs in temp paths | T1053.003 | Info – Suspicious |
| [deleted-exe](checks/deleted-exe/README.md) | Processes running from a deleted file or from memory (live only) | T1070.004 | Review – Malicious |
| [hidden-proc](checks/hidden-proc/README.md) | Processes hidden from the process list (live only) | T1014 | Suspicious – Malicious |
| [init-scripts](checks/init-scripts/README.md) | `rc.local` and SysV init scripts | T1037.004 | Info – Suspicious |
| [kernel-modules](checks/kernel-modules/README.md) | Loaded kernel modules and module load configuration | T1547.006, T1014 | Info – Malicious |
| [known-malware](checks/known-malware/README.md) | Files whose SHA-256 is on a known-malware list | T1588.001 | Malicious |
| [ld-preload](checks/ld-preload/README.md) | `/etc/ld.so.preload`, `LD_PRELOAD`, writable library paths | T1574.006 | Info – Suspicious |
| [listening-ports](checks/listening-ports/README.md) | Listening ports and the programs behind them (live only) | T1205, T1571 | Info – Suspicious |
| [outbound-conn](checks/outbound-conn/README.md) | Connections to mining pools and miner ports (live only) | T1496 | Review – Suspicious |
| [pam](checks/pam/README.md) | PAM modules and configuration | T1556.003 | Info – Suspicious |
| [pkg-tampered](checks/pkg-tampered/README.md) | Package files changed from their recorded hash | T1554 | Suspicious – Malicious |
| [pkg-unowned](checks/pkg-unowned/README.md) | Programs in system paths that no package installed | T1036 | Info – Malicious |
| [proc-location](checks/proc-location/README.md) | Processes running from temporary or hidden directories (live only) | T1036.005 | Review – Suspicious |
| [shell-init](checks/shell-init/README.md) | Shell startup files (`.bashrc`, `/etc/profile.d`, ...) | T1546.004 | Info – Suspicious |
| [ssh-keys](checks/ssh-keys/README.md) | SSH `authorized_keys` of every account | T1098.004 | Info – Suspicious |
| [sshd-config](checks/sshd-config/README.md) | SSH server settings | T1098.004 | Info – Suspicious |
| [sudoers](checks/sudoers/README.md) | sudo rules | T1548.003 | Info – Suspicious |
| [suid](checks/suid/README.md) | SUID/SGID programs and file capabilities | T1548.001 | Info – Malicious |
| [systemd-units](checks/systemd-units/README.md) | System-wide systemd services, timers and drop-ins | T1543.002, T1053.006 | Info – Suspicious |
| [user-autostart](checks/user-autostart/README.md) | Per-user systemd units and desktop autostart entries | T1543.002, T1547.013 | Info – Suspicious |
| [webshell](checks/webshell/README.md) | Web shells in web roots | T1505.003 | Review – Suspicious |

"Malicious" is given only when a file's SHA-256 is on a known-malware list. "Live only" checks
need the running system's processes and are skipped in offline scans.

## JSON and SARIF

```sh
sudo spoor scan --json  > spoor.json     # for scripts and monitoring
sudo spoor scan --sarif > spoor.sarif    # SARIF 2.1.0, for code scanning dashboards
```

The JSON has the scan context (`host`, `os`, `root`, `live`, `package_manager`, `version`),
one entry per check (`status`, `findings`, `notes`), the `findings` with `id`, `severity`,
`title`, `reason`, `verify`, `benign`, `attack`, `path`, `evidence`, and `counts`. The exit
code is the same as for text output. Field reference: [docs/output.md](docs/output.md).

## Offline mode

If you think the kernel may be compromised, do not trust any program on that server. Mount
its disk, or a snapshot of it, read-only on another Linux machine and scan it there:

```sh
sudo mount -o ro /dev/sdb1 /mnt/suspect
sudo spoor scan --root /mnt/suspect
```

Checks that need live processes are skipped (17 of 22 checks run). File checks, package
hashes, SUID files and known-malware hashes all work. Cloud snapshots, LVM and Docker:
[docs/offline.md](docs/offline.md).

## FAQ

**spoor reported something normal.** Accept it on your server with `sudo spoor accept <ID>`,
and please open a [false positive report](https://github.com/corvus-gateway/spoor/issues/new?template=false_positive.yml)
(remove secrets first). Making spoor quieter on real servers matters more to us than finding
more, and reporters are credited in the release notes.

**Why does it need root?** Intruders hide in places only root can read: `/etc/shadow`, other
users' home directories and SSH keys, `/proc/<pid>/exe` of other users' processes, root's
crontab. Without root, spoor still runs but skips what it cannot read and says so.

**Does it send data anywhere?** No. spoor makes no network connections, except to the alert
channels you configure yourself (mail server, Telegram, Discord, Slack, ntfy, your webhook).
There is no telemetry and no update check.

**Does it change my system?** Checks only read. spoor writes its own state in `/var/lib/spoor`,
and `spoor enable` writes `/etc/spoor`, the systemd units (or `/etc/cron.d/spoor`) and, when
spoor runs from a temporary place such as the npx cache, a copy at `/usr/local/sbin/spoor`.
`spoor uninstall` removes all of that.

**Which systems are supported?** Linux on x86-64 and ARM64. Debian 12, Ubuntu 24.04, Rocky
Linux 9 and AlmaLinux 9 are tested on every change. Other distributions usually work; checks
that compare with the package database need dpkg or rpm (Alpine's apk is experimental).

**How is it different from other tools?** They solve related but different problems:

- **rkhunter** and **chkrootkit** look for known rootkits by their files and strings.
  spoor looks mostly at persistence (how an intruder comes back) and explains each finding.
- **Lynis** audits hardening: what could be configured better. spoor asks whether someone
  is already in.
- **AIDE** and other file integrity tools need a database taken while the server was clean.
  spoor works on the first run without one, using the package database instead, and its
  baseline is about findings, not every file.
- **Wazuh** and **osquery** are platforms for many machines with a central server and their own
  query or rule languages. spoor is one program for one server, with no setup.

They can be used together.

## Project

- **Status:** 0.1 pre-release. Interfaces and output may still change before 1.0.
- [ROADMAP.md](ROADMAP.md): what is planned.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to report, add a check or send a fix.
- [SECURITY.md](SECURITY.md): reporting a vulnerability privately.
- [GOVERNANCE.md](GOVERNANCE.md) and [Code of Conduct](CODE_OF_CONDUCT.md).
- [AI-DECLARATION.md](AI-DECLARATION.md): spoor is developed with an AI coding assistant; how
  and how the work is checked.
- License: [Apache-2.0](LICENSE). spoor is a sister project of
  [Corvus](https://github.com/corvus-gateway/corvus).
