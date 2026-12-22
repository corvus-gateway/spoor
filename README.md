<div align="center">

**English** · [한국어](docs/readme/README_ko.md)

<br>

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/spoor-logo-dark.svg">
  <img src="assets/brand/spoor-logo.svg" alt="spoor" width="420">
</picture>
</h1>

**Intrusion trace scanner for Linux servers**

One command to check whether a server is already compromised, then watch the places intruders leave traces. One static binary: no agent server, no cloud account, no LLM.

<a href="https://github.com/corvus-gateway/spoor/releases/latest"><img src="https://img.shields.io/github/v/release/corvus-gateway/spoor?label=version&color=2ea44f&style=for-the-badge" alt="Latest release"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=for-the-badge" alt="License: Apache-2.0"></a>
<a href="https://www.npmjs.com/package/spoor-cli"><img src="https://img.shields.io/npm/v/spoor-cli?label=npx%20spoor-cli&color=cb3837&style=for-the-badge&logo=npm&logoColor=white" alt="npm: spoor-cli"></a>
<a href="https://github.com/corvus-gateway/spoor/pkgs/container/spoor"><img src="https://img.shields.io/badge/ghcr.io-corvus--gateway%2Fspoor-24292f.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: ghcr.io/corvus-gateway/spoor"></a>
<a href="https://github.com/corvus-gateway/spoor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/corvus-gateway/spoor/ci.yml?branch=main&label=CI&style=for-the-badge" alt="CI status"></a>

<br><br>

<img src="assets/demo/spoor-scan.svg" alt="spoor scan on a Debian 12 test server: a second UID 0 account and a download-and-run cron job reported as Suspicious, an extra root SSH key as Needs review, each with why, a command to check it and the common harmless cause" width="870">

<a href="#quick-start"><b>Quick start</b></a> · <a href="#how-it-works">How it works</a> · <a href="#checks">Checks</a> · <a href="#watch-mode">Watch mode</a> · <a href="#documentation">Documentation</a>

If spoor helps you look after a server, a star on GitHub helps other people who run their own servers find it.

</div>

| | spoor | rkhunter, chkrootkit | AIDE, Tripwire | Wazuh, OSSEC |
|---|:---:|:---:|:---:|:---:|
| Judges the current state on the first run, without a baseline taken earlier | ✅ | ✅ rootkit checks; rkhunter's file property check needs `--propupd` first | ❌ needs a database from a known-good state | ⚠️ rootkit and policy checks yes, file integrity no |
| Compares system files with the package database (dpkg, rpm) | ✅ | ⚠️ rkhunter optional (`PKGMGR`); chkrootkit no | ❌ its own database | ❌¹ |
| Keeps watching and alerts about new findings | ✅ real time + daily | 🧩 cron + mail | 🧩 cron + mail | ✅ |
| Scans a detached disk or snapshot | ✅ `--root` | ⚠️ chkrootkit `-r`; rkhunter no | ⚠️ AIDE `root_prefix` setting; Tripwire no | ❌ runs on the live host |
| Setup | one command | distro package | package, then a database on a clean system | Wazuh: manager server + one agent per host; OSSEC can also run alone on one host |
| Each finding explained: why, how to check, common harmless cause | ✅ | ❌ log warnings | ❌ list of changed files | ⚠️ rule descriptions |

✅ yes · 🧩 with extra setup or another tool · ⚠️ partly · ❌ no.
¹ Other tools as their own documentation describes them in December 2026; they may have changed since, and corrections are welcome. spoor is young (0.x) and does less in many areas: Wazuh and OSSEC also analyse logs, audit configuration and manage many hosts from one place; rkhunter and chkrootkit know the files and strings of many specific older rootkits; AIDE and Tripwire watch every file you choose, not only the places spoor knows. They work well together with spoor.

spoor is a free, open-source (Apache-2.0) **intrusion trace scanner** for people who run their
own Linux servers but are not security experts. It looks at the places intruders leave traces
(extra root accounts, cron jobs, systemd services, SSH keys, PAM, preload libraries, changed
system programs, hidden or deleted processes, miners, web shells, guessed passwords in the
login records, backdoors that listen without an open port), explains every finding in
plain words with a command to check it yourself, and can then keep watching those places and
tell you when something new appears. It sends nothing anywhere unless you set up an alert
channel.

<p align="center">
<img src="https://img.shields.io/badge/Go-1.27-00add8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27">
<img src="https://img.shields.io/badge/platform-linux_amd64_|_arm64-555?style=flat-square&logo=linux&logoColor=white" alt="Platforms: Linux amd64 and arm64">
<img src="https://img.shields.io/badge/distros-Debian_|_Ubuntu_|_RHEL_family-a81d33?style=flat-square" alt="Distributions: Debian, Ubuntu, RHEL family">
<img src="https://img.shields.io/badge/MITRE_ATT%26CK-mapped-c0392b?style=flat-square" alt="Findings mapped to MITRE ATT&CK">
<a href="#release-binary-verified-by-hand"><img src="https://img.shields.io/badge/releases-signed_(cosign)-8250df?style=flat-square&logo=sigstore&logoColor=white" alt="Releases signed with cosign"></a>
<img src="https://img.shields.io/badge/SBOM-SPDX-555?style=flat-square" alt="SPDX SBOM for every archive and package">
<a href="https://scorecard.dev/viewer/?uri=github.com/corvus-gateway/spoor"><img src="https://api.scorecard.dev/projects/github.com/corvus-gateway/spoor/badge?style=flat-square" alt="OpenSSF Scorecard"></a>
</p>

## Limits

Read these first. spoor is useful within them, and misleading if you forget them.

- **A compromised kernel can fool any tool on the server**, spoor included. If you suspect
  that, scan the disk from another machine ([offline scan](docs/offline.md), `--root`).
- **It finds traces; it blocks nothing.** Keep intruders out with updates, a firewall and SSH
  keys instead of passwords.
- **"No traces found" does not mean "clean".** It means spoor did not find the traces it
  knows. spoor never says a server is clean.
- **Containers are seen only from the host** in 0.x: their processes and sockets, not the
  files inside their images.
- **Login records can be edited.** The [login-records](checks/login-records/README.md) check
  reads what the server wrote down (`auth.log` or `secure`, the journal, wtmp and btmp). An
  intruder with root can remove lines from all of them. spoor reports the damage a cleaner
  leaves (blanked records, an emptied file, sessions with no log line), not lines that were
  removed without a mark. Guessing spread thinly over many addresses is not recognised as
  guessing.
- **eBPF is seen only through the processes that hold it.** The
  [packet-sniffers](checks/packet-sniffers/README.md) check reads `/proc`; it does not ask the
  kernel for its list of eBPF programs. A program left attached in the kernel with no process
  holding it is not listed.
- **The known-malware list is narrow.** It holds about 1,600 SHA-256 hashes of Linux server
  malware from MalwareBazaar (miners, botnets and backdoors such as Kinsing, Kaiji, Tsunami
  and XorDDoS), refreshed monthly. A hash only matches an exact file, so new or rebuilt
  malware is caught by the other checks or not at all. Add your own lists in
  `/etc/spoor/ioc.d/` ([details](ioc/data/README.md)).

## Project Goal

Most small servers are run by one person who would not notice an intruder: a second root
account, an extra SSH key or a miner restarted by cron every ten minutes. The tools that catch
these either need a clean baseline taken before the break-in, a central server, or the
knowledge to read terse warnings. spoor aims to answer one plain question — *has this server
already been broken into?* — on the first run, in words a non-specialist can act on, and to
stay quiet on a normal server. Being quiet matters more than finding more: every false
positive report makes spoor better.

## Features

**First scan**
- 36 checks of the places intruders use to stay in, mapped to [MITRE ATT&CK](https://attack.mitre.org/matrices/enterprise/linux/) ([list](#checks))
- Also looks at two common ways in, a Redis server and a Docker API left open, and at what a break-in leaves lying around: programs in `/tmp` and `/dev/shm`, files locked with `chattr +i`
- Reads the login records (`auth.log`, `secure`, the journal, wtmp, btmp): password guessing that ended in a login, root logging in with a password from the internet, records that were blanked or emptied
- Finds the quieter ways to stay in: commands root runs on events (package manager, login message, network and log rotation hooks), PHP `auto_prepend_file` settings, and backdoors that open no port but read raw network traffic (BPFDoor-style packet sockets, eBPF)
- Works on the first run: system files are compared with the package database (dpkg or rpm), not with a snapshot you had to take earlier
- Four grades (Known malicious, Suspicious, Needs review, Info); each finding says **why** it may be a trace, **a command to check** it yourself and **when it is normal**
- Findings of different checks about the same file or process point at each other (`also:` line), so one planted file reads as one thing to look at
- Exit codes for scripts: `0` nothing found, `1` needs review, `2` suspicious or known malicious, `3` error

**Accept and baseline**
- `spoor accept <ID>` marks a finding as checked and normal, with an optional note
- Accepted findings come back when the trace changes (for example the file's content)
- The baseline is signed; if someone edits it outside spoor, the next scan says so and shows everything again

**Watch mode and alerts**
- `spoor enable` installs a systemd service and a daily timer (or a cron entry without systemd)
- Account, cron, systemd, SSH, sudo, PAM, preload, event hook, Redis and Docker changes are checked within about 2 seconds (inotify); processes, ports, raw-traffic readers and kernel modules every minute
- Alerts about **new** findings by mail, Telegram, Discord, Slack, ntfy or webhook, and always to the system log
- Package updates by apt, dnf, yum or rpm do not cause alerts; a stopped watcher does

**Output and automation**
- Text for people, colored on a terminal; `--json` for scripts, `--sarif` (SARIF 2.1.0) for code scanning dashboards
- Interface in English or Korean (`--lang ko`); the texts of the findings are English for now
- `--summary` (`-q`) prints only the verdict box, for a cron mail; `--min-grade suspicious` lists only the worst findings
- `--check` / `--skip` to run a subset, `--timeout` per check

**Offline and container use**
- `--root /mnt/disk` scans a detached disk or a mounted snapshot; symbolic links are resolved inside it
- Container image that scans the host read-only, without installing anything on it
- `npx spoor-cli` and a curl runner for a one-off check

**Safe by design**
- Checks only read; spoor writes only its own state (`/var/lib/spoor`, and `/etc/spoor` plus service files after `spoor enable`)
- Files an intruder controls are read carefully: no FIFOs or devices, capped reads, shell-quoted paths in the suggested commands
- No telemetry, no update check, no network connection except the alert channels you set up
- Releases are reproducible builds with SHA-256 checksums, a keyless cosign signature, SPDX SBOMs and GitHub build provenance; npm packages carry npm provenance

## How it works

1. **Scan.** `sudo spoor` runs every check once and prints what it found, worst first.
2. **Accept.** You look at each finding with its `check:` command. What is normal for your
   server you accept; it stays out of later scans and alerts.
3. **Watch.** `sudo spoor enable` keeps watching the same places and alerts you only about
   findings that are new and not accepted.

## Quick start

All ways run the same program. spoor needs root to read every account, home directory and
process; without root it still runs and says what it skipped.

### Once, with npx

On a server with Node.js 16 or later:

```sh
sudo npx spoor-cli
```

The npm package contains the spoor binary for your CPU. It has no install scripts and
downloads nothing at run time.

### Once, with curl

On a server without Node.js:

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh
```

[`run.sh`](scripts/run.sh) downloads the release for your CPU into a temporary directory,
checks it against `checksums.txt` (and its signature, if
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) is installed), runs
`spoor scan` and deletes the directory. `SPOOR_REQUIRE_COSIGN=1` refuses to run without a
signature check; `sudo SPOOR_VERSION=0.1.1 sh` picks a release; `sudo sh -s -- --json` passes
options to `spoor scan`.

### Install a package, to keep watching

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/install.sh | sudo sh
sudo spoor            # check the server
sudo spoor enable     # keep watching it
```

[`install.sh`](scripts/install.sh) installs the `.deb` or `.rpm` from
[GitHub Releases](https://github.com/corvus-gateway/spoor/releases) after the same checks, or
the binary to `/usr/local/sbin` where there is no dpkg or rpm. Options, after `sudo sh -s --`:
`--version 0.1.1`, `--binary`. Installing starts nothing.

### Docker, scanning the host read-only

```sh
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor
```

The host's file system is mounted read-only at `/host`; `--pid=host` lets spoor see the host's
processes. Without it, add `scan --root /host --proc -` to skip the process checks. Watch mode
is not available from the container.

### Release binary, verified by hand

```sh
V=0.1.1; A=amd64    # or arm64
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

`checksums.txt` covers every archive, package and SBOM of the release; its signature shows it
was made by this repository's release workflow. Build provenance:
`gh attestation verify spoor_${V}_linux_$A.tar.gz --repo corvus-gateway/spoor`.

## Reading the result

The report lists the findings worst grade first, numbered, each with **why** it was
reported, a **check** command to look yourself and when it is **normal**. It ends with a
summary box (the count per grade, a one-line verdict and the next steps), so the verdict is
on screen when the scan finishes. When several checks report the same file or process, each
of those findings names the others in an `also:` line. Before the box, a short `Notes` block
says what the scan could not look at (for example without root):

```text
════════════════════════════════════════════════════════════════════════════════
 SUMMARY
   Known malicious    0
   Suspicious         2
   Needs review       1
   Info               2

 2 suspicious traces found — investigate before trusting this server.

 Next steps
   sudo spoor accept <ID>        hide items you checked and found normal
   sudo spoor scan --all         also show the hidden info items (2)
   sudo spoor scan --root <dir>  scan its disk from a clean machine
════════════════════════════════════════════════════════════════════════════════
```

| Grade | Meaning | What to do |
|---|---|---|
| ⛔ **Known malicious** | Matches a known malware indicator (a file's SHA-256) | Treat the server as compromised |
| 🔴 **Suspicious** | Rarely seen on a normally run server | Look now with the `check:` command; if you cannot explain it, get help |
| 🟡 **Needs review** | Can be normal, but a person should look once | Check it; accept it if it is yours |
| ℹ️ **Info** | A listing without judgement (open ports, login accounts, cron jobs); hidden unless `--all` | Nothing; watch mode uses it to notice new entries |

Exit code: `0` nothing found (or only info) · `1` needs review · `2` suspicious or known malicious · `3` spoor could not run.

Each finding has a stable ID. After you have checked it, accept it:

```sh
sudo spoor accept cron-a01466aa --note "our backup job"
sudo spoor accept --all-info          # every info item of the last scan
sudo spoor accept --list              # what is accepted
sudo spoor accept --revoke cron-a01466aa
sudo spoor scan --no-baseline         # show accepted findings too
```

Useful scan options: `--all` (show info items), `-v` (notes, skipped checks, timings),
`--summary` or `-q` (only the header and the summary box), `--min-grade suspicious`,
`--check cron,ssh-keys`, `--skip webshell`, `--lang ko`, `--no-color`, `--ascii` (plain `=` `-`
rules; the default when the locale is not UTF-8). See `spoor scan -h` and
[docs/output.md](docs/output.md).

## Watch mode

```sh
sudo spoor enable --daily 03:00 --notify mail:ops@example.com
spoor status                  # on or off, last and next scan, channels
sudo spoor notify test        # send a test alert to every channel
sudo spoor disable            # stop; settings and baseline stay
sudo spoor uninstall          # remove service, settings and baseline
```

Look first (`sudo spoor`) and accept what is normal, then enable. `--dry-run` prints the
files `enable` would write.

| What | How often |
|---|---|
| Accounts, cron, systemd units, SSH keys and settings, sudoers, PAM, preload, init scripts, shell start files, user autostart, event hooks (package manager, login message, network, log rotation), login records (when `/var/log/wtmp` changes), Redis traces, Docker settings and containers, locked files | within about 2 seconds of a change (inotify) |
| Processes, listening ports, outbound connections, programs holding raw or packet sockets or eBPF objects, kernel modules | every minute (`--quick-interval`) |
| Package file hashes, SUID files, unowned programs, web shells and PHP prepend settings, known malware, programs in temporary directories, the whole of the login logs | daily full scan |

Channels: `mail:ADDR`, `telegram:TOKEN@CHAT`, `discord:URL`, `slack:URL`, `ntfy:TOPIC`,
`webhook:URL`; the system log always gets every alert ([docs/notify.md](docs/notify.md)).
Each new finding is alerted once, whatever its grade. The watcher runs at low CPU and I/O
priority with a 200 MB memory limit. Details: [docs/watch.md](docs/watch.md).

## Checks

`spoor checks` lists them. Each check has a page with what it reads, what it reports, known
false positives and how to verify by hand ([overview](docs/checks.md)).

| ID | What it looks at | ATT&CK | Grades |
|---|---|---|---|
| [accounts](checks/accounts/README.md) | Extra UID 0 accounts, empty passwords, new login accounts | T1136 | Info – Suspicious |
| [cron](checks/cron/README.md) | Cron jobs and queued `at` jobs that download and run code, base64 payloads, programs in temp paths | T1053.003, T1053.002 | Info – Suspicious |
| [deleted-exe](checks/deleted-exe/README.md) | Processes running from a deleted file or from memory (live only) | T1070.004 | Review – Malicious |
| [docker-abuse](checks/docker-abuse/README.md) | Docker API open to the network, containers that hold the server (its disk, the Docker socket, privileged mode) or were started with a dropper or miner command | T1610, T1611, T1133 | Info – Suspicious |
| [event-hooks](checks/event-hooks/README.md) | Scripts and commands root runs when something happens: package manager hooks (APT, dpkg, dnf), login message scripts, network, log rotation, module load, udev rules, D-Bus system services, sleep and shutdown hooks | T1546, T1546.016, T1546.017, T1037 | Info – Suspicious |
| [file-attrs](checks/file-attrs/README.md) | Files locked with `chattr +i`/`+a` where intruders protect their traces; `chattr` or `lsattr` missing, replaced or renamed | T1222.002, T1562.001 | Info – Suspicious |
| [git-hooks](checks/git-hooks/README.md) | Git hooks and git settings that run a command (`core.pager`, `core.sshCommand`, `core.hooksPath`, aliases, filters) in repositories and in every account's git configuration | T1546, T1059.004 | Review – Suspicious |
| [hidden-proc](checks/hidden-proc/README.md) | Processes hidden from the process list (live only) | T1014 | Suspicious – Malicious |
| [init-scripts](checks/init-scripts/README.md) | `rc.local` and SysV init scripts | T1037.004 | Info – Suspicious |
| [kernel-exec](checks/kernel-exec/README.md) | Programs the kernel itself starts as root: crash handler (`core_pattern`), module loader, `binfmt_misc` handlers, `init=` in the kernel command line and GRUB settings | T1546, T1542, T1611 | Info – Suspicious |
| [kernel-modules](checks/kernel-modules/README.md) | Loaded kernel modules and module load configuration | T1547.006, T1014 | Info – Malicious |
| [known-malware](checks/known-malware/README.md) | Files whose SHA-256 is on a known-malware list | T1588.001 | Malicious |
| [ld-preload](checks/ld-preload/README.md) | `/etc/ld.so.preload`, `LD_PRELOAD`, writable library paths | T1574.006 | Info – Suspicious |
| [listening-ports](checks/listening-ports/README.md) | Listening ports and the programs behind them (live only) | T1205, T1571 | Info – Suspicious |
| [login-records](checks/login-records/README.md) | Login records (`auth.log`, `secure`, the journal, wtmp, btmp): password guessing that ended in a login, root or service accounts logging in with a password, records blanked, emptied or out of step | T1110, T1078, T1070.002 | Info – Suspicious |
| [outbound-conn](checks/outbound-conn/README.md) | Connections to mining pools and miner ports (live only) | T1496 | Review – Suspicious |
| [packet-sniffers](checks/packet-sniffers/README.md) | Programs that read raw network traffic through packet or raw sockets or eBPF, the way passive backdoors such as BPFDoor wait for a magic packet (live only) | T1205.002, T1040 | Info – Suspicious |
| [pam](checks/pam/README.md) | PAM modules and configuration | T1556.003 | Info – Suspicious |
| [pkg-tampered](checks/pkg-tampered/README.md) | Package files changed from their recorded hash | T1554 | Suspicious – Malicious |
| [pkg-unowned](checks/pkg-unowned/README.md) | Programs in system paths that no package installed | T1036 | Info – Malicious |
| [polkit](checks/polkit/README.md) | polkit rules that let every user, a service account or a non-administrator act as root without a password; legacy `.pkla` files; programs a rule starts | T1548, T1098 | Info – Suspicious |
| [proc-location](checks/proc-location/README.md) | Processes running from temporary or hidden directories (live only) | T1036.005 | Review – Suspicious |
| [python-autoexec](checks/python-autoexec/README.md) | Code Python runs at every interpreter start: `import` lines of `.pth` files and `sitecustomize`/`usercustomize` modules | T1546.018 | Info – Suspicious |
| [redis-abuse](checks/redis-abuse/README.md) | Traces of a Redis server made to write files: a database dump where a cron job or SSH key belongs, settings that point there, odd modules | T1190, T1053.003, T1098.004 | Review – Suspicious |
| [reverse-shell](checks/reverse-shell/README.md) | Shells and script interpreters whose input and output are a network connection (reverse and bind shells), and netcat or socat passing a connection to a shell (live only) | T1059.004, T1071 | Review – Suspicious |
| [shell-history](checks/shell-history/README.md) | Shell history linked to `/dev/null` or overwritten; an intruder's commands in it (reverse shell, wiped logs, second UID 0 account, miner); any history for a service account that cannot log in | T1070.003, T1059.004 | Review – Suspicious |
| [shell-init](checks/shell-init/README.md) | Shell startup files (`.bashrc`, `/etc/profile.d`, ...) | T1546.004 | Info – Suspicious |
| [ssh-keys](checks/ssh-keys/README.md) | SSH `authorized_keys` of every account | T1098.004 | Info – Suspicious |
| [sshd-config](checks/sshd-config/README.md) | SSH server settings | T1098.004 | Info – Suspicious |
| [sudoers](checks/sudoers/README.md) | sudo rules | T1548.003 | Info – Suspicious |
| [suid](checks/suid/README.md) | SUID/SGID programs and file capabilities | T1548.001 | Info – Malicious |
| [systemd-units](checks/systemd-units/README.md) | System-wide systemd services, timers and drop-ins | T1543.002, T1053.006 | Info – Suspicious |
| [temp-files](checks/temp-files/README.md) | Programs, dropper scripts and miner settings lying in `/tmp`, `/var/tmp`, `/dev/shm` and `/dev` | T1036.005, T1564.001, T1105 | Review – Malicious |
| [user-autostart](checks/user-autostart/README.md) | Per-user systemd units and desktop autostart entries | T1543.002, T1547.013 | Info – Suspicious |
| [webshell](checks/webshell/README.md) | Web shells in web roots; PHP settings that run a file before every page (`auto_prepend_file` in `php.ini`, `.user.ini`, `.htaccess`) | T1505.003 | Review – Suspicious |
| [writable-exec](checks/writable-exec/README.md) | Programs and scripts root runs automatically that a non-root user can change | T1574.010, T1574.005 | Info – Suspicious |

"Malicious" is given only when a file's SHA-256 is on a known-malware list. "Live only" checks
read running processes and are skipped in offline scans.

## JSON, SARIF and offline scans

```sh
sudo spoor scan --json  > spoor.json      # for scripts and monitoring
sudo spoor scan --sarif > spoor.sarif     # SARIF 2.1.0, for code scanning dashboards
```

The exit code is the same as for text output. Fields: [docs/output.md](docs/output.md).

If the kernel may be compromised, mount the disk (or a snapshot) read-only on another Linux
machine and scan it there. Live-only checks are skipped; 29 of 36 run.

```sh
sudo mount -o ro /dev/sdb1 /mnt/suspect
sudo spoor scan --root /mnt/suspect
```

Cloud snapshots, LVM and Docker: [docs/offline.md](docs/offline.md).

## FAQ

**spoor reported something normal.** Accept it with `sudo spoor accept <ID>`, and please open
a [false positive report](https://github.com/corvus-gateway/spoor/issues/new?template=false_positive.yml)
(remove secrets first). On a freshly installed Debian 12, Ubuntu 24.04, Rocky Linux 9 or
AlmaLinux 9 server spoor should report nothing Suspicious or Known malicious; these four are
tested on every change.

**Why does it need root?** Intruders hide where only root can read: `/etc/shadow`, other
users' SSH keys, other users' processes, root's crontab.

**Does it send data anywhere?** No. There is no telemetry and no update check; the only
connections are to the alert channels you configure.

**Other distributions?** Most work. Checks that compare with the package database need dpkg
or rpm.

## Documentation

- [Checks](docs/checks.md): every check, when it runs, and a page per check
- [Watch mode](docs/watch.md) and [alert channels](docs/notify.md)
- [Offline scans](docs/offline.md) of detached disks and snapshots
- [JSON and SARIF output](docs/output.md)
- [Built-in indicator lists](ioc/data/README.md)
- [Roadmap](ROADMAP.md)

## Contributing

Bug reports, false positive reports, new checks and fixes are welcome. Read the
[contributor guide](CONTRIBUTING.md) (how to add a check, test on real distributions and sign
off commits), the [Code of Conduct](CODE_OF_CONDUCT.md) and [GOVERNANCE.md](GOVERNANCE.md).

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## AI declaration

spoor is developed with the help of an AI coding assistant. Where and how it is used, and how
every change is checked, is described in [AI-DECLARATION.md](AI-DECLARATION.md).

## License

[Apache License 2.0](LICENSE) © 2026 Jikwang Moon. See [NOTICE](NOTICE).
spoor is a sister project of [Corvus](https://github.com/corvus-gateway/corvus).
