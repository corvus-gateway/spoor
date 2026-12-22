# Checks

spoor has 36 checks. Each one looks at one kind of place where intruders leave traces and
has its own page: what it reads, what it reports at which grade, known false positives and
how to verify by hand. `spoor checks` prints the same list.

**When it runs** says how often the background watcher runs the check
([watch.md](watch.md)). Every check runs in `spoor scan` and in the daily scan.

- **file**: when one of its files changes (within seconds).
- **quick**: every `--quick-interval` (1 minute by default).
- **daily**: only in full scans, because it is expensive.

**Live only** checks read running processes and are skipped in offline scans
([offline.md](offline.md)).

| Check | What it looks at | ATT&CK | When it runs | Live only |
| --- | --- | --- | --- | --- |
| [accounts](../checks/accounts/README.md) | Extra UID 0 accounts, empty passwords, accounts missing from shadow, new login accounts | [T1136](https://attack.mitre.org/techniques/T1136/) | file | |
| [cron](../checks/cron/README.md) | Cron jobs and queued at/batch jobs: download-and-run, base64 payloads, reverse shells, programs in temp paths; at jobs of service accounts and job files not written by at | [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1053.002](https://attack.mitre.org/techniques/T1053/002/) | file | |
| [deleted-exe](../checks/deleted-exe/README.md) | Processes running from a deleted file or from memory | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | quick | yes |
| [docker-abuse](../checks/docker-abuse/README.md) | Docker API open to the network; containers that hold the server (its disk, the Docker socket, privileged mode) or were started with a dropper or miner command; accounts in the `docker` group | [T1610](https://attack.mitre.org/techniques/T1610/), [T1611](https://attack.mitre.org/techniques/T1611/), [T1133](https://attack.mitre.org/techniques/T1133/) | file | |
| [event-hooks](../checks/event-hooks/README.md) | Scripts and commands root runs when something happens: APT, dpkg and dnf hooks and plugins, login message scripts (`update-motd.d`), NetworkManager, networkd-dispatcher, ifupdown, dhclient and ppp hooks, logrotate script blocks, inetd/xinetd entries, modprobe `install` rules, udev rules (`RUN`, `PROGRAM`, `IMPORT{program}`, `SYSTEMD_WANTS`), D-Bus system service files (`Exec`, `SystemdService`), initramfs, sleep and shutdown hooks; dpkg maintainer scripts no package owns; the systemd units these hooks start, when no package installed them | [T1546](https://attack.mitre.org/techniques/T1546/), [T1546.016](https://attack.mitre.org/techniques/T1546/016/), [T1546.017](https://attack.mitre.org/techniques/T1546/017/), [T1037](https://attack.mitre.org/techniques/T1037/), [T1059](https://attack.mitre.org/techniques/T1059/) | file | |
| [file-attrs](../checks/file-attrs/README.md) | Files and directories locked with `chattr +i`/`+a` in cron, SSH key, start-up, system and temporary places; `chattr` or `lsattr` missing, replaced or renamed | [T1222.002](https://attack.mitre.org/techniques/T1222/002/), [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | file | locked running programs only |
| [git-hooks](../checks/git-hooks/README.md) | Git hooks of the repositories in home directories and server data directories, and git settings that run a command (`core.pager`, `core.editor`, `core.sshCommand`, `credential.helper`, `core.hooksPath`, aliases, filters, diff and merge drivers) in `/etc/gitconfig`, `~/.gitconfig` and each repository | [T1546](https://attack.mitre.org/techniques/T1546/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | daily | |
| [hidden-proc](../checks/hidden-proc/README.md) | Processes hidden from the process list | [T1014](https://attack.mitre.org/techniques/T1014/) | quick | yes |
| [init-scripts](../checks/init-scripts/README.md) | `rc.local` and SysV init scripts | [T1037.004](https://attack.mitre.org/techniques/T1037/004/) | file | |
| [kernel-exec](../checks/kernel-exec/README.md) | Programs the kernel itself starts as root, and the settings that name them: crash handler (`kernel.core_pattern`), module loader (`kernel.modprobe`), device event helper, `binfmt_misc` handlers, `init=`/`rdinit=`/`systemd.run=` in the kernel command line; `sysctl.d`, `binfmt.d`, GRUB settings, `/etc/grub.d` scripts and the generated boot menu | [T1546](https://attack.mitre.org/techniques/T1546/), [T1542](https://attack.mitre.org/techniques/T1542/), [T1611](https://attack.mitre.org/techniques/T1611/) | quick | running kernel's values only |
| [kernel-modules](../checks/kernel-modules/README.md) | Loaded kernel modules and boot-time module configuration | [T1547.006](https://attack.mitre.org/techniques/T1547/006/), [T1014](https://attack.mitre.org/techniques/T1014/) | quick | loaded modules only |
| [known-malware](../checks/known-malware/README.md) | Files whose SHA-256 is on a known-malware list | [T1588.001](https://attack.mitre.org/techniques/T1588/001/) | daily | |
| [ld-preload](../checks/ld-preload/README.md) | `/etc/ld.so.preload`, `LD_PRELOAD`, library paths anyone can write to | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | file | |
| [listening-ports](../checks/listening-ports/README.md) | Listening ports and the programs behind them | [T1205](https://attack.mitre.org/techniques/T1205/), [T1571](https://attack.mitre.org/techniques/T1571/) | quick | yes |
| [login-records](../checks/login-records/README.md) | Login records in `auth.log`/`secure`, the systemd journal, wtmp and btmp: password guessing that ended in a login, root logging in with a password from an internet address, service accounts logging in or becoming root with `su`, records blanked, emptied, replaced or out of step with each other | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/), [T1021.004](https://attack.mitre.org/techniques/T1021/004/), [T1070.002](https://attack.mitre.org/techniques/T1070/002/), [T1070.006](https://attack.mitre.org/techniques/T1070/006/) | file (when `/var/log/wtmp` changes) | a log file deleted while the logger still writes to it only |
| [outbound-conn](../checks/outbound-conn/README.md) | Connections to mining pools and miner ports | [T1496](https://attack.mitre.org/techniques/T1496/) | quick | yes |
| [packet-sniffers](../checks/packet-sniffers/README.md) | Programs holding packet sockets, raw sockets or eBPF objects (passive backdoors that wait for a magic packet, such as BPFDoor); the program is graded, not the socket | [T1205](https://attack.mitre.org/techniques/T1205/), [T1205.002](https://attack.mitre.org/techniques/T1205/002/), [T1040](https://attack.mitre.org/techniques/T1040/), [T1014](https://attack.mitre.org/techniques/T1014/) | quick | yes |
| [pam](../checks/pam/README.md) | PAM modules and configuration (backdoor modules, "any password" rules) | [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | file | |
| [pkg-tampered](../checks/pkg-tampered/README.md) | Package files changed from their recorded hash | [T1554](https://attack.mitre.org/techniques/T1554/) | daily | |
| [pkg-unowned](../checks/pkg-unowned/README.md) | Programs in system paths that no package installed | [T1036](https://attack.mitre.org/techniques/T1036/) | daily | |
| [polkit](../checks/polkit/README.md) | polkit rules that let an account act as root: a rule answering yes for everything (or for pkexec, systemd units, account management) to every user, a service account or a non-administrator; administrator lists naming such accounts; programs a rule starts (`polkit.spawn`); rule files that hide their text; legacy `.pkla` files; action files that make `pkexec` of a shell or unpackaged program free for everyone | [T1548](https://attack.mitre.org/techniques/T1548/), [T1098](https://attack.mitre.org/techniques/T1098/) | file | |
| [proc-location](../checks/proc-location/README.md) | Processes running from temporary or hidden directories | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | quick | yes |
| [python-autoexec](../checks/python-autoexec/README.md) | Code Python runs at every interpreter start: `import` lines of `.pth` files and `sitecustomize`/`usercustomize` modules in the system's, the accounts' and virtual environments' package directories; `.pth` lines that add a temporary or world-writable directory to the module search path | [T1546.018](https://attack.mitre.org/techniques/T1546/018/) | file | |
| [redis-abuse](../checks/redis-abuse/README.md) | Traces of a Redis, Valkey or KeyDB server made to write files: a database dump where a cron job, SSH key or script belongs, settings that point there, odd modules | [T1190](https://attack.mitre.org/techniques/T1190/), [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | file | running servers only |
| [reverse-shell](../checks/reverse-shell/README.md) | Shells and script interpreters whose input and output are a network connection (reverse and bind shells: `bash -i >& /dev/tcp/...`, `nc -e`, a socket handed to a shell), and netcat, socat or telnet passing a connection to a shell | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1071](https://attack.mitre.org/techniques/T1071/) | quick | yes |
| [shell-history](../checks/shell-history/README.md) | Shell history files of every account: a history linked to `/dev/null`, replaced by a directory or overwritten with zeros; commands in it that are an intruder's work (reverse shell, wiped login records, second UID 0 account, miner, set-user-ID shell, history switched off); any history for a service account that cannot log in | [T1070.003](https://attack.mitre.org/techniques/T1070/003/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | file | |
| [shell-init](../checks/shell-init/README.md) | Shell startup files (`/etc/profile.d`, `.bashrc`, ...) | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | file | |
| [ssh-keys](../checks/ssh-keys/README.md) | SSH `authorized_keys` of every account | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | file | |
| [sshd-config](../checks/sshd-config/README.md) | SSH server settings | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | file | |
| [sudoers](../checks/sudoers/README.md) | sudo rules | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | file | |
| [suid](../checks/suid/README.md) | SUID and SGID programs and file capabilities | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | daily | |
| [systemd-units](../checks/systemd-units/README.md) | System-wide systemd services, timers, sockets, path units and drop-ins | [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | file | |
| [temp-files](../checks/temp-files/README.md) | Programs, dropper scripts and miner settings lying in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and `/dev`, running or not | [T1036.005](https://attack.mitre.org/techniques/T1036/005/), [T1564.001](https://attack.mitre.org/techniques/T1564/001/), [T1105](https://attack.mitre.org/techniques/T1105/) | daily | |
| [user-autostart](../checks/user-autostart/README.md) | Per-user systemd units and desktop autostart entries | [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1547.013](https://attack.mitre.org/techniques/T1547/013/) | file | |
| [webshell](../checks/webshell/README.md) | Web shells in web roots; PHP settings that run a file before or after every page (`auto_prepend_file`, `auto_append_file`, `allow_url_include` in `php.ini`, FPM pools, web server configuration, `.user.ini` and `.htaccess`) | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | daily | |
| [writable-exec](../checks/writable-exec/README.md) | Programs, scripts and libraries root runs automatically (services, cron and at jobs, boot and shell start files, linker, PAM, sudo, udev rules, D-Bus system services, module, network, package and inetd hooks, and the programs the kernel itself starts: crash handler, module loader, `binfmt_misc` handlers, `init=`) and the settings files that name them, that a non-root user can change | [T1574.010](https://attack.mitre.org/techniques/T1574/010/), [T1574.005](https://attack.mitre.org/techniques/T1574/005/) | file | |

## Grades

| Grade | Meaning |
| --- | --- |
| Known malicious | Matches a known malware indicator. In 0.1 this is a SHA-256 on a malware list ([known-malware](../checks/known-malware/README.md)); other checks raise a finding to this grade when the file involved matches. |
| Suspicious | Rarely seen on a normally run server. |
| Needs review | Can be normal, but a person should look. |
| Info | A listing without judgement, so the watcher notices new entries. |

Clean default installs of Debian 12, Ubuntu 24.04, Rocky Linux 9 and AlmaLinux 9 must give no
Suspicious or Known malicious findings, and a typical server package set must give at most a
few Needs review items. Every change is tested against these images
(`test/integration/run.sh`).

## Your own indicator lists

Put extra lists in `/etc/spoor/ioc.d/`, in the formats described in
[ioc/data/README.md](../ioc/data/README.md):

- `<name>.sha256`: lines of `<sha256><TAB><family>`;
- `<name>.domains` or `*pools*.txt`: mining pool domains, one per line;
- `*ports*.txt`: `<port><TAB><label>`.

To see the known-malware check work without real malware, use the harmless self-test file
described in [known-malware](../checks/known-malware/README.md#self-test).

## Proposing a check

Open a [new check proposal](https://github.com/corvus-gateway/spoor/issues/new?template=new_check.yml),
or see "Adding a check" in [CONTRIBUTING.md](../CONTRIBUTING.md).
