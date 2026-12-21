# Checks

spoor has 27 checks. Each one looks at one kind of place where intruders leave traces and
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
| [cron](../checks/cron/README.md) | Cron jobs: download-and-run, base64 payloads, reverse shells, programs in temp paths | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | file | |
| [deleted-exe](../checks/deleted-exe/README.md) | Processes running from a deleted file or from memory | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | quick | yes |
| [docker-abuse](../checks/docker-abuse/README.md) | Docker API open to the network; containers that hold the server (its disk, the Docker socket, privileged mode) or were started with a dropper or miner command; accounts in the `docker` group | [T1610](https://attack.mitre.org/techniques/T1610/), [T1611](https://attack.mitre.org/techniques/T1611/), [T1133](https://attack.mitre.org/techniques/T1133/) | file | |
| [file-attrs](../checks/file-attrs/README.md) | Files and directories locked with `chattr +i`/`+a` in cron, SSH key, start-up, system and temporary places; `chattr` or `lsattr` missing, replaced or renamed | [T1222.002](https://attack.mitre.org/techniques/T1222/002/), [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | file | locked running programs only |
| [hidden-proc](../checks/hidden-proc/README.md) | Processes hidden from the process list | [T1014](https://attack.mitre.org/techniques/T1014/) | quick | yes |
| [init-scripts](../checks/init-scripts/README.md) | `rc.local` and SysV init scripts | [T1037.004](https://attack.mitre.org/techniques/T1037/004/) | file | |
| [kernel-modules](../checks/kernel-modules/README.md) | Loaded kernel modules and boot-time module configuration | [T1547.006](https://attack.mitre.org/techniques/T1547/006/), [T1014](https://attack.mitre.org/techniques/T1014/) | quick | loaded modules only |
| [known-malware](../checks/known-malware/README.md) | Files whose SHA-256 is on a known-malware list | [T1588.001](https://attack.mitre.org/techniques/T1588/001/) | daily | |
| [ld-preload](../checks/ld-preload/README.md) | `/etc/ld.so.preload`, `LD_PRELOAD`, library paths anyone can write to | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | file | |
| [listening-ports](../checks/listening-ports/README.md) | Listening ports and the programs behind them | [T1205](https://attack.mitre.org/techniques/T1205/), [T1571](https://attack.mitre.org/techniques/T1571/) | quick | yes |
| [outbound-conn](../checks/outbound-conn/README.md) | Connections to mining pools and miner ports | [T1496](https://attack.mitre.org/techniques/T1496/) | quick | yes |
| [pam](../checks/pam/README.md) | PAM modules and configuration (backdoor modules, "any password" rules) | [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | file | |
| [pkg-tampered](../checks/pkg-tampered/README.md) | Package files changed from their recorded hash | [T1554](https://attack.mitre.org/techniques/T1554/) | daily | |
| [pkg-unowned](../checks/pkg-unowned/README.md) | Programs in system paths that no package installed | [T1036](https://attack.mitre.org/techniques/T1036/) | daily | |
| [proc-location](../checks/proc-location/README.md) | Processes running from temporary or hidden directories | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | quick | yes |
| [redis-abuse](../checks/redis-abuse/README.md) | Traces of a Redis, Valkey or KeyDB server made to write files: a database dump where a cron job, SSH key or script belongs, settings that point there, odd modules | [T1190](https://attack.mitre.org/techniques/T1190/), [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | file | running servers only |
| [shell-init](../checks/shell-init/README.md) | Shell startup files (`/etc/profile.d`, `.bashrc`, ...) | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) | file | |
| [ssh-keys](../checks/ssh-keys/README.md) | SSH `authorized_keys` of every account | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | file | |
| [sshd-config](../checks/sshd-config/README.md) | SSH server settings | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | file | |
| [sudoers](../checks/sudoers/README.md) | sudo rules | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | file | |
| [suid](../checks/suid/README.md) | SUID and SGID programs and file capabilities | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | daily | |
| [systemd-units](../checks/systemd-units/README.md) | System-wide systemd services, timers, sockets, path units and drop-ins | [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1053.006](https://attack.mitre.org/techniques/T1053/006/) | file | |
| [temp-files](../checks/temp-files/README.md) | Programs, dropper scripts and miner settings lying in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and `/dev`, running or not | [T1036.005](https://attack.mitre.org/techniques/T1036/005/), [T1564.001](https://attack.mitre.org/techniques/T1564/001/), [T1105](https://attack.mitre.org/techniques/T1105/) | daily | |
| [user-autostart](../checks/user-autostart/README.md) | Per-user systemd units and desktop autostart entries | [T1543.002](https://attack.mitre.org/techniques/T1543/002/), [T1547.013](https://attack.mitre.org/techniques/T1547/013/) | file | |
| [webshell](../checks/webshell/README.md) | Web shells in web roots | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | daily | |
| [writable-exec](../checks/writable-exec/README.md) | Programs, scripts and libraries root runs automatically (services, cron, boot and shell start files, linker, PAM, sudo) that a non-root user can change | [T1574.010](https://attack.mitre.org/techniques/T1574/010/), [T1574.005](https://attack.mitre.org/techniques/T1574/005/) | file | |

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
