# systemd-units

Looks for system-wide systemd services, timers, sockets and path units (and
drop-in overrides) that an intruder added or changed so that their program
starts at boot or on a schedule.

ATT&CK: [T1543.002](https://attack.mitre.org/techniques/T1543/002/)
(Create or Modify System Process: Systemd Service),
[T1053.006](https://attack.mitre.org/techniques/T1053/006/)
(Scheduled Task/Job: Systemd Timers).

## What it reads

The unit directories `/etc/systemd/system.control`,
`/run/systemd/system.control` (where `systemctl set-property` writes),
`/etc/systemd/system`, `/run/systemd/system`,
`/usr/local/lib/systemd/system`, `/usr/lib/systemd/system` and
`/lib/systemd/system` (deduplicated on merged-/usr systems):

- `*.service`, `*.timer`, `*.socket`, `*.path` files;
- drop-ins `<unit>.d/*.conf`, including top-level (`service.d/`) and
  prefix (`foo-.service.d/`) drop-ins;
- `*.wants/`, `*.requires/`, `*.upholds/` links, to tell whether a unit is
  enabled; a link there that points to a unit file **outside** the unit
  directories is judged as a unit itself.

Generator output (`/run/systemd/generator*`) and transient units are not
read: systemd writes them itself at every boot. The generator programs
themselves are (see below). Masked units (links to `/dev/null`) are
ignored, in the same and lower-priority directories; a mask in
`/usr/lib` does not hide a real unit file in `/etc`, as systemd loads the
`/etc` file. A unit file
that is a link into another unit directory is an alias and is judged once,
at its target; a link to a file elsewhere (`systemctl link /opt/app/app.service`)
is judged by the target's content.

The parser understands sections, comments, `\` line continuations, command
prefixes (`-`, `@`, `:`, `+`, `!`, `!!`), quoting, `Environment=` and
`EnvironmentFile=` (checked for `LD_PRELOAD`/`LD_AUDIT`) and timer/path
`Unit=`. For `ExecStart=/usr/bin/python3 /srv/app.py` the program that
matters is the script, not the interpreter; inline code (`sh -c`,
`python -m`) is scanned with the shared heuristics, and the program an
inline shell command starts (`sh -c "/dev/shm/x"`) is checked for its
location too. `%h` in commands is read as root's home. Unit files are read
up to 16 MiB; a larger one is reported (Review) instead of being skipped,
since padding a file is a way to slip past a size limit.

**Generators.** Executables in `/etc`, `/run`, `/usr/local/lib`, `/usr/lib`
and `/lib` `systemd/{system,user}-generators` and
`systemd/{system,user}-environment-generators` run as root early at every
boot and on every `daemon-reload` (the PANIX toolkit plants one). Packaged
unchanged generators and masks are skipped; non-executable files are
ignored, as systemd ignores them.

A unit file that a package installed and that is **unchanged** is skipped.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| A command runs a program from `/tmp`, `/var/tmp`, `/dev/shm` or a hidden directory, or a program whose own name is hidden | Suspicious | Real software is not installed there. Tool directories such as `~/.local`, `.venv`, `node_modules/.bin` are allowed outside system directories, but not a hidden directory or file below them (`~/.config/.x/run`). |
| The unit file is a link to a file in a temporary or hidden directory | Suspicious | `systemctl link /dev/shm/.x.service`. |
| A command matches a strong heuristic (download piped into a shell, reverse shell, base64 payload, miner) | Suspicious | |
| `LD_PRELOAD`/`LD_AUDIT` in `Environment=` or an `EnvironmentFile` | Suspicious | Library injection. Memory allocators (`libjemalloc`, `libtcmalloc`, `libmimalloc`) in library directories (`/usr/lib`, `/lib`, `/usr/local/lib`, `/opt`) are not counted: fluentd/td-agent and databases preload them. The same names in `/tmp` or a hidden directory are. |
| A generator that matches a strong heuristic or lives in a temporary/hidden directory | Suspicious | |
| A generator no package installed, or a packaged one that changed | Review | Almost all generators come from packages. |
| A unit file over 16 MiB | Review | Not checked; real unit files are a few KiB. |
| A command matches a weak heuristic (`nohup ... &`, a temp path as argument) | Review | |
| A packaged unit that is not a configuration file and changed | Review | |
| A unit no package installed whose program is also not from a package and not under `/usr/local`, `/opt`, `/snap` or `/var/lib/snapd` | Review | Typical intruder service; also typical for your own app in `/srv` or `/home`. |
| A drop-in that makes a unit run a program no package installed (same exceptions) | Review | Hijacks an existing service. |
| Any other unit or drop-in not from a package, or a packaged configuration unit the admin edited | Info | Listing (snapd units, vendor agents, admins' overrides) so the watcher notices new ones. |

Key = unit (or drop-in, or link) path, `generator:<path>` for generators; Fingerprint = hash of the content
and link target, so an accepted unit that changes is reported again.
Evidence: whether the unit is enabled (`.wants` links), the first command
(passwords and tokens redacted), the program and its package, the unit a
timer starts, the owning package.

When no package database is found, units and generators in `/etc`, `/run`
and `/usr/local` are listed as Info without claiming anything about
packages, and those in `/usr/lib` are only reported when a heuristic
matches.

## Common false positives

- Your own application's service (`/srv/app/...`, a Node/Python app in a
  home directory, pm2): Review. Accept it once checked.
- Cloud and monitoring agents installed by script rather than package:
  Review or Info depending on where their program lives.
- snapd units in `/etc/systemd/system/snap.*`: Info.

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
openssh-server, cron, sudo, nginx, apache2/httpd, php-fpm, mariadb-server,
docker.io/podman, snapd (Ubuntu), cloud-init, unattended-upgrades or
dnf-automatic, certbot, fail2ban and postfix installed, the check reports
nothing.

## Verify by hand

```sh
systemctl cat <unit>          # the unit and all its drop-ins
systemctl status <unit>
systemctl list-unit-files --state=enabled
ls -la /etc/systemd/system /etc/systemd/system/*.wants
dpkg -S <unit file>           # or: rpm -qf <unit file>
dpkg --verify <package>       # or: rpm -Vf <unit file>
ls -l /etc/systemd/system-generators /usr/lib/systemd/system-generators
```
