# writable-exec

Looks for programs, scripts, libraries and configuration that **root runs or
reads on its own** (services, cron jobs, boot scripts, shell start files, the
dynamic linker, PAM, sudo rules) and that a **non-root user can change**.

ATT&CK: [T1574.010](https://attack.mitre.org/techniques/T1574/010/) (Hijack
Execution Flow: Services File Permissions Weakness),
[T1574.005](https://attack.mitre.org/techniques/T1574/005/) (Executable
Installer File Permissions Weakness), plus the technique of the place that
runs the file: [T1543.002](https://attack.mitre.org/techniques/T1543/002/)
(systemd), [T1053.003](https://attack.mitre.org/techniques/T1053/003/)
(cron), [T1037.004](https://attack.mitre.org/techniques/T1037/004/) (rc
scripts), [T1546.004](https://attack.mitre.org/techniques/T1546/004/) (shell
start files), [T1574.006](https://attack.mitre.org/techniques/T1574/006/)
(dynamic linker), [T1556.003](https://attack.mitre.org/techniques/T1556/003/)
(PAM), [T1548.003](https://attack.mitre.org/techniques/T1548/003/) (sudo).

The other checks look at *what* such files contain and *where* they live.
This one looks at *who can change them*. An intruder who gets a web shell
(running as `www-data`) or into a service account looks for exactly this: a
script that root runs every night or at boot which that account can edit.
One line appended to it is a root backdoor that survives reboots and looks
like normal administration. The case that led to this check: a root systemd
service `spring_x.service` with
`ExecStart=/bin/bash /var/tmp/springboot/vhost/scripts/x.sh`, after a hosting
panel had run `chmod -R 777 /var/tmp/springboot`.

## What it reads

What root runs or reads automatically (each path is checked once; the
finding lists every place that uses it):

| Source | Paths checked |
| --- | --- |
| systemd system units (the unit directories of the [systemd-units](../systemd-units/README.md) check; masked units skipped, the highest-priority file per unit name) | The unit file and every drop-in that applies (whoever changes them can set `User=root`), for **every** unit. For units that run as root (no `User=`, `User=root` or `0`, and not `DynamicUser=yes`): the program of every `Exec*=` line, the script passed to a shell or interpreter (`sh`, `bash`, `python*`, `perl`, `php`, `node`, `ruby`, ...), the program inline `sh -c '...'` code starts, and `EnvironmentFile=` files (they can set `LD_PRELOAD` or `PATH`). In units with `User=`, `Exec*=` lines with the `+` or `!` prefix run as root and count too. `ExecStart=` resets are honoured; bare program names are looked up where systemd looks. The unit directories themselves. |
| cron | Root's jobs in `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.d/*` (user field `root`) and root's own crontab (`/var/spool/cron/crontabs/root`, `/var/spool/cron/root`, `/var/spool/cron/tabs/root`): the program of every simple command (split at `;`, `&&`, `\|\|`, `\|`), interpreted scripts and inline `sh -c` programs; bare names are looked up in the crontab's `PATH`. The scripts in `/etc/cron.{hourly,daily,weekly,monthly}` and those directories. Crontab files themselves are not checked: cron refuses crontabs that are not root's or that others can write. |
| Boot scripts | `/etc/init.d/*`, `/etc/rc.d/init.d/*`; `/etc/rc.local` and `/etc/rc.d/rc.local` when executable, and the programs their lines start. |
| Shell start files | `/etc/profile`, `/etc/profile.d/` and its files, `/etc/bash.bashrc`, `/etc/bashrc`, `/etc/environment`, and `.bashrc`, `.profile`, `.bash_profile`, `.bash_login`, `.zshrc` in the home of every UID 0 account (and `/root`), also when they do not exist yet. |
| Dynamic linker | `/etc/ld.so.preload` and every library it lists; `/etc/ld.so.conf`, the files it includes, `/etc/ld.so.conf.d/` and its files, and every library directory they list (a library dropped into a writable directory there is loaded by programs run as root). |
| PAM | Modules named by absolute path in `/etc/pam.conf` and `/etc/pam.d/*`, and the programs and scripts of `pam_exec.so` rules. |
| sudo | The program of every command a sudo rule lets users run as root (`/etc/sudoers` and its includes). A user who may run `/home/deploy/restart.sh` as root and can edit it is root. |

For each path, every component from `/` to the file is looked at with
`lstat`, following symbolic links inside the scanned root (each link and
everything on the way to its target counts). Who besides root can change
the file:

- **A component owned by a non-root user**: that user can change it or
  replace what lies below it (they can always `chmod` their own directory).
- **Writable by everyone** (mode `o+w`): anyone. In a directory with the
  sticky bit (`/tmp`, `/var/tmp`) others cannot rename or delete an entry
  they do not own, so a **root-owned file in `/tmp` is not reported** by this
  check (other checks flag programs run from `/tmp`); a link owned by another
  user there is.
- **Group-writable** with a group other than root's: the group's members,
  from `/etc/group` and the primary groups in `/etc/passwd` (uid 0 accounts
  are not counted as members). A group with no other members is not
  reported, nor one whose members are all named already.
- **POSIX ACLs** (`system.posix_acl_access`): named users and groups with
  write permission (subject to the mask) count like the owner and group.
- **A path that does not exist** in a directory others can write: anyone who
  can write the directory can create it.

Only the topmost component that grants a given user, group or "everyone"
the right is named: that is the one to fix first.

Bounded: at most 5000 paths and 300 findings; each component is looked at
once per scan; source files are read up to 1 MiB, at most 2000 entries per
directory. No `/proc` is needed, so the check runs the same on an offline
disk (`--root`). Paths with shell variables, systemd specifiers (`%i`) or
wildcards cannot be resolved and are skipped.

Without root, files and directories that cannot be looked at (`/root`,
`/etc/sudoers`, root's crontab) are named in a note ("could not look at N
paths"); the check never treats them as safe.

## What it reports

One finding per changeable file (by its resolved path), keyed by the path
and who can change it. When a directory root uses as a whole
(`/etc/cron.daily`, `/etc/ld.so.conf.d`, a library directory) is itself the
cause, the files in it that can be changed only through it are named in the
directory's finding (`files_inside`) instead of being reported one by one:
one `chmod 777` is one thing to fix.

| Finding | Severity | Why |
| --- | --- | --- |
| Anyone can change (or create) a file or directory root uses automatically | Suspicious | Every account on the server, including a web shell, can become root through it. Nothing legitimate needs this. |
| A specific non-root user or group can change it | Review | Whoever gets into that account (or group) becomes root. Often a deployment habit, still worth fixing. Service accounts that own their own directories are reported too when root runs code from there. |
| Only a uid that no account has can change it (`uid 1001 (no account)`) | Info | Usually an archive (a Node.js or vendor tarball) unpacked as root, which keeps the uid of whoever built it. Nobody can use it today, but an account created later with that uid, or a process running as it, could. |

Evidence: `path`, `who_can_write` (`everyone`, `user deploy`,
`group web (members: alice, bob)`, `uid 1001 (no account)`), `via` (the
component that grants it, with its owner and mode), `run_by` (every source:
"systemd spring_x.service ExecStart", "cron /etc/cron.d/backup line 3",
"sudo rule for deploy in /etc/sudoers line 4"), `resolves_to` (when links
were followed), `modified` (the file's mtime), `modified_after` (when the
file changed after the unit or crontab that runs it was written; the reason
says so, because editing a writable file is exactly what an intruder does),
`missing` (for files that do not exist yet), `files_inside` (see above) and
`package` (when the file belongs to a package; when the file's own owner or
mode is the problem the reason adds: if the package itself installs it that
way, report it to the maintainers, but fix it either way).

The fingerprint is who can change the file and through which component, so
an accepted finding is reported again when that changes.

## Common false positives

- An application deployed by a non-root user (`/srv/app` owned by `deploy`)
  and run by a root service or root cron job. Review: it works, but whoever
  gets into `deploy` (or the web app if it runs as `deploy`) gets root. Run
  the service as that user (`User=deploy`) or make the files root-owned.
- Tools installed per user (`~/.nvm/.../node`) used by a root service.
- `/usr/local` made group-writable for a `staff` group on older Debian
  systems; only reported when the group has members.

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
typical server packages installed (openssh-server, cron, sudo, nginx,
php-fpm, mariadb, fail2ban, postfix, rsyslog, certbot,
unattended-upgrades/dnf-automatic), the check reports nothing.

## Verify by hand

```sh
namei -l /path/to/file      # owner and mode of every component
ls -ld /path/to/file
systemctl cat app.service   # or: cat /etc/cron.d/job; sudo crontab -l -u root
getfacl /path/to/dir        # extra ACL entries
getent group web            # who is in a group
```

Fix: make the file and every directory above it owned by root and not
writable by group or others (`chown root:root`, `chmod go-w`), or run the
service as the user who owns its files. Then check the file's content and
mtime: if anyone could change it, someone may already have.
