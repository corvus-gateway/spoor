# writable-exec

Looks for programs, scripts, libraries and configuration that **root runs or
reads on its own** (services, cron and at jobs, boot scripts, shell start files,
the dynamic linker, PAM, sudo rules, udev rules, D-Bus services, event hooks,
the kernel's own helper programs) and that a **non-root user can change**.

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
(PAM), [T1548.003](https://attack.mitre.org/techniques/T1548/003/) (sudo),
[T1574.007](https://attack.mitre.org/techniques/T1574/007/) (`PATH` and
library search directories), [T1546](https://attack.mitre.org/techniques/T1546/)
(login and network hooks), [T1546.016](https://attack.mitre.org/techniques/T1546/016/)
(apt hooks), [T1053](https://attack.mitre.org/techniques/T1053/) (logrotate).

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
| systemd system units (the unit directories of the [systemd-units](../systemd-units/README.md) check; masked units skipped, the highest-priority file per unit name) | The unit file and every drop-in that applies (whoever changes them can set `User=root`), for **every** unit. For units that run as root (no `User=`, `User=` naming any uid 0 account, and not `DynamicUser=yes`): what every `Exec*=` line runs (see *Command lines* below; a relative script such as `node server.js` is resolved against `WorkingDirectory=`), `EnvironmentFile=` files, and what `Environment=` and those files point to: `LD_PRELOAD` libraries, `LD_LIBRARY_PATH` and `PATH` directories, `BASH_ENV`/`ENV` files. In units with `User=`, `Exec*=` lines with the `+` or `!` prefix run as root and count too. `ExecStart=` resets are honoured; bare program names are looked up where systemd looks. The unit directories themselves and their drop-in directories (`ssh.service.d/`, even when empty). |
| cron | Root's jobs in `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.d/*` (user field `root` or any other uid 0 account) and the own crontabs of root and every uid 0 account (`/var/spool/cron/crontabs/`, `/var/spool/cron/`, `/var/spool/cron/tabs/`): what every command runs (see *Command lines*); bare names are looked up in the crontab's `PATH`. In crontabs with root jobs, the `PATH` directories themselves, the `SHELL=` program and `BASH_ENV=`/`ENV=` files. The scripts in `/etc/cron.{hourly,daily,weekly,monthly}` and those directories. Crontab files themselves are not checked: cron refuses crontabs that are not root's or that others can write. |
| Boot scripts | `/etc/init.d/*`, `/etc/rc.d/init.d/*`; `/etc/rc.local` and `/etc/rc.d/rc.local` when executable, and the programs their lines start. |
| Event hooks | The directories and programs of systemd generators (run at boot and every `daemon-reload`), `system-shutdown/` and `system-sleep/`, `/etc/update-motd.d/` (run at every login by `pam_motd`), `/etc/systemd/system-sleep/`, network hooks (`/etc/network/if-*.d/`, NetworkManager `dispatcher.d/` and its `pre-up.d`, `pre-down.d`, `no-wait.d` in `/etc` and `/usr/lib`, networkd-dispatcher's state directories, dhclient's hook directories, `dhclient.d/` and hook files); `/etc/logrotate.conf`, `/etc/logrotate.d/` and what their `prerotate`/`postrotate` scripts run; `/etc/apt/apt.conf(.d)` and what their `Pre-Invoke`/`Post-Invoke` commands run; `/etc/systemd/system.conf(.d)` and what `DefaultEnvironment=` points to. |
| Module, connection and package hooks | The settings files and directories of modprobe (`/etc/modprobe.d` and the others it reads) and what their `install`/`remove` commands run; `/etc/inetd.conf`, `/etc/xinetd.conf`, `/etc/xinetd.d/` and the `server` of every service that is not switched off and runs as root (xinetd: also without a `user` line); `/etc/dpkg/dpkg.cfg(.d)` and what `pre-invoke`/`post-invoke`/`status-logger` run. |
| udev rules | The rule directories (`/etc/udev/rules.d`, `/run/udev/rules.d`, `/usr/local/lib/udev/rules.d`, `/usr/lib/udev/rules.d`), every rule file udev reads (a file replaced or masked by one of the same name in an earlier directory is left out), and the programs of `RUN`, `PROGRAM` and `IMPORT{program}` — also in rule files a package installed. A program named without a path is looked up in `/usr/lib/udev`, as udev does; `$env{NAME}` is filled in from the values rule files give the property. |
| D-Bus system services | The service directories (`/usr/share/dbus-1/system-services` and the others, plus those a `<servicedir>` line adds), every `*.service` file in them, the program of `Exec=` when `User=` is root (or any uid 0 account) or missing, and the program of a `<servicehelper>` line. |
| Programs the kernel starts | The program of `kernel.core_pattern` (after the `\|`), `kernel.modprobe`, `kernel.hotplug`, `kernel.poweroff_cmd`, of every `binfmt_misc` handler that is not switched off, and of `init=` and `systemd.run=`, as set in `/etc/sysctl.conf`, `sysctl.d`, `binfmt.d`, `/var/lib/binfmts`, GRUB's settings and the boot menu, and as the running kernel holds them. Also those files and directories themselves, `/etc/default/grub` and `/etc/default/grub.d/*.cfg` (read as shell by `grub-mkconfig`), the executable scripts of `/etc/grub.d`, `grub.cfg`, `/boot/loader/entries`. The settings are found by the [kernel-exec](../kernel-exec/README.md) check's reader. `rdinit=` is left out: it names a file inside the boot image. |
| `at` jobs | The programs that queued `at`/`batch` jobs **of root** start (job files in `/var/spool/cron/atjobs`, `/var/spool/at`, `/var/spool/atjobs` that belong to uid 0), the directories of the `PATH` saved in the job, its `SHELL`, `BASH_ENV` and `ENV`. Relative names are looked up in the directory the job changes to. A job file belongs to whoever queued it by design, so the file itself is not checked, and jobs of other users are not root's. |
| Root's `PATH` | The default `PATH` directories (`/usr/local/sbin` ... `/bin`), the `PATH` of `/etc/environment` and `ENV_SUPATH` of `/etc/login.defs`: a program put in one of them shadows the one root means. |
| Shell start files | `/etc/profile`, `/etc/profile.d/` and its files, `/etc/bash.bashrc`, `/etc/bashrc`, `/etc/environment`, and `.bashrc`, `.profile`, `.bash_profile`, `.bash_login`, `.zshrc` in the home of every UID 0 account (and `/root`), also when they do not exist yet. |
| Dynamic linker | `/etc/ld.so.preload` and every library it lists; `/etc/ld.so.conf`, the files it includes, `/etc/ld.so.conf.d/` and its files, and every library directory they list (a library dropped into a writable directory there is loaded by programs run as root). |
| PAM | Modules named by absolute path in `/etc/pam.conf` and `/etc/pam.d/*`, and the programs and scripts of `pam_exec.so` rules. |
| sudo | The program of every command a sudo rule lets users run as root (`/etc/sudoers` and its includes). A user who may run `/home/deploy/restart.sh` as root and can edit it is root. |
| Scripts root runs | Every shell script found above (a `sh`/`bash`/... `#!` line, or a file a shell sources) is read in turn, up to 3 levels deep and 1000 scripts: absolute programs its lines run, the scripts and sourced files they name, and programs named through simple variables (`NAME=app; DAEMON=/opt/$NAME/bin/$NAME; start-stop-daemon --exec $DAEMON`). Bare names are not looked up inside scripts (their `PATH` is not known; root's `PATH` directories are checked on their own), here-document bodies are skipped, and scripts for other interpreters (Python, Perl) are not read. A relative path counts only when the file exists. |

**Command lines** (systemd `Exec*=`, cron jobs, `rc.local`, scripts): each
simple command (split at `;`, `&&`, `||`, `|`, newlines, `( )`) counts with
its program, and through wrappers the command it runs: `env`, `nice`,
`ionice`, `nohup`, `setsid`, `exec`, `timeout`, `flock` (also `-c`),
`stdbuf`, `taskset`, `chrt`, `xargs`, `chronic`, `systemd-cat`, `sudo` and
`doas` (unless `-u` names another user), `su [root] -c`, `runuser -u root`,
`start-stop-daemon --exec/--startas` (unless `--chuid` names another user)
and RHEL's `daemon`. Interpreters count with the script they run (relative
scripts against `cd DIR` earlier on the line or `WorkingDirectory=`, as in
`cd /var/www/app && php artisan schedule:run`), shells with every command of
their `-c` code, `. FILE`/`source FILE` with the file, and `run-parts DIR`
with the directory and every file in it. Commands run as another user
(`sudo -u deploy`, `runuser -u www-data`, `su - postgres -c`) are left out.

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

### Running kernel values inside a container

`kernel.core_pattern`, `kernel.modprobe` and the `binfmt_misc` handlers of
the running kernel belong to the server, and the paths they hold are paths
in the server's own file system. When spoor runs inside a container (or on
a mounted disk with another machine's `/proc`), those values are not
compared with the files it sees: a file of the same name in the container
is another file. The settings *files* of the scanned system are always
checked. This is the same rule as in [kernel-exec](../kernel-exec/README.md).

## Common false positives

- An application deployed by a non-root user (`/srv/app` owned by `deploy`)
  and run by a root service or root cron job. Review: it works, but whoever
  gets into `deploy` (or the web app if it runs as `deploy`) gets root. Run
  the service as that user (`User=deploy`) or make the files root-owned.
- Tools installed per user (`~/.nvm/.../node`) used by a root service.
- A vendor's device or crash-report agent installed under `/opt` by a
  non-root installer account and named by a udev rule, a D-Bus service
  file or `kernel.core_pattern`: Review, for the same reason as above.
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
grep -rn -E 'RUN|PROGRAM|IMPORT' /etc/udev/rules.d /usr/lib/udev/rules.d   # udev
cat /proc/sys/kernel/core_pattern /proc/sys/kernel/modprobe             # kernel helpers
sudo atq; sudo at -c 3      # queued at jobs
getfacl /path/to/dir        # extra ACL entries
getent group web            # who is in a group
```

Fix: make the file and every directory above it owned by root and not
writable by group or others (`chown root:root`, `chmod go-w`), or run the
service as the user who owns its files. Then check the file's content and
mtime: if anyone could change it, someone may already have.
