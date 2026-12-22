# event-hooks

Looks at the places where root runs a script or a command **when something
happens**: a package is installed, someone logs in, a network connection
comes up, a log is rotated, a kernel module is loaded, a connection reaches
inetd, a device appears, a D-Bus name is called. Intruders hide a command there because nothing lists these places
and the command comes back by itself, as root.

ATT&CK: [T1546](https://attack.mitre.org/techniques/T1546/) (Event Triggered
Execution), [T1546.016](https://attack.mitre.org/techniques/T1546/016/)
(Installer Packages), [T1546.017](https://attack.mitre.org/techniques/T1546/017/)
(Udev Rules), [T1037](https://attack.mitre.org/techniques/T1037/)
(Boot or Logon Initialization Scripts),
[T1059](https://attack.mitre.org/techniques/T1059/) (Command and Scripting
Interpreter).

Tier: file (the directories under `/etc` below, and systemd's sleep and
shutdown hook directories, are watched).

## What it reads

| Place | What runs, and when |
| --- | --- |
| `/etc/apt/apt.conf`, `/etc/apt/apt.conf.d/*` (names APT reads: no extension or `.conf`) | The commands of `APT::Update::Pre-Invoke`, `Post-Invoke`, `Post-Invoke-Success`, `DPkg::Pre-Invoke`, `DPkg::Post-Invoke`, `DPkg::Pre-Install-Pkgs` (every `apt-get update`/`install`, also unattended upgrades); `AptCli::Hooks::*` (the `apt` command); `--pre-invoke=`/`--post-invoke=`/`--status-logger=` inside `DPkg::Options`; the programs named by `Dir::Bin::*` and `Acquire::*::Proxy-Auto-Detect`. The scripts these commands run are read too. |
| `/etc/dpkg/dpkg.cfg`, `/etc/dpkg/dpkg.cfg.d/*` | The commands of `pre-invoke`, `post-invoke` and `status-logger` lines: dpkg runs them at every package operation, whatever front end started it. |
| `/usr/lib*/python3*/site-packages/dnf-plugins/*.py`, `/usr/lib/yum-plugins/*.py`, and the directories of `pluginpath=` in `/etc/dnf/dnf.conf` | dnf/yum plugins: loaded as root at every dnf run, also by dnf-automatic. |
| `/etc/dnf/plugins/post-transaction-actions.d/*.action`, `/etc/yum/post-actions/*.action`, `/etc/dnf/libdnf5-plugins/actions.d/*.actions` | The command of each action line. |
| `/var/lib/dpkg/info/*.{preinst,postinst,prerm,postrm,config}` | Only scripts whose package is **not** in dpkg's status database (see below). |
| `/etc/update-motd.d/*` | Run as root at every login (Debian/Ubuntu `pam_motd`). |
| `/etc/NetworkManager/dispatcher.d/**`, `/usr/lib/NetworkManager/dispatcher.d/**`, `/etc/networkd-dispatcher/**`, `/usr/lib/networkd-dispatcher/**` | Run when a connection goes up or down. |
| `/etc/network/if-{pre-up,up,down,post-down}.d/*`; `pre-up`/`up`/`post-up`/`down`/`post-down` lines of `/etc/network/interfaces`, `interfaces.d/*` and every file its `source` and `source-directory` lines name | ifupdown. |
| `/etc/dhcp/dhclient-{enter,exit}-hooks.d/*`, `/etc/dhcp/dhclient-{enter,exit}-hooks`, `/etc/dhcp/dhclient.d/*.sh` | At every DHCP lease. |
| `/etc/ppp/ip-up.d`, `ip-down.d`, `ipv6-up.d`, `ipv6-down.d`, `/etc/ppp/ip-up`, `ip-down`, `ip-up.local`, `ip-down.local` | pppd. |
| `/etc/logrotate.conf`, `/etc/logrotate.d/*` and what an `include` line in any of them names (also in a packaged, unchanged file) | `prerotate`, `postrotate`, `firstaction`, `lastaction`, `preremove` blocks; `compresscmd`, `uncompresscmd`. Normally daily. |
| `/etc/xinetd.conf`, `/etc/xinetd.d/*` (not `disable = yes`), `/etc/inetd.conf` | The `server` program of each service: started for every connection. |
| `/etc/modprobe.d/*.conf`, `/usr/lib/modprobe.d`, `/lib/modprobe.d`, `/usr/local/lib/modprobe.d`, `/run/modprobe.d` | The command of `install <module> ...` and `remove <module> ...` lines. |
| `/etc/initramfs-tools/hooks/*`, `/etc/initramfs-tools/scripts/**`, `/usr/share/initramfs-tools/{hooks,scripts}`, `/usr/lib/dracut/modules.d/*/*.sh` | Boot image hooks. |
| `/usr/lib/systemd/system-sleep/*`, `/etc/systemd/system-sleep/*`, `.../system-shutdown/*` | Suspend, resume, shutdown. |
| `/etc/rc.modules`, `/etc/sysconfig/modules/*.modules`, `/sbin/ifup-local`, `/sbin/ifup-pre-local`, `/sbin/ifdown-local` | Legacy Red Hat boot and interface scripts (`rc.local` and `init.d` belong to `init-scripts`). |

| `/etc/udev/rules.d/*.rules`, `/run/udev/rules.d`, `/usr/local/lib/udev/rules.d`, `/usr/lib/udev/rules.d`, `/lib/udev/rules.d` | The programs of `RUN+=`, `RUN=`, `RUN:=`, `RUN{program}`, `PROGRAM` and `IMPORT{program}` (with any operator: udev runs them to test their result): started as root when a matching device appears, changes or goes away, so for every device at boot and whenever a network interface or disk is added. Also the systemd units a rule pulls in with `ENV{SYSTEMD_WANTS}` (see below). |
| `*.service` in `/usr/share/dbus-1/system-services`, `/usr/local/share/dbus-1/system-services`, `/etc/dbus-1/system-services`, `/run/dbus-1/system-services`, `/lib/dbus-1/system-services`, and in every directory a `<servicedir>` line of an unpackaged or changed bus settings file names | `Exec=`: the program the system message bus starts, as `User=`, the moment anything asks for the file's bus name. `SystemdService=`: the unit systemd starts instead (see below). |
| `/etc/dbus-1/system.conf`, `system-local.conf`, `/etc/dbus-1/system.d/*.conf`, `/usr/share/dbus-1/system.d/*.conf` (only files no package installed, or changed ones) | `<servicedir>` (more service directories) and `<servicehelper>` (the program the bus starts services through). Policies (`<allow own=...>`, `<allow send_destination=...>`) are not graded; see below. |

Not here: git hooks, sudo plugins, `/etc/X11`; shell
start-up files (`shell-init`), cron and `at` jobs (`cron`), systemd units
(`systemd-units`). PHP's `auto_prepend_file` is read by `webshell`.

A file name is left out only when the program that reads the directory
leaves it out too. `99-x.bak` or `x.dpkg-old` is not run from
`/etc/update-motd.d` or `if-up.d` (run-parts), but NetworkManager only
ignores `~`, `.rpmsave`, `.rpmorig`, `.rpmnew` and `.swp`,
networkd-dispatcher and initramfs-tools run every name that is not hidden,
systemd has its own list, and logrotate reads `.orig` and hidden files: in
those directories such files are read. dracut module scripts need no
execute permission. A file reached twice through links is read once. Files are read up to 16 MiB; a larger one is reported as Review
instead of being skipped. Everything is read through the scanned root, so
the check works on a detached disk (`--root`), and it needs no root rights
for files that are world-readable (unreadable ones are counted in a note).

### udev rules

Rule files are read the way udev reads them: only names ending in `.rules`
that are not hidden (`x.rules.bak`, `x.rules~` and `.x.rules` are not
rules); white space at the start of a line dropped; lines starting with `#`
ignored, also in the middle of a continued line; a trailing backslash
joins the next line, also inside a quoted value; pairs separated by commas,
white space or nothing; `\"` inside a value; `e"..."` values with C escapes
(`e"/\x74mp/x"`). A line udev would reject is read up to the fault. For
each file name only the file in the first directory that has it is used
by udev (`/etc`, `/run`, `/usr/local/lib`, `/usr/lib`); a link to
`/dev/null` or an empty file there switches the name off. A file replaced
or switched off like that is still read, and reported with the note
"probably not run": its grade drops to Info unless a command in it is
Suspicious.

udev starts the program itself, without a shell, after filling in `%k`,
`$env{NAME}` and the like. spoor reads the value as shell text, which
finds the same program and arguments (and reads more than udev would
where a value holds `;` or `|`). `RUN{builtin}` is not a program. A
program named without a path is looked up in `/usr/lib/udev` only, as udev
does. `$env{NAME}` and `%E{NAME}` are filled in with every value an
unpackaged or changed rule file gives that property (`ENV{H}="/tmp/x"`,
`RUN+="$env{H}"`); when the **program** is still a substitution after that
(`RUN+="%c"`, the output of `PROGRAM`; `$attr{model}`; a property set
elsewhere) nobody can say what runs and the file is Review.

### Started units

A hook that starts a systemd unit is judged by that unit when no package
installed the unit file or it was changed: `systemctl start|restart|enable
x` in any hook of this check, `ENV{SYSTEMD_WANTS}` in a udev rule and
`SystemdService=` in a D-Bus service file. The unit's `Exec*=` lines go
through the same reading as hook commands, and the unit file is the
finding's `program`, so the `systemd-units` finding about it is shown as
related. A packaged, unchanged unit is not read. `systemd-run ... program`
is read as a start of that program, and `at -f file` / `batch -f file` as
running that file.

### D-Bus service files

Every `*.service` name is read (the bus has no rule against hidden names),
and `Name`, `Exec`, `User` and `SystemdService` are taken from any section.
`Exec=/bin/false` next to `SystemdService=` is the usual way to say "ask
systemd" and counts as no command. When a service file is Review or
Suspicious and an unpackaged policy file names the same bus name, the
finding's evidence holds that file (`policy_file`) and, when the policy
lets every local user call the name (`context="default"` with
`send_destination`), says so: any account on the machine can then make
root run the program. A policy file by itself runs nothing and is not
reported: PANIX's policy (root may own the name, everybody may call it) is
word for word what packaged services ship.

## How a hook is graded

**A file a package installed and that is unchanged is skipped.** This is
decided by the package database and the file's checksum, never by its name
or path. For every other file the commands are read:

1. The shared command-line heuristics (`internal/heur`) run over each line.
2. Shell text (scripts, APT values, logrotate blocks, `install` lines) is
   split into simple commands by a small parser that knows quoting,
   `$(...)` and backticks, redirections, here-documents, `case` and
   functions. For each command the check looks at the program it starts,
   through `sh -c`, `env`, `nohup`, `setsid` and the like, and at a script
   it runs when no package installed that script (one level deep).
   Variables set to a plain value and `cd` are followed
   (`D=/tmp/.x; cd $D; ./run`).
3. A command is **harmless** when it only prints or tests (`echo`,
   `printf`, `cat`, `uname`, `figlet`, `df`, `[ ... ]`, ...), tells a
   service that its files changed (`systemctl reload|restart|kill -s HUP`,
   `service x reload`, `invoke-rc.d x rotate`, `kill -HUP|-USR1|-USR2`,
   `nginx -s reopen`, `docker kill -s USR1`, ...), or tidies up (`rm` below
   `/var/cache` and `/var/lib/apt/lists`, `touch`/`mkdir` below `/var/log`,
   `/run`, `/var/lib`, `/var/cache`, `chmod`/`chown` of files in
   `/var/log`), or starts a package's own helper program from `/usr/lib`,
   `/usr/libexec` or `/usr/share`, unchanged, without arguments or piped
   input (`/usr/lib/rsyslog/rsyslog-rotate`). The name is only trusted for
   shell builtins and for programs that a package installed and nobody
   changed, found in the standard directories. Options that make a printing
   tool write a file or start a program (`sort -o`, `sort
   --compress-program`, a second file for `uniq`, `awk -f`, `logger -n`)
   are not harmless, nor is a word that keeps a command substitution in
   single quotes outside `echo`/`printf` (bash runs it in `let`, `[[ -eq ]]`
   and `printf -v`). Stopping or disabling a service, signals that end
   a process, reading secrets (`/etc/shadow`, keys), writing anywhere but
   `/dev/null` or appending to `/var/log`, changing `PATH` or `LD_*`, and
   every program not on the list make the hook "run something".

| Finding | Severity | Why |
| --- | --- | --- |
| A command that hits a strong heuristic: reverse shell, download piped into a shell, base64-decoded payload run, miner, `LD_PRELOAD`, history wiping | Suspicious | Almost never part of a legitimate hook. |
| A hook that starts a program kept in `/tmp`, `/var/tmp`, `/dev/shm` or a hidden directory (also through `sh -c`, `nohup`, `.`/`source`, or a Python plugin's `os.system`/`subprocess`) | Suspicious | Installed software and admin scripts are not kept there. |
| A hook that writes a login key (`authorized_keys`), a sudo rule (`/etc/sudoers`, `/etc/sudoers.d/`), `/etc/passwd`, `/etc/shadow` or `/etc/ld.so.preload`; that sets the set-user-ID bit (`chmod u+s`, `chmod 4755`); or that creates or changes an account to user number 0 (`useradd -o -u 0`) | Suspicious | What intruders put in a hook to keep access without a reverse shell. No hook has a reason to do this at every login or package installation. |
| A hook that downloads a file (`curl -o`, `wget -O`) and then runs it or makes it executable; a hook that runs a script (not from a package) which does one of the above | Suspicious | Download-and-run in two steps. |
| A hook file that is a link to a file in a temporary or hidden directory; an APT `#include` of such a file; a script in another language (Python, Perl) that connects a socket to a shell | Suspicious | The same things, written differently. |
| An inetd/xinetd service whose server is a shell, `nc`/`ncat`/`socat` or `busybox` | Suspicious | A command prompt for whoever connects (the classic `ingreslock ... /bin/sh sh -i`). |
| `pluginpath=` in `dnf.conf` naming a temporary or hidden directory | Suspicious | dnf would load any Python file from there as root. |
| A hook, udev rule or D-Bus service file that starts a systemd unit (not from a package, or changed) whose commands do one of the above | Suspicious | The rule or service file looks harmless; the unit holds the command. |
| `<servicedir>` in a D-Bus settings file naming a temporary or hidden directory; `<servicehelper>` naming a program there | Suspicious | The bus would start programs as root from service files kept there. |
| `<servicehelper>` naming a program no package installed | Review | Every service start would go through that program, as root. |
| A udev rule not from a package whose program is chosen by a device value or by another program's output (`RUN+="%c"`, `RUN+="$attr{model}"`) | Review | What runs cannot be read from the file. |
| A udev rule or D-Bus service file not from a package that starts a unit no package installed (`ENV{SYSTEMD_WANTS}`, `SystemdService=`) | Review | Two files nobody can vouch for, one starting the other. |
| A D-Bus service file not from a package whose `Exec` is a packaged, unchanged program (not an interpreter, not through `env` or another wrapper) | Info | Listing: the bus name and user are in the evidence. |
| A rule file with no program (`NAME="eth0"`, `ATTR{...}="..."`, `RUN{builtin}`), a policy file | nothing | It runs nothing. |
| A maintainer script in `/var/lib/dpkg/info` whose package dpkg does not know | Review (Suspicious with one of the above) | dpkg removes these scripts with the package's record: the file was put there by hand, or the record was removed to hide an installed package. |
| A hook that **runs something** and that no package installed | Review | Can be an administrator's own hook; a person should look once. |
| A hook whose commands are all harmless but where a line shows a weaker warning sign (a path in a temporary or hidden directory, `nohup ... &`, `chattr +i`) | Review | The line heuristics do not depend on how the text was parsed. |
| A packaged hook that is not a configuration file and was changed | Review | Packages do not expect it to be edited. |
| A compiled program in a hook directory that no package installed | Review | Hooks are normally readable scripts. |
| A command in a packaged **configuration file the administrator edited**, in `/etc/network/interfaces` or an inetd/xinetd file (never from a package), that starts a program or script **no installed package provides** (or a packaged one that was changed), or hands program text to an interpreter (`python3 -c ...`) | Review | `post-up iptables-restore` is the administrator's work; `post-up /opt/x/agent`, or a line added to the packaged `logrotate.d/nginx` that starts such a program, is what an intruder's edit looks like. |
| Any other hook that runs something in such a file, in a file that has no execute permission where one is needed, or when there is no package database | Info | Nobody can tell these from the administrator's own work by ownership; the commands are still graded as above. |
| A hook not from a package whose commands are all harmless | Info | Listing, so the watcher notices new and changed hooks. |
| A settings file with no command at all; `install <module> /bin/true` (the module blacklisting of hardening guides) | nothing | It runs nothing. |

The key is the path, the fingerprint the content hash: an accepted hook
that changes is reported again. Evidence holds the command (shortened,
passwords replaced by `***`), the setting it is in (`DPkg::Post-Invoke`,
`postrotate`, `install usbhid`, `RUN`, `PROGRAM`, `Exec`), and the owning
package if any; for D-Bus service files also `bus_name` and `user`. A
Suspicious finding about one program or script (it is kept in a temporary
or hidden place, it was downloaded, it contains the bad command) also
holds that file's path as `program`, so that findings of other checks
about the same file (`writable-exec`: anyone can create it; `temp-files`:
it lies in `/tmp`) are shown as [related](../../docs/output.md#related-findings).

## Common false positives

- An administrator's NetworkManager dispatcher script for a VPN or a
  second network card (`ip route add ...`): Review, once; `spoor accept`
  it.
- Hooks of software installed without a package (a vendor's `install.sh`
  that drops an APT hook or a logrotate file with a custom command):
  Review.
- A hook that calls the administrator's own script (`/usr/local/bin/...`):
  Review, also from `/etc/network/interfaces` or an edited packaged
  logrotate file. The script itself is read for the suspicious patterns.
- An xinetd service for a monitoring agent installed without a package
  (`check_mk_agent` copied to `/usr/bin`): Review.
- A hand-written APT hook that calls a packaged tool
  (`DPkg::Pre-Invoke {"etckeeper pre-install";};`): Review.
- A udev rule written by hand or by an installer that is not a package
  (VMware guest tools' `99-vmware-scsi-udev.rules` with
  `RUN+="/bin/sh -c 'echo 180 >/sys$DEVPATH/timeout'"`, a rule that runs
  `/sbin/modprobe` or `hdparm` for one device, a USB backup script):
  Review, once. Rules that only name or tag devices
  (`70-persistent-net.rules`) report nothing.
- A D-Bus service of software installed without a package: Review when its
  program is not from a package either, Info when it is.
- Scripts kept in a hidden directory (`/root/.scripts/fw.sh`) and called
  from a hook are Suspicious by rule; move them or accept the finding.

Measured (2026-12) on Debian 12, Ubuntu 24.04, Rocky Linux 9 and AlmaLinux
9 images, clean and with openssh-server, cron, sudo, nginx, php-fpm,
mariadb-server, fail2ban, unattended-upgrades or dnf-automatic, certbot,
postfix and rsyslog: nothing at Review or above. The Info listings are the
files the Docker image build writes without a package
(`/etc/apt/apt.conf.d/docker-clean`: `rm -f /var/cache/apt/...`; Ubuntu's
`/etc/update-motd.d/60-unminimize`: `echo` only). On an Ubuntu 24.04 cloud
host with PackageKit, needrestart, update-notifier, landscape and
ubuntu-pro hooks: nothing at all (every hook is packaged and unchanged).
On a container made to look like an administrator's server
(etckeeper, needrestart, unattended-upgrades, a hand-written motd banner
with figlet, a logrotate file with `systemctl reload nginx`, hardening
`install ... /bin/true` lines, a NetworkManager dispatcher script that adds
VPN routes): one Review, the dispatcher script. A second such container
(2026-12, adding NetworkManager, networkd-dispatcher, ppp, initramfs-tools,
dracut, molly-guard, zabbix-agent, munin-node, smartmontools, apcupsd,
openvpn, xinetd and tftpd-hpa from packages: nothing from any of them)
with more hand-written files gave Review for exactly the files that start
something nobody can vouch for: the VPN dispatcher, an `if-up.d` script
calling `/usr/local/sbin/firewall.sh`, a dhclient hook that sets the host
name, a hand-written APT hook calling etckeeper, and an xinetd entry for an
unpackaged agent. Info: two motd banners (figlet, `df`, `free`, `systemctl
is-active` in a loop), four logrotate files (`systemctl reload nginx`,
`kill -USR1 $(cat pid)`, `docker kill -s USR1`,
`/usr/lib/rsyslog/rsyslog-rotate`), the edited packaged `logrotate.d/nginx`
and `/etc/network/interfaces` with `post-up iptables-restore`.

## Limits

- udev rules: properties set by packaged, unchanged rule files or read
  from the device database are not filled in, so a `RUN` that takes its
  program from one of those is Review, not Suspicious. Old udev (before
  systemd 243, eudev) does not know `\"` and `e"..."`; values are read the
  new way. More than 2000 commands in one rule file, or a file over
  16 MiB, is reported as Review ("too large") instead of being judged.
- D-Bus: only the system bus. Session bus services
  (`/usr/share/dbus-1/services`) run as the user who is logged in and are
  not read. Policy files are not judged. Which of two service files with
  the same bus name wins is not worked out: both are read.

- Commands are judged by what is written, not by running them: a hook that
  only calls a packaged, unchanged program with unusual arguments is at
  most Review, and a harmless-looking command list is Info. The grade is
  never lowered because a path or name looks like known software.
- rpm scriptlets live inside the rpm database and are not read. dpkg
  maintainer scripts of installed packages have no checksum to compare
  with and are not graded (only orphan scripts are).
- Python plugins are scanned line by line, not parsed.
- The shell parser is not a shell. What it does not understand counts as
  "runs something" (Review), and the known ways of making the two disagree
  are tests (`review_test.go`, `evasion_test.go`). One known gap: bash
  evaluates the *content of a variable* as arithmetic in `[[ $x -eq 0 ]]`
  and `(( x ))`, so a value read from a file with `$(cat file)` can run a
  command there; such a banner script is listed as Info.
- A file name with control characters is shown with `?` in their place, and
  the command to check it lists the directory (`ls -lab`) instead.
- Scanning costs about a second per MiB of hook text that no package owns
  (the shared line heuristics), so a server with hundreds of large
  hand-written hooks takes longer.

## Verify by hand

```sh
apt-config dump | grep -i -E 'invoke|pre-install-pkgs'      # every APT hook in effect
dpkg -S /etc/apt/apt.conf.d/<file>                           # which package owns it (rpm -qf on RHEL)
sudo ls -la /etc/update-motd.d /etc/NetworkManager/dispatcher.d /etc/network/if-*.d
sudo grep -n -A5 -E 'prerotate|postrotate|firstaction|lastaction' /etc/logrotate.conf /etc/logrotate.d/*
grep -rn -E '^\s*(install|remove)\s' /etc/modprobe.d /usr/lib/modprobe.d
rpm -qf /usr/lib/python3*/site-packages/dnf-plugins/*.py | grep 'not owned'
grep -v '^#' /etc/inetd.conf; grep -rn server /etc/xinetd.d
```
