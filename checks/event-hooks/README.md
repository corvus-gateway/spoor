# event-hooks

Looks at the places where root runs a script or a command **when something
happens**: a package is installed, someone logs in, a network connection
comes up, a log is rotated, a kernel module is loaded, a connection reaches
inetd. Intruders hide a command there because nothing lists these places
and the command comes back by itself, as root.

ATT&CK: [T1546](https://attack.mitre.org/techniques/T1546/) (Event Triggered
Execution), [T1546.016](https://attack.mitre.org/techniques/T1546/016/)
(Installer Packages), [T1037](https://attack.mitre.org/techniques/T1037/)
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

Not here: udev rules, `at` jobs, git hooks, sudo plugins, `/etc/X11`; shell
start-up files (`shell-init`), cron (`cron`), systemd units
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
`postrotate`, `install usbhid`), and the owning package if any. A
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
