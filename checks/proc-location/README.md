# proc-location — processes running from temporary or hidden directories

**ATT&CK:** T1036.005 (Masquerading: Match Legitimate Name or Location)
**Tier:** quick (live system only)

## What it looks at

Every running process (live system, through `/proc`):

1. **Program location.** The executable lies in a world-writable temporary
   directory (`/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm`) or in a hidden
   directory (a path component starting with `.`). Malware dropped through
   a web application or a weak password almost always runs from there.
   - Hidden directories **outside** home directories (`/usr/lib/.x`,
     `/var/.cache`, `/etc/.config`) are Suspicious. Project folders
     (`.git`, `.venv`, `node_modules/.bin`, `.next`) are accepted anywhere.
   - Hidden folders **inside** a home directory are only Review: tools a
     user installs commonly live there (`~/.paseo/...`, editor servers, AI
     assistants). Well-known tool directories (`~/.local`, `~/.cargo`,
     `~/.vscode-server`, `~/.cursor-server`, `~/.pyenv`, `~/.nvm`, ... —
     the shared list in `internal/heur`) are not reported at all. A
     program or script there stays Suspicious when its path or command
     line matches a strong heuristic (miner name or options, reverse
     shell). Home directories are `/root`, everything under `/home`, and
     the homes of regular or login accounts in `/etc/passwd` — but never
     system directories that system accounts name as home (`/usr/sbin` of
     "daemon", `/bin`, `/dev`, `/run/sshd`, `/var/spool/...`). For
     processes in containers, `/root` and `/home` are the home directories.
   - Directory or file names that are blank, only dots, or contain control
     characters (`/usr/lib/ /x`, `/root/.../x`, `/root/. /x`) are
     Suspicious everywhere: such names only serve to hide.
   Processes whose executable was deleted are left to the `deleted-exe`
   check.
2. **Scripts.** An interpreter (`sh`, `bash`, `dash`, `python*`, `perl*`,
   `php*`, `node`, `ruby*`, `lua*`, and BusyBox as `sh`/`ash`) runs a
   script file stored in such a directory (`python3 /tmp/.x/bot.py`,
   `bash /dev/shm/run.sh`). Inline code and standard input (`sh -c`,
   `sh -s`, `python -c/-m`, `perl -e`, `node -e/--eval`, `php -r`) are not a
   script file. Scripts started through a `#!` line by any other
   interpreter (`#!/usr/bin/gawk -f`, coreutils, expect) are found too: the
   command line must be exactly what the kernel builds from the script's
   first line, so an editor with such a file as argument is not taken for
   one. Options are parsed per interpreter, including combined and
   attached forms (`-xc`, `-Wignore`, `--require x`), so option values are
   not mistaken for the script. Relative script names are resolved against
   the process's working directory and only counted when the file exists.
3. **Fake kernel threads.** A user process whose command line is a single
   word in square brackets (`[kworker/0:1]`, how `ps` shows kernel threads)
   or whose command name is a kernel thread name (`kworker/…`,
   `ksoftirqd/…`, `kthreadd`, `kswapd0`, ...). Real kernel threads have
   neither a command line nor an executable; miners commonly disguise
   themselves this way. Being a child of PID 2 is not trusted: inside a
   container's PID namespace PID 2 is an ordinary process, and programs
   the kernel starts itself (a `core_pattern` pipe handler) are children of
   `kthreadd` too.
4. **Unpackaged system programs.** A process runs a program in a system
   directory (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/lib*`,
   `/lib*`, `/usr/libexec`) that no installed package owns. Only when the
   package database is known; never for processes inside containers.

A process counts as in a container only when it has its own mount namespace
and its root directory (`/proc/PID/root`, by device and inode) differs from
PID 1's and the scanned root's. A service that systemd sandboxes
(`PrivateTmp=`, `ProtectSystem=`, ...) runs in its own mount namespace on the
host's root and is judged like any host process (see
[docs/offline.md](../../docs/offline.md#containers-on-the-server)).
Files such processes name (a relative script, a `#!` line) are read through
`/proc/PID/root`, so a service's private `/tmp` hides nothing. When such a
process sees another file at its program's path than the scanned root has
(something was mounted over the path in its namespace, or the path exists
only there; compared by device and inode), it is reported as Suspicious:
its path and package describe a file it does not run.

Processes are grouped per program (or interpreter + script); the finding
lists their PIDs. Keys contain paths, never PIDs.

spoor's own process (and any process running spoor's own executable file,
compared by device and inode, not only by path) is never reported: the
`curl | sh` installer may run spoor from `/tmp`, and `npx` from its cache.

## Severities

| Severity | When |
|---|---|
| Suspicious | Program or script in a temporary directory, or in a hidden directory outside home directories, or under a blank/dot-only name; a process pretending to be a kernel thread (by its name, its `[bracketed]` command line, or a program file named like one, e.g. `kswapd0`). |
| Suspicious | Program or script in a hidden folder of a home directory whose path or command line matches a strong heuristic (miner, reverse shell). |
| Review | Program or script in a hidden folder of a home directory (`~/.paseo/...`): user-installed tools commonly live there. |
| Suspicious | A process in its own mount namespace on the host's root runs a program that is not the system's file at the same path (mounted over it, e.g. `unshare -m; mount --bind /tmp/m /usr/sbin/cron`). |
| Review | Program in a system directory that no package owns. |
| Review | An `rpm-tmp.*` scriptlet run by something that is not a package manager, or an Ansible module (`ansible-tmp-*/AnsiballZ_*.py`). Keys of these use a wildcard for the random part. |
| — | `rpm` scriptlets (`/bin/sh /var/tmp/rpm-tmp.XXXX`) whose parent is rpm, dnf, yum, PackageKit, ... are normal during package installs and not reported. |

Evidence: PIDs (up to 10), user IDs, command line (truncated, with
passwords and tokens replaced by `***`), working directory. The fingerprint
is the program file's size and modification time, so a replaced program is
reported again after it was accepted.

## Common false positives

- An administrator running a script or a freshly built program from `/tmp`
  (`bash /tmp/install.sh`). Accept it with `spoor accept <ID>` if it is
  yours; the key is the script path.
- Developer tools installed into a hidden folder of a home directory that
  is not in the shared list yet (Review only).
- Binaries copied into `/usr/bin`, `/usr/sbin` or `/usr/lib*` by hand or
  by vendor scripts (the unpackaged-program Review; `/usr/local` and `/opt`
  are not system directories here and are not reported).

## How to verify by hand

```sh
sudo ls -l /proc/<pid>/exe
sudo cat /proc/<pid>/cmdline | tr '\0' ' '; echo
sudo ls -l /proc/<pid>/cwd
ps -o pid,ppid,user,lstart,cmd -p <pid>       # who started it and when
sudo ls -la /tmp /var/tmp /dev/shm
dpkg -S /usr/bin/<file>   # or: rpm -qf /usr/bin/<file>
```
