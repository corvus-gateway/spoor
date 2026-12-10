# ld-preload

Looks for libraries forced into every program through the dynamic linker,
and for library search paths that point to places anyone (or an intruder)
can write to.

ATT&CK: [T1574.006](https://attack.mitre.org/techniques/T1574/006/) (Hijack
Execution Flow: Dynamic Linker Hijacking).

User-space rootkits (Azazel, Jynx, libprocesshider, the preloaders used by
Kinsing and TeamTNT) list themselves in `/etc/ld.so.preload` so that every
program loads them and they can hide files, processes and connections from
`ls`, `ps` and `netstat`. spoor is a static Go program that does not use
the C library, so such a library cannot hide anything from it.

## What it reads

- `/etc/ld.so.preload`: library names separated by white space or colons,
  `#` comments skipped. Names without a directory are looked up in the
  standard library directories; `$LIB` is expanded.
- `/etc/ld.so.conf`, the files it includes (`include`, relative to the
  including file's directory), and every file in `/etc/ld.so.conf.d/`.
- `LD_PRELOAD`/`LD_AUDIT` in `/etc/environment` and
  `/etc/security/pam_env.conf` (set for every PAM login), in systemd's
  `environment.d` (`/etc/environment.d`, `/usr/lib/environment.d`, set for
  every user's services), and in `DefaultEnvironment=`/`ManagerEnvironment=`
  of `/etc/systemd/system.conf`, `user.conf` and their `.conf.d` drop-ins
  (set for every service).
- At most 1 MiB of each of these files is read. The dynamic linker and
  `pam_env` read the whole file, so a larger file (an intruder padding it to
  push an entry out of sight of tools that read only the start) is reported
  itself, and its first part is still checked.
- When a process view is available (live scan): `/proc/PID/environ` of every
  process (first 64 KiB) for `LD_PRELOAD` and `LD_AUDIT`. Findings are keyed
  by variable and library, not by PID; the PIDs and command names are in the
  evidence. The check does not need the process view: on an offline disk
  only the file part runs.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| A library in `/etc/ld.so.preload` that no package installed, that is missing, that differs from its package, or that is in a temporary or hidden directory | Suspicious | This is how user-space rootkits load. The reason says which of these applies. |
| A library in `/etc/ld.so.preload` installed by a package and unchanged | Review | Unusual, but sometimes done on purpose (libeatmydata, jemalloc). |
| A directory in an ld.so.conf file in a temporary, hidden or home directory | Suspicious | A library dropped there replaces system libraries in programs run as root. |
| An ld.so.conf.d file no package installed (and without the finding above) | Info | Listing; the watcher reports new or changed files. Skipped when no package database is found. |
| `LD_PRELOAD`/`LD_AUDIT` in `/etc/environment`, `pam_env.conf` or systemd's `DefaultEnvironment` | Suspicious | Loads the library into every login or service. |
| Running processes started with `LD_PRELOAD`/`LD_AUDIT` whose library is unowned, missing, changed, temporary or hidden | Suspicious | |
| Running processes started with a packaged library | Review | Often deliberate (jemalloc for Redis, a profiler). |
| Running processes with a preload that all run in containers (their own root file system, not only their own mount namespace) | Review | Their files belong to the container image, which spoor does not check. A library in a temporary or hidden path stays Suspicious: starting a program in its own mount namespace (`unshare -m`) or root must not hide it. Services that systemd sandboxes (`PrivateTmp=`, `ProtectSystem=`, ...) have their own mount namespace but the host's root, so their preloads are judged by the rows above (Oracle Cloud's unified-monitoring-agent preloads its packaged jemalloc: Review, package named). |
| A process on the host's root, in its own mount namespace, preloads a path where it sees another file than the system has (mounted over the path in its namespace, or present only there; compared by device and inode) | Suspicious | The system's file and its package say nothing about what the process loads, and mounting a library over a packaged path hides it from file checks. The finding carries a `shadowed` evidence entry and no package. |
| A preload, ld.so.conf or environment file larger than 1 MiB | Suspicious | These files hold a few lines; padding hides entries. |

An empty or comment-only `/etc/ld.so.preload` produces no finding. Without a
package database nothing is called "not installed by any package": entries
in `/etc/ld.so.preload` and in global environment files stay Suspicious
(they are rare either way), running processes with an existing library in a
normal directory are Review, and unowned ld.so.conf.d files are not listed.

Fingerprints are the library's SHA-256 (or "missing"), so an accepted
preload whose library is replaced is reported again.

## Common false positives

- `libeatmydata` preloaded to speed up package builds, or `jemalloc`/
  `tcmalloc` preloaded for a database (Review when packaged).
- Some commercial security agents (EDR) preload a library into every program
  (Suspicious, because the library is usually not from a distribution
  package; check the vendor).
- Software in `/opt` or `/usr/local` that registers its library directory in
  `/etc/ld.so.conf.d` (Info). A link to a packaged file (fakeroot's
  alternatives link) counts as packaged and is not listed.

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
typical server packages installed (openssh-server, cron, sudo, nginx,
apache, php-fpm, mariadb, docker.io/podman, snapd, cloud-init,
unattended-upgrades/dnf-automatic, certbot, fail2ban, postfix, fakeroot),
the check reports nothing.

## Verify by hand

```sh
cat /etc/ld.so.preload                       # should normally not exist
ls -la /path/to/lib.so; dpkg -S /path/to/lib.so   # or: rpm -qf /path/to/lib.so
cat /etc/ld.so.conf /etc/ld.so.conf.d/*
grep -n -E 'LD_PRELOAD|LD_AUDIT' /etc/environment /etc/environment.d/* /etc/security/pam_env.conf /etc/systemd/*.conf /etc/systemd/*.conf.d/* 2>/dev/null
sudo grep -lz '^LD_PRELOAD=' /proc/[0-9]*/environ 2>/dev/null   # processes started with a preload
```

A rootkit loaded through `/etc/ld.so.preload` may hide that very file from
normal tools; `busybox cat /etc/ld.so.preload` (static) or looking at the
disk from a rescue system is more reliable.
