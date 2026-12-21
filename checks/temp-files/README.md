# temp-files — programs lying in temporary and device directories

**ATT&CK:** [T1036.005](https://attack.mitre.org/techniques/T1036/005/) (Masquerading: Match
Legitimate Name or Location), [T1564.001](https://attack.mitre.org/techniques/T1564/001/)
(Hidden Files and Directories), [T1105](https://attack.mitre.org/techniques/T1105/) (Ingress
Tool Transfer)
**Tier:** daily (and every `spoor scan`)

## What it looks at

Whatever gets onto a server through a hole in a web application, a database or a weak SSH
password lands first where every account can write: `/tmp`, `/var/tmp`, `/dev/shm`. Miners,
bots and scanners are unpacked there, often in a hidden directory (`/tmp/.X25-unix`,
`/dev/shm/.x`, `/var/tmp/.cache`, `/tmp/...`), under the name of a kernel thread (`kswapd0`,
`kdevtmpfsi`, `[kworker]`) or of a system program (`sshd`). Rootkits keep files among the
device nodes in `/dev`.

[proc-location](../proc-location/README.md) reports such a program **while it runs** and
[known-malware](../known-malware/README.md) when its hash is on a list. This check reports
it when it is **stopped, has crashed or has not been started yet**, whatever its hash.

It walks these trees:

| Tree | Rules |
| --- | --- |
| `/tmp`, `/var/tmp`, every `/run/user/<uid>` | temporary directory |
| the `tmp` directory inside each `systemd-private-*` directory of `/tmp` and `/var/tmp` | temporary directory: this is the `/tmp` a service with `PrivateTmp=yes` (apache2, php-fpm, redis, ...) sees, so it is where files dropped through that service land |
| `/dev/shm` (`/run/shm`), `/run/lock` (`/var/lock`) | strict: nothing keeps programs here |
| `/dev` itself (the device file system, not what is mounted inside it) | device directory |

and reads, for every regular file, the first 4 KiB; ELF files get their program headers
read, text files of up to 256 KiB are read completely. Nothing is executed and nothing is
written. Links are never followed; FIFOs, sockets and device nodes are never opened.

A `systemd-private-*` directory is only taken for one when it belongs to root with mode
0700, as systemd creates them. A directory that merely carries the name is treated as a
disguise, and so is anything in a real one beside its `tmp` directory (systemd puts
nothing else there). `/tmp/.X11-unix`, `.ICE-unix`, `.font-unix` and `.XIM-unix` are **not** skipped:
they are world-writable, legitimately hold nothing but sockets, and are a known hiding place.

### Bounds

Per tree: at most **4 levels** below the tree's root (**12 levels** inside a hidden or
disguised directory, so that one more level is not a hiding place there), **20,000
directory entries** and **2 seconds**. Of a single directory the first 5,000 entries are
examined; the rest is only listed (up to 500,000 names per tree), and of it the directories
and the files with a hidden or disguised name are still examined, so a `/tmp` holding tens
of thousands of session files does not hide `/tmp/.x` or `/tmp/kswapd0`. Other file systems
mounted inside a tree are not entered (AppImage and container mounts, `/dev/hugepages`, a
bind-mounted `/dev/termination-log`), with one exception: a memory file system (tmpfs,
ramfs) mounted inside a tree is walked like the tree itself, because mounting one over a
directory (`mount -t tmpfs none /dev/shm/.x`) is a way to keep files out of a scan that
stays on one file system. A hidden mount point of any other kind is mentioned in a note. Directories are read breadth-first, hidden and deceptively named
ones first, so a large ordinary tree cannot use up the budget before the places droppers
prefer were looked at. When a bound is hit, a note says which one and where (`spoor scan -v`). SHA-256 is computed only for reported files of up to 256 MiB.

## Severities

| Severity | When |
| --- | --- |
| Suspicious | An ELF **program or shared library** (recognised by its header, not by the mode bits or the name) in `/dev/shm` or the lock directory. |
| Suspicious | An ELF program or library in a temporary directory that is **hidden or disguised**: inside a hidden directory created directly in the temporary directory (`/tmp/.x/…`, `/var/tmp/.cache/…`); a hidden name (`.sshd`); a name or directory name with a space at the edge, of only dots (`...`, `". "`) or with invisible characters; a directory that imitates `systemd-private-*`; the name of a kernel thread (`kswapd0`, `kworkerds`, `kdevtmpfsi`, `[anything]`) or of a mining program (`xmrig…`, `kinsing`, `minerd`). Reported at once, however new the file is. |
| Suspicious | A **program** in a temporary directory that has the setuid/setgid bit, or lies directly in the temporary directory under the name of a system program (`/tmp/sshd`, `/var/tmp/bash`, `systemd`, `cron`, `httpd`, …). |
| Suspicious | A program in a temporary directory **owned by a service account** (a system account below `UID_MIN`, `nobody`, a systemd dynamic user: `www-data`, `apache`, `nginx`, `redis`, `postgres`, `mysql`, `tomcat`, …) that has been there for 30 minutes: the classic remains of a web-shell or database break-in. |
| Suspicious | A **script** (`#!` line) that downloads and runs something, opens a reverse shell, decodes and runs a base64 payload or starts a miner (the `download-exec`, `download-tmp-exec`, `reverse-shell`, `base64-exec` and `miner` rules of `internal/heur`), when it has an execute bit, or lies in `/dev/shm`, the lock directory, a hidden or disguised directory or under a hidden name. In those places a short file (up to 4 KiB) with such a command counts without the `#!` line too: droppers save a stage as a plain file and start it with `sh file`. Other scripts are not reported. |
| Suspicious | **Miner settings**, by content: a JSON file with a `"pools"` list and one of the keys only XMRig-style miners use (`donate-level`, `randomx`, `nicehash`, `rig-id`, `max-threads-hint`, …) or, when those were removed, a pool entry with `url` (host:port), `user`, `pass` and one of `keepalive`, `algo`, `coin`; or any text file with a mining pool address (`stratum+tcp://host:port`). |
| Suspicious | In `/dev`: an ELF file, a script, miner settings, any regular file inside a hidden directory, or a regular file whose name has a space at the edge, consists of dots or has invisible characters (`"/dev/ttyS0 "`). |
| Suspicious | A program or library placed in a real `systemd-private-*` directory beside its `tmp` directory. |
| Malicious | Any reported file whose SHA-256 is on the known-malware list. |
| Review | A program that has been lying in a temporary directory for 30 minutes with nothing else against it (owned by root or a person, plain name, not hidden). Several programs under the same top-level directory (an unpacked release, a build tree) are **one** finding. |
| Review | A regular file in `/dev` that is none of the above (`/dev/.udevdb-x`, `/dev/null` as a file). |

Evidence: path, owner (name), mode, size, modification time, how long the inode has been
unchanged, file type (`ELF program, x86-64, statically linked`), SHA-256, and `in_use`:
whether a running process has the file mapped right now (matched by device and inode, so a
container's `/tmp/x` is not confused with the host's). `in_use` is information only; it
needs a running system and root, says so otherwise, and never changes the grade. The
fingerprint covers hash, size, mode and owner, so an accepted file that changes is reported
again. The command to check quotes the path for the shell; a name with control or invisible
characters is written with escapes (`$'/tmp/x\x1b[2K'`, understood by bash, zsh and ksh), so
that a file name cannot send control sequences to the terminal of whoever reads the report. Under one top-level entry at most 5 Suspicious files are reported one by one; the
rest are summed up in one finding.

## Why these rules: what was measured

The naive rule "an ELF file in /tmp" is useless on a real server. Measured in a `debian:12`
container (aarch64) running, as a service account, a Java program that loads sqlite-jdbc,
snappy-java, JNA, zstd-jni, lz4-java, rocksdbjni, netty (epoll and tcnative), jansi and
leveldbjni; `pip install` with source builds (markupsafe, pyyaml) and binary wheels (numpy,
ruff, cmake, ninja); a PyInstaller one-file program; `go build`, `go run`, `go test`; and
`npm install` (esbuild, better-sqlite3, sharp, bcrypt, @swc/core, sqlite3 built from source):

| Source | ELF files that appeared in `/tmp` | What they are |
| --- | ---: | --- |
| Java (JNI extraction) | 14 | all shared libraries, owned by the service account, mode 644–755, directly in `/tmp`; some stay after the JVM ends |
| PyInstaller (`/tmp/_MEI…`) | 102 | all shared libraries, there while the program runs |
| pip | 50 | 39 shared libraries and 11 object files, gone when pip ends |
| go | 2 | static programs in `/tmp/go-build…`, gone when go ends |
| npm | 0 | — |

Three rules follow, none of which trusts a name or a path:

1. **Libraries are told from programs by the ELF header.** Every library above is a shared
   object without an interpreter (`PT_INTERP`) and without the PIE flag, and it either
   needs other libraries (`DT_NEEDED`) or has no entry address (of the 77 present at the
   end of the run: 73 and 4). A third sign was needed for other architectures: of 203
   libraries taken from 17 Java packages (sqlite-jdbc, snappy, JNA,
   jffi, zstd, lz4, rocksdb, netty epoll and tcnative, leveldbjni, jansi, conscrypt,
   lmdbjava, commons-crypto, grpc-netty-shaded, duckdb, openblas) and from the x86-64
   wheels of numpy, cryptography, pillow, lxml, psycopg2 and grpcio, covering x86-64, x86,
   aarch64, ARM, PowerPC, s390x, RISC-V, MIPS and LoongArch, two small numpy modules for
   x86-64 need no library at all and have an entry address. They do import symbols, as
   every library imports or exports some, while a program that runs without a loader
   (static PIE) has an empty dynamic symbol table. With that sign all 203 are recognised
   as libraries, and `ls`, `perl`, a Go program, a Rust program (`ruff`), `node_exporter`
   and a `gcc -static-pie` program as programs. The entry address alone tells nothing: prebuilt JNI libraries
   have one (the linker points it at the start of the code), libraries built by the
   distribution have 0. Programs differ in at least one point: executables and Go programs
   are `ET_EXEC` or have an interpreter, static PIE programs carry the PIE flag and need no
   library, UPX-packed programs have no dynamic section. A library cannot run by itself;
   what makes one run (`/etc/ld.so.preload`, `LD_PRELOAD` in a unit or shell file) is
   covered by [ld-preload](../ld-preload/README.md) and the checks of those places. So a
   plainly named library in a temporary directory is not reported, whoever owns it. It
   **is** reported in `/dev/shm`, in a hidden directory and under a disguised name.
2. **Dormant means 30 minutes.** A plainly named program is reported only when its inode
   has not changed for 30 minutes. Build tools (go, cargo, pip, initramfs generators) create
   and delete programs within minutes; an implant stays. The inode change time is used
   because, unlike the modification time, it cannot be set back with `touch`. A program
   that is kept "new" by touching it needs something running to do so, and a program
   running from `/tmp` is what proc-location reports. The waiting period does **not** apply
   to anything hidden, disguised, setuid, in `/dev/shm`, the lock directory or `/dev`. A
   note counts the programs that were skipped for being new.
3. **Only a hidden directory created directly in the temporary directory counts as
   hidden.** That is what droppers do (`/tmp/.x`, `/dev/shm/.x`, `/var/tmp/.cache`). Hidden
   directories deeper inside a visible tree are what build systems and Python packages make
   (`src/.libs`, `.venv`, `numpy/.libs`); programs in them fall under the Review rule.
   Likewise the name of a system program raises the grade only for a file lying directly
   in the temporary directory: a source tree of OpenSSH or nginx built under `/tmp`
   contains `sshd` and `nginx`.

Results with these rules:

| System | Suspicious | Review |
| --- | ---: | ---: |
| `debian:12`, `ubuntu:24.04`, `rockylinux:9`, `almalinux:9`, clean | 0 | 0 |
| the same with the typical server packages installed and running | 0 | 0 |
| the development container above: 8 scans while pip, go and npm were building, and with the JVM, the PyInstaller program and two `go run` programs running | 0 | 0 |
| the same half an hour later, programs still running | 1 | 3 |
| a second `debian:12` container with nginx, PHP-FPM, MariaDB, PostgreSQL, Redis, cron and sshd running, a JVM with JNI libraries as a service account (and one killed, its libraries left behind), a PyInstaller program, `go run`, a pip venv and an npm project in `/tmp`, a C build in `/var/tmp`, tmux, screen, ssh-agent, and eleven well-known installer scripts saved with an execute bit (get.docker.com, k3s, rustup, nvm, tailscale, netdata, ollama, Homebrew, bun, helm, nodesource): at once | 0 | 0 |
| the same 31 minutes later (`go run` program, unpacked `node_exporter`, `t.out`, `venv/bin/ruff`, `hiredis-test`) | 0 | 5 |
| a developer's server (Ubuntu, 73 entries in `/tmp` including Go and npm caches and Maven repositories), not root | 0 | 1 |

The four findings of the fourth row are what the rules are meant to show: a `go run`
program that a service account (`jenkins`) has been running out of `/tmp` for half an hour
(Suspicious; proc-location reports the same process), the same started by root (Review), a
`node_exporter` release unpacked in `/tmp` and a compiled `a.out` in `/var/tmp` (Review).
The one finding of the last row is a downloaded `shellcheck` binary in `/tmp/sc`.

## Common false positives

- **Review: something you downloaded or built.** An unpacked release (`node_exporter`,
  `awscliv2`), an installer, an interrupted build. Delete it, move it to `/usr/local/bin`,
  or `spoor accept` it.
- **A service whose home or temporary directory is a temporary directory.** With
  `HOME=/tmp`, tools create `/tmp/.cache`, `/tmp/.cargo`, `/tmp/.dotnet`, `/tmp/.net` and
  keep programs and libraries there; with `-Djava.io.tmpdir=/dev/shm` a Java program
  unpacks its libraries into `/dev/shm`. These look exactly like a dropper's directory and
  are reported as Suspicious; give the service a real home or temporary directory, or
  accept the findings.
- **A CI or build service that runs as a system account** (`jenkins`, `gitlab-runner`) and
  leaves a program in `/tmp` for more than 30 minutes: an integration test still running,
  or a build that was killed.
- **A script you downloaded** that pipes another download into a shell (many install
  instructions do) and has an execute bit.
- **A copy of a system program** made for testing (`cp /bin/bash /tmp/bash`).
- **`/dev/null` as a regular file** on an offline disk: a script wrote to it before `/dev`
  was mounted. Harmless, but the content may be worth a look.
- **Test data of security tools** that contains mining pool addresses.

LXC's `/dev/.lxc-boot-id` is not reported: it is recognised by content (one UUID, owned by
root, not writable by others, not executable), not by name.

## Limits

- Not root: other users' private directories (`systemd-private-*`, other `/run/user/*`)
  cannot be read; a note says how many. `in_use` then only knows your own processes.
- `--root` on a detached disk: `/dev`, `/dev/shm` and `/run` are whatever is on the disk
  itself (normally empty; files hidden under the mount points show up here and only here).
  `in_use` says "not checked". On a copy made with `cp` or `rsync` (not a disk image) every
  file's change time is the time of the copy, so plainly named programs count as new for
  the first 30 minutes; a note says how many.
- A program built on purpose to look like a library (a static PIE with the PIE flag removed
  and a made-up `DT_NEEDED` or symbol) passes rule 1 when it has a plain name in a plain directory of
  `/tmp`. It is still reported when hidden, disguised or in `/dev/shm`, and when it runs.
- A plainly named program dropped by root or a person less than 30 minutes before the scan
  is reported by the next scan, not this one.
- Files deeper than 4 levels in a visible tree (`/tmp/a/b/c/d/e/x`) and files in trees with
  more than 20,000 entries are not reached; the notes say when a bound was hit and where.
  Programs in directories hidden inside a visible tree (`/tmp/build/.x/`) get the Review
  rule, unless their own name is hidden or disguised.
- Scripts are judged by the command patterns of `internal/heur`, line by line. A bot written
  in Perl, Python or PHP that contains none of them (an IRC bot, a scanner) is not reported
  by this check, wherever it lies; neither are archives.
- Miner settings without a `pools` list and without a `stratum+…://` address (a flat
  `{"url": "host:port", "user": …}` file of other miners) are not recognised.

## How to verify by hand

```sh
ls -la /dev/shm/.x/kswapd0                 # owner, mode, date
file /dev/shm/.x/kswapd0                   # what kind of file
sha256sum /dev/shm/.x/kswapd0              # look the hash up (VirusTotal, MalwareBazaar)
sudo ls -la /proc/*/exe 2>/dev/null | grep /dev/shm    # is anything running from there?
sudo find /tmp /var/tmp /dev/shm -xdev -maxdepth 4 -type f -exec file {} + | grep ELF
sudo find /dev -xdev -type f               # regular files among the devices
```

If you do not know the file: do not run it. Save a copy for analysis, find out how it got
there (web server and SSH logs around the file's date, the owner account), then remove it
and what starts it (cron, systemd units, shell start files: see the other checks).
