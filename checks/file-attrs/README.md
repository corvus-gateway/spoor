# file-attrs

Looks for files and directories **locked with the immutable or append-only
flag** (`chattr +i`, `chattr +a`) in the places intruders protect, and for
the tools that would unlock them (**`chattr`, `lsattr`**) being missing,
replaced or hidden under another name.

ATT&CK: [T1222.002](https://attack.mitre.org/techniques/T1222/002/) (File and
Directory Permissions Modification: Linux and Mac),
[T1562.001](https://attack.mitre.org/techniques/T1562/001/) (Impair Defenses:
Disable or Modify Tools).

Cron-miner droppers (Kinsing, TeamTNT, 8220, Outlaw, perfctl and most of
their relatives) run `chattr +i` (or `+a`, `+ia`) on their cron files,
`/root/.ssh/authorized_keys`, `/etc/ld.so.preload`, their programs and
sometimes `/etc/passwd`, `/etc/shadow`, `/etc/resolv.conf` and `/etc/hosts`.
The administrator who finds the cron job and deletes it gets `Operation not
permitted`, as root. Many of them also delete, rename or replace `chattr`
and `lsattr` (and `curl`, `wget`, `ps`, `top`, `ss`, `netstat`, to lock out
competing malware), keeping a copy of `chattr` under a name only they know.

The flag is stored in the inode, not in the file: no other check sees it.
The other checks only match the text `chattr +i` in command lines.

## What it reads

The inode flags, with the `FS_IOC_GETFLAGS` ioctl (what `lsattr` uses), of
regular files and directories only. Each is opened read-only with
`O_NONBLOCK|O_NOFOLLOW`; symbolic links are resolved inside the scanned root
and never followed out of it; FIFOs, sockets, devices and everything under
`/proc`, `/sys` and `/dev` (except `/dev/shm`) are not touched. One ioctl per
path, no file content is read unless a flag is found.

The list is wide on purpose: droppers do not only lock cron files. The
"sysupdate" miners keep `/etc/sysupdate`, `/etc/networkservice`,
`/etc/config.json` and `/etc/update.sh` locked in `/etc`; Kinsing locks the
library it names in `/etc/ld.so.preload` (`/etc/libsystem.so`); Outlaw works
from `~/.configrc5`; perfctl from `~/.config/cron/perfcc`,
`/usr/bin/perfcc` and `/usr/lib/libgcwrap.so`.

| Place | Paths |
| --- | --- |
| Cron | `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, `/var/spool/cron`, `/var/spool/cron/crontabs`, `/var/spool/cron/tabs`, `/var/spool/at`, `/var/spool/cron/atjobs`: the directories and their files |
| SSH | `.ssh` and every file in it (`authorized_keys`, a key file under another name, `rc`) in every home directory |
| Dynamic linker | `/etc/ld.so.preload` and every library it names, wherever it lies |
| systemd | `/etc/systemd/system`, `/etc/systemd/user`, `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`, `/lib/systemd/system`, `/usr/lib/systemd/user`, `~/.config/systemd/user`: the directories, unit files and drop-ins |
| Shell start files | `/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `/etc/bashrc`, `/etc/environment`, `/etc/zsh/zshrc`, `/etc/zshrc`, and `.bashrc`, `.bash_profile`, `.bash_login`, `.profile`, `.bash_logout`, `.zshrc`, `.zprofile`, `.zshenv`, `.zlogin`, `.cshrc`, `.tcshrc` in every home directory |
| Boot scripts | `/etc/rc.local`, `/etc/rc.d/rc.local`, `/etc/init.d/*`, `/etc/rc.d/init.d/*` |
| Accounts and sudo | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*` |
| Other configuration | `/etc/resolv.conf`, `/etc/hosts`, `/etc/pam.conf`, `/etc/pam.d/*`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*` |
| Temporary directories | `/tmp`, `/var/tmp`, `/dev/shm`, 6 levels deep |
| System programs | every entry of `/usr/bin` and `/usr/sbin` (and `/bin`, `/sbin` where they are not links) |
| Local programs | `/usr/local/bin`, `/usr/local/sbin` (2 levels), `/opt` (3 levels) |
| The rest of `/etc` | 2 levels deep |
| Home directories | every home directory from `/etc/passwd`, `/root` and the directories in `/home`, 3 levels deep, at most 2000 entries each (name order, so hidden directories come first) |
| System directories | the entries (one level) of `/usr/lib`, `/usr/lib64`, `/usr/lib32`, `/lib`, `/lib64`, `/usr/lib/<arch>-linux-gnu`, `/usr/lib/systemd`, `/usr/libexec`, `/usr/local/lib`, `/usr/local`, `/usr/share`, `/var/lib` and of `/` (not `/` itself: image-based systems lock it) |
| Running programs | the program file of every running process of the scanned system (not of containers), when it lies in none of the places above; only on a live scan |

Then, through the package database (dpkg, rpm; the system's own `dpkg` and
`rpm` are never run):

- `chattr` and `lsattr`: does the file the package lists exist, is it an
  ELF program, does its hash match the package's, can it be run;
- `curl`, `wget`, `ps`, `top`, `ss`, `netstat`: does the packaged file
  exist, and is it still a program;
- every regular file of 1 KiB to 4 MiB in `/usr/bin`, `/usr/sbin`, `/bin`,
  `/sbin`, `/usr/local/bin` and `/usr/local/sbin` that **no package
  installed** and that is not called `chattr`: is it an ELF file whose hash
  equals the packaged `chattr`, or which contains `chattr`'s usage line
  (``Usage: %s [-pRVf] [-+=aAcCdDeijPsStTuFx]``, any version's letters).

Bounded: at most 20000 entries per walked tree, 2000 per home directory,
20000 in all home directories together and 60000 paths in total; at most
200 entries of a locked directory are compared with their packages; at most
3000 files are compared with `chattr`; at most 100 findings. A tree that was
cut short is named in a note. On a typical server this is a few thousand
ioctls (15 to 45 ms measured on the four clean and server images);
with 200000 files in `/tmp`, 100000 in a home directory and 24000 paths
read it took 0.26 s.

**Without root** the ioctl still works for every file the user may open;
the ones that could not be opened (`/etc/shadow`, `/root`, root's crontab)
are counted and named in a note. They are never treated as "not locked".

**Offline disk (`--root /mnt/disk`)**: supported. The flags are read from
the mounted file system exactly as on a live system (ext4, xfs, btrfs,
f2fs; tmpfs since Linux 6.0; overlayfs on current kernels). When the files
are a copy rather than the disk (an extracted archive, an image whose file
system has no inode flags, NFS), the flags are gone or cannot be read: the
check says so in a note ("do not report inode flags") and still looks at
`chattr` and `lsattr`.

The watcher re-runs the check when a cron file, `authorized_keys`,
`/etc/ld.so.preload`, a unit in `/etc/systemd/system`, `/etc/profile.d`,
`/etc/init.d` or `/etc/rc.local` changes. Setting the flag raises no file
event by itself, but droppers set it right after writing the file.

## What it reports

One finding per locked path (key `attr:<path>`). When more than 5 entries of
one directory are locked at the same grade (`chattr -R +i /etc/cron.d`),
they are reported as one finding for the directory (`attr-dir:<dir>:...`)
whose title names the first three.
Locked account and sudo files are reported together as one finding
(`account-files`).

| Finding | Severity | Why |
| --- | --- | --- |
| A cron file or directory, a file in `.ssh` or `.ssh` itself, `/etc/ld.so.preload` or a library it names, a systemd unit or unit directory, a shell start file of root (or of another UID 0 account) or of the system, a boot script is locked | Suspicious | Someone made a file that starts programs or lets people in impossible to change or delete. No package does that; droppers do, so that cleanup fails. |
| The same, but the file is byte for byte what its package installed; or a directory that holds nothing but such files (or nothing) | Review | The lock protects nothing an intruder wrote; usually part of a hardening tool locking a whole directory. Decided by the package's recorded hash, never by the file's name. One file of another origin in the directory, or one changed in place, and the directory is Suspicious again. |
| A shell start file of an account other than root is locked | Review | A common recipe for restricted (rbash, SFTP-only) accounts. Only root can set the flag, and a dropper with root locks root's files. |
| A compiled program or library (ELF) in `/etc` that no package installed, or that differs from its package, is locked | Suspicious | `/etc` holds configuration. A locked program there is a miner's layout (`/etc/sysupdate`, `/etc/libsystem.so`). |
| Another file or directory in `/etc` is locked | Review | Miners lock their configuration and scripts there; administrators and hardening tools lock configuration files. |
| A compiled program (ELF) in a home directory, `/root` included, is locked | Suspicious | Only root can set the flag and packages install nothing in home directories (Outlaw's `~/.configrc5/a/kswapd0`, perfctl's `~/.config/cron/perfcc`). |
| A script (execute bit) or a directory in a home directory is locked | Review | Unusual, and not the account's own doing; a person should look once. |
| Another file in a home directory is locked | Info | Listed, so that a new one shows up in the watcher. |
| A program or library in `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/usr/share`, `/var/lib`, `/` (one level) that no package installed, or that differs from its package, is locked | Suspicious | A dropped or replaced system file that was locked against removal (`/usr/lib/libgcwrap.so`, `/usr/lib/systemd/systemd-udeved`). |
| Another entry there is locked | Review | Packages never set the flag; a few hardening scripts do. |
| The program of a running process, in a place not listed above, is locked | Suspicious | It runs now and cannot be deleted. Review when it is an unchanged package file or lies under `/opt` or `/usr/local` (the grade of a locked program there). |
| A program (execute bit or ELF) in `/tmp`, `/var/tmp`, `/dev/shm` is locked | Suspicious | Nothing locks files in a temporary directory in normal operation. |
| Another file or directory in a temporary directory is locked | Review | Unusual, but not a program. |
| A program in `/usr/bin` or `/usr/sbin` that no package installed, or that differs from its package, is locked | Suspicious | A dropped or replaced system program that was locked against removal or reinstallation. |
| A packaged, unchanged program in `/usr/bin` or `/usr/sbin`, or the directory itself, is locked | Review | Packages never set the flag (the file could not be updated); a few hardening scripts lock `su` or `passwd`. Also the grade when there is no package database. |
| `/etc/passwd`, `shadow`, `group`, `gshadow`, `sudoers`, `sudoers.d/*` are locked (one finding for all) | Review | Some hardening guides recommend it; intruders do it after adding an account or sudo rule of their own. |
| `/etc/hosts`, a PAM file, `sshd_config` is locked | Review | Locked by intruders after changing them; by some administrators as hardening. |
| `/etc/resolv.conf` is locked | Info | Very often done on purpose so that DHCP does not rewrite the DNS servers. Raised to **Review** when something else is locked at Suspicious in the same scan. |
| A program in `/usr/local/bin`, `/usr/local/sbin`, `/opt` is locked | Review | Intruders lock their programs; some hosting panels and security agents lock their own. |
| Another file there is locked | Info | Listed, so that a new one shows up in the watcher. |
| `chattr` or `lsattr` is missing although its package is installed, is empty or not an ELF program, differs from the package's copy, or lost its execute permission | Suspicious | The tools that lift and show the lock were taken away. (`pkg-tampered` may report a changed `chattr` too, as a changed package file.) |
| A copy of `chattr` under another name that no package installed (`/usr/bin/ttrhc`, `/usr/bin/chattr.bak`) | Suspicious | Droppers keep `chattr` under a name only they know. Review when there is no package database. |
| `curl`, `wget`, `ps`, `top`, `ss` or `netstat` was replaced by a file that is not a program (empty, a script) | Suspicious | Droppers replace them with stubs to lock out competitors and hide from the administrator. A changed file that is still a program is left to `pkg-tampered`. |
| One of them is missing although its package is installed | Review | Renamed or deleted by a dropper; also removed by hand on trimmed images. |

Evidence: `flags` (`i`, `a` or `ia`), `mode`, `size`, `modified`, `type`
(`program`), `package` (`none`, `<name> (unchanged)`, `<name> (content
changed)`); for folded findings `count` and `entries`; for tools `package`,
`expected`/`actual` hash; for copies `match` (how it was recognised) and
`sha256`.

Every finding says how to unlock the file (`chattr -ia <path>`) as
information only. spoor never changes anything.

The fingerprint is the flags, size and modification time, so an accepted
lock is reported again when the file behind it was changed (which needs
unlocking it first).

## Common false positives

- **Hardening by hand or by guide** (`chattr +i /etc/passwd /etc/shadow
  /etc/group /etc/gshadow /etc/sudoers`): one Review finding for all of
  them. Measured with real flags on Debian 12 and Alma 9 file trees: one
  Review (`account-files`) and one Info (`resolv.conf`).
- **`chattr +i /etc/resolv.conf`** alone: Info.
- **"System hardening" switches of hosting panels** that lock cron
  directories, `/etc/profile`, `/etc/init.d`, `sshd_config`, `/etc/fstab`,
  `/etc/sysctl.conf`: packaged, unchanged files and directories that hold
  only such files are Review, and so are plain configuration files; files
  in the persistence places that the administrator or the panel wrote (and
  files whose package records no hash, such as Debian's `/etc/profile`)
  are Suspicious, because that is exactly what a dropper's lock looks
  like. Accept them once (`spoor accept <ID>`); they come back when the
  file changes. Measured with real flags on the Alma 9 server tree
  (account files, `/etc/crontab`, `/etc/profile`, `/etc/bashrc`,
  `sshd_config`, `fstab`, `sysctl.conf`, `services`, `chattr -R +i
  /etc/cron.d /etc/cron.daily`, `/usr/bin/su`, `/usr/bin`, a restricted
  user's `.bash_profile`, a panel's program and licence file under
  `/opt`): 9 Review, 2 Info, 0 Suspicious.
- **Restricted accounts** whose `.bash_profile` or `.bashrc` root locked:
  Review.
- **Panels and security agents locking their own files** under `/opt` or
  `/usr/local`: Review for programs (also when they are running), Info for
  data. Web roots (`.user.ini` locked by panels) are not looked at, unless
  a web root is the home directory of an account (`/var/www`), where a
  locked plain file is Info.
- **Append-only logs** (`chattr +a /var/log/messages`): `/var/log` is not
  looked at.
- **Containers**: Docker and overlayfs do not set the flags; image layers
  carry none.

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
typical server packages installed (openssh-server, cron, sudo, nginx,
php-fpm, mariadb, fail2ban, postfix, rsyslog, certbot,
unattended-upgrades/dnf-automatic), the check reports nothing, not even
Info.

## Limits

- An intruder with root can unlock a file as easily as lock it; a lock is a
  trace only while it is there.
- A copy of `chattr` larger than 4 MiB, packed, or outside the six program
  directories is not recognised; nor is a dropper's own tool that sets the
  flag through the ioctl without being `chattr`.
- A locked file outside the places listed above (a web root, deeper levels
  of `/var/lib`, `/usr/lib` or `/usr/share`, `/srv`, `/var/cache`) is found
  only when a process is running from it, and only on a live scan.
- A directory with more entries than the bounds is cut short in name order;
  a file hidden behind 20000 others in `/tmp` is not read (the note says
  the tree was cut short).
- Programs of containers are not looked at (their paths are not paths of
  the scanned system).
- A kernel rootkit can hide the flag from the ioctl like anything else.

## Verify by hand

```sh
lsattr -d /etc/cron.d/sysupdate     # an "i" or "a" in the flags column = locked
lsattr -a /etc/cron.d /var/spool/cron /root/.ssh
cat /etc/cron.d/sysupdate           # read it before unlocking
ls -l /usr/bin/chattr /usr/bin/lsattr
dpkg --verify e2fsprogs             # Debian/Ubuntu; rpm -V e2fsprogs on Rocky/Alma
```

If `chattr` or `lsattr` is missing or broken, reinstall it first
(`apt-get install --reinstall e2fsprogs`, `dnf reinstall e2fsprogs`), or use
the renamed copy spoor found. Then `chattr -ia <file>` unlocks the file so it
can be removed. A lock you did not set means someone had root on this
server: look at what the locked file contains and at the other findings
before cleaning up.
