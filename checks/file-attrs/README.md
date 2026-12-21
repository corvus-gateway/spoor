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

| Place | Paths |
| --- | --- |
| Cron | `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, `/var/spool/cron`, `/var/spool/cron/crontabs`, `/var/spool/cron/tabs`: the directories and their files |
| SSH keys | `.ssh`, `.ssh/authorized_keys` and `.ssh/authorized_keys2` in every home directory |
| Dynamic linker | `/etc/ld.so.preload` |
| systemd | `/etc/systemd/system`, `/etc/systemd/user`, `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`, `/lib/systemd/system`, `/usr/lib/systemd/user`: the directories, unit files and drop-ins |
| Shell start files | `/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `/etc/bashrc`, `/etc/environment`, `/etc/zsh/zshrc`, `/etc/zshrc`, and `.bashrc`, `.bash_profile`, `.bash_login`, `.profile`, `.bash_logout`, `.zshrc`, `.zprofile`, `.zshenv`, `.zlogin`, `.cshrc`, `.tcshrc` in every home directory |
| Boot scripts | `/etc/rc.local`, `/etc/rc.d/rc.local`, `/etc/init.d/*`, `/etc/rc.d/init.d/*` |
| Accounts and sudo | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*` |
| Other configuration | `/etc/resolv.conf`, `/etc/hosts`, `/etc/pam.conf`, `/etc/pam.d/*`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*` |
| Temporary directories | `/tmp`, `/var/tmp`, `/dev/shm`, 3 levels deep |
| System programs | every entry of `/usr/bin` and `/usr/sbin` (and `/bin`, `/sbin` where they are not links) |
| Local programs | `/usr/local/bin`, `/usr/local/sbin` (2 levels), `/opt` and `/root` (3 levels) |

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

Bounded: at most 5000 entries per walked tree and 60000 paths in total; at
most 3000 files compared with `chattr`; at most 100 findings. On a typical
server this is a few thousand ioctls and well under a second.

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
they are reported as one finding for the directory (`attr-dir:<dir>:...`).
Locked account and sudo files are reported together as one finding
(`account-files`).

| Finding | Severity | Why |
| --- | --- | --- |
| A cron file or directory, `authorized_keys` or `.ssh`, `/etc/ld.so.preload`, a systemd unit or unit directory, a shell start file, a boot script is locked | Suspicious | Someone made a file that starts programs or lets people in impossible to change or delete. No package does that; droppers do, so that cleanup fails. |
| The same, but the file is byte for byte what its package installed | Review | The lock protects nothing an intruder wrote; usually part of a hardening tool locking a whole directory. Decided by the package's recorded hash, never by the file's name. |
| A program (execute bit or ELF) in `/tmp`, `/var/tmp`, `/dev/shm` is locked | Suspicious | Nothing locks files in a temporary directory in normal operation. |
| Another file or directory in a temporary directory is locked | Review | Unusual, but not a program. |
| A program in `/usr/bin` or `/usr/sbin` that no package installed, or that differs from its package, is locked | Suspicious | A dropped or replaced system program that was locked against removal or reinstallation. |
| A packaged, unchanged program in `/usr/bin` or `/usr/sbin`, or the directory itself, is locked | Review | Packages never set the flag (the file could not be updated); a few hardening scripts lock `su` or `passwd`. Also the grade when there is no package database. |
| `/etc/passwd`, `shadow`, `group`, `gshadow`, `sudoers`, `sudoers.d/*` are locked (one finding for all) | Review | Some hardening guides recommend it; intruders do it after adding an account or sudo rule of their own. |
| `/etc/hosts`, a PAM file, `sshd_config` is locked | Review | Locked by intruders after changing them; by some administrators as hardening. |
| `/etc/resolv.conf` is locked | Info | Very often done on purpose so that DHCP does not rewrite the DNS servers. Raised to **Review** when something else is locked at Suspicious in the same scan. |
| A program in `/usr/local/bin`, `/usr/local/sbin`, `/opt`, `/root` is locked | Review | Intruders lock their programs; some hosting panels and security agents lock their own. |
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
  directories, `/etc/profile`, `/etc/init.d`, `sshd_config`: packaged,
  unchanged files are Review; files the administrator or the panel wrote
  (and files whose package records no hash, such as Debian's
  `/etc/profile`) are Suspicious, because that is exactly what a dropper's
  lock looks like. Accept them once (`spoor accept <ID>`); they come back
  when the file changes.
- **Panels and security agents locking their own files** under `/opt` or
  `/usr/local`: Review for programs, Info for data. Web roots (`.user.ini`
  locked by panels) are not looked at.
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
- A locked file outside the places listed above (a web root, `/var/lib`,
  `/home/*` beyond `.ssh` and start files) is not looked for.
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
