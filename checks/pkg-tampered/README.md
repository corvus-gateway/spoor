# pkg-tampered — package files changed from their recorded hash

**ATT&CK:** T1554 (Compromise Host Software Binary)
**Tier:** daily (hashes thousands of files; runs in `spoor scan` and the daily timer)

## What it looks at

When the package manager installs a file it records a hash of it (dpkg:
`/var/lib/dpkg/info/*.md5sums`; rpm: the file digests in the rpm database;
apk: the installed database). This check re-hashes the security-relevant
files and compares:

- everything a package installed below `/usr/bin`, `/usr/sbin`, `/bin`,
  `/sbin` and `/usr/libexec`;
- private daemon programs in `/usr/lib/openssh/` (e.g. `sshd-session`) and
  `/usr/lib/systemd/systemd*`;
- shared libraries (`*.so`, `*.so.*`) anywhere below `/usr/lib*` and `/lib*`,
  which includes PAM modules (`.../security/pam_*.so`);
- packaged files with an execute bit anywhere below `/usr/lib*` and `/lib*`:
  private helpers of privileged daemons live there
  (`dbus-daemon-launch-helper`, `polkitd`, apt's download methods,
  `ssh-keysign` on Red Hat systems).

Kernel modules and firmware are left out (large, and covered elsewhere).
Files larger than 1 GiB are not hashed (noted): no packaged program is that
big, and hashing it would stall the scan.

Paths are canonicalized (on a merged-/usr system `/bin/ls` and `/usr/bin/ls`
are the same file and checked once). Hashing runs on `Workers` goroutines
and stops when the scan is cancelled.

Skipped on purpose:

- configuration files (dpkg conffiles, rpm `%config`): admins edit them;
- rpm `%ghost` files and entries with no recorded digest;
- files the package lists but which are missing (recorded as a note);
- files that cannot be read (noted, never reported as changed).

The package database is read directly from its files; the system's own
`dpkg`/`rpm` programs are never run, because an intruder may have replaced
them too. If no supported package database is found the check does nothing
and leaves a note.

## Severities

| Severity | When |
|---|---|
| Suspicious | A program or library differs from the recorded hash. Replacing `ps`, `ls`, `netstat`, `sshd` or `pam_unix.so` with a trojaned copy is a classic rootkit and password-stealing technique, and a normally run server rarely has changed package binaries. |
| Malicious | As above, and the file's SHA-256 is on a known-malware list. |

At most 100 findings are reported (a broken upgrade can change hundreds of
files; a note says how many there were).

Evidence: package, algorithm, expected and actual digest, SHA-256, size and
modification time. The fingerprint is the actual digest, so an accepted
finding is reported again if the file changes once more.

## Common false positives

- A package upgrade that was interrupted (files of the new version on disk,
  database still describing the old one, or the reverse).
- An administrator hot-fixing a binary or library by hand, or locally
  rebuilt software installed over the packaged copy.
- `prelink` on old Red Hat systems rewrites libraries and binaries.
- rpm multilib systems where both the 32-bit and 64-bit package of a library
  are installed and share a path (rare on servers).

## How to verify by hand

```sh
# Debian/Ubuntu
sudo dpkg -V <package>          # lists changed files ("5" = checksum differs)
ls -l /path/to/file
# Red Hat family
sudo rpm -V <package>           # "S.5....T." = size, digest, time differ
# If in doubt, compare with a fresh copy from the mirror:
apt-get download <package> && dpkg-deb -x <package>.deb /tmp/x && sha256sum /tmp/x/usr/bin/<file> /usr/bin/<file>
```

Keep in mind that the local `dpkg`/`rpm` programs may themselves be changed
on a compromised host; checking from a rescue system (`spoor scan --root`)
is more trustworthy. Reinstalling the package (`apt-get install --reinstall
<pkg>` / `dnf reinstall <pkg>`) restores the original file.
