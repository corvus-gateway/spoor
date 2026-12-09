# sshd-config

Checks OpenSSH server settings that intruders change to keep or widen
access.

ATT&CK: [T1098.004](https://attack.mitre.org/techniques/T1098/004/) (Account
Manipulation: SSH Authorized Keys).

## How the file is read

`/etc/ssh/sshd_config` is parsed like sshd does: keywords are
case-insensitive, `Keyword=value` is accepted, quotes and unquoted `#`
comments are handled, and `Include` is followed (globs, relative paths are
relative to `/etc/ssh`, nesting limited to 16 levels, at most 256 files,
loops detected). Files up to 16 MB are read; sshd reads files of any size,
so a larger (padded) file is reported instead of skipped. For
global options the **first** value wins. Options inside `Match` blocks are
reported with "inside Match &lt;condition&gt;"; a `Match` block in an
included file ends with that file. The parser is also used by the ssh-keys
check. The sshd binary itself is covered by `pkg-tampered`, not here.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| `PermitEmptyPasswords yes` | Suspicious | With an account without password, anyone can log in. |
| `AuthorizedKeysFile` other than `.ssh/authorized_keys` / `.ssh/authorized_keys2` | Review | Extra key locations are easy to overlook. |
| ... pointing into `/tmp`, `/var/tmp`, `/dev/shm`, a hidden directory, or a world-writable directory | Suspicious | |
| `AuthorizedKeysCommand` / `AuthorizedPrincipalsCommand` | Review | That program decides who may log in. |
| ... in a temporary or hidden path, matching a strong heuristic, or not owned by any package (outside `/usr/local` and `/opt`) | Suspicious | |
| `PermitUserEnvironment` enabled | Review | Lets `environment=`/`~/.ssh/environment` set `LD_PRELOAD`. |
| `PermitRootLogin yes` with a password login possible and a usable root password | Review | Root's password can be guessed over the network. A password login is possible when `PasswordAuthentication` is on, or `KbdInteractiveAuthentication` is on together with `UsePAM yes` (PAM asks for the same password), unless `AuthenticationMethods` requires `publickey`. |
| `PermitRootLogin yes` when only keys can work | Info | |
| An `Include`d file outside `/etc/ssh` that no package owns | Review | Settings hidden outside the usual place. RHEL's crypto-policies include is package-owned and not reported. |
| ... or an included file in a temporary or hidden location (also a hidden file inside `/etc/ssh`) | Suspicious | |
| `TrustedUserCAKeys` | Review | Whoever holds that CA's private key can sign certificates that log in. Suspicious when the CA file is in a temporary, hidden or world-writable place. |
| `ForceCommand` or `Subsystem` running a program from a temporary or hidden place, or matching a strong heuristic (reverse shell, download-and-run) | Suspicious | Normal values (`internal-sftp`, `sftp-server`, site scripts) are not reported. |
| `/etc/ssh/sshrc` exists | Review | sshd runs it at every SSH login; no distribution ships it. Suspicious when a line runs something from a temporary or hidden place or matches a strong heuristic. ATT&CK T1546 is added to this finding. |
| A config file larger than 16 MB | Suspicious | Padding to hide a setting. More than 256 included files: Review. |
| A config file owned by non-root or writable by group/others | Suspicious | Whoever edits it controls SSH logins. |
| Files in `sshd_config.d` not installed by a package | Info | Listing, so new drop-ins are noticed (cloud-init's `50-cloud-init.conf`, AlmaLinux's `25-permitrootlogin.conf`). Skipped when no package database is found. |
| Ports (`Port`, `ListenAddress`) | Info | Listing, so a second port is noticed. |

## Common false positives

- Central key management (`AuthorizedKeysFile /etc/ssh/authorized_keys/%u`).
- sssd, Google guest agent, EC2 Instance Connect or Vault/LDAP key lookups
  via `AuthorizedKeysCommand`.
- Hosting images that set `PermitRootLogin yes`.
- An organisation's SSH certificate authority (`TrustedUserCAKeys`).
- `/etc/ssh/sshrc` with the X11 `xauth` snippet from the sshd manual.

Paths in the "check" commands are shell-quoted, and control characters in
anything taken from the files are replaced, so a file name chosen by an
intruder cannot run as a command or rewrite the terminal.

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 (with openssh-server)
the check reports only Info items.

## Verify by hand

```sh
sudo sshd -T                 # effective settings
sudo sshd -T -C user=bob,host=x,addr=1.2.3.4   # settings for a Match
sudo grep -rn -i -E 'include|authorizedkeys|permitemptypasswords|permitrootlogin' /etc/ssh/sshd_config /etc/ssh/sshd_config.d
dpkg -S /etc/ssh/sshd_config.d/*   # or: rpm -qf /etc/ssh/sshd_config.d/*
```
