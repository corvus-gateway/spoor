# accounts

Looks at the user accounts of the system: `/etc/passwd`, `/etc/shadow`,
`/etc/group`, `/etc/shells` and `UID_MIN`/`UID_MAX` from `/etc/login.defs`.

ATT&CK: [T1136](https://attack.mitre.org/techniques/T1136/) (Create Account).

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| An account other than `root` with UID 0 | Suspicious | Every UID 0 account is root. A second one under another name ("toor", "sys2") is a classic backdoor that survives a root password change. |
| A login-capable account with an empty password (empty field in `/etc/shadow` or in `/etc/passwd`) | Suspicious | Anyone at a login prompt (console, `su`, SSH when `PermitEmptyPasswords` is on) gets in. |
| A system account (UID below `UID_MIN` or above `UID_MAX`, not root) with a login shell **and** a usable password | Review | Services never need a password login; this turns a quiet service account into a login account. |
| A login-capable account in `/etc/passwd` that is missing from `/etc/shadow` | Review | `useradd` always writes both; a hand-added line skips shadow. |
| A UID shared by several names, or a name listed twice | Review | An extra name on an existing UID hides a second login for that user. |
| A login-capable account whose `/etc/passwd` password field holds a hash instead of `x` | Suspicious | Login and `su` use that hash and ignore `/etc/shadow`; appending such a line is a known backdoor (PANIX `--passwd-user`). The "missing from shadow" finding is then not repeated. |
| A non-comment `/etc/passwd` line that does not parse (wrong field count, non-numeric UID) | Review; Suspicious when the UID field still means 0 to the C library (`" 0"`, `"+0"`) | glibc reads the UID with `strtoul`, which skips spaces: a hidden root account. The line itself is never shown (it may hold a hash). |
| A shell path with spaces or control characters (`"/usr/sbin/nologin "`) | Suspicious | A copy of a real shell that looks like nologin (PANIX `--backdoor-system-user`). |
| A shell in a temporary or hidden location | Suspicious | |
| `nologin`/`false` outside `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` | Review | May be a renamed real shell. |
| A login shell not listed in `/etc/shells` (merged-`/usr` spellings resolved) | Review | Installed shells register there. |
| A service account (system UID or no login shell) in the `sudo`, `wheel` or `admin` group | Review | A hacked service could use sudo. The root group (GID 0) is not used: RHEL puts `sync`, `shutdown`, `halt` and `operator` in it. |
| Every account with a login shell | Info | A listing (UID, shell, home, password state set/locked/empty, last password change, admin groups `sudo`/`wheel`/`admin`/GID 0). The watcher reports any **new** login account. |

"Login-capable" means the shell is not `nologin`, `false`, `true`, `sync`,
`halt` or `shutdown` (an empty shell counts as `/bin/sh`).

Password hashes are never read into findings: only the state (set, locked,
empty, unknown) is reported. When `/etc/shadow` cannot be read (not running
as root) password checks are skipped and a note is recorded.

Account names in the "check" commands are shell-quoted, and control
characters in GECOS fields or names are replaced before display.

## Common false positives

- Old appliances or hand-made setups with a second UID 0 login on purpose.
- An administrator who gave `postgres` or `git` a password to log in as it
  directly (Review).
- Accounts added with `vipw` without running `pwconv` (missing from shadow).
- Application accounts with a custom shell such as `git-shell` (not in
  `/etc/shells`, Review).

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 installs the check
reports only Info listings (`root`, and `ubuntu` on Ubuntu images).

## Verify by hand

```sh
awk -F: '$3 == 0' /etc/passwd                     # all UID 0 accounts
sudo awk -F: '$2 == "" {print $1}' /etc/shadow    # empty passwords
sudo passwd -S -a                                 # password state of every account
grep -E '^(UID|SYS_UID)_(MIN|MAX)' /etc/login.defs
sudo pwck -r                                      # consistency of passwd/shadow
getent group sudo wheel admin
```
