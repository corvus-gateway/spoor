# sudoers

Checks sudo rules for root access that an intruder added or widened.

ATT&CK: [T1548.003](https://attack.mitre.org/techniques/T1548/003/) (Abuse
Elevation Control Mechanism: Sudo and Sudo Caching).

## How the files are read

`/etc/sudoers` and everything it includes: `@include`/`#include` (relative
paths are relative to the including file's directory) and
`@includedir`/`#includedir` (files whose name contains `.` or ends in `~` are
skipped, like sudo does). Backslash line continuations, comments (`#` but not
`#1000` UIDs), `Defaults` lines, `User_Alias`/`Runas_Alias`/`Host_Alias`/
`Cmnd_Alias`, tags (`NOPASSWD:`, `PASSWD:`, ...) and `: host =` separators
are handled. Aliases are resolved to name users and commands in findings,
and `Runas_Alias` to tell whether a rule runs commands as root.

`/etc/sudo.conf` is read too: when the `sudoers_policy` plugin has
`sudoers_file=...`, that file is checked instead of `/etc/sudoers`. Files
up to 16 MB and up to 4096 files are read; sudo has no such limits, so a
larger file or more files are reported instead of skipped.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| `NOPASSWD` rule granting, as root, `ALL`, a wildcard program, every program in a directory (`/usr/local/bin/`), a shell/editor/interpreter (`bash`, `vim`, `python3`, `find`, `less`, ...), or a GTFOBins program with any arguments (`tar`, `docker`, `nsenter`, `systemctl`, `git`, ... without arguments or with `*`) | Review | Anyone in that account becomes root without a password. The same programs with fixed arguments (`systemctl reload nginx`) are ordinary rules. Rules that only run commands as another user (`(www-data)`) and rules for root itself are listed as Info. |
| A rule for a user that does not exist in `/etc/passwd` | Suspicious (Review when accounts also come from a configured directory: LDAP, SSSD, NIS, winbind) | Often left for an account that will be created later, or after removing one. |
| A rule granting broad rights to a system account (UID below `UID_MIN`) or a `nologin` account | Suspicious | Turns a hacked service (`www-data`) into root. |
| A rule letting such an account run a specific command | Review | Monitoring agents do this; worth a look. |
| A broad rule for `ALL` users | Review (Suspicious with `NOPASSWD`) | |
| `Defaults env_keep`/`env_check` adding `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH` (also through `LD_*` or `*`) | Suspicious | Any allowed command can load the caller's code as root. |
| ... adding `PYTHONPATH`, `PERL5LIB`, `PERL5OPT`, `RUBYLIB`, `NODE_OPTIONS`, `BASH_ENV`, ... | Review | Scripts in that language run as root load the caller's code. |
| `sudo.conf` loading a plugin or a `noexec`/`intercept`/`sesh`/`askpass` helper from a temporary or hidden place | Suspicious | A planted plugin sees every sudo password and can grant root. |
| ... from a file no package installed | Review | Skipped when no package database is found. |
| `sudo.conf` pointing the policy to another file (`sudoers_file=`) | Review (Suspicious in a temporary or hidden place) | `/etc/sudoers` is then not used. |
| A sudoers file larger than 16 MB, or more than 4096 files | Suspicious | Padding or flooding to hide a rule. |
| `Defaults !env_reset` | Suspicious | Passes the whole environment to root commands. |
| `Defaults !authenticate` | Review | Same as `NOPASSWD` everywhere it applies. |
| A sudoers file or include directory owned by non-root or writable by group/others | Suspicious | Whoever writes it gives themselves root. |
| Every other rule | Info | Listing; the watcher reports new or changed rules. |
| A file in an include directory that no package installed (and that has no finding above) | Info | Listing. Skipped when no package database is found. |

The finding key is the file plus the normalized rule text, so editing a rule
makes it a new finding.

Paths and user names in the "check" commands are shell-quoted.

## Common false positives

- Cloud images give the default user `NOPASSWD:ALL` in
  `/etc/sudoers.d/90-cloud-init-users` (Review).
- Automation accounts (Ansible) with password-less sudo (Review).
- Monitoring agents (Nagios, Zabbix) allowed one fixed command (Review).

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 (with sudo) the check
reports only Info listings of the default rules (`root`, `%sudo`/`%wheel`,
`%admin` on Ubuntu).

## Verify by hand

```sh
sudo cat /etc/sudoers; sudo ls -la /etc/sudoers.d; sudo cat /etc/sudoers.d/*
sudo -l -U <user>                 # what a user may run
sudo visudo -c                    # syntax check of all files
sudo grep -rn -E 'NOPASSWD|env_keep|env_reset|authenticate' /etc/sudoers /etc/sudoers.d
grep -v '^#' /etc/sudo.conf        # plugins and helper paths
```
