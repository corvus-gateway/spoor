# ssh-keys

Lists every public key that can log in over SSH and grades the ones that
look planted.

ATT&CK: [T1098.004](https://attack.mitre.org/techniques/T1098/004/) (Account
Manipulation: SSH Authorized Keys); findings about `~/.ssh/rc` and
`~/.ssh/environment` also carry T1546 (Event Triggered Execution).

## What it looks at

- `~/.ssh/authorized_keys` and `~/.ssh/authorized_keys2` of every account
  in `/etc/passwd`, whatever its home (also `/` and `/nonexistent`: an
  intruder can create `/nonexistent/.ssh` for `nobody`, as the PANIX
  toolkit does), `/root`, and directories under `/home` that no account
  uses any more.
- `~/.ssh/rc` (a script sshd runs at every login of that user) and
  `~/.ssh/environment` (variables sshd sets at login when
  `PermitUserEnvironment` is on).
- Every `AuthorizedKeysFile` location set in `/etc/ssh/sshd_config` and its
  `Include` files (global and inside `Match` blocks). The tokens `%h`, `%u`,
  `%U` and `%%` are expanded; relative paths are relative to the home
  directory, as sshd does.

Each key line is parsed (options, key type, base64 key, comment) and its
fingerprint is computed exactly like `ssh-keygen -lf` (`SHA256:` + unpadded
base64 of the SHA-256 of the key blob). The finding ID is derived from file
and fingerprint, so accepting a key with `spoor accept` stays valid until
that key's options change.

## Severities

| Finding | Severity | Why |
| --- | --- | --- |
| A key for root or a regular login account | Review | Adding a key is the most common way intruders keep access; only a person can tell whose key it is. |
| A key for a system account (UID below `UID_MIN`, except root) or an account with a `nologin`/`false` shell | Suspicious | Such accounts should not log in; keys still allow tunnels and forced commands. |
| ... but the key has a fixed `command=` (Gitea/GitLab/borg style) | Review | This is how Git hosting and backup tools use service accounts. A command that starts a shell or interpreter (`/bin/bash -i`, `python3 ...`) or chains commands (`;`, `|`, `&`, `$`) does not count as fixed. |
| ... or the account is a regular-UID `nologin` user and sshd forces `internal-sftp` | Review | SFTP-only upload accounts. |
| ... or the system account has an ordinary shell (`/bin/bash`, `/bin/sh` in a system directory) | Review | Database replication and backup tools log in as `postgres` (barman, pgBackRest). A disguised shell (`"/usr/sbin/nologin "` with a trailing space) does not count. |
| A key file in a temporary or hidden directory (other than `.ssh`), directly or through a symbolic link | Suspicious | Set with `AuthorizedKeysFile` or a link; nobody keeps real keys there. |
| A key with exactly cloud-init's stub `command="echo 'Please login as the user \"USER\" rather than the user \"DISABLED\".';echo;sleep 10;exit 142"` (any account names in both places; root's key, and on Oracle Cloud Ubuntu also opc's), port forwarding off (`no-port-forwarding` or `restrict`) and no other options than `no-agent-forwarding`, `no-X11-forwarding`, `no-pty`, `no-user-rc`, `from=` | Info | The key cannot log in or open tunnels; cloud images (cloud-init `disable_root`) add it. |
| ... the same stub, but port forwarding is not off, or `permitopen`/`permitlisten`/`tunnel`/`port-forwarding` is set | Review (Suspicious on a service account) | A forced command does not stop `ssh -N -L/-R/-D`, so the key can still open tunnels. With `environment=` or `cert-authority` the key is graded as any other key. |
| `~/.ssh/rc` | Review (Suspicious when a line runs something from a temporary or hidden place or matches a strong heuristic) | Runs at every SSH login; rarely used. |
| `~/.ssh/environment` setting `LD_*` or matching a strong heuristic | Suspicious | Even when `PermitUserEnvironment` is off, someone prepared it. Other content is Review only when `PermitUserEnvironment` is on. |
| A key file larger than 16 MB | Suspicious | Only the first 16 MB are checked; sshd reads all of it. |
| More than 2000 ordinary keys or bad lines in one file | Review | Ordinary keys beyond that are not listed one by one; keys graded higher are always reported. |
| A `command=` that runs from `/tmp`, `/var/tmp`, `/dev/shm`, or matches a strong heuristic (download-and-run, reverse shell, miner, ...) | Suspicious | |
| An `environment=` option setting `LD_*` or matching a strong heuristic | Suspicious | Loads foreign code at login (with `PermitUserEnvironment`). |
| A key in a `/home` directory no account uses | Review | Harmless until the account is recreated; may be left over. |
| A file set for every account (`AuthorizedKeysFile /etc/ssh/authorized_keys`) | Review | |
| A key file or `.ssh` directory writable by group/others, or owned by someone other than the account or root | Review | sshd (`StrictModes`) ignores such files, but someone else could add keys. |
| A line that is neither a comment nor a valid key | Review | Hand-edited file; content is not shown (it might be a pasted private key). |

Keys in `authorized_keys2` say so in the reason: OpenSSH still reads that
old name but few people look at it. `from=`, `command=` and other options are
shown in the evidence.

Paths in the "check" commands are shell-quoted, and control characters in
comments and options are replaced before display.

## Common false positives

- Keys you or your team added (accept them with `spoor accept <ID>`).
- Cloud images: root's key carries `command="echo 'Please login as the user
  \"ubuntu\" ...'"` (Info only).
- `postgres` keys for barman or pgBackRest (Review).
- Git hosting and backup service accounts with forced commands.

## Verify by hand

```sh
sudo ssh-keygen -lf /root/.ssh/authorized_keys      # fingerprints
sudo cat /root/.ssh/authorized_keys                 # options and comments
sudo ls -la /root/.ssh /home/*/.ssh
sudo sshd -T | grep -i authorizedkeysfile           # configured locations
```
