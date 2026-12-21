# login-records

Reads the server's own **login records** and answers the question an
administrator of an internet-facing SSH server has: the guessing never
stops, but **did a guess ever succeed?** It also reports root and service
accounts logging in with a password, a service account becoming root with
`su`, and login records that were **emptied, blanked or made to disagree**.

ATT&CK: [T1110](https://attack.mitre.org/techniques/T1110/) (Brute Force),
[T1078](https://attack.mitre.org/techniques/T1078/) (Valid Accounts),
[T1021.004](https://attack.mitre.org/techniques/T1021/004/) (Remote
Services: SSH),
[T1070.002](https://attack.mitre.org/techniques/T1070/002/) (Indicator
Removal: Clear Linux or Mac System Logs),
[T1070.006](https://attack.mitre.org/techniques/T1070/006/) (Timestomp).

The check only reads files. It runs no program (not `journalctl`, not
`last`), so it works the same on a detached disk (`--root /mnt/disk`).

## What it reads

Every source is optional. What is missing or unreadable is said in a note
(`spoor scan -v`), never guessed.

| Source | Used for |
| --- | --- |
| `/var/log/auth.log` (Debian, Ubuntu) and `/var/log/secure` (RHEL family), with rotated files `.1`, `.2.gz`, `-YYYYMMDD`, `-YYYYMMDD.gz` | The SSH server's lines: refused and accepted logins, with account, address and method. `su` sessions. |
| The systemd journal, `/var/log/journal/*/system*.journal` and `/run/log/journal/...` | The same lines, **when no text log has any SSH server line** (Ubuntu 24.04 and Debian 12 images without rsyslog, RHEL without rsyslog). |
| `/var/log/wtmp`, `/var/log/wtmp.1` | Sessions with a terminal; damage left by log cleaners. |
| `/var/log/btmp`, `/var/log/btmp.1` (readable by root only) | Failed logins when there is no log text at all; damage. |
| `/var/log/lastlog` | Only whether it was replaced by a link to `/dev/null`. |
| `/etc/passwd`, `/etc/login.defs` | Which accounts are service accounts (UID below `UID_MIN`, shell). |
| `/etc/localtime` | The time zone of log lines that carry none. |

Limits: a full scan reads the newest **200 MB** of text log (uncompressed;
the newest part of a larger current file) or the newest **512 MB** of
journal files; the watcher's re-runs read 32 MB and 64 MB. A note says when
a limit cut something off and how far back the lines read go. `.bz2`, `.xz`
and `.zst` rotations are skipped with a note. `lastlog2.db` and `wtmpdb`
(Debian 13) are not read yet.

### Log lines understood

Both time-stamp forms: the traditional `Dec  9 06:25:01` (no year, no zone:
the year comes from the file's modification time, the zone from the scanned
system's `/etc/localtime`) and RFC 3339 `2026-12-09T06:25:01.123456+00:00`
(Debian 12, Ubuntu 24.04). Programs: `sshd`, `sshd-session` (OpenSSH 9.8 and
later), `sshd-auth` (10.0), `dropbear`, `su`.

- `Failed password for [invalid user] NAME from ADDR port N ssh2`, also
  `keyboard-interactive/pam` and `none`; `message repeated N times: [ ... ]`
  is counted N times
- `Invalid user NAME from ADDR [port N]`
- `Accepted password|publickey|keyboard-interactive/pam|... for NAME from ADDR port N ssh2`
- `Connection closed by authenticating user ...`, `maximum authentication
  attempts exceeded ...`, `PAM: Authentication failure ...`,
  `Disconnected from ...` are recognised and count nothing (each failure they
  speak of has a `Failed ...` line of its own); a refused public key is not a
  guessed password and counts nothing
- Dropbear: `Bad password attempt for 'NAME' from ADDR:PORT`, `Password auth
  succeeded ...`, `Pubkey auth succeeded ...`
- `pam_unix(su:session): session opened for user root(uid=0) by NAME(uid=N)`
  in its three forms

**Log lines are partly written by the attacker**: the name of a failed login
is whatever the client sent. So patterns are anchored at the start of the
message (text inside a name cannot pass for a line), the address is taken
after the *last* ` from `, names are length-limited, control characters are
replaced before anything is shown, and commands in "verify" quote every
value from a log.

### Why spoor reads the journal itself

On systems without a text log the lines are only in the journal. The choices
were: run `journalctl -o json`, use a Go library, or read the files.

- `journalctl` is a program **of the system being examined**. spoor never
  runs those (an intruder can replace it), and it cannot read a detached
  disk of another machine reliably.
- A library would have to be pure Go (spoor is built without cgo), small,
  under a license compatible with Apache-2.0, and understand the compact
  layout that current systemd writes. The check needs three fields of each
  entry; reading them takes less code than a dependency would add to the
  binary and to what has to be trusted.
- So the check has its own reader (`journal.go`, about 250 lines): it walks
  the objects of a journal file in order, keeps the few `DATA` objects that
  are a login message or a program name, and matches them at each `ENTRY`.
  It handles the regular and the compact layout (systemd 252 and later).
  Compressed values (longer than 512 bytes) are skipped, which loses no
  login line. The price: sealed journals are not verified, and a field that
  systemd adds in the future is not understood until spoor is updated.

One thing the journal gives that a text log cannot: the name of the program
that really sent an entry (`_COMM`, recorded by journald). Only entries sent
by the SSH server or `su` count, so `logger -t sshd "Accepted password for
root ..."` by a local user is ignored. **In a text log such a forged line
cannot be told from a real one**; any local user can write to syslog.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| An internet address **guessed passwords and then logged in with one** (`guessed:<address>`) | Suspicious | Many refusals, then an acceptance from the same address, is what a guessed password looks like. One finding per address, at most 20 (newest logins first). |
| ... the same from a loopback, private, link-local or carrier-NAT (`100.64.0.0/10`) address | Review | Behind a proxy, jump host, VPN gateway or forwarded container port every client arrives from one internal address; guesses and login may be different clients. Or a machine in your network guessed its way in. |
| ... the same, but only `btmp` and `wtmp` could be read (no log text) | Review | They do not say whether the login used a password or a key. |
| `root` (any UID 0 account) logged in **with a password from an internet address** (`root-password:<address>`) | Review | One finding per address with count, first and last time; at most 10, newest first. Not repeated for an address already reported as guessing. |
| A **system account without a login shell** (UID below `UID_MIN`, or `nobody`; shell `nologin`/`false`) logged in with a password (`service-login:<account>`) | Suspicious | Nobody logs in as `www-data`. Even without a shell such a login can forward connections through the server. |
| A system account **with** a login shell (`postgres`, `oracle`, `git`) logged in with a password | Review | On every guessing list, often with weak passwords; but some administrators do log in this way. |
| `su` opened a session **for root, run by a service account** (`su-root:<account>`) | Suspicious | Something running as the web server or database account knew root's password. |
| One line per account with successful logins: count, methods, addresses, latest (`logins:<account>`) | Info | A listing without judgement, at most 30 accounts. The key has no counts or times, so `spoor accept` and the watcher's "new entry" logic are stable. Root logins by key appear only here. |
| `wtmp`, `auth.log` or `secure` is a **link to `/dev/null`** or a device node | Suspicious | Everything written to it is thrown away. |
| `btmp` or `lastlog` is a link to `/dev/null` | Review | Also done on purpose (btmp grows without limit; lastlog with huge UIDs). |
| `wtmp`/`btmp` has **blanked-out records** (all zeros) after real ones (`tamper:zeroed:<file>`) | Suspicious | Login programs never write empty records. The classic cleaners overwrite the records of one account or address with zeros so that `last` and `who` skip them. |
| ... every blank run is followed by a boot record, or (with `--root`) is at the end of the file | Review | A power loss can leave zeros where data had not reached the disk; the next record is then the boot. |
| `wtmp`/`btmp` size is not a whole number of records | Review | Cut or edited by something other than the login programs; also a full disk. |
| A `wtmp` record more than 30 minutes **older than the one before it**, outside of a boot | Review | Tools that rewrite single records leave this; so does a clock set back while running. |
| `wtmp` or `btmp` **is empty, has no rotated copy next to it, and the log shows logins (failed logins) from before the file was emptied** | Review | Emptied by hand. Rotation leaves `wtmp.1`; a fresh image has an empty file that is older than every login. |
| Sessions in `wtmp` (SSH with a terminal: `pts/N` and a source address) **with no `Accepted ... for USER from ADDRESS` line** in a log that covers the time (`tamper:unlogged`) | Review | Lines were removed from the log (`sed -i '/203.0.113.50/d'`), or the log was emptied or replaced after the logins. One finding with the sessions listed. |

### When is an address "guessing"?

Once one of these is true for it, any later password (or
keyboard-interactive) login from the same address is reported, also days
later:

- **20 failed password attempts within 24 hours.** A person mistypes three
  times per connection, a few connections. Twenty in a day is beyond someone
  who knows the password, and far below any guessing run, which makes
  hundreds to thousands of attempts.
- **10 different account names**, at any pace (slow runs that stay under
  rate limits).
- **5 different names that do not exist.** A person mistypes one name, hardly
  five different ones.

A few wrong passwords before a login, a login *before* the failures, a key
login after them, or a login from another address report nothing.

What this cannot see: guessing spread over many addresses where the address
that finally logs in made few attempts itself. For root, the "password login
from an internet address" finding still shows that login.

### Not reported

- "New address" for ordinary accounts. People travel and providers change
  addresses; the per-account listing is there to be looked at instead.
- `sudo` lines (`COMMAND=`): the `sudoers` check covers who may use sudo.
- Failed logins by themselves. Every reachable server has thousands.

## Common false positives

- **A script with an old password** (backup job, monitoring probe, deploy
  tool) that failed for days and logged in after the password was fixed:
  reported as guessing that succeeded. `spoor accept <ID>` if you know it.
- **You log in as root with its password** from home or the office: one
  Review finding per address. Switching to keys and
  `PermitRootLogin prohibit-password` removes both the finding and the risk.
- **SFTP-only accounts** with a `nologin` shell are *not* reported when they
  are ordinary accounts (UID at or above `UID_MIN`); only system accounts are.
- **A logger that was down** (full disk, rsyslog stopped, messages dropped
  under a flood) leaves sessions in wtmp without log lines: reported as
  Review, and worth fixing either way.
- **Connection sharing** (`ControlMaster`): terminals opened long after the
  login have no line of their own. A session is matched with any earlier
  `Accepted` line for the same account and address, and sessions in the
  first day the log covers are not judged.
- **Clock set back** while the system runs (snapshot restored, wrong hardware
  clock): "out of time order", Review. Boots and their clock corrections are
  recognised and not reported.

## On a clean system

Nothing: fresh images and containers have empty or missing records and no
logins. A server whose sshd runs but nobody has logged in reports nothing
either. With logins, the result on an ordinary server is the Info listing
(`spoor scan --all`), one line per account.

Not root: `auth.log`, `secure`, the journal and `btmp` are usually not
readable. The check says so in a note and reports what `wtmp` alone shows.

## Watching (`spoor watch`)

Tier: file, watching **`/var/log/wtmp` only**. The text logs change with
every connection attempt, on an attacked server every few seconds without
pause; watching them would either keep the watcher's quiet-time timer from
ever running out or re-read the logs every few seconds. `wtmp` changes when
a terminal session starts or ends and at boot: exactly when another look is
worth it, and the look is bounded (32 MB of text or 64 MB of journal).
(inotify watches the directory, so other writes in `/var/log` wake the watcher
for a path comparison; they do not run the check.)
Logins without a terminal (`ssh host command`, `scp`) do not touch `wtmp`;
they are seen by the daily full scan. On systems that no longer write `wtmp`
(Debian 13) the check runs with the daily scan only.

## Record layouts

`wtmp` and `btmp` are arrays of glibc's `struct utmp`. spoor parses them
itself, with bounds checks, in both layouts it is built for: **384 bytes**
per record on x86_64 (32-bit time fields, kept from i386) and **400 bytes**
on aarch64 (64-bit time). The layout is chosen from the file (its size, and
when both fit, which one decodes into plausible records), so a disk of the
other architecture can be read with `--root`. A file in neither layout
(musl, other architectures) gets a note and no finding.

## Verify by hand

```sh
# what one address did
zgrep -a -h -F -e 'from 203.0.113.50 ' /var/log/auth.log* | grep -a -E 'Accepted|Failed' | tail -n 40
#   RHEL family: /var/log/secure*
#   no text log: journalctl --no-pager -o short-iso _COMM=sshd + _COMM=sshd-session | grep -F 'from 203.0.113.50 '

# every accepted login, by method, account and address
zgrep -a -h ' Accepted ' /var/log/auth.log* | sed -E 's/.*Accepted ([^ ]+) for (.*) from ([^ ]+) port.*/\1 \2 \3/' | sort | uniq -c | sort -rn | head -n 30

# sessions and failed logins as the binary records have them
last -i -F | head -n 30
sudo lastb -i -F | head -n 30

# blanked records show as lines of empty brackets with a 1970 date
utmpdump /var/log/wtmp | tail -n 40
ls -l /var/log/wtmp* /var/log/btmp* /var/log/lastlog /var/log/auth.log* /var/log/secure*
```

If a guess did succeed: change that account's password (and root's), look at
what the account did (`~/.bash_history`, new SSH keys, cron jobs: the other
spoor checks), and consider the server compromised until shown otherwise.

## Tests

`testdata/` holds logs produced by real servers, unedited: containers of
Debian 12, Ubuntu 22.04, Ubuntu 24.04 and Rocky Linux 9 running sshd with
rsyslog (text logs) or systemd-journald alone (`journal-*`, the journal file
gzipped), in which failed and successful logins were made with `ssh` and
`sshpass` against 127.0.0.1 and ::1. `journal-forged` is a journal in which a
local user forged SSH lines with `logger`. They were recorded on aarch64
(400-byte records); the tests derive the x86_64 form from them.

The journal fixtures hold the command lines of the programs that logged
(journald records them), and with them the throwaway root password used in
those containers (`Sup3rSecret`, in the command line of the `su` test). The
containers are gone; the string is test data, not a credential of anything.
