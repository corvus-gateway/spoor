# cron

Looks for cron jobs an intruder added so that their program comes back on a
schedule or after a reboot, and for queued `at` and `batch` jobs
([below](#at-and-batch-jobs)).

ATT&CK: [T1053.003](https://attack.mitre.org/techniques/T1053/003/)
(Scheduled Task/Job: Cron),
[T1053.002](https://attack.mitre.org/techniques/T1053/002/) (Scheduled
Task/Job: At).

## What it reads

| Place | Format |
| --- | --- |
| `/etc/crontab`, `/etc/cron.d/*` | system crontab: schedule, **user**, command |
| `/etc/anacrontab` | period, delay, job id, command |
| `/var/spool/cron/crontabs/*` (Debian/Ubuntu), `/var/spool/cron/*` (RHEL), `/var/spool/cron/tabs/*` (SUSE) | user crontab: schedule, command; the file name is the user |
| `/etc/cron.{hourly,daily,weekly,monthly}/*` | scripts run by `run-parts`/anacron |
| `/var/spool/cron/atjobs/*` (Debian/Ubuntu), `/var/spool/at/*` (RHEL), `/var/spool/atjobs/*` (SUSE) | queued `at`/`batch` jobs: one shell script per job |

Comments and blank lines are skipped, `@reboot`/`@daily`-style schedules are
understood, and `NAME=value` lines are treated as environment settings.
Hidden files (`.placeholder`) are skipped, like cron and run-parts do. A
file reached twice through links is read once. cronie's `-` prefix
(`-* * * * * cmd`, which keeps a job out of syslog) and quoted variable
names (`"LD_PRELOAD"=...`) are understood; CRLF line endings and tabs are
handled. In cron.* scripts, lines continued with `\` are joined before the
heuristics run. Crontabs and scripts are read up to 16 MiB (cron has no
limit, so padding a file with comments must not hide a job); a larger file
is reported as Review instead of being skipped. At most 2000 files per
directory.

A crontab or script that a package installed and that is **unchanged** is
skipped completely.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| A job whose command matches a strong heuristic (download piped into a shell, base64-decoded payload run, reverse shell, miner, history wiping, `LD_PRELOAD`) | Suspicious | Almost never part of a legitimate job. |
| `LD_PRELOAD=` / `LD_AUDIT=` set for a whole crontab | Suspicious | Injects a library into every job. |
| `BASH_ENV=`, `ENV=`, `LD_LIBRARY_PATH=` set for a crontab | Review | Changes what every job loads. |
| A job whose program is in shared memory (`/dev/shm`, `/run/shm`) or in a hidden folder inside `/tmp` or `/var/tmp` | Suspicious | Installed software and admin scripts are not kept there; intruders' droppers are. |
| A job matching a weak heuristic (program in `/tmp`, `/var/tmp` or a hidden directory, `nohup ... &`, `chattr +i`) | Review | Unusual, sometimes an admin's own job. |
| `@reboot` job in a **user** crontab starting a program from a home, hidden or temporary directory | Review | The usual way to persist in an account without root. |
| A cron.* script with a strong / weak hit | Suspicious / Review | Same heuristics, line by line. |
| A compiled program (ELF) in a cron.* directory that no package installed | Review | These are normally readable scripts. |
| A packaged crontab or script that is **not** a configuration file and changed | Review | Packages do not expect it to be edited. |
| A crontab or script over 16 MiB | Review | Not checked; real ones are a few KiB. |
| Every other job in a user crontab, in a cron file no package installed, or in a packaged configuration file the admin edited; every other cron.* script not from a package | Info | Listing, so the watcher notices new jobs. |

The key of a job finding is the file plus a hash of the whitespace-normalized
line, so a new or edited line is a new finding while re-indenting is not.
Script findings use the path as key and the content hash as fingerprint.

Evidence holds the line (shortened, with passwords and tokens such as
`-pSECRET`, `password=...`, `https://user:pass@` replaced by `***`), the
schedule and the run-as user.

When no package database is found, ownership cannot be told: every system
job and script is listed as Info (never claimed "not from a package"), and
heuristic hits are still graded as above.

## at and batch jobs

`at` writes one shell script per job into its job directory; `atd` runs it
once, as the owner of the file, when its time comes. Only `atq` lists these
jobs, and a job whose last line queues it again is as permanent as a cron
job. The directories are readable by root only: without root a note says
that the queue could not be read.

A job file starts with what `at` generated: `#!/bin/sh`, `# atrun uid=N
gid=N`, `# mail USER N`, `umask`, one `NAME=value; export NAME` line per
variable of the caller's environment, and a `cd` back to the caller's
directory. The commands follow, on RHEL inside a
`${SHELL:-/bin/sh} << 'marcinDELIMITER...'` here-document. Only the commands
are judged, by the rules of the table above.

**Position is not trusted.** A line counts as generated only when it has
exactly the shape `at` writes, wherever it stands: an environment line whose
value is fully quoted the way `at` quotes it (a backslash before every
character a shell would act on), the `cd DIR || {` block, `umask N`, the
here-document line and its end marker. Every other line is a command,
before the header, in the middle of the environment block or after 3000
variables. `X=$(curl ... | sh); export X` is a command.

**The environment block is not judged**, because `at` copies everything the
caller had: a variable holding a URL, the word `base64` or a hidden path is
no finding. The exceptions are variables that decide which code the job
loads:

| Finding | Severity | Why |
| --- | --- | --- |
| `LD_PRELOAD`/`LD_AUDIT` naming a file in a temporary or hidden directory | Suspicious | Every program the job starts loads it. |
| `LD_PRELOAD`/`LD_AUDIT` with any other value | Review | The same, from a place that may be the administrator's (jemalloc). For other users than root the loader removes these before `at` sees them. |
| `SHELL` naming a program in a temporary or hidden directory | Suspicious | Where the here-document wrapper is used, the commands are handed to that program. |
| `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND` with an entry in a temporary or hidden directory | Review | |

`PATH` is not graded: `~/.local/bin` and the like are in most people's.

Who the job belongs to:

| Finding | Severity | Why |
| --- | --- | --- |
| The file belongs to a **service account** (below `UID_MIN`, `nobody`, a systemd dynamic user) | Review at least | Services do not queue jobs. A job of `www-data` usually means someone ran commands through the web application. |
| The file's owner is no account in `/etc/passwd` | Review at least | |
| The `# atrun uid=` header names another uid than the file's owner | Review at least | `at` never writes that, and `atd` is written to refuse such a job: the file was made or changed by hand. |
| A file with a job name but without `at`'s header | Review at least | Put there by something other than `at`. |
| A symbolic link | Review at least | `at` creates none (`atd` skips links). |
| A job over 16 MiB, or with more than 1 MiB of command text and no strong hit before that | Review | Not checked fully. |
| Every other job (of root or a person, nothing against it) | Info | Listing, so the watcher notices new jobs. |

"At least": the commands can raise it to Suspicious. A grade is never
lowered by who owns the job.

File names are read the way `atd` reads them (`sscanf "%c%5lx%8lx"`): one
queue character, the job number and the minute it is due, in hex, and
anything after that ignored. So `a0000101c93cb3.bak` and `.0000101c93cb3`
are jobs too, and `=a...` is a job running now. Evidence gives the owner,
queue, job number, due time (UTC), the caller's directory and the first
command (or the one that made the finding). A file `atd` would not run (a
name it does not take, a link, no execute bit) is still read, because it can
be a job staged for later; `runs` in the evidence says why it does not run,
and such a file is only reported when something is against it or it has a
job name. `.SEQ`, `.lockfile` and the output directories
(`/var/spool/at/spool`, `/var/spool/cron/atspool`) are not jobs.

The key is `at:` plus the path; the path holds job number and time, so
every queued job is its own finding and a finished job's finding goes away.
The fingerprint is the content hash.

Not read: `/etc/at.allow` and `/etc/at.deny`. They say who may call `at`;
whoever can edit them is root and needs no permission, and a job a service
account did queue is reported from the job itself. Also not read: jobs of
other schedulers (`systemd-run --on-calendar` leaves transient units, which
are outside `systemd-units`' directories).

## Common false positives

- An `at` job queued for a service account on purpose (`sudo -u postgres
  at ...`) is Review.
- Root queuing a job from a shell that has `LD_PRELOAD` set is Review.

- Admin jobs that keep a script in `/tmp` or a hidden directory (Review).
- Users starting their own tools with `@reboot` from their home (Review).
- Every job of a user crontab is listed as Info; accept the ones you know.

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
openssh-server, cron, sudo, nginx, apache2/httpd, php-fpm, mariadb-server,
docker.io/podman, snapd (Ubuntu), cloud-init, unattended-upgrades or
dnf-automatic, certbot, fail2ban and postfix installed, the
check reports nothing: all default cron files are packaged and unchanged.

## Verify by hand

```sh
sudo cat /etc/crontab /etc/anacrontab; sudo ls -la /etc/cron.d /etc/cron.*ly
sudo ls -la /var/spool/cron /var/spool/cron/crontabs
sudo crontab -l -u <user>
sudo atq; sudo at -c <job number>     # queued at jobs and their text
sudo ls -la /var/spool/cron/atjobs    # or /var/spool/at (RHEL), /var/spool/atjobs (SUSE)
dpkg -S /etc/cron.d/<file>   # or: rpm -qf /etc/cron.d/<file>
dpkg --verify <package>      # or: rpm -Vf /etc/cron.d/<file>
```
