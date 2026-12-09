# cron

Looks for cron jobs an intruder added so that their program comes back on a
schedule or after a reboot.

ATT&CK: [T1053.003](https://attack.mitre.org/techniques/T1053/003/)
(Scheduled Task/Job: Cron).

## What it reads

| Place | Format |
| --- | --- |
| `/etc/crontab`, `/etc/cron.d/*` | system crontab: schedule, **user**, command |
| `/etc/anacrontab` | period, delay, job id, command |
| `/var/spool/cron/crontabs/*` (Debian/Ubuntu), `/var/spool/cron/*` (RHEL), `/var/spool/cron/tabs/*` (SUSE) | user crontab: schedule, command; the file name is the user |
| `/etc/cron.{hourly,daily,weekly,monthly}/*` | scripts run by `run-parts`/anacron |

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

## Common false positives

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
dpkg -S /etc/cron.d/<file>   # or: rpm -qf /etc/cron.d/<file>
dpkg --verify <package>      # or: rpm -Vf /etc/cron.d/<file>
```
