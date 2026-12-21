# Background watching

**English** · [한국어](ko/watch.md)

`spoor scan` checks a server once. `spoor enable` keeps watching the places
intruders leave traces and alerts you when something new shows up.

```sh
sudo spoor scan                      # look first; accept what is normal:
sudo spoor accept --all-info         #   (or sudo spoor accept <ID> ...)
sudo spoor enable --daily 03:00 \
  --notify mail:ops@example.com \
  --notify telegram:<bot-token>@<chat-id>
spoor status                         # on/off, last and next scan, channels
sudo spoor notify test               # send a test alert to every channel
sudo spoor disable                   # stop watching; settings and baseline stay
sudo spoor uninstall                 # remove service, settings and baseline
```

## `spoor enable` options

| Option | Default | Meaning |
| --- | --- | --- |
| `--daily HH:MM` | `03:00` | local time of the daily full scan |
| `--realtime` | on | watch trace locations live; `--realtime=false` runs only the daily scan |
| `--quick-interval D` | `60s` | how often process, socket and kernel module checks run (at least `10s`) |
| `--notify CHANNEL` | none | alert channel, repeatable or comma separated (see [notify.md](notify.md)); replaces the configured channels |
| `--smtp URL`, `--mail-from ADDR` | local sendmail | mail settings |
| `--weekly-summary` | off | also send a short summary once a week |
| `--dry-run` | | print the settings and service files, change nothing |

Options you leave out keep their stored value, so `sudo spoor enable --daily 04:00`
changes only the time. Settings are kept in `/etc/spoor/config.toml` (mode 0600,
because it can hold tokens). You can edit that file by hand and then run
`sudo spoor enable` again.

## What `enable` installs

With systemd:

- `/etc/systemd/system/spoor.service` runs `spoor watch`, the realtime watcher.
- `/etc/systemd/system/spoor-daily.timer` and `spoor-daily.service` run
  `spoor daily` every day at the chosen time. `Persistent=true` makes up a missed
  run after downtime, and a random delay of up to 5 minutes is added.

Without systemd (`/run/systemd/system` missing), it writes `/etc/cron.d/spoor`
instead. That file starts the watcher at boot, restarts it within 5 minutes if it
stopped, and runs the daily scan. The watcher is also started right away.

If spoor runs from a temporary or user-writable place, `enable` copies it to
`/usr/local/sbin/spoor` (mode 0755, owner root) and the service runs that copy.
Such places include the npx cache, the temporary directory of the `curl | sh`
runner, or a file another user can write. `enable` prints when it does this.
`uninstall` removes the copy.

### Why the service is configured the way it is

spoor has to read everything an intruder may touch: `/tmp`, `/dev/shm`, every
home directory, `/proc` of every process and `/lib/modules`. It writes only to
`/var/lib/spoor`. So it runs as root, and the usual sandbox options that hide
parts of the system are deliberately not used. Those are `PrivateTmp`,
`PrivateDevices`, `ProtectHome`, `ProtectKernelModules`, `ProtectKernelTunables`
(it hides `/proc/kallsyms`), `ProtectProc` and a capability bounding set. The unit
does use the options that limit damage without hiding anything:

- `NoNewPrivileges`
- `ProtectSystem=full`: `/usr`, `/boot` and `/etc` are read-only for spoor
- `ProtectControlGroups`, `RestrictSUIDSGID`, `RestrictNamespaces`,
  `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute`
- `RestrictAddressFamilies`, `UMask=0077`

To stay out of the way it runs with `Nice=10` and `IOSchedulingClass=idle`. The
watcher also has `MemoryMax=200M` and `Restart=always` with no start limit, so
someone who stops it cannot make systemd give up. The daily scan may use up to
1 GB of memory and 3 hours, because it hashes every package file. Each choice is
explained in a comment inside the unit file; `sudo spoor enable --dry-run` prints
the files without writing them.

## What is watched

| How | Checks | Delay |
| --- | --- | --- |
| inotify on each check's watch paths | accounts, cron, systemd units, SSH keys and sshd settings, sudoers, PAM, ld.so.preload, init scripts, shell start files, user autostart, event hooks (APT, dpkg and dnf hooks, login message scripts, network, log rotation, modprobe, sleep and shutdown hook directories), login records (re-read when `/var/log/wtmp` changes, that is at a terminal login or a boot; the text logs change with every connection attempt and are read in full by the daily scan), Redis traces (cron and SSH key places, Redis settings), Docker settings and container records, locked files in cron, SSH key and start-up places | about 2 seconds |
| every `--quick-interval` | processes from odd places or deleted files, hidden processes, listening ports, outbound connections, programs holding raw or packet sockets or eBPF objects, kernel modules | 1 minute (a check that needs much CPU, such as probing every possible PID for hidden processes, runs less often, at most every 15 minutes, so watching stays under 1% CPU) |
| daily timer | everything, including package file hashes, SUID files, unowned files, web shells and PHP prepend settings, known malware, programs in temporary directories and the whole of the login logs | next daily run |

Watch paths that start with `~/` are expanded for every home directory. spoor
watches parent directories too, so it notices files that do not exist yet. New
home directories and new accounts are picked up on their own.

## When an alert is sent

Alerts are about findings, not raw file changes. A change re-runs only the checks
that watch that place, and only findings that are new are sent.

- A finding is new when it is not accepted in the baseline and was not alerted
  before. This applies to every severity, so a new SSH key or cron line (listed as
  info or review) is alerted.
- Each finding is alerted once. It is alerted again only if it disappears and
  comes back, changes after you accepted it, or gets a higher severity. The record
  is `/var/lib/spoor/alerts.json`.
- Findings about processes, ports, connections and kernel modules (the quick
  checks) come and go on their own, for example a cron job that runs a program
  from `/tmp` every few minutes. They count as gone only after 24 hours away, so
  such a program is alerted once, not on every run.
- The first time watching runs, current info and review findings are recorded
  without an alert, because you saw them in your scan. Suspicious and malicious
  findings are alerted once, with the note "present when watching started". The
  same happens the first time a check runs at all, for example the daily-only
  checks or a check added by an upgrade. After spoor itself is upgraded, every
  check is seeded this way once more, so a newer version that describes the same
  server in more detail does not send a burst of info alerts.
- Package updates do not cause noise. Checks wait while apt, apt-get, dpkg, dnf,
  yum, rpm or unattended-upgrade is running. They also wait while a package
  database lock is held (PackageKit and others) and for 30 seconds after the
  package database changed. Then spoor reloads the package database and runs the
  checks once, so updated files verify fine. Package managers inside containers
  are ignored. Something the update really added, such as a newly installed SSH
  server, is still reported once.
- If the baseline signature stops matching, spoor sends one alert and keeps
  using the last baseline that verified.
- If watching is enabled but the watcher is not running, the daily scan alerts
  "watcher not running". An intruder stopping the watcher is a trace too.
- spoor runs as root and writes only to `/var/lib/spoor` (and `/etc/spoor` on
  `enable`). If one of these directories, or a directory above it, can be changed
  by a user other than root, spoor does not write there: the watcher alerts once
  ("spoor's files can be changed by another user") and waits until the
  permissions are fixed, the daily scan alerts and stops, and `enable` refuses.
  spoor never follows a symbolic link planted in place of one of its own files.
- With nothing new, the daily scan sends nothing. With `--weekly-summary` it
  sends a short summary once a week.

If no channel accepts an alert (for example the network is down), the watcher
tries again every quick interval for up to a day (kept in memory only: a restart
of the watcher drops the retries). The system log always has it. An alert that is
being sent when the watcher is stopped is still delivered (the watcher waits up
to 45 seconds for it).

If inotify cannot cover every place (`fs.inotify.max_user_watches` or
`max_user_instances` reached, or more than 2,000 directories), the watcher logs
a warning and also runs the file checks every 5 minutes, so nothing goes
unchecked for long.

Alerts show a "look yourself" command to copy into a shell. When a path chosen by
an intruder contains shell characters (`;`, `$(...)`, backticks, spaces), the alert
shows a quoted `ls -la -- '<path>'` instead, so pasting it cannot run the
intruder's command.

## Resource use

The watcher builds its view of the system once, reloads the package index only
when the package database changes, and sets a soft heap limit. Measured RSS:

| System | Packages | RSS |
| --- | --- | --- |
| Debian 12 container, root, systemd | 137 | about 9 MB |
| Rocky 9 container, root | 160 | about 22 MB |
| Ubuntu 24.04 host | 1,540 (208,000 files) | about 38 MB |

After the start-up scan, CPU use is a fraction of a percent: in the Debian 12
systemd container with every quick check implemented, 0.03% over 5 minutes
between runs of the hidden-process check, which costs about a second of CPU and
therefore runs about every 12 minutes (about 0.2% on average in total). RSS
there was 16 MB.

## Troubleshooting

- `spoor status` shows the state of the service and timer, whether the watcher
  runs, the last and next scan, the channels (tokens hidden) and the baseline
  signature.
- Logs are in `journalctl -u spoor -u spoor-daily`. With cron they go to syslog
  under the tag `spoor`.
- `sudo spoor watch --once -v` runs one watcher cycle in the foreground.
