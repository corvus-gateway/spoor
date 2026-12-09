# user-autostart

Looks for programs started automatically for a single user: per-user
systemd units and desktop autostart entries. They need no root rights, so
they are a favourite of intruders who got into one account (a web
application's user, a developer account).

ATT&CK: [T1543.002](https://attack.mitre.org/techniques/T1543/002/)
(Create or Modify System Process: Systemd Service),
[T1547.013](https://attack.mitre.org/techniques/T1547/013/)
(Boot or Logon Autostart Execution: XDG Autostart Entries).

## What it reads

For every home directory (from `/etc/passwd`, plus `/root` and directories
in `/home`):

- `~/.config/systemd/user/`, `~/.config/systemd/user.control/` and
  `~/.local/share/systemd/user/`: unit files
  (`*.service`, `*.timer`, `*.socket`, `*.path`), drop-ins
  (`<unit>.d/*.conf`) and `*.wants/` links (enabled state; a link to a unit
  file elsewhere, such as `/tmp/x.service`, is judged itself);
- `~/.config/autostart/*.desktop`.

System-wide, for every user: `/etc/systemd/user/`, `/etc/xdg/systemd/user/`
(a link to `/etc/systemd/user` on Debian; read once), `/run/systemd/user/`,
`/usr/local/share/systemd/user/`, `/usr/local/lib/systemd/user/` and
`/etc/xdg/autostart/*.desktop`; here files a package installed and did not
change are skipped.

`%h` in commands is replaced by the user's home directory, so
`ExecStart=%h/.x/run` is judged like `/home/bob/.x/run`. Files over 16 MiB
are reported (Review) instead of being read.

Links that only enable a packaged user unit (`default.target.wants/x ->
/usr/lib/systemd/user/x`), aliases, masks (`-> /dev/null`) and dangling
links are ignored.

Lingering (`/var/lib/systemd/linger/<user>`) is noted in the evidence: it
makes the user's units start at boot without anyone logging in.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| Program in `/tmp`, `/var/tmp`, `/dev/shm` or a hidden directory, or a program whose own name is hidden (PANIX's `~/.config/autostart/.user-dirs`); a unit that is a link to a file in such a place; a strong heuristic hit (download-and-run, reverse shell, base64 payload, miner); `LD_PRELOAD`/`LD_AUDIT` | Suspicious | |
| Any per-user unit, drop-in or autostart entry in a home directory | Review | Rare on servers; a person should know each one. |
| A system-wide user unit or autostart entry no package installed, or a packaged non-configuration one that changed | Review | Starts for every user. |
| An autostart entry switched off (`Hidden=true`, `X-GNOME-Autostart-enabled=false`) | Info | Does nothing now; listed so a change is noticed. |
| A system-wide entry that is an edited packaged configuration file, or any system-wide entry when no package database is found | Info | Listing. |

Key = path of the entry (or of the link); Fingerprint = hash of the content
and link target. Evidence: user, enabled state, linger state, first command
(passwords and tokens redacted), link target.

## Common false positives

- Rootless Podman containers (`podman generate systemd`), Syncthing, a
  user's own bot or tunnel (Review).
- Desktop applications on workstations (Review).

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images (Rocky's
`/etc/systemd/user` links into `/usr/lib/systemd/user`, Ubuntu's packaged
`xdg-user-dirs.desktop`) the check reports nothing.

## Verify by hand

```sh
sudo ls -laR /home/*/.config/systemd/user /root/.config/systemd/user
sudo cat /home/<user>/.config/systemd/user/<unit>
sudo ls -la /home/*/.config/autostart /etc/xdg/autostart
ls /var/lib/systemd/linger/          # users whose units start at boot
sudo -u <user> XDG_RUNTIME_DIR=/run/user/<uid> systemctl --user list-unit-files
```
