# init-scripts

Looks at `rc.local` and SysV init scripts. systemd still runs both
through its compatibility generators, so they remain a simple way to start
a program as root at every boot.

ATT&CK: [T1037.004](https://attack.mitre.org/techniques/T1037/004/)
(Boot or Logon Initialization Scripts: RC Scripts).

## What it reads

- `/etc/rc.local` and `/etc/rc.d/rc.local` (read once when one links to the
  other, as on RHEL);
- every file in `/etc/init.d` and `/etc/rc.d/init.d` (hidden files,
  `README`, `skeleton`, `functions` and package/editor backups such as
  `*.dpkg-old`, `*.rpmsave`, `*~` are skipped);
- S/K links in `/etc/rc?.d` and `/etc/rc.d/rc?.d`: only those that point
  **outside** the init script directories are looked at; the others are
  covered by the script they point to.

Package ownership is checked on the file a link points to (RHEL ships
`/etc/rc.local` as a packaged link to the packaged `/etc/rc.d/rc.local`).
Scripts are read up to 16 MiB (a larger `rc.local` or init script is
reported as Review instead of being skipped: padding is a way to slip past
a size limit). Lines continued with `\` and CRLF line endings are joined
and trimmed before the heuristics run.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| `rc.local` or an init script with a strong heuristic hit (download-and-run, reverse shell, base64 payload, miner, `LD_PRELOAD`) | Suspicious | |
| `rc.local` with any effective command (not comments, the shebang, `exit 0`, or RHEL's default `touch /var/lock/subsys/local`) and executable | Review | It runs as root at boot; modern systems rarely use it. |
| `rc.local` with commands but not executable | Info | systemd does not run it until it is made executable. Strong hits stay Suspicious. |
| `rc.local` that is a compiled program | Review | |
| An init script no package installed | Review | |
| ... but it is a known vendor init script: its exact path is listed, it is an exact copy of the packaged file its install script copies it from (the template), that template is an unchanged file of the required package (verified against the package database), the package is fully installed, and the copy is a regular file (not a link) with the template's owner that group and others cannot write. The list is a fixed set of exact paths (`internal/pkgdb/vendor.go`), never a name pattern; today: Oracle Cloud's `unified-monitoring-agent` (`/etc/init.d/unified-monitoring-agent`, `/usr/sbin/unified-monitoring-agent-gem`, copied from `/opt/unified-monitoring-agent/...`). | Info | Listed so that changes are noticed. Any difference, a missing or changed template, or the package not installed makes it Review again; a strong hit stays Suspicious. |
| A packaged init script that is not a configuration file and changed | Review | |
| A packaged init script that is a configuration file (Debian) and was edited, without heuristic hits | Info | Allowed edit; listed so that further changes are noticed. A weak hit makes it Review. |
| `rc.local` or an init script over 16 MiB | Review | Not checked. |
| A runlevel link pointing outside the init directories | Review (Suspicious when the target is in a temporary/hidden directory or has a strong hit) | |

Key = path (`rclink:<path>` for runlevel links); Fingerprint = content
hash (the link target for runlevel links). Evidence: number of commands,
the first command and the matching line (passwords and tokens redacted),
whether `rc.local` is executable, the owning package.

When no package database is found, init scripts are listed as Info without
any claim about packages; heuristic hits are still graded.

## Common false positives

- Firewall, mount or tuning commands in `rc.local` from older setup guides
  (Review).
- Hand-installed software that still ships a SysV script (control panels,
  vendor and cloud monitoring agents) (Review).

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
openssh-server, cron, sudo, nginx, apache2/httpd, php-fpm, mariadb-server,
docker.io/podman, snapd (Ubuntu), cloud-init, unattended-upgrades or
dnf-automatic, certbot, fail2ban and postfix installed, the
check reports nothing.

## Verify by hand

```sh
ls -l /etc/rc.local /etc/rc.d/rc.local; sudo cat /etc/rc.local
ls -la /etc/init.d/ /etc/rc*.d/
dpkg -S /etc/init.d/<name>     # or: rpm -qf /etc/rc.d/init.d/<name>
dpkg --verify <package>        # or: rpm -Vf /etc/rc.d/init.d/<name>
```
