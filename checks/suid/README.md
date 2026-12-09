# suid — SUID and SGID programs (and file capabilities)

**ATT&CK:** T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid)
**Tier:** daily (walks the whole file system)

## What it looks at

A SUID-root program runs as root whoever starts it. An intruder who once had
root often leaves a copy of a shell with the SUID bit in `/tmp`, `/dev/shm`
or a home directory, or sets the bit on an existing tool such as `find` or
`python`, to become root again at any time. File capabilities
(`security.capability`, e.g. `cap_setuid`) do the same without the SUID bit.

The check walks the file system from `/` and collects regular files with
the SUID or SGID bit, and executable files with a `security.capability`
attribute. It does **not** stop at mount points (a separate `/home` is
common), but skips:

- pseudo file systems: `/proc`, `/sys`, `/dev` (but `/dev/shm` is walked),
  `/run/user`;
- container, VM and snap image stores, whose SUID files belong to the
  images' packages: `/var/lib/docker`, `/var/lib/containerd`,
  `/var/lib/containers`, `/var/lib/lxd`, `/var/lib/lxc`, `/var/lib/incus`,
  `/var/lib/machines`, `/var/lib/kubelet/pods`, `/var/lib/rancher`,
  `/var/lib/snapd`, `/var/lib/mock`, `/run/containerd`, `/run/k3s`, `/snap`,
  `/var/snap`, rootless container storage in homes
  (`~/.local/share/containers`, `~/.local/share/docker`), and stores moved
  elsewhere by configuration (`data-root`/`graph` in
  `/etc/docker/daemon.json`, `graphroot` in `/etc/containers/storage.conf`,
  `root` in `/etc/containerd/config.toml`);
- mount points of pseudo, network and image file systems found in the
  host's mount table (`proc`, `nfs`, `cifs`, `9p`, `sshfs`/`fuse.*`,
  `squashfs`, `iso9660`, ...), and `overlay` mounts other than `/`, `/usr`,
  `/etc`, `/var`, `/home`, `/opt`, `/srv`, `/root` (those are running
  containers' root file systems).

Hard links of one file (`perl` and `perl5.36.0`) are reported once.

Each file is compared with the package database. A packaged, unchanged
SUID/SGID program (passwd, sudo, su, mount, ...) is normal and not reported,
wherever the package put it — unless it is a shell or similar tool (below),
because packages never ship those with the bit.

A privileged file with an innocent name whose content equals a shell or
tool from the list below found in `/usr/bin`, `/bin`, `/usr/sbin` or
`/sbin` is treated as that tool ("Copy of /usr/bin/bash at
/usr/sbin/dbus-helper"); only programs of the same size are hashed, so this
costs nothing in the normal case.

## Severities

| Severity | When |
|---|---|
| Suspicious | The file is in a temporary directory (`/tmp`, `/var/tmp`, `/dev/shm`), in a home directory (`/root`, `/home/*`, homes of UID ≥ 1000 accounts — system accounts' "homes" such as `/usr/sbin` do not count), in a hidden directory, or has a hidden name. Applies with or without a package database. |
| Suspicious | The file is a shell, interpreter or GTFOBins-style tool (`bash`, `sh`, `python*`, `perl*`, `find`, `vim`, `awk`, `env`, `cp`, `tar`, `timeout`, `openssl`, `systemctl`, ...), or a renamed copy of one, and has SUID/SGID or root-level capabilities. No distribution ships any of these that way. Programs that are SUID by design (`passwd`, `su`, `mount`, `screen`, `at`, `crontab`, ...) are not on the list. |
| Suspicious | No package owns the SUID/SGID file (or the file with root-level capabilities). |
| Suspicious | A package owns it, but its content no longer matches the recorded hash. |
| Malicious | Any of the above and the SHA-256 is on a known-malware list. |
| Review | A file with only harmless capabilities (e.g. `cap_net_bind_service`) in a temporary, home or hidden directory: someone gave it rights on purpose, but they do not make it root. |
| Review | An unowned SUID/SGID file inside a separate operating system tree (a directory with its own `var/lib/dpkg/status`, rpm or apk database: a chroot, an unpacked image, a disk copy). Not used for files in temporary or home directories, or for shells. |
| Review | Without a package database: a SUID/SGID file outside the system program directories. |
| Info | Without a package database: a SUID/SGID file in `/usr/bin`, `/usr/sbin`, `/usr/lib*`, ... (listed, so the watcher notices new ones). |

"Root-level capabilities" are `cap_setuid`, `cap_setgid`, `cap_sys_admin`,
`cap_dac_override`, `cap_dac_read_search`, `cap_chown`, `cap_fowner`,
`cap_setfcap`, `cap_sys_rawio`, `cap_sys_ptrace` and `cap_sys_module`. Harmless capabilities such as `cap_net_raw` on `ping` or
`cap_net_bind_service` on a web server are not reported unless the file is
in one of the places above.

Evidence: mode, owner UID, group GID, capabilities, owning package, expected
digest, SHA-256, modification time, other hard-link paths, `copy_of`. The
fingerprint covers the SHA-256, the mode, the capabilities and the owner, so
an accepted item that changes is reported again.

Capabilities are read with `lgetxattr(2)`, which never follows a symbolic
link.

## Common false positives

- Vendor software installed without a package (under `/opt` or
  `/usr/local`) that ships a SUID helper, e.g. a browser sandbox or a
  license manager.
- A half-finished package upgrade (hash mismatch).
- A developer testing a program that needs privileges in their home
  directory.

## How to verify by hand

```sh
ls -la /path/to/file
stat /path/to/file
getcap /path/to/file                   # file capabilities
dpkg -S /path/to/file                  # Debian/Ubuntu: owning package
rpm -qf /path/to/file                  # Red Hat family
sudo find / -xdev -perm /6000 -type f  # list SUID/SGID files yourself
sudo getcap -r / 2>/dev/null           # list files with capabilities
```

To remove the rights from a file you do not trust (after saving a copy for
analysis): `sudo chmod u-s,g-s /path/to/file` and `sudo setcap -r /path/to/file`.
