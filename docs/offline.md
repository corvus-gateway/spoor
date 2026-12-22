# Offline mode: scan a disk, a snapshot or a container host

**English** · [한국어](ko/offline.md)

A program running on a server can only see what the kernel shows it. If an intruder controls
the kernel (a kernel rootkit), every tool on that server can be lied to, spoor included. In
that case, look at the server's disk from **another** machine. spoor calls this offline mode:

```sh
sudo spoor scan --root /mnt/suspect
```

`--root DIR` makes spoor read the file system mounted at `DIR` as if it were `/`. Every path
in the output is the path on the scanned system (`/etc/passwd`, not `/mnt/suspect/etc/passwd`).
Symbolic links on the disk are resolved inside `DIR`, so a link planted on the disk cannot
make spoor read the helper machine's files.

spoor never writes to the scanned disk. Mount it read-only anyway.

## What works offline

| Works | Skipped |
| --- | --- |
| Accounts, cron, systemd units, init scripts, shell start files, user autostart, SSH keys and settings, sudoers, PAM, preload, the configuration part of kernel modules, package file hashes, unowned programs, SUID files, web shells, known-malware hashes, who can change what root runs, Redis traces in files and settings, Docker settings and container records, programs in temporary directories, locked files, event hooks, login records, kernel-started programs in settings files, polkit rules, git hooks, shell history, Python start-up code (29 of 36 checks) | The live-only checks: hidden processes, deleted executables, process locations, listening ports, outbound connections, programs reading raw network traffic, shells wired to a network connection (and the parts of other checks that read running processes: loaded kernel modules, the running kernel's own values, running Redis servers, locked programs that are running, a log file deleted while the logger still writes to it) |

Skipped checks are listed with `-v` and appear as `"status": "skipped"` in `--json`.

Things to know:

- The package database of the scanned disk is used (dpkg or rpm), so package file hashes are
  compared with what that system's packages installed.
- The indicator lists are spoor's built-in lists plus `/etc/spoor/ioc.d/` of the machine
  running spoor.
- The baseline of the machine running spoor is applied (usually there is none). Use
  `--no-baseline` to be sure nothing is hidden.
- Offline results are not saved for `spoor accept`.
- Run the same or a newer spoor version than on the server.
- Scan the disk itself (or a snapshot or image of it), not a copy of its files made with
  `cp`, `rsync` or `tar`. A copy loses the lock flags the
  [file-attrs](../checks/file-attrs/README.md) check reads and gives every file a new change
  time, so [temp-files](../checks/temp-files/README.md) takes plainly named programs for
  new ones.
- The [login-records](../checks/login-records/README.md) check reads the disk's own
  `auth.log` or `secure`, journal, wtmp and btmp, so a detached disk still answers "did a
  password guess succeed?". Rotated logs are put in order by their names, not their change
  times, so a copy does not confuse it.
- `/tmp` and `/dev/shm` are usually memory file systems: on a detached disk they are empty,
  and what was dropped there is gone. `/var/tmp` and a `/tmp` kept on the disk are read.

## A disk or snapshot step by step

1. **Stop trusting the server.** If you can, take a snapshot of its disk (cloud provider
   console, LVM, hypervisor) instead of shutting it down, so the disk is not changed by a
   reboot. Do not log in to it with passwords you use elsewhere.
2. **Attach the snapshot or disk to a helper machine** that you trust (a fresh VM is best).
   With a cloud provider: create a volume from the snapshot and attach it to the helper VM.
3. **Find and mount the partition read-only:**

   ```sh
   lsblk -f                                         # find the root partition, e.g. /dev/sdb1
   sudo mkdir -p /mnt/suspect
   sudo mount -o ro,noload /dev/sdb1 /mnt/suspect   # ext4 (noload: do not replay the journal)
   # XFS (Rocky, Alma):  sudo mount -o ro,norecovery,nouuid /dev/sdb1 /mnt/suspect
   ```

   If `/var` or `/home` are separate partitions on the server, mount them at
   `/mnt/suspect/var` and `/mnt/suspect/home` as well (also read-only). LVM volumes appear
   after `sudo vgchange -ay`; mount the logical volume (`/dev/<vg>/<lv>`).

4. **Scan:**

   ```sh
   sudo spoor scan --root /mnt/suspect --no-baseline
   sudo spoor scan --root /mnt/suspect --no-baseline --json > suspect.json
   ```

5. **Unmount:** `sudo umount /mnt/suspect`.

A raw disk image (`.img`, `.raw`) can be attached with `sudo losetup -r -P -f --show disk.img`
and then mounted from the `/dev/loopNpM` partitions it prints. Other formats (qcow2, vmdk) can
be converted with `qemu-img convert -O raw` first.

## LVM snapshot of a running server

If you only want a consistent copy and do not suspect the kernel, an LVM snapshot on the server
itself is quick (it needs free space in the volume group):

```sh
sudo lvcreate -s -n spoor-snap -L 2G /dev/<vg>/<root-lv>
sudo mkdir -p /mnt/snap && sudo mount -o ro,noload /dev/<vg>/spoor-snap /mnt/snap   # ext4
sudo spoor scan --root /mnt/snap
sudo umount /mnt/snap && sudo lvremove -y /dev/<vg>/spoor-snap
```

This does **not** protect against a kernel rootkit: the same kernel reads the snapshot.

## Processes with `--proc`

When `--root` is not `/`, spoor does not read processes, because the processes of the helper
machine have nothing to do with the disk. `--proc DIR` gives a procfs to read processes from,
and `--proc -` turns process checks off explicitly (also on the live system).

Use `--proc` only when the procfs belongs to the same running system as the root. The one
common case is the container below.

## Docker: scan the host from a container

```sh
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor
```

The image's default command is `scan --root /host --proc /proc`. `-v /:/host:ro` mounts the
host's file system read-only, and `--pid=host` makes `/proc` in the container show the host's
processes, so all 36 checks run. Without `--pid=host`, skip the process checks:

```sh
docker run --rm -v /:/host:ro ghcr.io/corvus-gateway/spoor scan --root /host --proc -
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor scan --root /host --proc /proc --json
```

The container runs as root because reading `/etc/shadow`, home directories and
`/proc/<pid>/exe` needs it. It gets no extra capabilities and the mount is read-only. This is
not an offline scan in the kernel-rootkit sense: it runs on the same kernel as the host.

The image only scans. Background watching (`spoor enable`) needs spoor installed on the host.
To scan a disk image with Docker, mount the disk on the helper machine first and pass that
directory as `/host`.

## Containers on the server

In 0.x, spoor looks at containers only from the host. Their processes and network connections
are seen like any other process; the files of container images (under `/var/lib/docker`,
`/var/lib/containers`, ...) are not checked. The
[docker-abuse](../checks/docker-abuse/README.md) check reads Docker's own records of how each
container was started (what it mounts, its rights, its command), not what is inside it.

A process counts as "in a container" only when it has its own mount namespace *and* its root
directory (`/proc/PID/root`, compared by device and inode) is neither PID 1's root nor the
scanned root. Services that systemd sandboxes (`PrivateTmp=`, `ProtectSystem=`,
`ProtectHome=`, `ReadOnlyPaths=`, ...) also run in their own mount namespace, but on the host's
root file system, so their programs and libraries are host files and are judged as such (files
they name are read through their own view, `/proc/PID/root`, so a private `/tmp` hides
nothing). For processes in a container, the checks do not compare paths with the host's
packages; temporary and hidden paths stay suspicious there too, because anyone who can create
a mount namespace can also build such a "container". Without root, spoor cannot read other
users' namespaces and treats every process as a host process.

Such a sandboxed process can also mount another file over a host path in its namespace
(`unshare -m; mount --bind /tmp/x /usr/sbin/cron`). Where a check would trust the host's file at
a path (its package, an unchanged package file on a malware list), it first compares the file the
process sees there with the host's file by device and inode. A program or preloaded library that
is not the host's file at its path is reported as Suspicious and never credited to a package.
