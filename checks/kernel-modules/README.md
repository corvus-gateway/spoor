# kernel-modules — loaded kernel modules and boot-time module configuration

**ATT&CK:** T1547.006 (Boot or Logon Autostart Execution: Kernel Modules
and Extensions), T1014 (Rootkit)
**Tier:** quick. The configuration part also runs on an offline disk; the
loaded-module part needs a process view (live system or `--proc`).

## What it looks at

### Configuration (works offline)

- `/etc/modules`, `modules-load.d/*.conf` in `/etc`, `/run`,
  `/usr/local/lib`, `/usr/lib`, `/lib`: modules loaded at every boot.
  Entries in files that no package installed, or that were changed since
  installation, are listed as **Info** so the background watcher notices a
  newly added module.
- `/etc/modprobe.conf`, `modprobe.d/*.conf` in the same places: `install
  <module> <command>` and `remove <module> <command>` lines make modprobe run
  a shell command as root whenever the module is loaded or removed — a quiet
  persistence spot. Commands are checked with the shared command-line
  heuristics (`internal/heur`) and for program files no package owns.
  Lines that only disable a module (`install usb-storage /bin/true`,
  `/bin/false`, `echo ...` — CIS hardening) are ignored; only the system's
  own `true`/`false`/`echo` count (`/dev/shm/true` is not a harmless name).
- Files are parsed like modprobe parses them: tabs, CRLF line endings,
  backslash continuations and symbolic links are handled. Only the first
  1 MiB of a file is examined; a larger file (real ones hold a few lines)
  is itself reported for review, because padding could hide a command.

### Module files (full scans, also offline)

Every kernel module file under `/lib/modules` (all installed kernels) that
no package owns is reported, whether or not it is loaded. This finds a
rootkit copied into the module directory to be loaded at boot (PANIX's LKM
persistence copies its module to `/lib/modules/<release>/kernel/drivers/`).
Modules built by DKMS (`/var/lib/dkms`) are skipped here; RHEL
`weak-updates` links to another kernel's module are skipped, links that
point outside the module directories are followed. Only when the package
database is known, and only in full scans (`spoor scan`, daily), not in the
watcher's per-minute runs.

Files owned by a package and unchanged (hash matches the package database)
are trusted. Without a package database, only `/etc` and `/run` entries are
listed and nothing is called "not owned".

### Loaded modules (live)

- **Hidden modules:** a loadable module present in `/sys/module` (with an
  `initstate` file) but missing from `/proc/modules`, which `lsmod` reads.
  Kernel rootkits unlink themselves from the module list. Both lists are
  read twice so a module being loaded or removed during the scan is not
  reported.
- **Origin:** each loaded module is mapped to its file through
  `/lib/modules/<release>/modules.dep` (release from
  `/proc/sys/kernel/osrelease`; `-` and `_` are treated alike; `.ko`,
  `.ko.zst`, `.ko.xz`, `.ko.gz`). A module with no entry there (and not
  built in, `modules.builtin`) was loaded directly from another place with
  `insmod`, which is how rootkits are usually loaded.
- **Ownership:** a module file (symbolic links such as RHEL's
  `weak-updates` resolved) that no package owns. Its SHA-256 is looked up in
  the known-malware lists.

If `/lib/modules/<release>/modules.dep` does not exist — normal inside a
container, or when the host supplies the kernel (some VPS types) — the
mapping is skipped with a note; this is never reported as suspicious.

- **Self-hiding modules:** `/proc/sys/kernel/tainted` keeps the `O`
  (out-of-tree) and `E` (unsigned) marks from the moment such a module is
  loaded until reboot. If the kernel has a mark but no listed module
  carries it, the module was removed again or hides itself. Rootkits such
  as Diamorphine and Reptile remove themselves from both `/proc/modules`
  and `/sys/module`, so this is often the only visible trace on a live
  system.

Module taint flags from `/proc/modules` are added as evidence
(`O` out-of-tree, `E` unsigned, `P` proprietary, `F` force-loaded,
`C` staging).

## Severities

| Severity | When |
|---|---|
| Malicious | A module file (loaded, or unowned under `/lib/modules`) matches a known-malware hash. |
| Suspicious | A module hidden from `/proc/modules`. |
| Suspicious | A loaded module that is not in `modules.dep` and was not built by DKMS. |
| Suspicious | A modprobe `install`/`remove` command that runs a program from a temporary or hidden directory, or matches a strong heuristic (download-and-run, reverse shell, miner, ...). |
| Review | A loaded module not in `modules.dep` but known to DKMS (`/var/lib/dkms`). |
| Review | A loaded module whose file no package owns (DKMS or vendor drivers). |
| Review | A module file under `/lib/modules` that no package owns and DKMS did not build (full scans). Suspicious when the file really lives in a temporary or hidden directory or has a hidden or blank name (`/lib/modules/<release>/kernel/drivers/.x.ko`, a weak-updates link to `/dev/shm/.rk/rk.ko`). |
| Review | The kernel is marked as having loaded an out-of-tree or unsigned module, but no listed module has that mark. |
| Review | A modprobe command that runs a program file no package owns, and configuration files over 1 MiB. |
| Review | The file of a loaded module no longer exists. |
| Review | A modprobe command matching a weak heuristic (background start, `chattr +i`). |
| Info | Modules loaded at boot, and other modprobe commands, from files no package installed or that were changed. |

## Common false positives

- DKMS and vendor drivers: nvidia, zfs, virtualbox (`vboxdrv`), wireguard
  on old kernels, vendor RAID/NIC drivers (Review).
- Modules for containers or Kubernetes listed in
  `/etc/modules-load.d/k8s.conf` (`overlay`, `br_netfilter`) (Info).
- A driver installed by hand without running `depmod` afterwards.
- Drivers installed by vendor installers instead of packages (the NVIDIA
  `.run` installer, VirtualBox guest additions) (Review).
- The taint review after a third-party driver (or a livepatch) was loaded
  and unloaded again; it disappears after a reboot.

## How to verify by hand

```sh
lsmod                                   # what /proc/modules lists
ls /sys/module                          # compare: hidden modules show up here
modinfo <module>                        # file name, signer, version
grep -w <module> /lib/modules/$(uname -r)/modules.dep
dpkg -S <file>     # or: rpm -qf <file>
cat /etc/modules-load.d/*.conf /etc/modprobe.d/*.conf
sudo dmesg | grep -i -e taint -e <module>
cat /proc/sys/kernel/tainted            # 4096 = O, 8192 = E (bits add up)
```

Every Verify command quotes the paths and module names it contains, since
they come from files an intruder may have named.
