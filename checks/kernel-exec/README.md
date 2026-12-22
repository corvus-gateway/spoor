# kernel-exec

Looks at the programs **the kernel itself starts as root**, and at the
settings that name them. The kernel runs a program of its own accord when a
program crashes, when a kernel module is asked for, on device events, when
a file of a registered format is run, and at boot. None of these is a
service, a cron job or a start-up script, so the tools that list those do
not show them. Two of them (`core_pattern` and `binfmt_misc`) can be set
from inside a privileged container, which makes them the usual way out of
one.

ATT&CK: [T1546](https://attack.mitre.org/techniques/T1546/) (Event Triggered
Execution), [T1542](https://attack.mitre.org/techniques/T1542/) (Pre-OS
Boot), [T1611](https://attack.mitre.org/techniques/T1611/) (Escape to Host);
`binfmt_misc` handlers with flag `C` also
[T1548](https://attack.mitre.org/techniques/T1548/) (Abuse Elevation Control
Mechanism), `init=` also [T1037](https://attack.mitre.org/techniques/T1037/).

Tier: quick (every minute in the watcher). A value written to `/proc/sys`
raises no file event, so watching files would miss `sysctl -w`.

## What it reads

**From the running kernel** (skipped in offline scans):

| Place | What the kernel runs, and when |
| --- | --- |
| `/proc/sys/kernel/core_pattern` starting with `\|` | The program after the `\|`, as root, at every crash of any program. |
| `/proc/sys/kernel/modprobe` | As root, whenever a module is asked for that is not loaded; any user can cause that by running a file of an unknown format. |
| `/proc/sys/kernel/hotplug`, `/sys/kernel/uevent_helper` | As root, at every device event. Empty on today's systems. |
| `/proc/sys/kernel/poweroff_cmd` | As root, when the kernel powers the machine off by itself. |
| `/proc/sys/fs/binfmt_misc/*` | The `interpreter` of each handler, in place of every file that matches its pattern. With flag `C` it runs with the rights of the matched file: a set-user-ID root file gives root. With flag `F` the kernel keeps the program open, so the file can be deleted afterwards. |
| `/proc/cmdline` | `init=`, `rdinit=`, `systemd.run=` (the first program at boot) and `systemd.debug_shell` (a root shell on a console, no password). |

**From files** (also on a detached disk, `--root`):

| Place | What is read |
| --- | --- |
| `/etc/sysctl.conf`; `*.conf` in `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/local/lib/sysctl.d`, `/usr/lib/sysctl.d`, `/lib/sysctl.d` | `kernel.core_pattern`, `kernel.modprobe`, `kernel.hotplug`, `kernel.poweroff_cmd` and `fs.binfmt_misc.register`. The key may be written with slashes (`kernel/core_pattern`), with a leading `-`, or as a pattern (`kernel.core_p*`). Every assignment is graded, also one a later file overrides. |
| `*.conf` in `/etc/binfmt.d`, `/run/binfmt.d`, `/usr/local/lib/binfmt.d`, `/usr/lib/binfmt.d`; `/var/lib/binfmts/*` (Debian `update-binfmts`) | Each handler rule (`:name:type:offset:magic:mask:interpreter:flags`, any separator). |
| `/etc/default/grub`, `/etc/default/grub.d/*.cfg`, `/etc/sysconfig/grub` | Kernel parameters, wherever they are in the file: quotes are removed first, so `GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX init=/x"`, `X=init=/x` and `'in'"it"=/x` are all found. These files are shell text that `grub-mkconfig` reads as root, so their commands are also run past the shared heuristics (`internal/heur`). |
| `/etc/grub.d/*` | The scripts `grub-mkconfig` runs as root at every kernel update (executable files; the names it leaves out, `*~`, `*.dpkg-*`, `*.rpmsave`, `*.rpmnew`, `README*`, `*.sig` and hidden files, are left out here too). Scripts a package installed and that are unchanged are skipped. |
| `/boot/grub/grub.cfg`, `/boot/grub2/grub.cfg`, `/etc/grub2.cfg`, `/etc/grub2-efi.cfg`, `/boot/efi/EFI/*/grub.cfg`, `custom.cfg`, `grubenv`; `/boot/loader/entries/*.conf` (also below `/boot/efi` and `/efi`); `/etc/kernel/cmdline`, `/etc/kernel/cmdline.d/*.conf`, `/usr/lib/kernel/cmdline`; `/boot/cmdline.txt`, `/boot/firmware/cmdline.txt`; `/boot/extlinux/extlinux.conf`, `/boot/syslinux/syslinux.cfg` | The same kernel parameters in the generated boot menu, so that a menu edited by hand is found too. |

Settings files are read up to 1 MiB and boot files up to 16 MiB; a larger
one is reported as Review instead of being skipped. A file reached twice
through links is read once.

## How a setting is graded

**The program is graded, never the setting's name.** A program that a
package installed and whose file is unchanged (package database and
checksum; never its name or path) is normal: `systemd-coredump`, `apport`,
`abrt-hook-ccpp`, `modprobe`, `qemu-user-static`, the Python and Wine
handlers. For everything else:

| Finding | Severity |
| --- | --- |
| The command has a strong heuristic hit (download-and-run, reverse shell, base64 payload, miner) | Suspicious |
| The program is in a temporary or hidden directory (`/tmp`, `/dev/shm`, `/usr/lib/.x/`), or is a link into one | Suspicious |
| The program is inside a container engine's directories (`/var/lib/docker/overlay2/...`, `/var/lib/containers`, `/var/lib/kubelet`, `/proc/<pid>/root/...`): the trace of a container escape | Suspicious |
| A shell or interpreter with its code in the setting (`\|/bin/sh -c ...`) | Suspicious |
| A shell or interpreter running a script: the script is graded like a program | as the script |
| The running kernel names a program that is not on disk (deleted after the setting was made), unless the value is the one compiled into the kernel (`/sbin/modprobe` on a system without kmod, `/sbin/poweroff`) | Suspicious |
| The program can be overwritten by every user (mode `o+w`) | Suspicious |
| `init=` or `systemd.run=` naming a program no package installed (PANIX `--grub`: `init=/grub-panix.sh`) | Suspicious |
| A `binfmt_misc` handler with flag `C` whose program no package installed or that was changed, and whose pattern can match this machine's own programs | Suspicious |
| `kernel.core_pattern` without `\|` that writes memory dumps into `/etc`, `/var/spool/cron`, `/root`, `/usr`, `/bin`, `/sbin`, `/lib`, `/boot` (a crafted crash plants a file there) | Suspicious |
| A program no package installed (`/usr/local/bin/crash-reporter`), or a packaged file that changed | Review |
| A settings file naming a program that does not exist | Review |
| A path that cannot be followed (`%e` or `$VAR` in the program's path, a relative path) | Review |
| `init=/bin/bash` and other shells without a script: the machine boots into a root shell | Review |
| `rdinit=` other than `/init` (the program is inside the boot image, where spoor cannot look) | Review |
| `systemd.debug_shell` | Review |
| A `binfmt_misc` handler with flag `C` for this machine's own programs, even when its program is packaged | Review |
| Handlers for **other processor types** registered with flag `F` whose emulator is not on disk (`docker buildx`, `tonistiigi/binfmt`, `multiarch/qemu-user-static` register them from a container): one finding for all of them, key `live:binfmt:emulators` | Review |
| An `/etc/grub.d` script no package installed, or a packaged one that changed and is not a configuration file | Review (Suspicious with a strong heuristic hit) |
| ... that only prints fixed text (`set -e`, `cat <<EOF`, `echo`, `printf`, `exit`, `exec tail -n +3 $0`) and whose text names no start program | Info |
| An `/etc/grub.d` configuration file of a package that was edited (`40_custom`) | Info |
| The running kernel's crash handler when it is a packaged, unchanged program | Info, so that the watcher notices a change |

"Other processor type" is read from the handler's pattern, not its name: the
pattern must fix the ELF signature, the byte order and the machine number,
and the number must be one this machine does not run by itself. Such a
handler cannot be started for the server's own set-user-ID programs. A
pattern that leaves the machine number open, a script signature or a file
extension counts as matching this machine's programs.

When the running kernel holds a value that no settings file sets, the
reason says so: it was set by hand (`sysctl -w`, `echo ... >
/proc/sys/...`), which is how intruders do it, or by a program after boot
(apport does this when its service starts). This does not change the grade.

Key: `live:core_pattern`, `live:modprobe`, `live:uevent_helper`,
`live:poweroff_cmd`, `live:binfmt:<name>`, `live:cmdline:<parameter>` for
the running kernel; `<file>:<setting>` for a settings file
(`/etc/sysctl.d/99-x.conf:kernel.core_pattern`,
`/etc/default/grub.d/99-x.cfg:init`, `/etc/binfmt.d/x.conf:<name>`); the
path for an `/etc/grub.d` script. Fingerprint: the value (the file's content
for scripts), so an accepted finding comes back when the value changes.
Evidence: the setting, its value (passwords redacted), the program, the
owning package, the handler's flags.

When no package database is found, programs are listed as Info without any
claim about packages; the signs in the value itself are still graded.

## Inside a container

`kernel.core_pattern`, `kernel.modprobe` and the kernel command line are the
same in every container of a server, and the kernel looks their paths up in
the server's own file system. A scan that runs **inside** a container reads
the server's values next to the container's files, where
`/usr/share/apport/apport` is simply not there. spoor notices this (the
process list has no kernel thread parent, PID 2 `kthreadd`, or PID 1's root
directory is not the scanned root) and then grades only what the value
itself says (temporary, hidden and container paths, inline code, heuristic
hits). The crash handler is listed as Info, and a note says which settings
were not checked. Scan the server itself, or use the Docker image with
`--pid=host` and the server's disk mounted, to check them.

## Common false positives

- A crash reporter or monitoring agent installed without a package that
  sets `kernel.core_pattern` to its own program (Review).
- A build server that registers QEMU handlers for other processor types
  from a container (one Review for all of them).
- Software built from source in `/usr/local` named by `init=` on appliances
  and embedded boards (Suspicious: the first program of the system is not
  from a package; accept it once you know it).
- Custom boot entries in a script of your own in `/etc/grub.d` that does
  more than print (Review).

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, with and
without the typical server packages, the check reports nothing above Info.
On an Ubuntu cloud image it lists the image's own
`/etc/grub.d/01_track_initrdless_boot_fallback` (print-only) as Info.

## Verify by hand

```sh
cat /proc/sys/kernel/core_pattern /proc/sys/kernel/modprobe /proc/sys/kernel/poweroff_cmd
cat /proc/sys/kernel/hotplug /sys/kernel/uevent_helper 2>/dev/null
grep -H . /proc/sys/fs/binfmt_misc/* 2>/dev/null | grep -E 'interpreter|flags'
cat /proc/cmdline
grep -rsE 'core_pattern|kernel[./](modprobe|hotplug|poweroff_cmd)|binfmt_misc' /etc/sysctl.conf /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d
cat /etc/binfmt.d/*.conf /usr/lib/binfmt.d/*.conf 2>/dev/null
grep -rs 'init=' /etc/default/grub /etc/default/grub.d /etc/grub.d /etc/kernel/cmdline /boot/loader/entries
sudo grep -E '^\s*linux' /boot/grub/grub.cfg /boot/grub2/grub.cfg 2>/dev/null
dpkg -S /path/to/program    # or: rpm -qf /path/to/program
```

To put a value back: `sudo sysctl -w kernel.core_pattern=core` (or restart
`systemd-coredump`/`apport`), `echo -1 | sudo tee
/proc/sys/fs/binfmt_misc/<name>` to remove a handler, and after removing an
`init=` from the GRUB files, `sudo update-grub` (Debian, Ubuntu) or `sudo
grub2-mkconfig -o /boot/grub2/grub.cfg` (RHEL family).

## Limits

- **A kernel that lies.** A rootkit that controls the kernel can show any
  value in `/proc/sys`. The files are still read, and so is a detached disk.
- **Who may write the program** is checked only for "every user" (`o+w`).
  A helper owned by a service account, or in a directory a service account
  owns, is not reported here.
- **Arguments of a packaged program** are not judged beyond the shared
  heuristics and the script of an interpreter: `|/usr/bin/socat ...` with
  harmless-looking arguments passes.
- **The boot image is not opened.** `rdinit=` and hooks inside the initramfs
  are not looked at (`event-hooks` reads the hook directories the image is
  built from).
- **Other boot loaders.** GRUB, BLS entries, extlinux/syslinux and the
  Raspberry Pi's `cmdline.txt` are read; zipl, U-Boot scripts, EFI boot
  entries with their own command line and unified kernel images are not.
- **`/boot/grub/grub.cfg` is readable by root only** on most systems; without
  root a note says it was not read.
- **Offline disks** are judged as if their processor type were that of the
  machine running spoor when deciding whether a `binfmt_misc` pattern is for
  another processor type.
- **`systemd.unit=`, `rd.break` and other parameters** that change what
  boots without naming a program are not reported.
- A program that was replaced and then **put back** leaves nothing here.
