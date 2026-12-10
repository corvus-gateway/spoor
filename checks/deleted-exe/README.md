# deleted-exe — processes running from a deleted file

**ATT&CK:** T1070.004 (Indicator Removal: File Deletion)
**Tier:** quick (live system only)

## What it looks at

Every running process (kernel threads and zombies are skipped; a kernel
thread is a process without executable and command line, so children of
PID 2 inside a container's PID namespace are still examined) whose
`/proc/PID/exe` link ends in ` (deleted)`: the program file was removed or
replaced after the process started. Intruders start their tool and delete
it, so nothing stays on disk for a file scanner while it keeps running in
memory. Fileless malware goes further and runs from an anonymous memory
file (`memfd_create`), which shows up as `/memfd:<name> (deleted)`.

Processes are grouped by executable path; the finding lists their PIDs
(the key is the path, never a PID, so it stays stable across restarts).

The running image is hashed through `/proc/PID/exe` (works although the
file is gone; images over 128 MiB are not hashed) and looked up in the
known-malware lists. spoor's own process is never reported (by PID, and
any process running the same file as spoor, compared by device and inode,
not only by path).

For processes in containers, paths are inside the container; the check
looks at them through `/proc/PID/root` and does not compare them with the
host's package database. A process counts as in a container only when it has its own mount namespace
and its root directory (`/proc/PID/root`, by device and inode) differs from
PID 1's and the scanned root's. A service that systemd sandboxes
(`PrivateTmp=`, `ProtectSystem=`, ...) runs in its own mount namespace on the
host's root and is judged like any host process (see
[docs/offline.md](../../docs/offline.md#containers-on-the-server)). When
such a process sees another file at its program's path than the scanned
root has (something was mounted over it in its namespace), no package is
named for it and it is not taken for a service waiting for a restart after
an upgrade; the finding carries a `shadowed` evidence entry.

## Severities

| Severity | When |
|---|---|
| Malicious | The SHA-256 of the running image is on a known-malware list. |
| Suspicious | Running from an anonymous memory file (`/memfd:`) — except container runtimes, which re-execute themselves from memory on purpose and are not reported: the memfd name must be `runc_cloned:…`, `crun` or `youki` exactly and `argv[0]` must name the same runtime (`runc init`). |
| Suspicious | The deleted file was in a temporary directory (`/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm`), a hidden directory outside home directories, or under a blank/dot-only name. |
| Suspicious | The file was deleted and nothing exists at that path now (outside home directories). |
| Review | The file was in a home directory (also a hidden folder there) and was deleted: per-user tools (editor servers, AI coding assistants, version managers) update themselves and remove the old version while it runs. Suspicious when the path or command line matches a strong heuristic (miner, reverse shell). |
| Review | A file exists again at the same path and a package owns it: almost always a package upgrade, and the service was not restarted. |
| Review | A file exists again at the same path but no package owns it (or there is no package database, or the process is in a container): a program updated by hand or by its own updater. |

Evidence: PIDs (up to 10), user IDs, the command line (truncated, with
passwords and tokens such as `--password=…`, `-p…` for mysql, `user:pass@`
in URLs replaced by `***`), the
SHA-256 of the running image, the owning package. The fingerprint is the
SHA-256, so an accepted item that starts running a different image is
reported again.

## Common false positives

- **Service not restarted after a package upgrade** (Review): restart the
  service (`systemctl restart <service>`) or reboot. `needrestart` (Debian,
  Ubuntu) and `dnf needs-restarting` (Red Hat family) list such services.
- Self-updating agents (monitoring, backup, CI runners) that replace their
  own binary while running.
- A program run from `/tmp` while testing, then cleaned up.

## How to verify by hand

```sh
sudo ls -l /proc/<pid>/exe                    # shows "... (deleted)"
sudo cat /proc/<pid>/cmdline | tr '\0' ' '; echo
sudo ls -l /proc/*/exe 2>/dev/null | grep deleted
sudo sha256sum /proc/<pid>/exe                # hash of the running image
sudo cp /proc/<pid>/exe /root/evidence.bin    # keep a copy before killing it
```

If the program is unknown, keep a copy of the image as shown above before
stopping the process: once it exits, the deleted file is gone for good.

spoor itself is never reported: its own process, any process running its
own executable file, and spoor's background watcher still running a copy of
spoor that was replaced by the running spoor (an upgrade or reinstall; the
running image must be byte-identical to the running spoor, or the file now
at its path must be the running spoor's own file — a name alone is never
enough).
