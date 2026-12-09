# hidden-proc — processes hidden from the process list

**ATT&CK:** T1014 (Rootkit)
**Tier:** quick (live system only)

## What it looks at

Rootkits hide the processes of the malware they protect (usually a
cryptocurrency miner or a backdoor). spoor is a static Go binary that reads
`/proc` itself without the C library, so it compares two views:

1. **Kernel-level hiding.** Kernel rootkits (Diamorphine, Reptile, ...)
   remove PIDs from the `/proc` directory listing, but the kernel still
   answers when the PID is asked for directly. spoor asks the kernel about
   every PID in use with `getpriority(2)` (a read-only query, about 0.2 µs
   per PID) and compares the answers with the listing. The probe runs from
   PID 1 to 1024 above the highest PID in use (`ns_last_pid`, the last PID
   handed out, or the highest listed PID), never beyond `pid_max`. PIDs are
   handed out upwards, so a hidden process has a PID at or below
   `ns_last_pid`; only one that survived a wrap-around of the PID counter
   and is above every other PID could lie beyond. (Probing all of the
   default `pid_max` of 4194304 cost about a second of CPU per run; inside a
   container or on a server with low PIDs the bounded probe takes a few
   milliseconds.) Threads also answer, so a PID only counts when
   `/proc/<pid>/status` is readable and `Tgid == Pid` (it is a process, not
   a thread). The directory is listed again after the probe and the PID is
   checked again, so a process that started or ended meanwhile is not
   reported. When the process view is not the `/proc` of spoor's own PID
   namespace (`--proc` elsewhere), each PID is looked up in that procfs
   instead (slower, so the probe stops a little above the highest known PID
   and after 15 seconds).
2. **User-space hiding.** User-space rootkits such as libprocesshider are
   shared libraries preloaded into every program (via `/etc/ld.so.preload`)
   that filter what `ps`, `top` and friends see. They cannot affect spoor.
   On the live system (`--root /` and `/proc`), spoor runs the system's
   `ps -e -o pid=` (`/bin/ps` or `/usr/bin/ps`, with `LC_ALL=C`, a fixed
   `PATH` and a 20-second limit) and reports processes that existed in
   `/proc` both before and after the `ps` run (same start time) but are
   missing from its output. This is the only external command spoor runs.
   When `ps` is not installed (minimal container images) this part is
   skipped with a note. spoor runs `ps` as root, so a `ps` whose contents
   differ from what its package installed is not run (also a note; the
   package verification checks report the changed file).

The key is the program path plus the command name, never the PID. The
running image is hashed and looked up in the known-malware lists.

## Severities

| Severity | When |
|---|---|
| Suspicious | A process hidden from the `/proc` listing (kernel rootkit). |
| Suspicious | A long-lived process that `ps` does not show (user-space rootkit). |
| Malicious | Either of the above, and the image's SHA-256 is on a known-malware list. |

Evidence: PID, parent PID, user ID, program path, command line (passwords
and tokens replaced by `***`), SHA-256.

## Common false positives

None known on normal systems. Possible rare causes:

- `ps` replaced by a wrapper script or a broken procps installation (the
  user-space part);
- security or tracing tools that hook the kernel (the kernel part).

Mounting `/proc` with `hidepid=` does not cause findings: hidden processes
of other users are not readable either, so they are not counted.

## How to verify by hand

```sh
ls /proc | grep -x <pid>          # empty: hidden from the listing
cat /proc/<pid>/status | head     # yet it answers when asked directly
ps -p <pid> -o pid,comm           # empty: hidden from ps
cat /etc/ld.so.preload            # user-space rootkits are usually listed here
sudo ls -l /proc/<pid>/exe
sudo cat /proc/<pid>/cmdline | tr '\0' ' '; echo
```

A kernel rootkit can also fool spoor. For certainty, shut the server down
and scan its disk from another machine (`spoor scan --root /mnt/disk`).
