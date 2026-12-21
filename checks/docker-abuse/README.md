# docker-abuse

Looks for a **Docker API that is open to the network**, for **containers
that hold the server** (the server's disk mounted read-write, the Docker
socket, privileged mode) or were started with a dropper or miner command,
and lists the accounts in the `docker` group.

ATT&CK: [T1610](https://attack.mitre.org/techniques/T1610/) (Deploy
Container), [T1611](https://attack.mitre.org/techniques/T1611/) (Escape to
Host), [T1133](https://attack.mitre.org/techniques/T1133/) (External Remote
Services).

An exposed Docker API is one of the most used ways into Linux servers.
TeamTNT, Kinsing, Commando Cat and the Docker API cryptojacking campaigns
reported through 2025 all work the same way: a bot finds port 2375, and one
request starts a container (usually a plain `alpine` or `ubuntu` image) that
mounts the server's `/` and writes a cron job or an SSH key into it with
`chroot`, or that downloads and runs a miner. No password is asked: whoever
reaches the port is root. The same container is what an intruder who got
into an account of the `docker` group creates to become root.

## What it reads

Files only. The check **never talks to the Docker socket or API and never
runs `docker`**, so it cannot disturb running containers and works on an
offline disk (`--root`).

| Source | What is taken from it |
| --- | --- |
| `/etc/docker/daemon.json` (or the file named by `--config-file`) | `hosts`, `tls`, `tlsverify`, `data-root` (and the old `graph`). |
| `docker.service` and its drop-ins (the unit directories of the [systemd-units](../systemd-units/README.md) check, applied in systemd's order, `ExecStart=` resets honoured) | The `dockerd` command line: `-H`/`--host`, `--tls`, `--tlsverify`, `--data-root`/`-g`, `--config-file`. `$NAME` and `${NAME}` are filled in from `Environment=` and `EnvironmentFile=` (`/etc/sysconfig/docker`, `/etc/default/docker` when the unit names them). |
| `docker.socket` and its drop-ins, and any other socket unit with `Service=docker.service` (the `docker-tcp.socket` of older guides) | `ListenStream=` values that are TCP ports or addresses (`ListenStream=2375` opens the API on every address), when the daemon uses `-H fd://`. |
| Running `dockerd` processes (live scans) | The same options from the command line, which also shows a daemon started by hand. `/proc/net/tcp*` tells whether the port is open right now. A `dockerd` whose port is not open on the server itself, or that runs in a container, is Docker-in-Docker and is listed as Info only. |
| `<data-root>/containers/<id>/config.v2.json` and `hostconfig.json` (`/var/lib/docker`, the `data-root` of `daemon.json` or the command line, and the snap's `/var/snap/docker/common/var-lib-docker`) | Every container Docker still knows: running, exited and never started. Name, image, creation time, state, command (`Path` + `Args`), health check command, environment variables, bind mounts (`MountPoints`, `Binds`, `Mounts`), `Devices`, `Privileged`, `CapAdd`, `PidMode`, `NetworkMode`, restart policy, compose project labels. |
| `<data-root>/volumes/<name>/opts.json` | What a volume of the `local` driver really mounts: a volume created with `o=bind,device=/` is the server's `/` under another name, one with `device=/dev/sda1` is a disk. |
| `/etc/group`, `/etc/passwd` | Members of the `docker` group. |

The container records are readable by root only. Without root the check says
so in a note (`cannot read /var/lib/docker/containers without root; the
containers on this server were not checked`) and reports only what it could
read; it does not claim the containers are fine.

## Findings

### Docker API

A TCP address counts as protected only with `tlsverify` (client
certificates). `tls` alone encrypts but lets anyone in.

| Finding | Grade | Why |
| --- | --- | --- |
| API on a TCP address other than loopback (`0.0.0.0`, `::`, a LAN or public address, a host name) without `tlsverify` | Suspicious | Anyone who can reach the port is root on the server. A normally run server never has this; a firewall in front is the only thing between it and the miners. |
| API on loopback (`127.0.0.1`, `localhost`, `tcp://:2375`, which dockerd binds to 127.0.0.1) without `tlsverify` | Review | Not reachable from outside, but every local account and every program (a web shell running as `www-data`) can become root through it. |
| API on a non-loopback address with `tlsverify` | Info | The documented way to manage Docker remotely; listed so a new one is noticed. |
| A `dockerd` inside a container listening on TCP without `tlsverify` | Info | Docker-in-Docker of a CI system. Not the server's own API. |

Evidence: `address`, `tls`, `configured_in` (the file, unit or PID),
`listening` (live scans: whether the port is open now).

### Containers

One finding per container, by what it holds and what it runs. "Its command"
below also means its health check command, which Docker runs inside the
container again and again.

The host path of a mount is what it really names, not how it was written:
`/proc/1/root` is `/`, a symbolic link to `/` or `/etc` counts as `/` or
`/etc` (the evidence says `given as ..., a link`), a `local` volume that
bind-mounts a host directory counts as that directory, and containers that
took their mounts from another one (`--volumes-from`) have them too.

| Finding | Grade | Why |
| --- | --- | --- |
| The server's `/` mounted read-write **and** privileged mode or `--cap-add ALL` | Suspicious | The exact shape of the takeover container. Management tools mount the Docker socket instead; monitoring agents mount `/` read-only. |
| Its command changes into the server's file system (`chroot /host` where `/` is mounted, writable or privileged; any `chroot`, also `cd /mnt && chroot .`, while `/` is mounted read-write); or names cron, `authorized_keys`, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `ld.so.preload`, systemd units or `rc.local` while `/` or a sensitive host directory is mounted read-write; or runs `nsenter` into PID 1 (`-t 1`, `-at 1`, `--target 1`) with the host's PID namespace and privileged mode or added capabilities | Suspicious | This is the command that plants the backdoor or opens a root shell on the server. |
| Its command mounts a disk of the server (`mount /dev/sda1 /mnt`) in privileged mode, with `SYS_ADMIN` or with the disk given as a device; or sets `release_agent`, `notify_on_release`, `uevent_helper` or a piped `core_pattern` in privileged mode or with added capabilities | Suspicious | The escapes that need no bind mount. |
| The control socket is mounted and its command asks the engine for a container with host access (`docker run --privileged`, `-v /:/...`, `--pid=host`, or the API's `/containers/create`) | Suspicious | The container is only the first step; the second one holds the server. |
| Its command downloads and runs a script (also `... \| /bin/sh`, `python -c` with `urlopen` and `exec`), opens a reverse shell, mentions a miner (`xmrig`, `stratum+tcp://`, ...), names a known mining pool or a Monero wallet address, downloads from a Tor `.onion` address, saves a download from a bare IP address and runs it, or pipes a base64-decoded payload into a shell (the Strong rules of [`internal/heur`](../../internal/heur/heur.go) plus the ones in [containers.go](containers.go)) | Suspicious | A dropper or miner, whatever the container holds. |
| The value of an environment variable does one of the things in the row above (`-e POOL_URL=stratum+tcp://...`, `-e C='curl ... \| sh'` run with `sh -c "$C"`) | Suspicious | Miner images take the pool and wallet from the environment; a dropper is hidden there to keep the command line clean. |
| The server's `/` mounted read-write together with any other Strong rule | Suspicious | |
| The server's `/` mounted read-write, alone | Review | It can change every file of the server. |
| A sensitive host path mounted read-write: `/etc`, `/root`, `/usr`, `/bin`, `/sbin`, `/lib`, `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/local/bin`, `/boot`, `/var`, `/var/spool`, `/proc`, cron directories and files (`/var/spool/cron*`, `/etc/cron*`), systemd unit directories, `/etc/ssh`, any `.ssh` directory or `authorized_keys`, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers(.d)`, `/etc/pam.d`, `/etc/init.d`, `/etc/profile(.d)`, `/etc/ld.so.preload`, `/etc/rc.local`, root's shell start files | Review | Programs, accounts, scheduled jobs or keys that root uses live there. Single files and application directories below them (`/etc/letsencrypt`, `/etc/nginx/nginx.conf`, `/etc/localtime`, `/lib/modules`) do not count. |
| A container engine's control socket mounted (`docker.sock`, `containerd.sock`, `podman.sock`, `crio.sock`), or `/run`, `/var/run` as a whole; read-only too, because that does not stop API calls | Review | Whoever controls the container can start another one with the whole disk mounted. |
| Privileged mode, `--cap-add ALL`, `SYS_ADMIN` or `SYS_MODULE`; `SYS_PTRACE` together with the host's PID namespace | Review | Enough kernel permission to leave the container. |
| A disk or the memory of the server given as a device (`--device /dev/sda`, `/dev/nvme0n1p1`, `/dev/mapper/...`, `/dev/mem`), or a `local` volume that mounts a disk device | Review | A disk device can be read and written directly (`debugfs`), past all file permissions. |
| Another Strong rule alone (`echo <base64> \| base64 -d > file`, `LD_PRELOAD=`, history wiping), or a file downloaded by host name, then made executable or run (`wget -O /usr/local/bin/mc https://...; chmod +x ...`) | Review | Unusual, but some images unpack a certificate or fetch a tool this way. |
| The server's `/` mounted read-only and nothing else | Info | It can read every file, not change any. |

Never reported on their own: named volumes, application directories (also
as a compose bind volume, `o: bind, device: /srv/data`), read-only mounts of
host files, `NET_ADMIN`, `SYS_RAWIO` and other capabilities, host
networking, the host's PID namespace, published ports, other devices
(`/dev/dri`, `/dev/net/tun`, USB, loop devices), bash's `/dev/tcp/host/port`
used to see whether a port answers (`until (echo > /dev/tcp/db/5432); do
sleep 1; done`, health checks) with no shell connected to it, the image
name. The
image name is evidence, never a reason to grade lower or higher: intruders
use `alpine` and `ubuntu`, and can name an image `portainer/portainer-ce`.

Evidence: `container`, `id`, `image`, `image_id`, `created`, `state`
(`running since ...`, `exited with code 0 at ...`, `created, never
started`), `restart_policy` (`always` and `unless-stopped` are marked: the
container starts again after every reboot, which makes it persistence),
`mounts` (the host paths that count, with read-write or read-only, and how
the path was given when through a link, `/proc/1/root` or a volume),
`disks`, `privileged`, `cap_add`, `pid_mode`, `network_mode`, `command`
(shortened, passwords and tokens replaced by `***`), `healthcheck` and
`environment` (only what matched), `compose_project` (the project and
compose file, from the labels), `rules`. Text taken from the records is
shown with control characters replaced by `?`: the records are files, and
whoever is root can write anything into them.

The finding is keyed by the container **name**, so it keeps its ID when
`docker compose up` recreates the container. The fingerprint covers the
image name, the command, the health check, what the container holds, the
matching environment variables and the restart policy:
an accepted container that changes in one of these is reported again.

### docker group

| Finding | Grade | Why |
| --- | --- | --- |
| Accounts of people (uid 1000 and above) in the `docker` group, in one finding | Info | Membership is root without a password. Very common, so it is a listing; the fingerprint changes when the list changes. Service accounts in the group are named in the evidence. |

## Common false positives

- **Management tools**: Portainer, Watchtower, Traefik, nginx-proxy, Dozzle,
  GitLab Runner, Jenkins agents and backup tools mount `docker.sock`. Review,
  once per container; accept them if you know them.
- **Monitoring agents**: cAdvisor (privileged, `/var/run`), Netdata
  (`SYS_ADMIN`, `SYS_PTRACE`, the socket), Falco and Sysdig (privileged) are
  Review. node-exporter (`/:/host:ro`) is Info.
- **VPN, browser and FUSE containers**: WireGuard images add `SYS_MODULE`,
  headless Chrome and rclone/s3fs mounts add `SYS_ADMIN`. Review.
- **A rescue or debugging container** an administrator started with
  `--privileged -v /:/host` and never removed is Suspicious: it is
  indistinguishable from the attack. Remove it (`docker rm`) or accept it.
- **A miner you run yourself** is Suspicious.
- **A container whose command installs something with `curl ... | sh`**
  (seen in development stacks: `command: bash -c "curl -fsSL
  https://deb.nodesource.com/setup_22.x | bash - && ..."`) is Suspicious: it
  is the same command line Kinsing uses. Build the tool into the image, or
  accept the finding.
- **Disk health tools** (Scrutiny, smartctl exporters) and storage software
  that are given `/dev/sda` are Review.
- **The API bound to a LAN or docker bridge address** (`tcp://172.17.0.1:2375`)
  so containers or a build server can use it is Suspicious: every container
  and every machine on that network is root on the server.

Measured on records written by Docker 29.1 (in a `docker:dind` container)
for a compose stack of 13 services plus 9 hand-started containers
([testdata/docker29](testdata/docker29)): nginx, PostgreSQL, Redis (with
`NET_ADMIN`), a worker with host networking and several host directories,
and a one-shot container give **nothing**; Traefik, Watchtower, Portainer,
GitLab Runner, cAdvisor, Netdata, the containers with `SYS_ADMIN` or
`SYS_MODULE` and four bare ones (`/` read-write, `/etc` read-write,
privileged, `--cap-add ALL`) give one Review each, 12 in all; node-exporter
gives Info; the four
attack-style containers (host mount + chroot + cron, miner dropper, SSH key
into `/root`, `nsenter` escape) give Suspicious.

A second set of records, also written by Docker 29 in a `docker:dind`
container ([testdata/evasion](testdata/evasion)), holds the less direct
ways to the same end: `/` through `/proc/1/root`, a symbolic link, a bind
volume and `--volumes-from`; a disk as a device or volume; `cd /mnt &&
chroot .`; `mount /dev/sda1`; `release_agent`; `nsenter -at 1`; `docker run
--privileged` and the API through a mounted socket; a pool and a wallet as
the only arguments; a dropper in an environment variable and in the health
check. Each is reported at the grade the direct form gets.

A live run as root inside that `docker:dind` container with a running
compose stack of 14 services (nginx with a health check, Redis, Traefik,
Portainer, Watchtower, node-exporter and stand-ins with the documented
settings of PostgreSQL, a WireGuard container, a log shipper, a backup
container, a disk health tool, fail2ban and a media server) gave 5 Review
(Traefik, Portainer, Watchtower: the socket; the WireGuard stand-in:
`SYS_MODULE`; the disk health stand-in: `/dev/sda`), 2 Info (node-exporter
and the backup container: `/` read-only) and nothing for the other seven.

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with the
typical server packages installed, and on a server with Docker installed
with its default unit, socket and no `daemon.json`, the check reports
nothing.

## Limits

- Only Docker. **Podman, containerd, CRI-O and Kubernetes are not read**:
  Podman keeps the settings of a container in a database
  (`/var/lib/containers/storage/libpod`) and writes a JSON file only once
  the container has been started, containerd and Kubernetes keep theirs in
  their own stores. Rootless Docker (`~/.local/share/docker`) is not read
  either.
- A container started with `--rm`, or removed by the intruder, leaves no
  record. What it wrote to the server (cron jobs, SSH keys, miners) is what
  the other checks look for.
- The image's own entrypoint script is not judged, only the command line,
  health check and environment Docker recorded. A miner baked into an
  image and started without arguments is not seen here;
  [outbound-conn](../outbound-conn/README.md) looks at running processes
  for connections to mining pools.
- Whether a firewall or a cloud security group blocks the API port cannot be
  seen from the server.
- What was run later inside a container with `docker exec` is not
  recorded by Docker. A container that only holds `/` read-write and
  sleeps (`-v /:/mnt alpine sleep infinity`) is therefore Review, not
  Suspicious.
- A program that forwards the Unix socket to a TCP port (`socat
  TCP-LISTEN:2375,fork UNIX-CONNECT:/var/run/docker.sock`, in a unit or a
  container) is not recognised as an open API. As a container it is
  reported for the mounted socket (Review).
- A bind mount of a home directory (`-v /home/user:/h`) is not counted as
  sensitive, although `.ssh/authorized_keys` can be written through it:
  application directories under `/home` are too common.
- At most 5000 container records per data directory are read and 200
  container findings reported, the most serious first; a note says when
  either limit was reached.
- Swarm services and Docker plugins are not read.

## Verify by hand

```sh
sudo ss -ltnp | grep -E ':(2375|2376)\b'        # is the API open on TCP?
cat /etc/docker/daemon.json
systemctl cat docker.service docker.socket | grep -E 'ExecStart|ListenStream'
sudo docker ps -a --no-trunc                    # every container, also exited ones
sudo docker inspect NAME | less                 # Mounts, HostConfig.Privileged, Path, Args, Config.Env
sudo docker volume inspect VOLUME               # Options: o=bind, device=... is a host path
sudo docker logs --tail 50 NAME
getent group docker
```

If the API was open to the internet, assume it was found: look at every
container you did not create, at cron jobs (`sudo spoor scan --check cron`),
at `authorized_keys`, and close the port (remove `tcp://` from `hosts` or
`-H`, restart Docker). To manage Docker from another machine use
`docker -H ssh://user@server` or `tlsverify` with client certificates.
