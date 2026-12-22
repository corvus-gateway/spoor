#!/bin/sh
# Integration test of spoor on one distribution image.
#
#   test/integration/run.sh <image>            e.g. debian:12, rockylinux/rockylinux:9
#   SPOOR_BIN=/path/to/spoor test/integration/run.sh debian:12
#
# Called by `make fp-test` and .github/workflows/integration.yml. Needs docker and jq;
# builds a static spoor with `go` when SPOOR_BIN is not set. Three parts:
#
#   1. clean     spoor scan in a fresh container of <image>: no finding may be
#                suspicious or malicious.
#   2. server    the same after installing a typical server package set (ssh, cron,
#                sudo, nginx, php-fpm, mariadb, fail2ban, postfix, rsyslog, ...) with
#                the daemons started: no suspicious/malicious finding, and no more
#                Review findings than REVIEW_MAX (see review_max below).
#   3. detect    plant.sh plants harmless stand-ins of common intrusion traces (PANIX
#                style) in a fresh server container; every expected check must report
#                its trace at the expected minimum severity.
#
# The binary is mounted read-only at /opt/spoortest/spoor; scans run inside the
# container (no --pid=host), so they see the container's processes and files.
# Exit status: 0 all passed, 1 a false positive or a missed detection, 2 setup error.
#
# Environment: SPOOR_BIN (prebuilt linux binary for the docker host's architecture),
# SPOOR_IT_KEEP=1 (keep containers for debugging), SPOOR_IT_PARTS ("clean server
# detect" by default), SPOOR_IT_NO_CACHE=1 (rebuild the package images from scratch).
# Docker hygiene: containers are named spoor-test-it-*, labelled spoor-test=1 and
# spoor-test-run=<this run>, and removed on exit by that label filter only. The
# package images are tagged spoor-test-it:<image>-server[-detect] and kept as a
# cache; remove them with: docker rmi $(docker images -q spoor-test-it)
set -eu

IMAGE=${1:-}
if [ -z "$IMAGE" ]; then
	echo "usage: $0 <image>   (debian:12, ubuntu:24.04, rockylinux/rockylinux:9, almalinux:9)" >&2
	exit 2
fi
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
PARTS=${SPOOR_IT_PARTS:-clean server detect}
SLUG=$(printf '%s' "$IMAGE" | tr -c 'a-zA-Z0-9\n' '-')
WORK=$(mktemp -d "${TMPDIR:-/tmp}/spoor-it.XXXXXX")
# Every container this script starts is named spoor-test-it-*, carries the labels
# spoor-test=1 and spoor-test-run=<RUNID>, and is removed by that label filter only,
# so a shared docker host's other containers are never touched.
RUNID=$$-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')
LABELS="--label spoor-test=1 --label spoor-test-run=$RUNID"
FAILED=0

say() { printf '%s\n' "$*"; }
die() { printf 'run.sh: %s\n' "$*" >&2; exit 2; }

# shellcheck disable=SC2317,SC2329 # called from cleanup (the EXIT trap)
ours() { docker ps -aq --filter label=spoor-test=1 --filter "label=spoor-test-run=$RUNID"; }

# shellcheck disable=SC2317,SC2329 # run by the EXIT trap
cleanup() {
	if [ "${SPOOR_IT_KEEP:-}" != 1 ]; then
		ours | xargs -r docker rm -f >/dev/null 2>&1 || true
	else
		kept=$(docker ps -a --filter label=spoor-test=1 --filter "label=spoor-test-run=$RUNID" --format '{{.Names}}' | tr '\n' ' ')
		[ -z "$kept" ] || say "kept containers: $kept"
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 2' INT TERM

command -v docker >/dev/null 2>&1 || die "docker not found"
command -v jq >/dev/null 2>&1 || die "jq not found"

case "$IMAGE" in
debian:* | ubuntu:*) FAMILY=deb ;;
*rocky* | *alma* | *centos* | *rhel* | *fedora*) FAMILY=rpm ;;
*) die "unsupported image $IMAGE (debian/ubuntu/rocky/alma)" ;;
esac

# Review findings allowed on the typical server, per distribution. Measured with
# this script (2026-12): clean images give 0 Review; the server package set gives
# debian:12 0, ubuntu:24.04 0, rocky 9 0, alma 9 0 (see the printed Review list).
# The margin of 3 absorbs new package versions in the weekly run; a bigger jump
# means a check got noisier and must be looked at.
review_max() {
	case "$IMAGE" in
	*) echo 3 ;;
	esac
}

# --- the binary ------------------------------------------------------------------
if [ -n "${SPOOR_BIN:-}" ]; then
	BIN=$(cd "$(dirname "$SPOOR_BIN")" && pwd)/$(basename "$SPOOR_BIN")
	[ -x "$BIN" ] || die "SPOOR_BIN=$SPOOR_BIN is not executable"
else
	ARCH=$(docker version --format '{{.Server.Arch}}' 2>/dev/null || true)
	[ -n "$ARCH" ] || ARCH=$(go env GOARCH)
	BIN=$WORK/spoor
	say "building spoor (linux/$ARCH, static)"
	if command -v go >/dev/null 2>&1; then
		(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -ldflags "-s -w -X main.version=it" -o "$BIN" ./cmd/spoor) || die "go build failed"
	else
		# shellcheck disable=SC2086
		docker run --rm --name "spoor-test-it-build-$RUNID" $LABELS -u "$(id -u):$(id -g)" -e HOME=/tmp -e CGO_ENABLED=0 -v "$REPO:/src:ro" -v "$WORK:/out" -w /src golang:1.27 \
			go build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=it" -o /out/spoor ./cmd/spoor || die "go build (container) failed"
	fi
fi

# --- container helpers -----------------------------------------------------------
# /dev/shm is mounted with exec like on a normal systemd host (docker's default is
# noexec, which would stop the /dev/shm process trace from starting).
start() { # start <name> <image> [docker run options]: a detached container that idles
	name=$1
	image=$2
	shift 2
	# shellcheck disable=SC2086
	docker run -d --rm --name "$name" $LABELS --hostname spoor-it \
		--tmpfs /dev/shm:rw,nosuid,nodev,exec,size=64m "$@" \
		-v "$BIN:/opt/spoortest/spoor:ro" "$image" sleep infinity >/dev/null || die "cannot start $image"
}

scan() { # scan <container> <out.json>
	rc=0
	docker exec "$1" /opt/spoortest/spoor scan --json --no-save >"$2" 2>"$2.err" || rc=$?
	if [ "$rc" -gt 2 ] || ! jq -e .findings "$2" >/dev/null 2>&1; then
		cat "$2.err" >&2
		die "spoor scan failed in $1 (exit $rc)"
	fi
	jq -r '.checks[] | select(.status != "ok") | "  check \(.id): \(.status) \(.error // "")"' "$2"
}

count() { jq "[.findings[] | select(.severity == \"$2\")] | length" "$1"; }

list() { # list <json> <severity...>
	f=$1
	shift
	for sv in "$@"; do
		jq -r --arg s "$sv" '.findings[] | select(.severity == $s) | "  \(.severity)\t\(.check)\t\(.key)\t\(.title)"' "$f"
	done
}

# fp <json> <label> <max review>: fail on suspicious/malicious, or too many Review.
fp() {
	m=$(count "$1" malicious)
	s=$(count "$1" suspicious)
	r=$(count "$1" review)
	i=$(count "$1" info)
	say "$2: malicious=$m suspicious=$s review=$r info=$i"
	list "$1" malicious suspicious review
	if [ "$m" -gt 0 ] || [ "$s" -gt 0 ]; then
		say "FAIL $2: false positive (suspicious or malicious on an unmodified system)"
		FAILED=1
	fi
	if [ "$r" -gt "$3" ]; then
		say "FAIL $2: $r Review findings, more than the allowed $3"
		FAILED=1
	fi
}

# The package image (FROM <image>), built once and cached by docker.
server_image() {
	tag=spoor-test-it:$SLUG-server
	if [ "$FAMILY" = deb ]; then
		cat >"$WORK/Dockerfile.server" <<EOF
FROM $IMAGE
ENV DEBIAN_FRONTEND=noninteractive
RUN printf '%s\n' 'postfix postfix/main_mailer_type select Internet Site' 'postfix postfix/mailname string mail.example.com' | debconf-set-selections \\
 && apt-get update -qq \\
 && apt-get install -y -qq openssh-server cron sudo nginx php-fpm mariadb-server fail2ban unattended-upgrades certbot postfix rsyslog >/dev/null \\
 && apt-get clean
EOF
	else
		cat >"$WORK/Dockerfile.server" <<EOF
FROM $IMAGE
RUN dnf install -y -q openssh-server cronie sudo nginx php-fpm mariadb-server dnf-automatic postfix rsyslog \\
 && { dnf install -y -q epel-release && dnf install -y -q fail2ban certbot || echo "EPEL not available: fail2ban and certbot skipped"; } \\
 && dnf clean all -q \\
 && ssh-keygen -A \\
 && { mariadb-install-db --user=mysql >/dev/null 2>&1 || mysql_install_db --user=mysql >/dev/null 2>&1 || true; }
EOF
	fi
	# the detection image adds socat for the bind shell stand-in and e2fsprogs
	# (chattr) for the locked-file traces
	if [ "$FAMILY" = deb ]; then
		inst='apt-get install -y -qq socat e2fsprogs >/dev/null && apt-get clean'
	else
		inst='dnf install -y -q socat e2fsprogs && dnf clean all -q'
	fi
	printf 'FROM %s\nRUN %s\n' "$tag" "$inst" >"$WORK/Dockerfile.detect"
	nc=""
	[ "${SPOOR_IT_NO_CACHE:-}" = 1 ] && nc="--no-cache --pull"
	say "building package images ($tag, $tag-detect)"
	# shellcheck disable=SC2086
	docker build -q $nc --label spoor-test=1 -t "$tag" - <"$WORK/Dockerfile.server" >/dev/null || die "package image build failed"
	# shellcheck disable=SC2086
	docker build -q $nc --label spoor-test=1 -t "$tag-detect" - <"$WORK/Dockerfile.detect" >/dev/null || die "detect image build failed"
	SERVER_IMAGE=$tag
	DETECT_IMAGE=$tag-detect
}

start_services() { # start daemons the way their units would, best effort
	docker exec -i "$1" sh -s <"$HERE/services.sh" || say "  (some services did not start)"
}

T0=$(date +%s)
say "== spoor integration test: $IMAGE ($FAMILY)"

# --- 1. clean image --------------------------------------------------------------
case " $PARTS " in *" clean "*)
	say ""
	say "-- 1. clean $IMAGE"
	c=spoor-test-it-$SLUG-clean-$RUNID
	start "$c" "$IMAGE"
	scan "$c" "$WORK/clean.json"
	fp "$WORK/clean.json" "clean" 0
	;;
esac

needs_pkg=0
case " $PARTS " in *" server "* | *" detect "*) needs_pkg=1 ;; esac
[ "$needs_pkg" = 1 ] && server_image

# --- 2. typical server -----------------------------------------------------------
case " $PARTS " in *" server "*)
	say ""
	say "-- 2. typical server on $IMAGE"
	c=spoor-test-it-$SLUG-server-$RUNID
	start "$c" "$SERVER_IMAGE"
	start_services "$c"
	scan "$c" "$WORK/server.json"
	fp "$WORK/server.json" "server" "$(review_max)"
	;;
esac

# --- 3. detection ----------------------------------------------------------------
# check|minimum severity|marker (in the finding's key, path or title)|trace
# Markers of the form @name are filled in from "MARK name value" lines printed by
# plant.sh (paths that differ between distributions). A trace plant.sh could not
# plant here for a reason outside spoor prints "SKIP name reason" instead and is
# shown as skipped, not as missed (chattr +i on a kernel whose tmpfs has no inode
# flags).
# shellcheck disable=SC2016 # literal $_POST in a description
EXPECT='accounts|suspicious|sysbak|UID-0 backdoor account
accounts|suspicious|guestx|login account with empty password
ssh-keys|review|/root/.ssh/authorized_keys|extra key for root
ssh-keys|suspicious|@svckeys|key for a service account
sshd-config|suspicious|/tmp/.ssh-keys|AuthorizedKeysFile in /tmp
cron|suspicious|/etc/cron.d/sysupdate|cron.d job curl | sh
cron|suspicious|@usercron|user crontab @reboot /dev/shm program
redis-abuse|suspicious|@rediscron|Redis database dump saved as the crontab of root
redis-abuse|suspicious|/etc/redis/redis.conf|redis.conf saving the database as authorized_keys
login-records|suspicious|guessed:203.0.113.50|60 failed passwords from 203.0.113.50, then an accepted password for root
login-records|suspicious|tamper:zeroed:/var/log/wtmp|wtmp with three records blanked out between real ones
systemd-units|suspicious|dbus-helper.service|enabled unit running /tmp program
user-autostart|suspicious|/home/guestx/.config/systemd/user|user unit with reverse shell
shell-init|suspicious|/root/.bashrc|.bashrc reverse shell
shell-init|suspicious|/etc/profile.d/sys-update.sh|profile.d base64 | bash
init-scripts|review|rc.local|rc.local command
init-scripts|review|init.d/sysmon|unowned init.d script
ld-preload|suspicious|libsysdbg.so|ld.so.preload unowned library
pam|suspicious|/etc/pam.d/sshd|auth sufficient pam_permit.so in sshd
pam|suspicious|pam_sysauth.so|unowned PAM module
sudoers|suspicious|/etc/sudoers.d/90-svc|NOPASSWD ALL for a nologin account
writable-exec|suspicious|/opt/backup/backup.sh|root cron job running a world-writable script
writable-exec|suspicious|/var/tmp/springboot/vhost/scripts/x.sh|root service script in a chmod -R 777 directory
docker-abuse|suspicious|api:0.0.0.0:2375|Docker API open to the network (daemon.json)
docker-abuse|suspicious|container:dbus-helper|privileged container record with / mounted, writing a cron job
docker-abuse|suspicious|container:netns-sync|unprivileged container record with /proc/1/root mounted, chroot and a download piped into /bin/sh
suid|suspicious|/var/tmp/.bash|SUID copy of bash
pkg-tampered|suspicious|@tampered|modified package binary
pkg-unowned|review|/usr/bin/kworkerd|unowned ELF in /usr/bin
proc-location|suspicious|/dev/shm/kworker|process running from /dev/shm
deleted-exe|suspicious|/var/tmp/.upd|process from a deleted file
known-malware|malicious|/tmp/spoor-selftest|known-malware self-test file
webshell|suspicious|/var/www/html/wp-cache.php|PHP web shell eval($_POST)
webshell|suspicious|wp-content/uploads/.htaccess|uploads .htaccess running .jpg as PHP
webshell|suspicious|/var/www/html/.user.ini|.user.ini running an uploaded x.jpg before every PHP page
event-hooks|suspicious|@pkghook|package manager hook (APT setting or dnf plugin) starting a /tmp program
event-hooks|suspicious|/etc/update-motd.d/137-python-upgrades|login message script with a reverse shell
event-hooks|suspicious|/etc/NetworkManager/dispatcher.d/90-ifup.bak|network event script named like a backup file that adds a login key
listening-ports|suspicious|socat|socat bind shell on port 4444
listening-ports|suspicious|/etc/kinsing|renamed listener in /etc on port 4445
packet-sniffers|suspicious|@sniffer|packet socket held by a deleted /dev/shm program named like a daemon (BPFDoor)
temp-files|suspicious|/dev/shm/.x/kswapd0|stopped program in a hidden /dev/shm directory
temp-files|suspicious|/dev/shm/.x/go|dropper stage without a #! line in /dev/shm
temp-files|suspicious|/var/tmp/.cache/config.json|XMRig-style settings file in /var/tmp
temp-files|review|/dev/.udevdb-x|regular file among the device nodes
file-attrs|suspicious|@lockedcron|cron.d job locked with chattr +i
file-attrs|suspicious|@lockedkeys|authorized_keys locked with chattr +i
file-attrs|suspicious|@lockedprog|program in /dev/shm locked with chattr +i
file-attrs|suspicious|@chattrcopy|renamed copy of chattr
cron|suspicious|@atjob|queued at job with a reverse shell
event-hooks|suspicious|/etc/udev/rules.d/10-backdoor.rules|udev rule handing a /tmp script to at
event-hooks|suspicious|org.panix.persistence.service|D-Bus service starting a reverse shell script
kernel-exec|suspicious|/etc/default/grub.d/99-panix.cfg|GRUB setting with init= naming a script
kernel-exec|suspicious|/etc/sysctl.d/99-core.conf|sysctl file making a /tmp program the crash handler
reverse-shell|suspicious|@revshell|bash wired to a TCP connection
polkit|suspicious|/etc/polkit-1/rules.d/99-panix.rules|polkit rule answering yes to everyone
polkit|suspicious|99-panix.pkla|legacy polkit file answering yes to everyone
git-hooks|suspicious|/srv/deploy/.git/hooks/pre-commit|git pre-commit hook with a reverse shell
git-hooks|suspicious|/srv/deploy/.git/config|git core.pager with a reverse shell
shell-history|suspicious|/root/.bash_history|shell history of root linked to /dev/null
shell-history|suspicious|@svchist|commands typed as the web server account
python-autoexec|suspicious|zz-sys-update.pth|Python path file that decodes and runs a payload
python-autoexec|suspicious|/sitecustomize.py|Python sitecustomize module with a connect-back shell
writable-exec|suspicious|/opt/dev/hook.sh|udev rule program in a chmod 777 directory
writable-exec|review|/opt/crash/h|crash handler owned by a service account'

sevnum() {
	case "$1" in info) echo 0 ;; review) echo 1 ;; suspicious) echo 2 ;; malicious) echo 3 ;; *) echo -1 ;; esac
}

case " $PARTS " in *" detect "*)
	say ""
	say "-- 3. detection on $IMAGE"
	c=spoor-test-it-$SLUG-detect-$RUNID
	# chattr needs CAP_LINUX_IMMUTABLE, which docker drops by default. plant.sh sets
	# the immutable flag only on files in a tmpfs (/root/.ssh and /etc/cron.d here,
	# and /dev/shm): a locked file in the container's own layer would make docker
	# fail to remove the container.
	start "$c" "$DETECT_IMAGE" --cap-add LINUX_IMMUTABLE --tmpfs /root/.ssh:rw,nosuid,nodev,mode=700 \
		--tmpfs /etc/cron.d:rw,nosuid,nodev,mode=755
	# The tmpfs hides the image's own /etc/cron.d: put the packaged cron files back,
	# unchanged, from a second container of the same image.
	# shellcheck disable=SC2086
	docker run --rm --name "spoor-test-it-$SLUG-crond-$RUNID" $LABELS "$DETECT_IMAGE" tar -C /etc/cron.d -cf - . 2>/dev/null |
		docker exec -i "$c" tar -C /etc/cron.d -xpf - 2>/dev/null || say "  (packaged /etc/cron.d files not restored)"
	start_services "$c"
	docker exec -i "$c" sh -s <"$HERE/plant.sh" >"$WORK/plant.log" 2>&1 || {
		cat "$WORK/plant.log"
		die "plant.sh failed"
	}
	grep -v -e '^MARK ' -e '^SKIP ' "$WORK/plant.log" | sed 's/^/  plant: /' || true
	sleep 1
	scan "$c" "$WORK/detect.json"
	missed=0
	printf '\n  %-15s %-11s %-11s %-6s %s\n' CHECK EXPECTED GOT RESULT TRACE
	printf '%s\n' "$EXPECT" | while IFS='|' read -r chk sev marker what; do
		case "$marker" in
		@*)
			name=${marker#@}
			marker=$(sed -n "s/^MARK $name //p" "$WORK/plant.log" | head -n 1)
			if [ -z "$marker" ]; then
				why=$(sed -n "s/^SKIP $name //p" "$WORK/plant.log" | head -n 1)
				if [ -n "$why" ]; then
					printf '  %-15s %-11s %-11s %-6s %s (%s)\n' "$chk" "$sev" "-" "skip" "$what" "$why"
					continue
				fi
				marker="(not planted)"
			fi
			;;
		esac
		got=$(jq -r --arg c "$chk" --arg m "$marker" '
			[.findings[] | select(.check == $c)
			 | select((.key | contains($m)) or ((.path // "") | contains($m)) or (.title | contains($m)))
			 | .severity] as $s
			| if ($s | length) == 0 then "none"
			  else ($s | map({"info":0,"review":1,"suspicious":2,"malicious":3}[.]) | max
			        | ["info","review","suspicious","malicious"][.]) end' "$WORK/detect.json")
		if [ "$(sevnum "$got")" -ge "$(sevnum "$sev")" ]; then res=ok; else res=MISSED; fi
		printf '  %-15s %-11s %-11s %-6s %s\n' "$chk" "$sev" "$got" "$res" "$what"
		[ "$res" = ok ] || echo "$chk $what" >>"$WORK/missed"
	done
	if [ -s "$WORK/missed" ]; then
		missed=$(wc -l <"$WORK/missed" | tr -d ' ')
		say ""
		say "FAIL detect: $missed planted trace(s) not reported at the expected severity"
		FAILED=1
	fi
	say ""
	say "  all findings after planting: malicious=$(count "$WORK/detect.json" malicious) suspicious=$(count "$WORK/detect.json" suspicious) review=$(count "$WORK/detect.json" review) info=$(count "$WORK/detect.json" info)"
	if [ -n "${SPOOR_IT_VERBOSE:-}" ]; then list "$WORK/detect.json" malicious suspicious review; fi
	# Related findings ("related" in JSON): several checks report the same planted
	# file. Every ID must be a finding of another check in this scan and the link
	# must go both ways; the planted traces must give at least one such pair.
	bad=$(jq -r '(.findings | map({key: .id, value: .}) | from_entries) as $f
		| .findings[] | . as $a | (.related // [])[]
		| select(($f[.] == null) or ($f[.].check == $a.check) or ((($f[.].related // []) | index($a.id)) == null))
		| "\($a.id) -> \(.)"' "$WORK/detect.json")
	nrel=$(jq -r '[.findings[] | select((.related // []) | length > 0)] | length' "$WORK/detect.json")
	say "  related findings (same file or process, different checks): $nrel"
	if [ -n "$bad" ] || [ "$nrel" -eq 0 ]; then
		say "FAIL detect: related findings are missing or inconsistent"
		[ -z "$bad" ] || printf '%s\n' "$bad" | sed 's/^/    /'
		FAILED=1
	fi
	;;
esac

say ""
if [ "$FAILED" = 0 ]; then
	say "== PASS $IMAGE ($(($(date +%s) - T0))s)"
else
	say "== FAIL $IMAGE ($(($(date +%s) - T0))s)"
fi
exit "$FAILED"
