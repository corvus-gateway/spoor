#!/bin/sh
# Tests scripts/run.sh and scripts/install.sh against a fake GitHub release served from a
# local HTTP server, inside distribution containers (Docker, host network).
#
#   scripts/test-release-scripts.sh [dist-dir]      (default: dist, from "make snapshot")
#
# The release is the GoReleaser output in dist-dir; a second fake release (9.9.9) holds a
# stand-in "spoor" shell script to check argument passing and exit codes exactly.
# Needs: docker, python3, tar, sha256sum. Exit status 0 when every case passed.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
dist=$(cd "${1:-$repo/dist}" && pwd)
arch=$(uname -m)
case "$arch" in x86_64) garch=amd64 ;; aarch64) garch=arm64 ;; *) echo "unsupported host $arch" >&2; exit 1 ;; esac

version=$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$dist/metadata.json" | head -n 1)
[ -n "$version" ] || { echo "no version in $dist/metadata.json (run make snapshot)" >&2; exit 1; }

work=$(mktemp -d)
srv="$work/srv"
pid=""
# shellcheck disable=SC2317,SC2329 # called by the EXIT trap
cleanup() {
    [ -z "$pid" ] || kill "$pid" 2>/dev/null || :
    rm -rf "$work"
}
trap cleanup EXIT

# the real snapshot release, the "latest" one
mkdir -p "$srv/api/repos/corvus-gateway/spoor/releases" "$srv/dl/v$version" "$srv/dl/v9.9.9" "$srv/dl/v6.6.6"
printf '{"tag_name": "v%s", "name": "v%s"}\n' "$version" "$version" > "$srv/api/repos/corvus-gateway/spoor/releases/latest"
for f in "$dist"/checksums.txt "$dist"/spoor_*.tar.gz "$dist"/*.deb "$dist"/*.rpm; do
    cp "$f" "$srv/dl/v$version/"
done

# 9.9.9: a stand-in spoor that prints its arguments and exits 2 (1 for "version" when asked)
stage="$work/stage"
mkdir -p "$stage"
cat > "$stage/spoor" <<'EOF'
#!/bin/sh
[ "${1:-}" = version ] && { echo "spoor 9.9.9-fake"; exit 0; }
echo "fake spoor args: $*"
exit 2
EOF
chmod 0755 "$stage/spoor"
for a in amd64 arm64; do
    tar -czf "$srv/dl/v9.9.9/spoor_9.9.9_linux_$a.tar.gz" -C "$stage" spoor
done
(cd "$srv/dl/v9.9.9" && sha256sum -- *.tar.gz > checksums.txt)
echo '{}' > "$srv/dl/v9.9.9/checksums.txt.sigstore.json"    # only read by the fake cosign

# 6.6.6: the archive does not match checksums.txt (tampered download)
cp "$srv/dl/v9.9.9/spoor_9.9.9_linux_$garch.tar.gz" "$srv/dl/v6.6.6/spoor_6.6.6_linux_$garch.tar.gz"
(cd "$srv/dl/v6.6.6" && sha256sum -- *.tar.gz > checksums.txt)
printf 'x' >> "$srv/dl/v6.6.6/spoor_6.6.6_linux_$garch.tar.gz"

# 7.7.7: checksums.txt does not list this machine's archive at all
mkdir -p "$srv/dl/v7.7.7"
cp "$srv/dl/v9.9.9/spoor_9.9.9_linux_$garch.tar.gz" "$srv/dl/v7.7.7/spoor_7.7.7_linux_$garch.tar.gz"
printf '%s  spoor_7.7.7_linux_other.tar.gz\n' "$(sha256sum "$srv/dl/v7.7.7/spoor_7.7.7_linux_$garch.tar.gz" | cut -d' ' -f1)" > "$srv/dl/v7.7.7/checksums.txt"

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$srv" >"$work/http.log" 2>&1 &
pid=$!
i=0
until python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$port/')" 2>/dev/null; do
    i=$((i + 1)); [ $i -lt 50 ] || { echo "HTTP server did not start" >&2; exit 1; }
    sleep 0.1
done

ENV="-e SPOOR_API_URL=http://127.0.0.1:$port/api -e SPOOR_DOWNLOAD_URL=http://127.0.0.1:$port/dl"
pass=0
fail=0
# check NAME EXPECTED-EXIT "DOCKER-OPTIONS" IMAGE COMMAND...: the output (stdout and stderr)
# must match $want (grep -E)
check() {
    name=$1 want_rc=$2 opts=$3 image=$4
    shift 4
    set +e
    # shellcheck disable=SC2086 # ENV and opts are lists of options
    out=$(docker run --rm --network host $ENV $opts -v "$repo/scripts:/s:ro" "$image" "$@" 2>&1)
    rc=$?
    set -e
    if [ "$rc" -eq "$want_rc" ] && printf '%s\n' "$out" | grep -Eq "$want"; then
        pass=$((pass + 1)); echo "ok   $name"
    else
        fail=$((fail + 1)); echo "FAIL $name (exit $rc, want $want_rc, output must match: $want)"
        printf '%s\n' "$out" | tail -n 15 | sed 's/^/     /'
    fi
}

deb_curl='apt-get update -qq >/dev/null && apt-get install -y -qq curl >/dev/null 2>&1'
deb_wget='apt-get update -qq >/dev/null && apt-get install -y -qq wget >/dev/null 2>&1'

# --- run.sh
want='"tool": "spoor"'
check "run.sh debian:12 curl, latest release, args after --, no temp dir left" 0 "" debian:12 \
    sh -c "$deb_curl && cat /s/run.sh | sh -s -- --check accounts --json --no-save; rc=\$?; ls -d /tmp/spoor.* 2>/dev/null && exit 99; exit \$rc"
want='fake spoor args: scan --json --check x'
check "run.sh ubuntu:24.04 wget, SPOOR_VERSION, exit code 2 preserved" 2 "-e SPOOR_VERSION=9.9.9" ubuntu:24.04 \
    sh -c "$deb_wget && sh /s/run.sh --json --check x"
want='fake spoor args: scan$'
check "run.sh rockylinux:9, v-prefixed SPOOR_VERSION, no args" 2 "-e SPOOR_VERSION=v9.9.9" rockylinux/rockylinux:9 \
    sh -c "cat /s/run.sh | sh"
want='checksum mismatch'
check "run.sh refuses a tampered archive (exit 3, spoor not run)" 3 "-e SPOOR_VERSION=6.6.6" rockylinux/rockylinux:9 \
    sh -c "sh /s/run.sh"
check "run.sh with wget refuses a tampered archive" 3 "-e SPOOR_VERSION=6.6.6" ubuntu:24.04 \
    sh -c "$deb_wget && sh /s/run.sh"
want='not listed in checksums.txt'
check "run.sh refuses an archive missing from checksums.txt" 3 "-e SPOOR_VERSION=7.7.7" rockylinux/rockylinux:9 \
    sh -c "sh /s/run.sh"
want='invalid version'
check "run.sh refuses a version that is not a plain version string" 3 "-e SPOOR_VERSION=1.0/../../x" rockylinux/rockylinux:9 \
    sh -c "sh /s/run.sh"
want='fake spoor args: scan'
check "run.sh with /tmp mounted noexec falls back to /var/tmp" 2 "-e SPOOR_VERSION=9.9.9 --tmpfs /tmp:rw,noexec" rockylinux/rockylinux:9 \
    sh -c "sh /s/run.sh; rc=\$?; ls -d /tmp/spoor.* /var/tmp/spoor.* 2>/dev/null && exit 99; exit \$rc"
want='signature of checksums.txt is not valid'
check "run.sh with cosign: a bad signature is refused" 3 "-e SPOOR_VERSION=9.9.9" rockylinux/rockylinux:9 \
    sh -c "printf '#!/bin/sh\necho bad >&2; exit 1\n' > /usr/local/bin/cosign && chmod +x /usr/local/bin/cosign && sh /s/run.sh"
want='^verify-blob --bundle /tmp/spoor\.[^ ]+/checksums\.txt\.sigstore\.json --certificate-identity-regexp \^https://github\\\.com/corvus-gateway/spoor/\\\.github/workflows/release\\\.yml@refs/tags/v --certificate-oidc-issuer https://token\.actions\.githubusercontent\.com /tmp/spoor\.[^ ]+/checksums\.txt$'
check "run.sh with cosign: verify-blob arguments, then runs" 2 "-e SPOOR_VERSION=9.9.9" rockylinux/rockylinux:9 \
    sh -c "printf '#!/bin/sh\necho \"\$*\" > /tmp/cosign-args; exit 0\n' > /usr/local/bin/cosign && chmod +x /usr/local/bin/cosign && sh /s/run.sh; rc=\$?; cat /tmp/cosign-args; exit \$rc"
want='SPOOR_REQUIRE_COSIGN=1'
check "run.sh with SPOOR_REQUIRE_COSIGN=1 and no cosign refuses" 3 "-e SPOOR_VERSION=9.9.9 -e SPOOR_REQUIRE_COSIGN=1" rockylinux/rockylinux:9 \
    sh -c "sh /s/run.sh"
want='could not download http://.*/v1\.0\.0/checksums\.txt'
check "run.sh: unknown release version fails cleanly" 3 "-e SPOOR_VERSION=1.0.0" rockylinux/rockylinux:9 \
    sh -c "sh /s/run.sh"

# --- install.sh
want="installed spoor $version at /usr/sbin/spoor"
check "install.sh debian:12: .deb via apt-get" 0 "" debian:12 \
    sh -c "$deb_curl && cat /s/install.sh | sh && dpkg -s spoor | grep -q '^Status: install ok installed' && spoor version"
want="installed spoor $version at /usr/sbin/spoor"
check "install.sh ubuntu:24.04: .deb, --version" 0 "" ubuntu:24.04 \
    sh -c "$deb_curl && sh /s/install.sh --version $version && spoor checks >/dev/null"
want="installed spoor $version at /usr/sbin/spoor"
check "install.sh rockylinux:9: .rpm via dnf" 0 "" rockylinux/rockylinux:9 \
    sh -c "sh /s/install.sh && rpm -q spoor"
want="installed spoor $version at /usr/local/sbin/spoor"
check "install.sh almalinux:9 --binary: /usr/local/sbin" 0 "" almalinux:9 \
    sh -c "sh /s/install.sh --binary && ! rpm -q spoor >/dev/null && /usr/local/sbin/spoor version"
want='installing needs root'
check "install.sh refuses to run without root" 1 "-u 1000" rockylinux/rockylinux:9 \
    sh -c "sh /s/install.sh"
want='checksum mismatch'
check "install.sh refuses a tampered download" 1 "-e SPOOR_VERSION=6.6.6" rockylinux/rockylinux:9 \
    sh -c "sh /s/install.sh --binary; rc=\$?; test ! -e /usr/local/sbin/spoor || exit 98; exit \$rc"

want='not listed in checksums.txt'
check "install.sh refuses a download missing from checksums.txt" 1 "-e SPOOR_VERSION=7.7.7" rockylinux/rockylinux:9 \
    sh -c "sh /s/install.sh --binary; rc=\$?; test ! -e /usr/local/sbin/spoor || exit 98; exit \$rc"

echo
echo "release scripts: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
