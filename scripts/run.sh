#!/bin/sh
# Check this server for intrusion traces once, without installing anything:
#
#   curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh
#   curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh -s -- --json
#
# What it does: downloads the spoor release archive for this CPU and checksums.txt into a
# new temporary directory, checks the archive's SHA-256 against checksums.txt (and, when
# cosign is installed, the keyless signature of checksums.txt made by the release workflow of
# github.com/corvus-gateway/spoor), runs "spoor scan" with the arguments given after "--",
# deletes the temporary directory and exits with spoor's exit code:
#   0 nothing found, 1 needs review, 2 suspicious or malicious, 3 error.
# Nothing is installed and no settings are written (spoor scan keeps its last result in
# /var/lib/spoor for "spoor accept"; pass --no-save to skip that).
#
# Environment:
#   SPOOR_VERSION          release to use (1.2.3 or v1.2.3; default: the latest release)
#   SPOOR_REQUIRE_COSIGN=1 refuse to run when cosign is not installed
#   SPOOR_REPO             GitHub repository (default corvus-gateway/spoor)
#   SPOOR_API_URL          GitHub API base URL (default https://api.github.com)
#   SPOOR_DOWNLOAD_URL     release download base (default https://github.com/$SPOOR_REPO/releases/download)
#   SPOOR_CERT_IDENTITY    expected signing workflow, a regular expression (for forks and tests)
#
# The whole script is a function called on the last line, so a partial download does nothing.
set -eu

SPOOR_REPO=${SPOOR_REPO:-corvus-gateway/spoor}
SPOOR_API_URL=${SPOOR_API_URL:-https://api.github.com}
SPOOR_DOWNLOAD_URL=${SPOOR_DOWNLOAD_URL:-https://github.com/$SPOOR_REPO/releases/download}
SPOOR_CERT_IDENTITY=${SPOOR_CERT_IDENTITY:-"^https://github\\.com/$SPOOR_REPO/\\.github/workflows/release\\.yml@refs/tags/v"}
SPOOR_CERT_ISSUER=https://token.actions.githubusercontent.com

say() { printf 'spoor: %s\n' "$*" >&2; }
die() {
    say "$*"
    exit 3
}

# fetch URL FILE: download over HTTPS (plain http only when the URL itself says so).
fetch() {
    case "$1" in
        https://*) proto='=https' ;;
        *) proto='=https,http' ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto "$proto" --proto-redir '=https' --retry 3 --connect-timeout 20 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        # never follow a redirect from https to plain http (GNU wget; BusyBox wget has no
        # such option and does not downgrade on its own)
        if [ "$proto" = '=https' ] && wget --help 2>&1 | grep -q -- --https-only; then
            wget -q --https-only -O "$2" "$1"
        else
            wget -q -O "$2" "$1"
        fi
    else
        die "curl or wget is needed to download spoor"
    fi
}

latest_version() {
    fetch "$SPOOR_API_URL/repos/$SPOOR_REPO/releases/latest" "$1/latest.json" ||
        die "could not look up the latest release (GitHub API rate limit?); set SPOOR_VERSION=x.y.z"
    v=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1/latest.json" | head -n 1)
    [ -n "$v" ] || die "no release found at $SPOOR_API_URL/repos/$SPOOR_REPO/releases/latest"
    printf '%s\n' "$v"
}

detect_arch() {
    [ "$(uname -s)" = Linux ] || die "spoor checks Linux servers; this is $(uname -s)"
    case "$(uname -m)" in
        x86_64 | amd64) echo amd64 ;;
        aarch64 | arm64) echo arm64 ;;
        *) die "no spoor build for $(uname -m) (available: x86_64, aarch64); build it from source: https://github.com/$SPOOR_REPO" ;;
    esac
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        die "sha256sum, shasum or openssl is needed to verify the download"
    fi
}

# verify DIR FILE: FILE's SHA-256 must be the one in DIR/checksums.txt, and the signature
# of checksums.txt must be valid when cosign is installed.
verify() {
    want=$(awk -v f="$2" '$2 == f || $2 == "*" f {print $1}' "$1/checksums.txt")
    [ -n "$want" ] || die "$2 is not listed in checksums.txt"
    got=$(sha256_of "$1/$2")
    [ "$got" = "$want" ] || die "checksum mismatch for $2 (expected $want, got $got); not running it"
    if command -v cosign >/dev/null 2>&1; then
        fetch "$base/checksums.txt.sigstore.json" "$1/checksums.txt.sigstore.json" ||
            die "could not download the signature checksums.txt.sigstore.json"
        cosign verify-blob --bundle "$1/checksums.txt.sigstore.json" \
            --certificate-identity-regexp "$SPOOR_CERT_IDENTITY" \
            --certificate-oidc-issuer "$SPOOR_CERT_ISSUER" \
            "$1/checksums.txt" >/dev/null 2>"$1/cosign.log" ||
            { cat "$1/cosign.log" >&2; die "the signature of checksums.txt is not valid; not running it"; }
        say "signature and checksum verified ($2)"
    elif [ "${SPOOR_REQUIRE_COSIGN:-}" = 1 ]; then
        die "cosign is not installed and SPOOR_REQUIRE_COSIGN=1"
    else
        say "checksum verified ($2); install cosign to also verify the release signature"
    fi
}

TMPDIRS=""
# shellcheck disable=SC2317,SC2329 # called by the EXIT trap
cleanup() {
    for d in $TMPDIRS; do rm -rf "$d"; done
}

# newtmp BASE: creates a private temporary directory under BASE, removed on exit, and
# sets NEWTMP to it (not printed: a command substitution would lose TMPDIRS).
newtmp() {
    NEWTMP=$(mktemp -d "$1/spoor.XXXXXX" 2>/dev/null) || return 1
    TMPDIRS="$TMPDIRS $NEWTMP"
}

main() {
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP

    arch=$(detect_arch)
    newtmp "${TMPDIR:-/tmp}" || newtmp /var/tmp || die "cannot create a temporary directory"
    tmp=$NEWTMP

    tag=${SPOOR_VERSION:-}
    [ -n "$tag" ] || tag=$(latest_version "$tmp")
    tag="v${tag#v}"
    # the tag becomes part of URLs and file names: only plain version strings
    case "$tag" in
        v[0-9]*) ;;
        *) die "invalid version \"$tag\" (expected x.y.z)" ;;
    esac
    case "${tag#v}" in
        *[!0-9A-Za-z.+-]*) die "invalid version \"$tag\" (expected x.y.z)" ;;
    esac
    version=${tag#v}
    base="$SPOOR_DOWNLOAD_URL/$tag"
    archive="spoor_${version}_linux_${arch}.tar.gz"

    say "downloading spoor $version for linux/$arch"
    fetch "$base/checksums.txt" "$tmp/checksums.txt" || die "could not download $base/checksums.txt"
    fetch "$base/$archive" "$tmp/$archive" || die "could not download $base/$archive"
    verify "$tmp" "$archive"
    tar -xzf "$tmp/$archive" -C "$tmp" spoor || die "could not unpack $archive"

    # /tmp is mounted noexec on some hardened servers: try other places
    bin="$tmp/spoor"
    if ! "$bin" version >/dev/null 2>&1; then
        for b in /var/tmp /dev/shm /run "${HOME:-/root}"; do
            newtmp "$b" || continue
            d=$NEWTMP
            if cp "$tmp/spoor" "$d/spoor" && chmod 0755 "$d/spoor" && "$d/spoor" version >/dev/null 2>&1; then
                bin="$d/spoor"
                break
            fi
        done
        "$bin" version >/dev/null 2>&1 || die "cannot execute spoor from a temporary directory (all mounted noexec?)"
    fi

    if [ "$(id -u)" -ne 0 ]; then
        say "not running as root: some places cannot be read and the result is incomplete."
        say "for a full check: curl -fsSL https://raw.githubusercontent.com/$SPOOR_REPO/main/scripts/run.sh | sudo sh"
    fi

    # stdin is this script when piped into sh: spoor must not read it
    set +e
    "$bin" scan "$@" </dev/null
    rc=$?
    set -e
    exit "$rc"
}

main "$@"
