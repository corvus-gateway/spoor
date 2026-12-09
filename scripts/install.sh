#!/bin/sh
# Install spoor from the latest GitHub release:
#
#   curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/install.sh | sudo sh
#
# Installs the .deb (apt/dpkg) or .rpm (dnf/yum/rpm) package for this CPU, or, when neither
# dpkg nor rpm is available, the binary to /usr/local/sbin/spoor. Every download is checked
# against the release's checksums.txt (SHA-256) and, when cosign is installed, the keyless
# signature of checksums.txt made by the release workflow of github.com/corvus-gateway/spoor.
# Nothing is started: run "sudo spoor" to check the server, then "sudo spoor enable" to keep
# watching it.
#
# Options (after "sh -s --"):
#   --version X.Y.Z   install this release instead of the latest (or SPOOR_VERSION=X.Y.Z)
#   --binary          install only the binary to /usr/local/sbin, not a package
#
# Environment: SPOOR_VERSION, SPOOR_REQUIRE_COSIGN=1, SPOOR_REPO, SPOOR_API_URL,
# SPOOR_DOWNLOAD_URL, SPOOR_CERT_IDENTITY, SPOOR_BINDIR (default /usr/local/sbin) — see
# scripts/run.sh.
#
# The whole script is a function called on the last line, so a partial download does nothing.
set -eu

SPOOR_REPO=${SPOOR_REPO:-corvus-gateway/spoor}
SPOOR_API_URL=${SPOOR_API_URL:-https://api.github.com}
SPOOR_DOWNLOAD_URL=${SPOOR_DOWNLOAD_URL:-https://github.com/$SPOOR_REPO/releases/download}
SPOOR_CERT_IDENTITY=${SPOOR_CERT_IDENTITY:-"^https://github\\.com/$SPOOR_REPO/\\.github/workflows/release\\.yml@refs/tags/v"}
SPOOR_CERT_ISSUER=https://token.actions.githubusercontent.com
SPOOR_BINDIR=${SPOOR_BINDIR:-/usr/local/sbin}

say() { printf 'spoor: %s\n' "$*" >&2; }
die() {
    say "$*"
    exit 1
}

usage() {
    cat <<'EOF'
Usage: install.sh [--version X.Y.Z] [--binary]
  curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/install.sh | sudo sh
  curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/install.sh | sudo sh -s -- --version 1.2.3
EOF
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
        die "could not look up the latest release (GitHub API rate limit?); use --version x.y.z"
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

# verify_signature DIR: the keyless signature of DIR/checksums.txt (when cosign is installed).
verify_signature() {
    if command -v cosign >/dev/null 2>&1; then
        fetch "$base/checksums.txt.sigstore.json" "$1/checksums.txt.sigstore.json" ||
            die "could not download the signature checksums.txt.sigstore.json"
        cosign verify-blob --bundle "$1/checksums.txt.sigstore.json" \
            --certificate-identity-regexp "$SPOOR_CERT_IDENTITY" \
            --certificate-oidc-issuer "$SPOOR_CERT_ISSUER" \
            "$1/checksums.txt" >/dev/null 2>"$1/cosign.log" ||
            { cat "$1/cosign.log" >&2; die "the signature of checksums.txt is not valid; not installing"; }
        say "release signature verified"
    elif [ "${SPOOR_REQUIRE_COSIGN:-}" = 1 ]; then
        die "cosign is not installed and SPOOR_REQUIRE_COSIGN=1"
    else
        say "install cosign to also verify the release signature (checksums are verified either way)"
    fi
}

# download DIR FILE: download a release file and check it against DIR/checksums.txt.
download() {
    fetch "$base/$2" "$1/$2" || die "could not download $base/$2"
    want=$(awk -v f="$2" '$2 == f || $2 == "*" f {print $1}' "$1/checksums.txt")
    [ -n "$want" ] || die "$2 is not listed in checksums.txt"
    got=$(sha256_of "$1/$2")
    [ "$got" = "$want" ] || die "checksum mismatch for $2 (expected $want, got $got); not installing"
    say "checksum verified ($2)"
}

# release_file DIR REGEX: the one file name in checksums.txt matching the extended regex.
release_file() {
    awk '{f = $2; sub(/^\*/, "", f); print f}' "$1/checksums.txt" | grep -E "$2" | head -n 1
}

TMP=""
# shellcheck disable=SC2317,SC2329 # called by the EXIT trap
cleanup() {
    [ -z "$TMP" ] || rm -rf "$TMP"
}

main() {
    tag=${SPOOR_VERSION:-}
    mode=auto
    while [ $# -gt 0 ]; do
        case "$1" in
            --version)
                [ $# -ge 2 ] || die "--version needs a value"
                tag=$2
                shift 2
                ;;
            --version=*)
                tag=${1#--version=}
                shift
                ;;
            --binary)
                mode=binary
                shift
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *) die "unknown option $1 (see --help)" ;;
        esac
    done

    [ "$(id -u)" -eq 0 ] || die "installing needs root: curl -fsSL https://raw.githubusercontent.com/$SPOOR_REPO/main/scripts/install.sh | sudo sh"
    arch=$(detect_arch)

    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    TMP=$(mktemp -d "${TMPDIR:-/tmp}/spoor-install.XXXXXX") || die "cannot create a temporary directory"

    [ -n "$tag" ] || tag=$(latest_version "$TMP")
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

    say "installing spoor $version for linux/$arch"
    fetch "$base/checksums.txt" "$TMP/checksums.txt" || die "could not download $base/checksums.txt"
    verify_signature "$TMP"

    if [ "$mode" = auto ]; then
        if command -v dpkg >/dev/null 2>&1; then
            mode=deb
        elif command -v rpm >/dev/null 2>&1; then
            mode=rpm
        else
            mode=binary
        fi
    fi

    case "$mode" in
        deb)
            file=$(release_file "$TMP" "^spoor_[^/]*_${arch}\.deb\$")
            [ -n "$file" ] || die "no .deb for $arch in release $version"
            download "$TMP" "$file"
            if command -v apt-get >/dev/null 2>&1; then
                DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$TMP/$file" </dev/null
            else
                dpkg -i "$TMP/$file" </dev/null
            fi
            bin=/usr/sbin/spoor
            ;;
        rpm)
            case "$arch" in amd64) rarch=x86_64 ;; arm64) rarch=aarch64 ;; esac
            file=$(release_file "$TMP" "^spoor-[^/]*\.${rarch}\.rpm\$")
            [ -n "$file" ] || die "no .rpm for $rarch in release $version"
            download "$TMP" "$file"
            if command -v dnf >/dev/null 2>&1; then
                dnf install -y -q "$TMP/$file" </dev/null
            elif command -v yum >/dev/null 2>&1; then
                yum install -y -q "$TMP/$file" </dev/null
            else
                rpm -U --replacepkgs "$TMP/$file" </dev/null
            fi
            bin=/usr/sbin/spoor
            ;;
        binary)
            archive="spoor_${version}_linux_${arch}.tar.gz"
            download "$TMP" "$archive"
            tar -xzf "$TMP/$archive" -C "$TMP" spoor || die "could not unpack $archive"
            mkdir -p "$SPOOR_BINDIR"
            # copy, then rename: a running spoor keeps working, nobody sees a half-written file
            cp "$TMP/spoor" "$SPOOR_BINDIR/.spoor.new"
            chmod 0755 "$SPOOR_BINDIR/.spoor.new"
            mv -f "$SPOOR_BINDIR/.spoor.new" "$SPOOR_BINDIR/spoor"
            bin="$SPOOR_BINDIR/spoor"
            ;;
    esac

    "$bin" version >/dev/null 2>&1 || die "installed $bin does not run"
    say "installed $("$bin" version) at $bin"
    cat >&2 <<'EOF'

Next steps:
  sudo spoor                        check this server now (2-5 minutes)
  sudo spoor accept <id>            mark a finding as checked and normal
  sudo spoor enable --notify mail:you@example.com
                                    keep watching and alert on new traces
EOF
}

main "$@"
