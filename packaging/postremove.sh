#!/bin/sh
# Package post-removal script (.deb postrm / .rpm %postun), generated into the
# packages by nfpm (.goreleaser.yaml).
#
# Installing the package starts nothing; "spoor enable" writes a systemd service
# and timer (or /etc/cron.d/spoor without systemd). Once the binary is gone those
# units can only fail, so they are cleaned up here:
#
#   deb "remove"     the same cleanup as "spoor disable": units and cron entry are
#   deb "purge"      removed (left behind, the watcher unit with Restart=always
#   rpm erase ($1=0) would fail every 10 seconds after each boot, and the cron entry
#                    every 5 minutes); /etc/spoor and /var/lib/spoor (settings,
#                    tokens, baseline) are kept, so reinstalling and running
#                    "sudo spoor enable" picks up where it left off
#   upgrades         nothing (rpm $1>=1, deb "upgrade", "failed-upgrade", ...)
#
# Only files that "spoor enable" writes are touched, and only when they exist.
set -u

action=${1:-}

# written by "spoor enable" (internal/service): spoor.service (watcher), spoor-daily.service
# and spoor-daily.timer (daily scan), or /etc/cron.d/spoor; each starts with a comment naming
# "spoor enable", which is checked so that nothing else is removed
MARK='"spoor enable"'

units() {
    for f in /etc/systemd/system/spoor.service /etc/systemd/system/spoor-*.service \
        /etc/systemd/system/spoor.timer /etc/systemd/system/spoor-*.timer; do
        [ -f "$f" ] && grep -qF "$MARK" "$f" && basename "$f"
    done
}

have_systemd() {
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1
}

remove_units() {
    found=$(units)
    for u in $found; do
        if have_systemd; then
            systemctl disable --now "$u" >/dev/null 2>&1 || :
        fi
        rm -f "/etc/systemd/system/$u"
    done
    if [ -n "$found" ] && have_systemd; then
        systemctl daemon-reload >/dev/null 2>&1 || :
        systemctl reset-failed >/dev/null 2>&1 || :
    fi
    if [ -f /etc/cron.d/spoor ] && grep -qF "$MARK" /etc/cron.d/spoor; then
        rm -f /etc/cron.d/spoor
    fi
    if [ -d /etc/spoor ] || [ -d /var/lib/spoor ]; then
        echo "spoor: background watching removed; settings and baseline are kept in /etc/spoor and /var/lib/spoor (delete them by hand if you no longer need them)."
    fi
}

case "$action" in
    remove | purge | 0) remove_units ;;
    *) : ;;
esac
exit 0
