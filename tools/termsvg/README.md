# termsvg

Turns ANSI-colored terminal output into an SVG image in a dark terminal
window. It renders the demo images of the README (`assets/demo/`) from a
real spoor run, so they can be regenerated after the report changes.

Go standard library only. It understands SGR colors, bold and dim, drops other
escape sequences, escapes the text for XML, counts Hangul and other wide
characters as two cells, and wraps lines longer than `-cols` with a hanging
indent (so `why:` / `check:` values stay aligned). Box-drawing characters (`═ ─`) take
one cell. Text is placed per word group (split at gaps of two or more spaces), so columns
stay aligned even in renderers that collapse spaces.

```sh
go run ./tools/termsvg -in scan.ansi -out out.svg -title "root@web-01: ~" -cols 100
```

## Regenerating the README demo images

From the repository root, with Go and Docker:

```sh
sh tools/termsvg/demo.sh
```

[`demo.sh`](demo.sh) builds spoor (the report header shows the newest tag;
`SPOOR_DEMO_VERSION=0.2.0 sh tools/termsvg/demo.sh` sets it for a release that is not
tagged yet), plants three harmless stand-in traces in a
throwaway `debian:12` container (a second UID 0 account `toor`, a cron line in
`/etc/cron.d/php-update` that pipes a download from 192.0.2.10, a TEST-NET
address, to `sh`, and an extra SSH key for root), runs `spoor scan` and
`spoor scan --lang ko` with a terminal attached (spoor colors its report only
when stdout is a terminal), and writes `assets/demo/spoor-scan.svg` and
`assets/demo/spoor-scan-ko.svg`. The container is labelled `spoor-test=1`,
publishes no ports and is removed when the scan ends.

spoor lays the report out for 80 columns there (`COLUMNS=80`, UTF-8 locale for the
box-drawing rules). The output is shown as spoor printed it; only lines longer than `-cols`
(a long `check` command) are wrapped. The
scan time and the SSH key fingerprint differ from run to run.
