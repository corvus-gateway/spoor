# Roadmap

spoor aims to answer one question for people who run their own Linux servers: "has this server
already been broken into?", with one command and with few, explained findings. Then it keeps
watching. The project prefers a quiet, trustworthy tool over a long list of checks.

This roadmap covers the way to 1.0 (from December 2026). Dates are targets, not promises;
priorities change with user feedback. Ideas are welcome in
[issues](https://github.com/corvus-gateway/spoor/issues).

## Milestones

| Version | Target | Contents | Gate to the next step |
| --- | --- | --- | --- |
| **0.1 First scan** | March 2027 | `spoor scan` with 22 checks; Debian, Ubuntu and RHEL family; text and JSON output with exit codes; `npx spoor-cli`, `curl ... run.sh`, release binaries | No Suspicious or Known malicious finding on clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images; every planted [PANIX](https://github.com/Aegrah/PANIX)-style trace detected |
| **0.2 Watch and alerts** | May 2027 | `spoor accept` (signed baseline); `spoor enable` / `disable` / `status`; realtime watching (inotify) and a daily scan; alerts by mail, Telegram, Discord, Slack, ntfy, webhook | 10 real servers for 2 weeks with at most one unnecessary alert per week |
| **0.3 Easy install** | July 2027 | Our own signed APT and RPM repositories (`apt install spoor`, `dnf install spoor`, updates with the system); Docker offline scan; login records from `auth.log`/`secure`; optional YARA rules; SARIF output | Integration tests on 3 distributions; first result within 5 minutes of installing |
| **1.0 Stable** | September 2027 | Documentation in Korean and English; an external security review; a second maintainer; signed releases with SLSA provenance | |

## Already done ahead of schedule

The first release already contains much of 0.2 and 0.3:

- **From 0.2:** `spoor accept` with a signed baseline; `spoor enable`, `disable`, `status`,
  `notify test` and `uninstall`; the realtime watcher with a daily timer (systemd, or cron
  without systemd); alerts to mail, Telegram, Discord, Slack, ntfy, webhooks and the system log;
  package updates filtered out of alerts.
- **From 0.3:** the Docker image that scans the host read-only, offline scans of a mounted disk
  (`--root`), SARIF output, and `.deb`/`.rpm` packages on GitHub Releases with an install script.
- **From 1.0:** releases signed with cosign (keyless), with SBOMs and GitHub build provenance;
  the interface and the main documents in Korean and English.

These still count toward the gates above: they are tested on real servers before 0.2 is called
done.

## Still open

- **0.3:** the APT and RPM repositories, `auth.log` login records, optional YARA rules, and a
  bundled malware hash list (MalwareBazaar, see
  [known-malware](checks/known-malware/README.md)).
- **1.0:** finding texts in Korean, the external security review, a second maintainer, SLSA
  provenance level documented and verified.

## How we measure

| Measure | At 0.2 | At 1.0 |
| --- | --- | --- |
| Suspicious or Known malicious findings on clean default images (Debian, Ubuntu, Rocky, Alma) | 0 | 0 |
| PANIX and reproduced-intrusion traces detected | 80% | 95% |
| `spoor scan` time on a typical VPS | under 5 minutes | under 2 minutes |
| Watcher memory | under 50 MB | under 30 MB, CPU under 1% on average |

Zero false positives on clean images is checked on every pull request
(`test/integration/run.sh`).

## Not planned before 1.0

To keep spoor small and easy to trust, these are out of scope for now: blocking or removing
anything, scanning inside container images, memory analysis, log analysis beyond login records,
eBPF-based monitoring, a central server for many machines, and Windows or macOS.
