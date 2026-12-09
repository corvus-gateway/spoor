# Security Policy

spoor runs as root and reads files an intruder may control, so security reports are handled
with priority.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability.

Report it privately through GitHub:
**[Security → Report a vulnerability](https://github.com/corvus-gateway/spoor/security/advisories/new)**.

Include, if you can:

- the affected version or commit,
- the component (a check, the watcher, notifications, packaging/installer scripts),
- steps to reproduce or a proof of concept,
- the impact you expect (for example code execution as root, writing outside spoor's own files,
  leaking secrets in notifications, or a way to make spoor accept a tampered baseline).

You will get an acknowledgement within 7 days. Once a fix is ready, it is released together with
a GitHub security advisory, and reporters are credited unless they prefer otherwise.

## How reports are handled

1. **Acknowledge** within 7 days and confirm whether the issue reproduces.
2. **Assess** the impact and severity (CVSS) together with the reporter, in a private GitHub
   security advisory.
3. **Fix** in a private fork of the advisory, with a regression test. The target is a release
   within 30 days of confirmation for high and critical issues, sooner when the issue is exploited.
4. **Release** a patched version, then publish the advisory, request a CVE through GitHub, and
   credit the reporter.
5. **Disclose** details no later than 90 days after the report, or earlier once a fix is out.

## Supported versions

Before 1.0, security fixes are released for the latest 0.x version only.

## Scope notes

- spoor finds traces; it cannot guarantee to find every intrusion. **A way to hide a trace from a
  check (an evasion) is welcome as a regular issue** — it is treated as a detection improvement,
  not a vulnerability, unless it defeats an explicit guarantee below.
- A program that runs on the server cannot be trusted once the kernel is compromised. This is a
  documented limit (scan a detached disk with `--root` instead), not a vulnerability.
- These **are** vulnerabilities:
  - anything that makes spoor modify the scanned system outside its own files
    (`/etc/spoor`, `/var/lib/spoor`, and the units/cron entry created by `spoor enable`),
  - code execution or privilege escalation through files spoor reads,
  - reading outside the scanned root in offline mode (`--root`),
  - secrets (notification tokens, SMTP passwords, password hashes, private keys) appearing in
    output, logs or notifications,
  - spoor accepting an edited baseline without reporting it,
  - the installer scripts running a binary whose checksum does not match the release.
