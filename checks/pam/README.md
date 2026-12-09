# pam

Looks for PAM backdoors: modules an intruder dropped or replaced,
configuration that lets any password through, and programs run at login
that receive the typed password.

ATT&CK: [T1556.003](https://attack.mitre.org/techniques/T1556/003/) (Modify
Authentication Process: Pluggable Authentication Modules).

PAM modules run inside `sshd`, `login`, `su` and `sudo` and see every
password typed there. Known intruder techniques: a modified `pam_unix.so`
that accepts a master password and logs real ones, an extra module in the
security directory, `auth sufficient pam_permit.so` at the top of a stack,
and `pam_exec.so expose_authtok` piping passwords to a script.

## What it reads

- `/etc/pam.conf` (`service type control module args`) and every file in
  `/etc/pam.d/` and `/usr/lib/pam.d/` (`/etc` wins for a service present in
  both). Lines are split like libpam does: `#` starts a comment anywhere, a
  line with a comment never continues on the next one (so `# x \` cannot
  hide the following rule), backslash continuations are joined, types and
  controls are case-insensitive. `-type` (silently skipped when the module
  is missing), `[value=action ...]` controls, `include`, `substack` and
  Debian's `@include` are understood. Symlinked files (RHEL authselect) are
  followed.
- Files included from outside the PAM directories (`auth include /opt/x`,
  `@include ../../tmp/x`) are read and judged like the others.
- At most 1 MiB of a file is read; a larger file is reported, so padding
  cannot hide a rule. Login services are always read, even in a directory
  with more than 5000 files.
- The module directories `/lib/security`, `/lib64/security`,
  `/usr/lib/security`, `/usr/lib64/security`, `/lib/<multiarch>/security`
  and `/usr/lib/<multiarch>/security` (deduplicated on merged-/usr systems).
  Module names are resolved there; absolute module paths are used as given.
  A name that climbs out of the directory (`../../../tmp/x.so`) counts as
  loaded from outside. Rules are judged by the module file they really load,
  so a link named `pam_x.so` that points to `pam_permit.so` is judged as
  `pam_permit.so`.
- Every `*.so` file in those directories is checked against the package
  database, whether or not a configuration uses it. Hashing runs in
  parallel (`Workers`).

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| A module file (used or not) that no package installed | Suspicious | Dropped backdoor modules live here. The evidence says which configuration lines use it ("none" if unused). |
| A module file that differs from what its package installed | Suspicious | A patched `pam_unix.so` is a well-known backdoor. |
| A module loaded by an absolute path outside the module directories | Suspicious (Review if a package installed it) | An easily overlooked way to load a module. |
| An unpackaged symlink in a module directory pointing to a packaged, unchanged module | Review | Probably a compatibility link, but no package created it. |
| `auth` rule on `pam_permit.so` whose success ends the stack or jumps over later rules (`sufficient`, `[success=done]`, `[default=done]`, `[success=2 ...]`) in a login stack: `common-auth`, `system-auth`, `password-auth`, `sshd`, `login`, `su`, `sudo`, `remote`, `other`, ... or any file they include | Suspicious | Any password is accepted. A jump over `pam_unix` and `pam_deny` to Debian's final `required pam_permit.so` has the same effect. |
| The same with `pam_succeed_if.so` and a condition true for every user (`uid >= 0`, `uid > -1`, `user =~ *`) | Suspicious | Same backdoor written differently. gdm's `user ingroup nopasswdlogin` is not matched. |
| `auth sufficient pam_rootok.so` in a stack used by `sshd`, `login`, `remote`, `other` or a display manager (or a file they include) | Suspicious | pam_rootok succeeds when the asking program runs as root, which sshd and login always do. In `su`, `runuser`, `chfn`, `chsh` it is normal and not reported. |
| A password module (`pam_unix`, `pam_sss`, `pam_ldap`, `pam_krb5`, `pam_winbind`, ...) whose control treats failure like success (`default` or `auth_err` set to `ok`/`done`, or to the same jump as `success`) | Suspicious | A wrong password passes. Distribution files use `default=ignore` or `default=die`. |
| The same rules in another service's file | Review | Any password works for that service. |
| A rule that includes a file from outside `/etc/pam.d` | Suspicious if the file is missing, temporary, hidden or not packaged; else Review | Rules kept elsewhere are easy to overlook. |
| `pam_exec.so` running a program or script (also an interpreter's script, `/bin/sh /tmp/x.sh`) from a temporary or hidden directory or from a data directory (`/var/log`, `/var/spool`, `/run`, ...); a program that does not exist or that differs from its package; an unpackaged program given the password (`expose_authtok`) or placed in a system binary directory (`/usr/bin`); an unpackaged script containing a strong heuristic match (reverse shell, download and run) | Suspicious | Password theft or backdoor at every login (PANIX writes `/var/log/spy.sh` and `/bin/pam_exec_backdoor.sh`). |
| A PAM file larger than 1 MiB | Suspicious | Padding hides rules. |
| Any other `pam_exec.so` line | Review | Often a login notification script; check it. |
| A `required`/`requisite` rule whose module file does not exist | Review | The rule fails; a removed module can weaken or break logins. |
| A PAM file no package installed, or a packaged one that was edited | Info | Listing; the watcher reports changes. Files generated by Debian's `pam-auth-update` (`common-*`) or RHEL's `authselect` (links into `/etc/authselect`, `system-auth`, `password-auth`, ...) are not listed when they carry the tool's header (they are still parsed and judged). A new file with such a header but another name is listed. |

Not reported: Debian's `auth required pam_permit.so` after
`auth requisite pam_deny.so` (it only primes the return value),
`[default=1] pam_permit.so` in session stacks, `pam_permit.so` in
`account`/`session`/`password`, and missing optional, sufficient or
bracket-controlled modules (RHEL's `fingerprint-auth`/`smartcard-auth` name
`pam_fprintd.so`/`pam_pkcs11.so`, Ubuntu's `login` names `pam_lastlog.so`,
which are often not installed).

Without a package database, nothing is called "not installed by any
package" and no files are listed; only configuration-level findings
(`pam_permit`, `pam_exec`, outside paths, missing modules) are reported.

Keys: `module:<path>` for module files (fingerprint: the file's SHA-256),
`permit:`/`exec:<file>:<hash of the rule>` for rules,
`include:<file>:<included file>`, `large:<file>`, `file:<path>` for
listings (fingerprint: content hash), `missing:<module>`. Lines in evidence
have obvious credentials masked.

## Common false positives

- Modules built from source or copied by a vendor installer (Google
  Authenticator built by hand, Duo, a security agent's module) are
  Suspicious because no package owns them; accept them once you know them.
- An admin's login notification script run by `pam_exec.so` (Review).
- Edited `/etc/pam.d/sshd` after enabling two-factor login (Info).

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
typical server packages installed (openssh-server, sudo, cron/cronie,
nginx, apache, php-fpm, mariadb, docker.io/podman, snapd, cloud-init,
certbot, fail2ban, postfix, libpam-google-authenticator) and `authselect
select sssd` or `minimal` on Rocky/Alma, the check reports nothing.

## Verify by hand

```sh
grep -rn -v '^#' /etc/pam.d/sshd /etc/pam.d/common-auth /etc/pam.d/system-auth 2>/dev/null
grep -rn -E 'pam_permit|pam_exec|pam_rootok|pam_succeed_if|include' /etc/pam.d /etc/pam.conf
ls -la /lib/*/security /lib64/security /usr/lib/*/security /usr/lib64/security 2>/dev/null
dpkg -S /path/to/pam_x.so      # or: rpm -qf /path/to/pam_x.so
dpkg --verify libpam-modules   # or: rpm -V pam   (changed module files)
```
