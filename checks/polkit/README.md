# polkit

Checks polkit's rules for root access that an intruder added or widened.

polkit is what `pkexec`, systemd, PackageKit, udisks, NetworkManager and
libvirt ask before they do something as root for a caller who is not root.
Its rules are small JavaScript files (key files on older systems). One line
there, `return polkit.Result.YES;`, lets every account run any program as
root without a password: the polkit twin of a `NOPASSWD: ALL` sudo rule, in
a directory almost nobody reads (PANIX `--polkit`).

ATT&CK: [T1548](https://attack.mitre.org/techniques/T1548/) (Abuse Elevation
Control Mechanism), [T1098](https://attack.mitre.org/techniques/T1098/)
(Account Manipulation).

Tier: file (the directories below are watched). Works on a detached disk
(`--root`): nothing is asked of a running polkitd.

## What it reads

| Place | What it is |
| --- | --- |
| `/etc/polkit-1/rules.d/*.rules`, `/run/polkit-1/rules.d`, `/usr/local/share/polkit-1/rules.d`, `/usr/share/polkit-1/rules.d` | JavaScript rules. polkitd reads only names ending in `.rules`, sorted by file name over all directories; the first rule that gives an answer wins. |
| `/etc/polkit-1/localauthority/*/*.pkla`, `/var/lib/polkit-1/localauthority/*/*.pkla` | The local authority of polkit 0.105 and older (Debian 11, Ubuntu up to 22.04), which `polkit-pkla-compat` makes newer polkit read too (RHEL family). |
| `/etc/polkit-1/localauthority.conf.d/*.conf` | `AdminIdentities=`: whose password counts as an administrator's (old polkit). |
| `/usr/share/polkit-1/actions/*.policy` | Action definitions: what polkit answers when no rule does. |

**A file a package installed and that is unchanged is skipped.** This is
decided by the package database and the file's checksum, never by its name.
Every other file is read (up to 4 MB; a larger one is reported instead of
skipped).

## How a rule is read

spoor does not run JavaScript. It splits the file into tokens (comments and
strings handled as JavaScript does), folds what needs no running
(`"Y" + "ES"`, `x["name"]`, a variable set once to a short fixed value),
finds the functions given to `polkit.addRule` and `polkit.addAdminRule`
(also arrow functions, a function named elsewhere, parameters under other
names), and for every `return` works out under which conditions it is
reached: nested `if`/`else`, `switch`, `? :` and `&&`.

The conditions are reduced to two questions:

- **What** does it let through: named actions (`action.id == "..."`), a
  family (`indexOf`, `startsWith`, a regular expression), or everything.
- **Whose** requests: a named user (`subject.user == "..."`), a group
  (`subject.isInGroup("...")`), or everyone.

`||` and `!` are followed: `action.id == "x" || true` is "everything", and
`subject.user != "nobody"` is "everyone" (the opposite of a test narrows
nothing down). `subject.local` and `subject.active` say where the caller
sits, not who it is, and do not count as a restriction. A test that
involves neither the caller nor the action (a variable, the clock) is
assumed to hold.

Four actions count as "everything", because they give root outright:
`org.freedesktop.policykit.exec` (pkexec), `org.freedesktop.systemd1.manage-units`
and `manage-unit-files`, `org.freedesktop.accounts.user-administration`; so
does a pattern that covers one of them or takes in a whole vendor
(`org.freedesktop.`).

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| A rule answering `YES` for everything to **every user** | Suspicious | Any account, also a hacked service, is root with `pkexec`. |
| ... to a **service account**, an account that **does not exist**, a person who is **not an administrator**, or a group every account is in (`users`) | Suspicious | Same as the sudoers check: a service account with full rights turns a hacked service into root. An account that is missing counts as Review when accounts also come from a directory service (`nsswitch.conf`). |
| ... to an administrator (member of `sudo`, `wheel`, `admin`) or such a group | Review | They could do it already, but had to type a password; now a stolen SSH key is root at once (like `%sudo NOPASSWD: ALL`). |
| ... to another named group, or to callers chosen by a test spoor could not follow | Review | |
| `YES` for a family of actions, or for one named action to every user | Review | "Everyone may manage the network / reboot" is something administrators set up; worth knowing. A family for an administrator group is only listed. |
| A rule answering "the caller's own password is enough" (`AUTH_SELF`) for everything to every user or a non-administrator | Review | Every account can then run any program as root with its own password. |
| A rule whose answer for everything is **worked out while running** (a variable, a function, a program's output) | Review | spoor cannot tell what it answers. |
| A rules file that **hides its text**: escaped letters in strings or names (`"\x79es"`, `\u0059ES`), `eval`, `Function`, `fromCharCode`, `atob`, ... | Suspicious | Rule files are a few plain lines. |
| A rules file that does not hand polkit a plain function | Review | spoor could not tell what it allows. |
| `polkit.addAdminRule` (or `AdminIdentities=`) naming a service account, a missing account, a non-administrator or `users` | Suspicious | That account's own password is then accepted wherever polkit asks for an administrator. |
| ... naming another group or a netgroup | Review | |
| `polkit.spawn([...])` running a download, a reverse shell, inline code, or a program or script in a temporary or hidden place | Suspicious | polkitd starts it at every request, and the rule can take its answer from it. |
| ... running a program no package installed, a changed one, or a command put together while running | Review | A packaged, unchanged program is only listed. |
| A `.pkla` entry with `ResultAny`/`ResultInactive`/`ResultActive` = `yes` | as for rules | `Identity=unix-user:*` with `Action=*` is the PANIX form. Globs in `Action=` are read as families. |
| An action file (not packaged, or changed) that allows `pkexec <program>` to everyone without a password (`allow_any` or `allow_inactive` = `yes` with an `org.freedesktop.policykit.exec.path` annotation), where the program is a shell or interpreter, in a temporary or hidden place, writable by everyone, changed, or not installed by a package | Suspicious (Review when only `allow_active` says yes) | A root shell for whoever asks. |
| ... where the program is packaged and unchanged | Review | Many programs give a shell when run as root. |
| A changed or unpackaged action file that sets one of the four root actions to `yes` | Suspicious | |
| A packaged action file that was changed and allows something without a password | Review | Compare with the package. |
| Every other file no package installed (or changed), with what it allows in the evidence | Info | Listing, so the watcher notices new files. Skipped when no package database is found. |

A finding about a rule that is read after a file answering every request
(`return polkit.Result.NO;` with no condition) keeps its grade and says so
(`asked_after`): the rule is dead only while that other file stays.

The finding key is the file plus who, answer and what, so editing a rule
makes it a new finding.

## Common false positives

- A desktop or kiosk where the owner wrote "members of wheel need no
  password" (Review) or let everyone manage the network or mount disks
  (Review).
- `49-polkit-pkla-compat.rules` copied by hand or on a system without a
  package database: it really does hand every decision to a program, and
  is reported as Review. As installed by `polkit-pkla-compat` it is skipped.
- Vendor installers that drop a rule for their own service account and
  their own actions: Info.

On Debian 12, Ubuntu 24.04 and Rocky 9 with polkit, NetworkManager,
udisks2, PackageKit, libvirt, cockpit, flatpak, fwupd and the other usual
packages installed (and `polkit-pkla-compat` on Rocky), the check reports
nothing: every rule file is packaged and unchanged. The same files treated as hand-written give
only Info listings (tested in `TestPackagedFiles`), except the pkla-compat
rule above.

## Verify by hand

```sh
sudo ls -la /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d
sudo grep -rn -E 'Result\.YES|"yes"|addAdminRule|spawn' /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d
sudo find /etc/polkit-1/localauthority /var/lib/polkit-1/localauthority -name '*.pkla' -exec cat {} +
dpkg -S /usr/share/polkit-1/rules.d/* 2>&1 | grep 'no path'      # rpm -qf on RHEL
pkaction --verbose --action-id org.freedesktop.policykit.exec     # what pkexec needs
pkcheck --action-id org.freedesktop.policykit.exec --process $$ -u   # as an ordinary user: is it allowed?
```

## Limits

- **spoor reads rules, it does not run them.** A rule is graded by the
  conditions around each `return`. An earlier `return` in the same function
  is not subtracted: `if (subject.user != "bob") return NO; return YES;`
  is reported as "every user" although only bob gets through. This errs
  toward reporting.
- Answers built in ways that are not folded (a function's result, an array
  lookup, string methods) are "worked out while running": Review, or
  Suspicious when the file also hides its text. A patient author can stay
  at Review.
- Only the four actions above count as "gives root". Other actions can
  lead there too (installing packages, mounting disks, libvirt); a `YES`
  for those is Review when for everyone and a listing when for a named
  group or account.
- Who is an administrator is decided by membership of `sudo`, `wheel` or
  `admin` in `/etc/passwd` and `/etc/group`, not by what `sudoers` or an
  `addAdminRule` says.
- For files of the same name in two directories both are read and the
  other one is named in the evidence (`same_name_as`); which one polkitd
  uses depends on its version.
- `.pkla` files are graded whether or not this system's polkit reads them
  (it does with polkit 0.105 or `polkit-pkla-compat`); the finding says so.
- Owner and permissions of the rule directories are not checked here.
- `/etc/polkit-1/rules.d` is mode 0700 on the RHEL family: without root
  the check says in a note that it could not read it.
