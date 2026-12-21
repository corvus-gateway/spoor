# Output: text, JSON, SARIF and exit codes

`spoor scan` prints text for people by default. `--json` and `--sarif` print machine-readable
output instead. All three report the same scan and give the same exit code.

```sh
sudo spoor scan                   # text; info items hidden (--all shows them)
sudo spoor scan --summary         # header and summary box only (-q is the same)
sudo spoor scan --min-grade suspicious   # list only Suspicious and Known malicious
sudo spoor scan --json  > spoor.json
sudo spoor scan --sarif > spoor.sarif
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Nothing found, or only Info items. |
| `1` | At least one finding needs review (none worse). |
| `2` | At least one finding is Suspicious or Known malicious. |
| `3` | spoor could not run (bad option, unknown check, unreadable root, ...). |

Accepted findings do not count, unless you pass `--no-baseline`. `spoor notify test` also
exits with `3` when a channel failed. Options that only change what is printed (`--all`,
`--summary`, `--min-grade`, `-v`, `--json`, `--sarif`) never change the exit code.

Example for a script or a CI job:

```sh
sudo spoor scan --json > spoor.json
case $? in
  0) echo "no known traces found" ;;
  1) echo "something needs review" ;;
  2) echo "SUSPICIOUS: look now" ;;
  *) echo "spoor did not run" ;;
esac
```

## Text output

From top to bottom:

- A header between two rules: version, host name, operating system, package manager, number
  of checks and run time.
- A warning when spoor runs without root.
- One section per grade that has findings, worst first, each introduced by a rule with the
  grade and its count (`── SUSPICIOUS (2) ───`). Findings are numbered through the report
  (`[1]`, `[2]`, ...). The first line holds the finding ID (the one `spoor accept` takes),
  the title and the ATT&CK technique; below it come `why`, `check` (a command to look
  yourself) and `normal if` (the most common harmless cause), with wrapped lines indented
  under the value.
- When other checks report the same file or process, the finding ends with an `also:` line
  that names them by their number in the report, check and grade
  (`also: [5] proc-location (suspicious), [7] file-attrs (needs review)`); see
  [Related findings](#related-findings). At most 8 are named; the rest, and related findings
  that are not listed (Info items without `--all`), are counted as `and N not listed here`.
  Inside a grade, findings about the same object stand next to each other, at the place of
  the first of them; all other findings keep their order (by check, then key). Numbers run
  in the order printed.
- Notes: hidden accepted items, checks that failed, warnings.
- `Notes: this scan could not look at everything`: what checks could not read or did not
  finish (no root, a directory with too many entries, files too large to hash), one shortened
  line each, at most 5, then `N more with -v`. The same remark from two checks is printed
  once with both names. The block is absent when no check reported a limit; `-v` lists every
  note in full under its check instead. Notes are free text, so spoor picks these by their
  wording ("could not", "not checked", "only the first", ...); notes about what was done
  ("compared 4716 files") are shown with `-v` only.
- **A summary box at the end**: the count per grade, a one-line verdict (known malware: treat
  the server as compromised; suspicious: investigate before trusting it; otherwise how many
  items need review), a note when checks failed (the result is then incomplete) and the next
  steps (`spoor accept`, `--all`, `sudo`, `--root`). When findings are related, a line under
  the counts says how many separate objects the findings above Info are about (`The 10
  findings above Info concern 5 separate objects`); the counts themselves are always the
  number of findings. Findings linked directly or through other findings count as one object. It is the last thing printed, so it is
  on screen when the scan ends. After an offline scan (`--root`) the next steps repeat the
  same `--root`, and `spoor accept` is not offered, since offline scans are not saved.

The report is laid out for the terminal width (`COLUMNS` if set, else the window size),
kept between 60 and 100 columns; when the output is not a terminal it is 80 columns. Text is
wrapped at spaces. A `check` command is never broken inside a word: when it does not fit, it
is split only after a `; ` outside quotes and `$(...)`, so every line is a complete command
and pasting all lines runs the same thing. A command that is not a plain list of simple
commands (a loop, `if`, `{ }`, backquotes, a here document, a comment) is never split, and a
single command (or path) longer than the line runs past it.

Rules are drawn with box-drawing characters (`═ ─`) when the locale is UTF-8 (`LC_ALL`,
`LC_CTYPE` or `LANG`), and with `= -` otherwise or with `--ascii`.

Colors are used when the output is a terminal; `--no-color` or the environment variable
`NO_COLOR` turns them off. `--lang ko` (or a Korean `LANG`) shows spoor's own text in Korean;
the finding texts are English for now. `-v` adds notes, skipped checks and timings per check.

### Shorter reports

- `--summary` (or `-q`) prints only the header and the summary box, for a cron mail or a quick
  look. Checks that failed are still named, and when checks left notes about things they
  could not look at, the box says how many (`spoor scan -v` shows them).
- `--min-grade review|suspicious|malicious` lists only findings of that grade and worse
  (`review` is the default; `info` is the same as `--all`). A line says how many were left
  out. The summary box still counts everything.

Both change the text report only: the scan, the saved result, `--json`, `--sarif` and the
exit code are the same.

```sh
# cron: a short mail every morning
0 7 * * * root spoor scan --summary --no-color || true
```

## JSON (`--json`)

One JSON object, indented. Field names are stable within a major version; new fields may be
added.

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | Always `"spoor"`. |
| `version` | string | spoor version. |
| `host` | string | Host name of the scanned system. |
| `os` | string | `PRETTY_NAME` from the scanned system's `/etc/os-release`. |
| `root` | string | The scanned root (`"/"`, or the `--root` directory). |
| `live` | bool | `true` when the running system was scanned (`--root /`). |
| `package_manager` | string | `"dpkg"`, `"rpm"`, `"apk"`, or `"none"` when no package database was found. |
| `started` | string | Start time (RFC 3339). |
| `duration_ns` | number | Run time in nanoseconds. |
| `checks` | array | One entry per check that was selected, see below. |
| `findings` | array | Findings that are not accepted, worst first, see below. Info items are included. |
| `accepted` | array | Findings hidden by the baseline (same fields). Omitted when empty. |
| `warnings` | array of strings | Problems with the scan as a whole (no package database, process checks disabled, baseline unreadable). Omitted when empty. |
| `counts` | object | `malicious`, `suspicious`, `review`, `info` (of `findings`) and `accepted`. |

### `checks[]`

| Field | Meaning |
| --- | --- |
| `id` | Check ID, for example `"cron"`. |
| `title` | Short description. |
| `attack` | MITRE ATT&CK technique IDs. |
| `status` | `"ok"`, `"skipped"` (for example a live-only check in an offline scan) or `"error"`. |
| `error` | Why the check failed or was skipped. |
| `duration_ns` | Run time. |
| `findings` | Number of findings of this check (before the baseline). |
| `notes` | Remarks that are not findings (a file that could not be read, what was compared). |

### `findings[]`

| Field | Meaning |
| --- | --- |
| `id` | Stable ID: check ID, `-`, 8 hex characters. The same trace keeps the same ID on every scan. This is what `spoor accept` takes. |
| `check` | Check ID. |
| `severity` | `"info"`, `"review"`, `"suspicious"` or `"malicious"`. |
| `key` | What the finding is about within the check (a path, `"uid0:toor"`). Never contains secrets. |
| `title` | One line saying what was found. |
| `reason` | Why it can be a trace. |
| `verify` | A shell command to look yourself. Paths chosen by an intruder are shell-quoted. |
| `benign` | The most common harmless cause. |
| `attack` | ATT&CK technique IDs. |
| `path` | The file involved, as seen on the scanned system. |
| `pid` | The process involved. |
| `evidence` | Short facts as strings (owner package, hash, user, one shortened line). Password hashes, private keys and file contents are never included; passwords and tokens in lines are replaced by `***`. |
| `fingerprint` | Changes when the trace changes in a way that matters (for example a file's hash). An accepted finding whose fingerprint changes is shown again. |
| `related` | IDs of findings of **other checks** in `findings` that concern the same object, worst first. Omitted when there are none. See below. |

### Related findings

One planted file is often seen by several checks: a program in `/dev/shm` by `temp-files`,
`file-attrs` and `known-malware`, a crontab written through Redis by `redis-abuse` and `cron`,
a service script by `systemd-units` and `writable-exec`. spoor links such findings after all
checks ran, so a reader sees that they are one thing to look at.

Two findings are related when they come from different checks and name the same object in
fields the checks fill on purpose (never from titles):

- the same file: `path`, or one of the evidence values `path`, `resolves_to`, `link_target`,
  `file`, `program`, `exe`, `library`, `script` when it is one absolute path. Paths are
  cleaned first (`/tmp//x/` is `/tmp/x`). A directory and a file inside it, or two files in
  one directory, are different objects;
- the same process: `pid`, or a process ID in the evidence values `pid` and `pids`;
- the same systemd unit name in the evidence value `unit`.

Findings of the same check are not linked to each other (three rules in one sudoers file are
three things to look at). Two processes are two objects even when they run the same program:
findings that each name their processes (`pid`, `pids`) and have none in common are not
linked through a path, so a web application and another script are not "the same object"
because both run `/usr/bin/python3`. A finding about the program file itself (it lies in
`/dev/shm`, others can change it) names no process and is linked to both.

The relation is symmetric, with one exception: a finding names at most 64 others (the worst
first), so that a file with thousands of findings (a crontab with 5000 hostile lines) cannot
blow up the report. Past that limit a link may be listed on one side only. It is information
for the reader only:
`id`, `key`, `severity`, `fingerprint`, the order of `findings`, `counts` and the exit code do
not depend on it, and grades are never raised or lowered because findings are related.
Accepted findings are hidden, so they have no `related` field and nothing points at them.
The saved scan (`last-scan.json`) holds the relations of the full result.

```sh
# groups of findings about one object
sudo spoor scan --json | jq -r '.findings[] | select(.related) | "\(.id)\t\(.path // .pid)\t\(.related | join(" "))"'
```

Example finding:

```json
{
  "id": "accounts-3333bf9d",
  "check": "accounts",
  "severity": "suspicious",
  "key": "uid0:toor",
  "title": "Account \"toor\" has UID 0 (full root rights) but is not named root",
  "reason": "Any account with UID 0 is root. A second root account under another name is a classic backdoor that survives a change of the root password.",
  "verify": "awk -F: '$3 == 0 {print $1, $3, $6, $7}' /etc/passwd",
  "benign": "Very rare: some old appliances add a second root login (for example \"toor\") on purpose.",
  "attack": ["T1136"],
  "path": "/etc/passwd",
  "evidence": {"gid": "0", "home": "/root", "password": "set", "shell": "/bin/bash", "uid": "0", "user": "toor"},
  "fingerprint": "868ba59726b76f341b83f72e"
}
```

With `jq`:

```sh
sudo spoor scan --json | jq -r '.findings[] | select(.severity != "info") | "\(.severity)\t\(.id)\t\(.title)"'
```

## SARIF (`--sarif`)

[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), the format of
GitHub code scanning and many security dashboards.

- One rule per check (`id` = check ID, `helpUri` = the check's README, ATT&CK IDs as tags).
- One result per finding: `level` is `error` for Suspicious and Known malicious, `warning` for
  Needs review and `note` for Info.
- `message.text` is the title, the reason and the check command.
- `partialFingerprints.spoorFindingId` is the stable finding ID, so dashboards can track a
  finding across scans.
- `properties` hold `severity`, `attack` and `evidence`; the file, if any, is the location
  (`file://` URI).
- `properties.related` holds the finding IDs (`spoorFindingId`) of the related findings, as
  in JSON; it is left out when there are none. SARIF's `relatedLocations` is not used: it
  means further places that belong to the same result, while a related finding is a result
  of its own and often has no file (a process).
- `runs[0].properties` hold `host`, `os` and `root`.

Accepted findings are left out, as in the other formats.

## Saved results

A live scan saves its full result (before the baseline is applied) to
`/var/lib/spoor/last-scan.json`, in the JSON format above. `spoor accept` reads it, and
`spoor status` shows its summary. `--no-save` skips this. Offline scans (`--root`) are not
saved.
