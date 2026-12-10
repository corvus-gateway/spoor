# Output: text, JSON, SARIF and exit codes

`spoor scan` prints text for people by default. `--json` and `--sarif` print machine-readable
output instead. All three report the same scan and give the same exit code.

```sh
sudo spoor scan                   # text; info items hidden (--all shows them)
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
exits with `3` when a channel failed.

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
- Notes: hidden accepted items, checks that failed, warnings.
- **A summary box at the end**: the count per grade, a one-line verdict (known malware: treat
  the server as compromised; suspicious: investigate before trusting it; otherwise how many
  items need review), a note when checks failed (the result is then incomplete) and the next
  steps (`spoor accept`, `--all`, `sudo`, `--root`). It is the last thing printed, so it is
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
- `runs[0].properties` hold `host`, `os` and `root`.

Accepted findings are left out, as in the other formats.

## Saved results

A live scan saves its full result (before the baseline is applied) to
`/var/lib/spoor/last-scan.json`, in the JSON format above. `spoor accept` reads it, and
`spoor status` shows its summary. `--no-save` skips this. Offline scans (`--root`) are not
saved.
