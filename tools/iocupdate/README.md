# iocupdate — regenerate the MalwareBazaar hash list

`iocupdate` downloads SHA-256 hashes (never samples) of Linux malware that
targets servers — cryptocurrency miners and their droppers (Kinsing,
XMRig, TeamTNT, perfctl, ...) and botnets (Mirai, Gafgyt, XorDDoS, ...) —
from the [MalwareBazaar](https://bazaar.abuse.ch/) API and writes
`ioc/data/hashes-malwarebazaar.sha256`, which is compiled into spoor and
used by the `known-malware` check.

MalwareBazaar data is published under CC0, so the hashes may be
redistributed. Since October 2026 the API and exports require a free
abuse.ch Auth-Key (<https://auth.abuse.ch/>).

## Usage

```sh
ABUSECH_AUTH_KEY=xxxxxxxx go run ./tools/iocupdate -out ioc/data/hashes-malwarebazaar.sha256
```

Options:

| Flag | Default | Meaning |
| --- | --- | --- |
| `-out` | `ioc/data/hashes-malwarebazaar.sha256` | output file (written atomically) |
| `-tags` | a curated list of Linux server malware tags | comma-separated MalwareBazaar tags |
| `-limit` | 1000 | newest samples per tag (API maximum) |

Only samples with MalwareBazaar file type `elf` or `sh` are kept. The family
is MalwareBazaar's `signature`, or the tag when there is none. The file
header records source, license, date and tags. Review the diff and commit
it; then rebuild spoor.

Users can also drop their own lists in `/etc/spoor/ioc.d/*.sha256` (same
format: `<sha256>\t<family>`) without rebuilding.
