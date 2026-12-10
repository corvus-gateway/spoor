# Built-in indicator lists

Every list starts with comment lines (`#`) naming its source and license.
Only indicators that may be redistributed are included. If the license of a
source is unclear, it is left out.

| File pattern | Format |
| --- | --- |
| `*.sha256`, `hashes*.tsv` | `<sha256>\t<family>\t<optional note>` |
| `*pools*.txt`, `*.domains` | one domain per line; subdomains match too |
| `*ports*.txt` | `<port>\t<label>` |

Add your own lists in `/etc/spoor/ioc.d/` with the same file names and formats.

## Files

| File | Contents | Source / license |
| --- | --- | --- |
| `mining-pools.txt` | public cryptocurrency mining pool domains | compiled by the spoor maintainers from public pool documentation (facts, no license restrictions) |
| `mining-ports.txt` | TCP ports strongly associated with stratum mining | same |
| `hashes-selftest.sha256` | one harmless self-test entry (see below) | spoor maintainers |
| `hashes-malwarebazaar.sha256` | *(optional)* hashes of Linux malware from MalwareBazaar | abuse.ch MalwareBazaar, CC0; generated with `tools/iocupdate` |

`hashes-malwarebazaar.sha256` is refreshed monthly by the `ioc-update`
workflow (`.github/workflows/ioc-update.yml`), which opens a pull request.
MalwareBazaar requires a free abuse.ch Auth-Key (https://auth.abuse.ch/),
stored as the repository secret `ABUSECH_AUTH_KEY`. To regenerate by hand:

```sh
ABUSECH_AUTH_KEY=... go run ./tools/iocupdate -out ioc/data/hashes-malwarebazaar.sha256
```

Only hashes are downloaded, never samples.

## Self-test entry

`hashes-selftest.sha256` lists the SHA-256 of the 67-byte harmless text

    spoor-selftest: harmless file used to test known-malware detection

(followed by one newline) under the family `spoor self-test (harmless)`.
Integration tests and users can create this file to see the known-malware
check report a match without touching real malware:

```sh
printf 'spoor-selftest: harmless file used to test known-malware detection\n' > /tmp/spoor-selftest
chmod +x /tmp/spoor-selftest
spoor scan --check known-malware
rm /tmp/spoor-selftest
```

The finding says clearly that it is the self-test file.
