# spoor-cli

Check a Linux server for intrusion traces in one command, without installing anything:

```sh
sudo npx spoor-cli
```

[spoor](https://github.com/corvus-gateway/spoor) looks at the places intruders leave traces
(tampered package files, cron, systemd units, SSH keys, PAM, preload, hidden or deleted
processes, known malware) and explains each finding in plain words, with a command to check
it yourself. Nothing is installed or changed; it needs root to read everything.

```sh
sudo npx spoor-cli --json        # machine-readable output
sudo npx spoor-cli checks        # what is checked (MITRE ATT&CK techniques)
```

Exit codes: 0 nothing found, 1 needs review, 2 suspicious or malicious, 3 error.

This package is a small launcher. The spoor binary (a static Go program) comes from
`@corvus-gateway/spoor-linux-x64` or `@corvus-gateway/spoor-linux-arm64`, whichever matches
the machine; npm installs only that one. There are no install scripts and nothing is
downloaded at run time. spoor runs on Linux only (x86-64 and ARM64).

To keep watching the server and get alerts, install the package instead (`.deb` / `.rpm`
from the [releases](https://github.com/corvus-gateway/spoor/releases)) and run
`sudo spoor enable`.

License: Apache-2.0
