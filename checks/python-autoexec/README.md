# python-autoexec

Looks at the code Python runs **by itself every time an interpreter
starts**. There are two such places, and neither needs an entry in cron,
systemd or a shell start file:

- every line of a `*.pth` file in a package directory that begins with
  `import` is executed;
- a module named `sitecustomize` (and `usercustomize`) is imported when one
  is found.

Code there runs in every Python program on the server, also root's: the
package tools, cloud-init, unattended-upgrades, fail2ban, certbot, ansible.
pip, setuptools and virtualenv use the same places for ordinary reasons, so
the check reads **what the code does** and keeps no list of names that are
allowed.

ATT&CK: [T1546.018](https://attack.mitre.org/techniques/T1546/018/) (Event
Triggered Execution: Python Startup Hooks).

Tier: file. The system's package directories are watched for new entries;
virtual environments are found in full scans only (`spoor scan` and the
daily scan). The check reads files only, so it works on a detached disk
(`--root`).

## What it reads

| Place | What |
| --- | --- |
| `/usr/lib/python3/dist-packages`, `/usr/lib/python3*/site-packages`, `/usr/lib64/python3*/site-packages`, `/usr/local/lib/python3*/{site,dist}-packages`, `/usr/local/lib64/python3*/site-packages` (and the same for `python2*`) | `*.pth` files and customize modules of the distribution's Python |
| `/usr/lib/python3.*`, `/usr/lib64/python3.*`, their `lib-dynload`, `/etc/python3*` | customize modules next to `site.py` (Debian ships `/usr/lib/python3.X/sitecustomize.py` as a link to `/etc/python3.X/sitecustomize.py`) |
| `~/.local/lib/python3*/site-packages` of every account | `*.pth` files, `usercustomize` |
| Python installations found below `/opt`, `/srv`, `/var/www`, `/var/lib`, `/usr/local` and the home directories: a directory with `pyvenv.cfg` (venv, virtualenv, pipx, uv), with `conda-meta`, or with `bin` and `lib/pythonX.Y` (full scans only) | the same, in `lib/python*/site-packages` |
| every directory a path line of an unpackaged `.pth` file adds | customize modules (Python finds `sitecustomize` anywhere on its search path) |

The rules Python itself applies are followed, so that nothing it runs is
left out and nothing it ignores is reported:

- only names ending in `.pth` (lower case) directly in a package directory
  are read; `x.pth.bak` and `sub/x.pth` are not;
- a line is code when it begins with `import` followed by a space or a tab
  **at the first column**; a line beginning with `#` is a comment; every
  other line is a directory to add to the module search path (relative to
  the package directory);
- `\n`, `\r\n` and a lone `\r` end a line; a UTF-8 byte order mark is
  skipped;
- **hidden `.pth` files**: Python 3.13 and later skip names that begin with
  a dot, earlier versions run them. The version is taken from the directory
  name (`python3.11`). Where the file runs, the hidden name itself is worth
  Review; where it does not, the finding keeps its grade and says
  `runs: no`.
- customize modules are looked for in every form Python can import:
  `sitecustomize.py`, a package directory `sitecustomize/__init__.py`, a
  compiled extension (`sitecustomize.*.so`) and a source-less
  `sitecustomize.pyc`.

`.pth` files and customize modules are read up to 1 MiB; a larger one is
reported as Review instead of being skipped. A directory reached twice
through links is read once.

## How the code is graded

**A file a package installed and that is unchanged is skipped.** This is
decided by the package database and the file's checksum, never by its name
or path. A packaged file that was changed is read like any other.

For every other file the text is split into code, string literals and
comments. Comments and documentation strings are dropped (they are not
executed); `exec('...')` of a fixed string is read as the code it is
(coverage's `.pth` file does this). Then the check looks for a small set of
things that start-up code of a packaging tool has no reason to do:

| Sign | Examples |
| --- | --- |
| runs text as code | `exec`, `eval`, `compile` on anything but a fixed string, `runpy`, `types.FunctionType` |
| decodes or unpacks data | `base64`, `zlib`, `marshal`, `bytes.fromhex`, `codecs.decode(..., 'rot13')`, `pickle` |
| starts programs | `subprocess`, `os.system`, `os.popen`, `os.exec*`, `os.dup2`, `os.fork`, `pty.spawn` |
| talks to the network | `socket`, `urllib`, `requests`, `http.client`, `/dev/tcp/`; in the start-up code itself also a URL |
| loads machine code | `ctypes`, `memfd_create`, `mprotect` |
| names a place that gives access or runs at boot | `authorized_keys`, cron directories, `/etc/passwd`, `/etc/sudoers`, `ld.so.preload`, shell start files |
| reads secrets | `~/.ssh/`, `~/.aws/`, `.kube/`, `.npmrc`, `dict(os.environ)`, the cloud metadata address |
| hides names | `getattr(__import__('o'+'s'), 'sys'+'tem')`, `chr()` joins, long `\x..` runs, `[::-1]` |
| hides code by layout | 200 or more spaces before text on one line; a line of code over 2000 characters |
| a shell command intruders use, inside a string | the shared command rules (`curl ... | sh`, `/dev/tcp/`, miners) |

**One level of imports is followed.** For each module the start-up code
imports (`import x`, `from x import y`, `__import__('x')`), the file Python
would load from the package directories is found — the `__init__.py` of
every package on the way and the module itself — and, unless a package
installed it unchanged, read the same way. In such a library module only
code counts, not what its strings hold (tracing agents carry tables of
module names), and "decodes data" or "imports by name" alone say nothing
there. Modules of the standard library are not followed.

| Finding | Grade |
| --- | --- |
| Decoded data run as code; text fetched from the network run as code; network connections together with starting programs (a remote shell); machine code loaded together with decoding, network or exec; an access or boot place named together with writing files or starting programs; secrets read together with network use; hidden names together with exec, programs, network or imports by name; code behind hundreds of spaces; a string holding an intruder's shell command | **Suspicious** |
| The start-up code runs the text of a file in a temporary or hidden place (`exec(open('/var/tmp/.x').read())`) | **Suspicious** |
| A module it imports is in a temporary or hidden place, or every user may overwrite it | **Suspicious** |
| A `sitecustomize`/`usercustomize` module that is compiled (`.so`, `.pyc` without source) and that no package installed | **Suspicious** |
| A path line of a `.pth` file in the system's or an account's package directory adds `/tmp`, `/var/tmp` or `/dev/shm`, or a directory every user may write to, to the module search path (a module there replaces the real one in every Python program that imports it) | **Suspicious** |
| The same in a virtual environment (it reaches the programs of that environment only; typically an editable install of a project directory that was made `chmod 777`) | Review |
| One of the signs alone (starts a program, talks to the network, runs text as code, ...) | Review |
| A module it imports is compiled and no package installed it; or is larger than 2 MiB; or differs from what its package installed | Review |
| A `.pth` file with code whose name begins with a dot, where Python runs it | Review |
| A path line adds a hidden directory; or, in the system's package directories, a directory that does not belong to root (that account can make root's Python programs run its code) | Review |
| A packaged `.pth` file or customize module that was changed (and nothing else against it) | Review (`.pth`, module), Info (a configuration file such as Debian's `/etc/python3.X/sitecustomize.py`) |
| A `.pth` file with code in the system's or an account's package directory, with nothing against it | Info |
| A `sitecustomize`/`usercustomize` module no package installed, with nothing against it | Info |
| `.pth` code in a virtual environment with nothing against it; path lines with nothing against them | not reported |

Info findings are a listing: the watcher alerts when a new one appears or
when one changes (the fingerprint covers the file and the modules it
imports).

Evidence: `line` (number and text of the code line), `code` (the line a
sign was seen on), `module` and `module_code` (the imported file and its
line), `path_line`, `package` (owner, `none`, or "file changed"), `runs`.

## What ordinary tools leave behind

Checked against files installed with pip on Debian 12 (Python 3.11) and
Rocky Linux 9 (Python 3.9) in December 2026; the files are in `testdata/`
and in the tests.

| File | Written by | Result |
| --- | --- | --- |
| `distutils-precedence.pth` (+ `_distutils_hack/__init__.py`) | setuptools | Info in system directories, nothing in a virtual environment (packaged copy: nothing) |
| `_virtualenv.pth` (+ `_virtualenv.py`) | virtualenv | the same |
| `__editable__.NAME.pth` (+ `__editable___NAME_finder.py`) | `pip install -e` | the same |
| `a1_coverage.pth` (`exec('...')` of a fixed string); the older `pytest-cov.pth` of the same shape (written from memory, not captured) | coverage, pytest-cov | the same |
| `*-nspkg.pth` | old namespace packages (protobuf 3, zope.interface 4, google-cloud 1.x, ruamel.yaml 0.15, matplotlib 3.4) | the same |
| `easy-install.pth` and other files with path lines only | setuptools, conda | nothing |
| `/etc/python3.X/sitecustomize.py` (apport hook) | Debian, Ubuntu | nothing (packaged, unchanged) |

Current protobuf, matplotlib, zope.interface, google-cloud-storage and
ruamel.yaml install no `.pth` file at all.

The `sitecustomize.py` files of tracing agents (ddtrace, New Relic,
OpenTelemetry) live inside their package (`ddtrace/bootstrap/`), which is
not on Python's search path: they run only when `PYTHONPATH` points there
(`ddtrace-run`, `newrelic-admin run-program`,
`opentelemetry-instrument`), so the check does not see them. Copied onto
the search path (tried on Debian 12), ddtrace's and New Relic's are Info
and OpenTelemetry's is Review: the module it imports can re-execute the
program (`os.execl`).

## Common false positives

- **A developer's or build server's editable install made by a build
  backend that rebuilds on import** (meson-python, scikit-build): the
  loader module starts the build tool with `subprocess`. Review.
- **A hosting or company tool that sets Python up for every program**
  (`sitecustomize.py` that sets a proxy, a certificate bundle, an error
  reporter): Info when it only changes settings, Review when it talks to
  the network or starts a program.
- **An editable install of a project whose source directory is writable by
  everyone** (`chmod -R 777` on a deployment directory): Review in a
  virtual environment. Any account on the server can then change the code
  that application runs; tighten the directory.
- **An old editable install in the system's directories**
  (`easy-install.pth` naming `/home/dev/project`): Review, because that
  account can now run code in root's Python programs. It is worth fixing
  even when nobody broke in.

Accept what you know with `spoor accept <ID>`; the finding returns when the
file or a module it imports changes.

## Verify by hand

```sh
# every start-up file Python would read, system-wide
ls -la /usr/lib/python3*/site-packages/*.pth /usr/lib/python3/dist-packages/*.pth \
       /usr/local/lib/python3*/*-packages/*.pth 2>/dev/null
find / -xdev \( -name 'sitecustomize*' -o -name 'usercustomize*' \) -not -path '*/__pycache__/*' 2>/dev/null

# the code lines, with long runs of spaces squeezed so nothing hides off-screen
grep -H '^import[ 	]' /usr/lib/python3/dist-packages/*.pth | tr -s ' \t' ' ' | cut -c1-600

# who installed a file
dpkg -S /path/to/file.pth        # Debian, Ubuntu
rpm -qf /path/to/file.pth        # RHEL family

# what Python really loads at start (look for names you do not know)
python3 -X importtime -c pass 2>&1 | tail -n 40
python3 -c 'import sys; print(sys.path)'
```

Do not test a suspicious file by starting Python: starting Python runs it.
`python3 -S` and `python3 -I` skip `.pth` files and customize modules.

## Limits

- **Text, not a Python interpreter.** The signs are patterns over the
  source. Code can be written so that none matches (names built at run time
  in ways the "hides names" patterns do not know, a payload kept in an
  attribute of another module). What is caught is the direct forms and the
  common ways of hiding them.
- **One level of imports.** A start-up line that imports a clean module
  which imports the bad one is not followed further. Only the first eight
  imported files per start-up file are read.
- **Imported modules are judged leniently**: a library module that starts a
  program or opens a connection gives Review, and only a combination gives
  Suspicious. Strings in library modules are not read, so
  `s = 'import socket...'; exec(s)` in an imported module is Review
  (in the start-up file itself it is Suspicious).
- **Compiled code is not read.** A compiled module no package installed is
  reported as such; what it does is not known. `__pycache__/*.pyc` files
  are not compared with their source: a poisoned cache file with the
  source's size and time stamp is not found here.
- **Not the standard library.** A changed `site.py` or `os.py` is the
  business of `pkg-tampered`.
- **Environment variables.** `PYTHONSTARTUP`, `PYTHONPATH` and
  `PYTHONINSPECT` set in `/etc/environment`, a shell start file or a
  service's `Environment=` are not read by this check.
- **Which file wins is not worked out.** Of two `sitecustomize` modules on
  the search path Python imports the first; both are reported.
- **Virtual environments** are looked for six directory levels deep and in
  at most 20,000 directories (500 installations); a note says when that
  was not enough. Environments elsewhere (`/data`, `/mnt`), inside
  container images and in `/var/lib/docker` are not read. They are found in
  full scans only, so the watcher notices a new file there at the next
  daily scan, not within seconds.
- **Without a package database** every file is read, also packaged ones,
  and the finding does not say "no package installed this".
- Not running as root, other accounts' private directories cannot be read;
  a note counts them.
