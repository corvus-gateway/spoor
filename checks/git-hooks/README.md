# git-hooks

Looks at the places where **git itself starts a program**: the hooks of a
repository and the settings that name a command. One line there is run
every time somebody uses git: an administrator pulling the latest version,
a deploy job, a git server receiving a push. It runs as that person (often
root), nothing lists these places, and they survive reboots and package
updates. PANIX calls this `--git` (a hook, or `core.pager`).

ATT&CK: [T1546](https://attack.mitre.org/techniques/T1546/) (Event
Triggered Execution), [T1059.004](https://attack.mitre.org/techniques/T1059/004/)
(Unix Shell).

Tier: daily (repositories have to be searched for). Works on a detached
disk (`--root`); no running process is read.

## What it reads

**Settings files**

- `/etc/gitconfig`, `/usr/local/etc/gitconfig` (every account);
- `~/.gitconfig` and `~/.config/git/config` of every home directory;
- `config` and `config.worktree` of every repository found;
- the files these name with `include.path` / `includeIf.*.path`, one level
  deep, at most 16 per file.

In them, the variables whose value git runs:

| Variable | When git runs it |
| --- | --- |
| `core.pager`, `pager.<command>` | every `git log`, `diff`, `show` |
| `core.editor`, `sequence.editor` | commit messages, interactive rebase |
| `core.sshCommand`, `core.gitProxy`, `core.askPass`, `credential.helper` (a `!command` or a path), `remote.<name>.url` starting with `ext::` | every fetch and push |
| `core.fsmonitor` (a program), `filter.<name>.clean/smudge/process` | every status, add, checkout |
| `diff.external`, `diff.<name>.textconv/command`, `merge.<name>.driver`, `interactive.diffFilter` | diffs and merges |
| `gpg.program`, `gpg.<format>.program`, `trailer.<name>.command` | commits and signature checks |
| `uploadpack.packObjectsHook` | when someone fetches from the repository |
| `alias.<name>` starting with `!`, `submodule.<name>.update` starting with `!`, `difftool/mergetool/browser/man/guitool.<name>.cmd`, `sendemail.*cmd`, `imap.tunnel` | when that command is used |
| `core.hooksPath` | names another hooks directory: read as below |
| `protocol.ext.allow = always` | lets any `ext::<command>` address run its command |

The parser follows git's syntax: section and variable names in any letter
case, `[section "subsection"]` and `[section.subsection]`, values
continued with a backslash, quoted parts and escapes, `#`/`;` comments,
CRLF line ends, a header and a variable on one line.

**Hooks**

In each repository's `hooks` directory and in every `core.hooksPath`
directory: the files whose name is one git runs (`pre-commit`,
`post-merge`, `post-checkout`, `pre-push`, `pre-receive`, `update`,
`post-receive`, `reference-transaction`, `fsmonitor-watchman`, `p4-*`, ...
the list of githooks(5)). `<name>.sample` is never run by git and never
read. A hook that is not executable is not run by git either; it is
reported only when its text would be Suspicious, one grade lower. When a
directory holds a hook that is switched on, the other files in it are read
too (at most 64), because a hook often only starts a helper next to it.

**Where repositories are looked for**

Not the whole disk: every home directory (6 levels deep), `/srv`, `/opt`,
`/var/www` (6), `/usr/local`, `/var/opt`, `/var/git` (5), `/var/lib` (4:
the homes of gitea, gitlab, jenkins) and `/etc` (etckeeper). Recognised:
a `.git` directory, a `.git` file that points elsewhere (linked worktrees
and submodules, wherever they point), repositories of submodules below
`.git/modules`, and bare repositories (`HEAD` + `objects` + `refs`).
Links to directories are not followed. `node_modules` and `.cache`
directories and the storage of container engines and package managers
below `/var/lib` are not entered. One scan enters at most 200,000
directories and reads at most 10,000 repositories; files are read up to
1 MiB. Reaching a limit is said in a note; a larger settings file or hook
is reported as Review instead of being skipped.

## How a command is graded

A hook or program that **a package installed and that is unchanged**
(package database and checksum, never the name) is not judged. For
everything else the text decides:

| Finding | Grade |
| --- | --- |
| A hook, a helper file next to hooks, a setting, or the script a setting starts has a strong mark of an intruder's command (the shared heuristics: reverse shell, download-and-run, base64 payload, miner, history wiping, `LD_PRELOAD`) | Suspicious |
| A setting or hook starts a program kept in `/tmp`, `/var/tmp`, `/dev/shm`, or is a link to a file there; `core.hooksPath` or `include.path` points there | Suspicious |
| A setting starts a program in a hidden directory or under a hidden name **outside** every home directory and the repository (`/srv/tools/.x/sign`) | Suspicious |
| A setting starts a program every user may overwrite (mode `o+w`) | Suspicious |
| A pager, editor, ssh command, filter, signing program or other program git starts by itself puts a command **in the background** (`... & less`) or cuts it loose with `nohup`/`setsid` | Suspicious |
| A hook that would be Suspicious but is not executable | Review |
| A hook that belongs to another account than the repository (and not to root); a hook every user may overwrite | Review |
| A repository whose `config` or `hooks` directory every user may write; a `core.hooksPath` directory every user may write | Review |
| A hook that is a compiled program no package installed | Review |
| A hook that starts a program with `nohup`/`setsid` in the background | Review |
| A setting that starts a program no package installed, outside home directories, the repository, `/usr/local`, `/opt` and `/snap` | Review |
| An alias or tool command that runs inline program text of python, perl, ruby, php or node, or uses `nohup`/`setsid` | Review |
| `remote.<name>.url = ext::<command>`; `protocol.ext.allow = always` | Review |
| A settings file or hook over 1 MiB | Review |
| Everything else: ordinary hooks and settings | nothing |

There is no Info listing: repositories are many, and a hook with nothing
against it says nothing.

Two things are allowed by shape, not by name, because the alternative is
noise on every developer machine:

- **Home directories and the repository itself count as the owner's own
  place.** A program there (`~/.cargo/bin/delta`, `~/bin/x`,
  `.git/hooks/fsmonitor-watchman`, `./tools/merge.sh`) is not reported for
  being unpackaged or in a hidden directory; its text is still read, and a
  temporary directory is never anybody's own place.
- **Aliases may be small shell scripts.** `!f() { ...; }; f`, `!sh -c
  '...'` and a plain `&` (`!gitk --all &`) are ordinary in aliases, so only
  the strong marks, a temporary path, `nohup`/`setsid` and inline code of
  other interpreters count there.

A `credential.helper` given by name (`store`, `cache --timeout=3600`,
`osxkeychain`, `manager`) is git's own `git-credential-<name>` and is not
judged.

Key = the hook's path, `<settings file>:<variable>`, or `open:<directory>`.
Fingerprint = content hash (hook) or value (setting). Evidence: the
variable, its line number, the value with passwords and tokens removed,
the program, who is affected, the hook's name and when git runs it.
**Never in evidence:** repository addresses (`remote.*.url`, `url.*`),
`http.*.extraHeader`, and the text of a credential helper, which may hold
a password.

## Common false positives

- A deploy hook written by a colleague that restarts a service with
  `nohup ... &` (Review).
- Hooks copied into a repository by another account, for example by a CI
  user into root's checkout (Review). It is still worth fixing: that
  account decides what root runs.
- Shared directories made writable with `chmod -R 777` (Review).
- A hand-installed diff or merge tool outside `/usr/local` and `/opt`
  named in `/etc/gitconfig` (Review).

Checked silent: clean Debian 12 and Rocky 9 images and the server package
set; a Debian 12 container with git, git-lfs (system, global and local
install), etckeeper, a husky-style `core.hooksPath`, a hook generated by
the pre-commit framework, a bare repository and a linked worktree.

## Verify by hand

```sh
# the settings git would use, and where each one comes from
git config --list --show-origin | grep -iE 'pager|editor|sshcommand|hookspath|helper|fsmonitor|alias\.|textconv|driver|filter\.|program|ext::'
# hooks that are switched on in a repository
cd /path/to/repo && ls -l "$(git rev-parse --git-path hooks)" | grep -v '\.sample$'
```

## Limits

- **Repositories outside the searched places are not found** (`/data`,
  `/mnt`, deeper than the depth limits), unless a `.git` file in a searched
  place points to them. Without root, other accounts' homes and
  repositories cannot be read; a note says how many.
- **Only the hook's own text and the files next to it are read.** A hook
  that starts a script elsewhere (`/opt/deploy/run.sh`) is not followed;
  a script named directly by a setting is, one level.
- **Tracked files are not read.** `.gitattributes`, `.gitmodules` and the
  scripts a `Makefile` or `package.json` runs are the repository's content,
  not git's start-up places.
- The shell is not interpreted: variables, `eval` and text built at run
  time are not followed. What the shared heuristics do not recognise in a
  hook is not reported, because an ordinary hook is arbitrary code by
  design.
- A program found through `PATH` by bare name (`pager = mypager`) is not
  resolved: which file that is depends on who runs git.
- `includeIf` conditions are not evaluated; every included file is read
  with the settings of the file that names it. Includes are followed one
  level.
- Environment variables that do the same (`GIT_PAGER`, `GIT_SSH_COMMAND`,
  `GIT_EDITOR`, `GIT_CONFIG_GLOBAL`) are not read here. A line that sets one
  in a shell start-up file is judged by `shell-init` like any other line
  there, by what its command does; the variable names are not special to it.
- Git for other version control front ends (jj, sapling) and `$XDG_CONFIG_HOME`
  set to a non-default place are not covered.
