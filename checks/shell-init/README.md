# shell-init

Looks for commands in shell startup files that run an intruder's program
every time someone logs in or opens a shell.

ATT&CK: [T1546.004](https://attack.mitre.org/techniques/T1546/004/) (Event
Triggered Execution: Unix Shell Configuration Modification).

## What it reads

- System files run for every user: `/etc/profile`, every file in
  `/etc/profile.d/`, `/etc/bash.bashrc`, `/etc/bashrc`, `/etc/environment`,
  `/etc/zsh/{zshrc,zprofile,zshenv,zlogin,zlogout}` and
  `/etc/{zshrc,zprofile,zshenv,zlogin,zlogout}`.
- Every file in `/etc/bash_completion.d/`, which bash-completion sources
  when an interactive bash starts (only Suspicious lines are reported
  there, as for sourced files below).
- `/etc/skel/` copies of the per-user files (they are copied into every new
  home directory).
- In every home directory (`/etc/passwd`, `/root`, `/home/*`): `.bashrc`,
  `.bash_profile`, `.bash_login`, `.profile`, `.bash_logout`,
  `.bash_aliases`, `.zshrc`, `.zprofile`, `.zshenv`, `.zlogin`, `.zlogout`.

A system file that a package installed and that is unchanged (its hash
matches the package database) is skipped. Edited configuration files, files
with no recorded hash (for example `/root/.bashrc`, an rpm `%ghost` file of
`rootfiles` on RHEL-like systems) and files no package installed are read
line by line, split the way the shell does: backslash continuations and
quoted strings spanning lines are joined, and comments are dropped (a `#`
starts a comment only at the start of a word outside quotes, and a comment
ending in a backslash does not swallow the next line). CRLF line ends are
accepted.

At most 4 MiB of a file is read; a larger file is reported (Suspicious for
system files, Review for a user's own file) and its first part is still
checked, so padding cannot hide a line.

Files sourced with `.` or `source` by an absolute path (`$HOME` and `~`
expanded) are followed two levels deep, unless they are unchanged packaged
files or belong to a well-known tool directory (`~/.nvm`, `~/.cargo`, ...).
Only Suspicious lines are reported from sourced files, because they are
often big tool scripts (conda, ROS) whose weaker matches would be noise.
The finding names the file that sources it.

## What it reports

| Finding | Severity | Why |
| --- | --- | --- |
| A line matching a strong shared heuristic (`internal/heur`): download piped into a shell, reverse shell, base64-decoded payload run, miner, history wiping | Suspicious | Rarely legitimate in a file that runs at every login. |
| A line matching a weak heuristic: program run from `/tmp`, `/dev/shm` or a hidden directory, `nohup ... &`, `chattr +i` | Review | Unusual, but sometimes an admin's own setup. |
| `alias` of `sudo`, `su`, `ssh`, `passwd` (password capture) or `ls`, `ps`, `netstat`, `ss`, `lsof` (hiding) to something other than the command itself with options (also written as `\alias`, `builtin alias` or inside `eval "..."`) | Suspicious | Classic credential theft and hiding trick. |
| A shell function named `sudo`, `su` or `passwd` | Suspicious | Same trick written as a function (fake password prompt). |
| `PROMPT_COMMAND`, `trap ... DEBUG` (any case, also `SIGDEBUG`) or a one-line zsh `preexec`/`precmd` function that contacts the network or writes to a hidden or temporary file | Suspicious | Runs with every command typed: a keylogger for the shell. |
| `LD_PRELOAD`/`LD_AUDIT`/`LD_LIBRARY_PATH` pointing to a temporary or hidden location | Suspicious | Injects a library into every program started from the shell. |
| `LD_PRELOAD`/`LD_AUDIT` with a library no package installed | Suspicious | |
| `LD_PRELOAD`/`LD_AUDIT` with a packaged library or a value that depends on a variable | Review | Sometimes done on purpose (jemalloc). |
| A line that starts a program in the background with its output thrown away (`x >/dev/null 2>&1 &`, `(x &>/dev/null &)`, `disown`, `setsid`), when no other rule matched | Review | Every login starts the program again; intruders restart implants this way. Distribution files never do this. |
| A startup file larger than 4 MiB | Suspicious (system file) / Review (user's file) | Padding hides lines from tools that read only the start. |
| A file in `/etc/profile.d` that no package installed (and that has no finding above) | Info | Listing; the watcher reports new or changed scripts. Skipped when no package database is found. |

Not flagged on purpose: aliases that only add options (`alias ls='ls
--color=auto'`, `alias sudo='sudo '`, `alias ssh='ssh -A'`), well-known
replacements (`eza`, `exa`, `lsd`, `procs`, `grc`, `kitty +kitten ssh`,
`mosh`), the history-sharing idiom `history -a; history -c; history -r`,
"eternal history" files whose name contains `hist`, `TMPDIR=/tmp/...`,
nvm/conda/pyenv/rbenv/cargo/sdkman/oh-my-zsh init lines, `lesspipe` and
`dircolors` evals, bash-completion, and sourcing a file inside the user's
own home (dotfile repositories). `LD_PRELOAD`/`LD_AUDIT` in
`/etc/environment` is left to the `ld-preload` check so it is not reported
twice.

The key of a line finding is the file plus a hash of the line with spacing
normalized, so moving a line keeps its ID and editing it makes a new
finding. The evidence holds the line with obvious credentials masked
(`user:***@` in URLs, `PASSWORD=***`, `curl -u user:***`). The key of a profile.d listing is the path; its fingerprint is the
content hash.

## Common false positives

- A personal wrapper that people alias `ssh` or `sudo` to (Suspicious;
  accept it once with `spoor accept`).
- Software installed by a script (not a package) that drops a file into
  `/etc/profile.d` (Info).
- A personal script started from `~/.bashrc` out of a hidden directory
  (Review).

On clean Debian 12, Ubuntu 24.04, Rocky 9 and Alma 9 images, also with
typical server packages installed (openssh-server, cron, sudo, nginx,
apache, php-fpm, mariadb, docker.io/podman, snapd, cloud-init,
unattended-upgrades/dnf-automatic, certbot, fail2ban, postfix, zsh,
bash-completion), the check reports nothing.

## Verify by hand

```sh
sudo sed -n '12p' /root/.bashrc            # the line from the finding
sudo grep -n -E 'alias (sudo|su|ssh|passwd|ls|ps)=|PROMPT_COMMAND|trap .*DEBUG|LD_PRELOAD|curl|wget|/dev/tcp' \
  /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile
dpkg -S /etc/profile.d/x.sh   # or: rpm -qf /etc/profile.d/x.sh  (which package installed it)
dpkg --verify   # or: rpm -Va  (which packaged files changed)
```
