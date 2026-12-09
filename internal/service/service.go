// Package service installs and removes spoor's background jobs: a systemd
// service running the watcher ("spoor watch") and a timer running the daily
// full scan ("spoor daily"), or, on servers without systemd, an entry in
// /etc/cron.d/spoor.
//
// systemctl is run with absolute unit names only; nothing here runs a shell.
package service

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Names and locations.
const (
	WatchUnit    = "spoor.service"
	DailyService = "spoor-daily.service"
	DailyTimer   = "spoor-daily.timer"
	UnitDir      = "/etc/systemd/system"
	CronPath     = "/etc/cron.d/spoor"
	// InstallPath is where enable copies a binary that runs from a
	// temporary or user-writable place (npx cache, /tmp of the curl|sh
	// runner).
	InstallPath = "/usr/local/sbin/spoor"
)

// Plan is what to install.
type Plan struct {
	// Binary is the absolute path of the spoor executable to run.
	Binary string
	// Hour and Minute are the local time of the daily scan.
	Hour, Minute int
	// Realtime installs the watcher; false installs only the daily scan.
	Realtime bool
	// Args are extra global options passed to both commands
	// (--state-dir/--config-dir when not the defaults).
	Args []string
}

// safeArg matches arguments that need no quoting in a unit file or a cron
// line: no spaces, quotes, "%" (systemd specifiers) or "$".
var safeArg = regexp.MustCompile(`^[A-Za-z0-9/._+:=,@-]+$`)

// Validate checks that every path can be written into units and cron lines
// without quoting.
func (p Plan) Validate() error {
	if !filepath.IsAbs(p.Binary) || !safeArg.MatchString(p.Binary) {
		return fmt.Errorf("binary path %q must be absolute and contain no spaces or special characters", p.Binary)
	}
	for _, a := range p.Args {
		if !safeArg.MatchString(a) {
			return fmt.Errorf("argument %q contains spaces or special characters", a)
		}
	}
	if p.Hour < 0 || p.Hour > 23 || p.Minute < 0 || p.Minute > 59 {
		return fmt.Errorf("daily time %02d:%02d out of range", p.Hour, p.Minute)
	}
	return nil
}

func (p Plan) command(sub string, extra ...string) string {
	parts := append([]string{p.Binary, sub}, p.Args...)
	return strings.Join(append(parts, extra...), " ")
}

// File is a file to write.
type File struct {
	Path    string
	Content string
	Mode    fs.FileMode
}

// The hardening below limits what a compromised spoor process could change
// without hiding anything spoor must read. spoor looks for traces in /tmp,
// /dev/shm, every home directory and /proc of every process, so the usual
// sandboxing options that give a service a private view are deliberately
// NOT used (see the comments in the unit text).
const hardening = `# --- What spoor may see and do ---
# spoor must READ everything an intruder may touch (/tmp, /dev/shm, /home,
# /root, /proc of every process, /lib/modules) and WRITE only
# /var/lib/spoor. It runs as root because only root can read other users'
# files (CAP_DAC_READ_SEARCH) and /proc/<pid>/exe of their processes
# (CAP_SYS_PTRACE). Therefore these options are deliberately NOT set,
# because each would hide traces from spoor:
#   PrivateTmp       (private /tmp and /var/tmp)
#   PrivateDevices   (private /dev, including /dev/shm)
#   ProtectHome      (hides /home, /root, /run/user)
#   ProtectKernelModules (hides /lib/modules)
#   ProtectKernelTunables (makes /proc/kallsyms unreadable; rootkit checks
#                    read it)
#   ProtectKernelLogs, ProtectProc=invisible, ProcSubset=pid
#   CapabilityBoundingSet (checks read with root's rights, and local mail
#                    delivery through sendmail may switch users)
#
# These limit damage without hiding anything:
# Never gain privileges through setuid programs.
NoNewPrivileges=yes
# /usr, /boot, /efi and /etc become read-only for spoor (still readable).
# /var stays writable for /var/lib/spoor, and /tmp for the rpm database copy.
ProtectSystem=full
# The cgroup tree stays readable but becomes read-only.
ProtectControlGroups=yes
# spoor never creates setuid files, namespaces, realtime threads or
# executable memory.
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
# Sockets: local syslog/sendmail, IPv4/IPv6 for alerts, netlink for socket
# listings.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
# Files spoor writes (alerts.json, last-scan.json) are private.
UMask=0077
# --- Stay out of the way ---
# Lower CPU priority and idle-only disk I/O: spoor yields to real work.
Nice=10
IOSchedulingClass=idle
`

// Units renders the systemd unit files.
func Units(p Plan) []File {
	var out []File
	if p.Realtime {
		out = append(out, File{Path: filepath.Join(UnitDir, WatchUnit), Mode: 0o644, Content: `# Written by "spoor enable"; removed by "spoor disable". Do not edit:
# change settings with "sudo spoor enable ..." or in /etc/spoor/config.toml.
[Unit]
Description=spoor intrusion trace watcher
Documentation=https://github.com/corvus-gateway/spoor
After=local-fs.target
# Keep restarting however often it stops: an intruder stopping the
# watcher must not be able to make systemd give up.
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=` + p.command("watch") + `
Restart=always
RestartSec=10s
# The watcher needs about 30 MB; the cap only stops a runaway.
MemoryHigh=150M
MemoryMax=200M
` + hardening + `
[Install]
WantedBy=multi-user.target
`})
	}
	out = append(out,
		File{Path: filepath.Join(UnitDir, DailyService), Mode: 0o644, Content: `# Written by "spoor enable"; removed by "spoor disable". Started by
# spoor-daily.timer.
[Unit]
Description=spoor daily full scan
Documentation=https://github.com/corvus-gateway/spoor
After=network-online.target ` + WatchUnit + `
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=` + p.command("daily") + `
# A full scan hashes every package file; give it time and memory, but
# bounded.
TimeoutStartSec=3h
MemoryMax=1G
` + hardening},
		File{Path: filepath.Join(UnitDir, DailyTimer), Mode: 0o644, Content: fmt.Sprintf(`# Written by "spoor enable"; removed by "spoor disable".
[Unit]
Description=spoor daily full scan at %02d:%02d
Documentation=https://github.com/corvus-gateway/spoor

[Timer]
OnCalendar=*-*-* %02d:%02d:00
# Run at the next boot if the server was off at that time.
Persistent=true
# Spread servers set up the same way over a few minutes.
RandomizedDelaySec=5min
AccuracySec=1min
Unit=%s

[Install]
WantedBy=timers.target
`, p.Hour, p.Minute, p.Hour, p.Minute, DailyService)},
	)
	return out
}

// Cron renders /etc/cron.d/spoor for servers without systemd.
func Cron(p Plan) File {
	var b strings.Builder
	b.WriteString(`# spoor background watching, written by "spoor enable" because systemd is
# not running. Remove with "sudo spoor disable". Output goes to syslog.
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
`)
	if p.Realtime {
		// The watcher lowers its own CPU and I/O priority. The second line
		// restarts it within 5 minutes if it stopped; it exits at once when
		// a watcher is already running.
		w := p.command("watch", "--log", "syslog", "--if-not-running")
		fmt.Fprintf(&b, "@reboot root %s >/dev/null 2>&1\n", w)
		fmt.Fprintf(&b, "*/5 * * * * root %s >/dev/null 2>&1\n", w)
	}
	fmt.Fprintf(&b, "%d %d * * * root %s >/dev/null 2>&1\n", p.Minute, p.Hour, p.command("daily", "--log", "syslog"))
	return File{Path: CronPath, Content: b.String(), Mode: 0o644}
}

// System performs the changes. Tests set Root to a temporary directory and
// Run to a fake.
type System struct {
	// Root prefixes every path written or removed ("" = "/").
	Root string
	// Run runs a command and returns its combined output. Default
	// exec.Command.
	Run func(name string, args ...string) (string, error)
	// Out receives one line per action.
	Out io.Writer
}

func (s *System) path(p string) string {
	if s.Root == "" {
		return p
	}
	return filepath.Join(s.Root, p)
}

func (s *System) run(name string, args ...string) (string, error) {
	if s.Run != nil {
		return s.Run(name, args...)
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (s *System) say(format string, args ...any) {
	if s.Out != nil {
		fmt.Fprintf(s.Out, format+"\n", args...)
	}
}

// HasSystemd reports whether systemd is the running init system.
func (s *System) HasSystemd() bool {
	st, err := os.Stat(s.path("/run/systemd/system"))
	if err != nil || !st.IsDir() {
		return false
	}
	_, err = exec.LookPath("systemctl")
	return err == nil || s.Run != nil
}

func (s *System) systemctl(args ...string) error {
	out, err := s.run("systemctl", args...)
	if err != nil {
		if out != "" {
			return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return fmt.Errorf("systemctl %s: %v", strings.Join(args, " "), err)
	}
	return nil
}

// write writes a file atomically, reporting whether it changed.
func (s *System) write(f File) (bool, error) {
	p := s.path(f.Path)
	if old, err := os.ReadFile(p); err == nil && string(old) == f.Content {
		return false, os.Chmod(p, f.Mode)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".tmp-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(f.Content); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(f.Mode); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), p)
}

func (s *System) remove(p string) (bool, error) {
	err := os.Remove(s.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Install writes and starts the jobs for p. With systemd it writes the
// units, reloads systemd, enables and (re)starts them so a changed setting
// takes effect; without systemd it writes the cron entry (the caller starts
// the watcher). It returns the mode used: "systemd" or "cron".
func (s *System) Install(p Plan) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	if !s.HasSystemd() {
		f := Cron(p)
		if _, err := s.write(f); err != nil {
			return "", err
		}
		s.say("wrote %s (systemd is not running; cron runs the jobs)", f.Path)
		return "cron", nil
	}
	if !p.Realtime {
		// Daily only: drop a watcher left from an earlier enable.
		if s.exists(filepath.Join(UnitDir, WatchUnit)) {
			_ = s.systemctl("disable", "--now", WatchUnit)
			if _, err := s.remove(filepath.Join(UnitDir, WatchUnit)); err != nil {
				return "", err
			}
			s.say("removed %s (realtime watching off)", WatchUnit)
		}
	}
	for _, f := range Units(p) {
		changed, err := s.write(f)
		if err != nil {
			return "", err
		}
		if changed {
			s.say("wrote %s", f.Path)
		}
	}
	// A cron entry from a time without systemd would run jobs twice.
	if ok, _ := s.remove(CronPath); ok {
		s.say("removed %s", CronPath)
	}
	if err := s.systemctl("daemon-reload"); err != nil {
		return "", err
	}
	if err := s.systemctl("enable", DailyTimer); err != nil {
		return "", err
	}
	if err := s.systemctl("restart", DailyTimer); err != nil {
		return "", err
	}
	s.say("started %s", DailyTimer)
	if p.Realtime {
		if err := s.systemctl("enable", WatchUnit); err != nil {
			return "", err
		}
		// restart, not start: a running watcher must pick up the new
		// settings and binary.
		if err := s.systemctl("restart", WatchUnit); err != nil {
			return "", err
		}
		s.say("started %s", WatchUnit)
	}
	return "systemd", nil
}

func (s *System) exists(p string) bool {
	_, err := os.Lstat(s.path(p))
	return err == nil
}

// Installed reports what is installed: the systemd unit files present and
// whether the cron entry exists.
func (s *System) Installed() (units []string, cron bool) {
	for _, u := range []string{WatchUnit, DailyService, DailyTimer} {
		if s.exists(filepath.Join(UnitDir, u)) {
			units = append(units, u)
		}
	}
	return units, s.exists(CronPath)
}

// Remove stops and removes the units and the cron entry. Settings and the
// baseline are not touched. Missing pieces are not an error.
func (s *System) Remove() error {
	var errs []error
	units, cron := s.Installed()
	if len(units) > 0 && s.HasSystemd() {
		args := append([]string{"disable", "--now"}, units...)
		if err := s.systemctl(args...); err != nil {
			errs = append(errs, err)
		}
	}
	for _, u := range units {
		if _, err := s.remove(filepath.Join(UnitDir, u)); err != nil {
			errs = append(errs, err)
		} else {
			s.say("removed %s", filepath.Join(UnitDir, u))
		}
	}
	if len(units) > 0 && s.HasSystemd() {
		if err := s.systemctl("daemon-reload"); err != nil {
			errs = append(errs, err)
		}
		_ = s.systemctl(append([]string{"reset-failed"}, units...)...)
	}
	if cron {
		if _, err := s.remove(CronPath); err != nil {
			errs = append(errs, err)
		} else {
			s.say("removed %s", CronPath)
		}
	}
	return errors.Join(errs...)
}

// UnitState returns `systemctl is-active` and `is-enabled` for a unit
// ("active", "inactive", "failed", ...; "enabled", "disabled", ...).
func (s *System) UnitState(unit string) (active, enabled string) {
	active, _ = s.run("systemctl", "is-active", unit)
	enabled, _ = s.run("systemctl", "is-enabled", unit)
	return firstLine(active), firstLine(enabled)
}

// NextDaily returns when the timer fires next, as systemd prints it ("" if
// unknown).
func (s *System) NextDaily() string {
	out, err := s.run("systemctl", "show", DailyTimer, "-p", "NextElapseUSecRealtime", "--value")
	if err != nil {
		return ""
	}
	v := firstLine(out)
	if v == "n/a" || v == "0" {
		return ""
	}
	return v
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(s)
}

// BinaryProblem says why the binary at p should not be run by a root
// service from where it is: a temporary location (npx cache, /tmp of the
// curl|sh runner) disappears, and a file or directory another user can
// write lets that user replace what root runs. "" means p is fine.
func BinaryProblem(p string) string {
	if !filepath.IsAbs(p) || !safeArg.MatchString(p) {
		return "its path contains spaces or special characters"
	}
	tmpDirs := []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"}
	if t := os.TempDir(); t != "" && t != "/" {
		tmpDirs = append(tmpDirs, strings.TrimSuffix(t, "/")+"/")
	}
	for _, d := range tmpDirs {
		if strings.HasPrefix(p, d) {
			return "it runs from a temporary directory (" + strings.TrimSuffix(d, "/") + ")"
		}
	}
	for _, m := range []string{"/_npx/", "/.npm/", "/node_modules/", "/.cache/"} {
		if strings.Contains(p, m) {
			return "it runs from a package cache (npx/npm), which can be cleaned at any time"
		}
	}
	for d := p; ; d = filepath.Dir(d) {
		st, err := os.Stat(d)
		if err != nil {
			return fmt.Sprintf("cannot check %s: %v", d, err)
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
			return fmt.Sprintf("%s is owned by a user other than root", d)
		}
		mode := st.Mode()
		if mode&0o022 != 0 && !(st.IsDir() && mode&fs.ModeSticky != 0 && d != p) {
			return fmt.Sprintf("%s is writable by other users", d)
		}
		if d == "/" {
			break
		}
	}
	return ""
}

// InstallBinary copies src to dst (mode 0755, owner root) unless dst already
// has the same content. It reports whether it copied.
func InstallBinary(src, dst string) (bool, error) {
	a, err := fileHash(src)
	if err != nil {
		return false, err
	}
	if b, err := fileHash(dst); err == nil && bytes.Equal(a, b) {
		return false, os.Chmod(dst, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, err
	}
	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return false, err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			tmp.Close()
			return false, err
		}
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), dst)
}

func fileHash(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// StartDetached starts a command in its own session with no terminal and
// does not wait for it (the watcher on servers without systemd).
func StartDetached(name string, args ...string) (int, error) {
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer devnull.Close()
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}
