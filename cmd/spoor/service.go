package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/corvus-gateway/spoor/internal/alerts"
	"github.com/corvus-gateway/spoor/internal/config"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/service"
	"github.com/corvus-gateway/spoor/internal/state"
	"github.com/corvus-gateway/spoor/internal/watch"
)

// Hooks replaced by tests.
var (
	geteuid    = os.Geteuid
	executable = func() (string, error) {
		p, err := os.Executable()
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(p)
	}
	installPath             = service.InstallPath
	newSystem               = func(g *globals) *service.System { return &service.System{Out: g.stdout} }
	stdin         io.Reader = os.Stdin
	startDetached           = service.StartDetached
)

// installedMarker records that enable copied the binary, so uninstall
// removes only a copy it made.
func installedMarker(d state.Dirs) string { return filepath.Join(d.State, "installed-binary") }

func needRoot(g *globals, name string) bool {
	if geteuid() == 0 {
		return true
	}
	fmt.Fprintf(g.stderr, "spoor %s changes system services and must run as root:\n  sudo spoor %s ...\n", name, name)
	return false
}

// dirArgs passes non-default state and config locations to the services.
func dirArgs(g *globals) []string {
	var a []string
	if g.dirs.State != state.DefaultStateDir {
		a = append(a, "--state-dir", g.dirs.State)
	}
	if g.dirs.Config != state.DefaultConfigDir {
		a = append(a, "--config-dir", g.dirs.Config)
	}
	return a
}

func channelsLine(c *config.Config) string {
	ch := append(c.RedactedChannels(), "system log (always)")
	return strings.Join(ch, ", ")
}

func cmdEnable(g *globals, args []string) int {
	fset := newFlagSet(g, "enable")
	daily := fset.String("daily", config.DefaultDaily, "local time of the daily full scan, HH:MM (24-hour clock)")
	realtime := fset.Bool("realtime", true, "watch trace locations in real time; --realtime=false runs only the daily scan")
	quick := fset.String("quick-interval", config.DefaultQuickInterval, "how often process, socket and kernel module checks run (at least 10s)")
	var channels listFlag
	fset.Var(&channels, "notify", "alert channel, repeatable or comma separated: mail:ADDR, telegram:TOKEN@CHAT, discord:URL, slack:URL, ntfy:TOPIC, webhook:URL (replaces the configured channels; see docs/notify.md)")
	smtpURL := fset.String("smtp", "", "mail server for mail: channels, smtp://user:pass@host:587 or smtps://user:pass@host:465 (default: local sendmail)")
	mailFrom := fset.String("mail-from", "", "sender address for mail (default spoor@<hostname>)")
	weekly := fset.Bool("weekly-summary", false, "send a short summary once a week even when nothing is new")
	dryRun := fset.Bool("dry-run", false, "print the settings and service files that would be written, change nothing")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}
	set := map[string]bool{}
	fset.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !*dryRun && !needRoot(g, "enable") {
		return exitError
	}
	if err := unsafeDirs(g); err != nil && !*dryRun {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}

	c, err := loadConfig(g)
	if err != nil {
		if !*dryRun || !errors.Is(err, fs.ErrPermission) && !strings.Contains(err.Error(), "run with sudo") {
			fmt.Fprintf(g.stderr, "spoor: %v\n", err)
			return exitError
		}
		c = config.Default()
	}
	// Flags given override the stored settings; the rest is kept.
	if set["daily"] {
		c.Watch.Daily = *daily
	}
	if set["realtime"] {
		c.Watch.Realtime = *realtime
	}
	if set["quick-interval"] {
		c.Watch.QuickInterval = *quick
	}
	if set["notify"] {
		c.Notify.Channels = nil
		c.AddChannels(channels)
	}
	if set["smtp"] {
		c.Notify.SMTP = *smtpURL
	}
	if set["mail-from"] {
		c.Notify.MailFrom = *mailFrom
	}
	if set["weekly-summary"] {
		c.Watch.WeeklySummary = *weekly
	}
	c.Watch.Enabled = true
	if err := c.Validate(); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	hour, minute, _ := c.DailyTime()

	exe, err := executable()
	if err != nil {
		fmt.Fprintf(g.stderr, "spoor: cannot find the spoor executable: %v\n", err)
		return exitError
	}
	bin, problem := exe, service.BinaryProblem(exe)
	if problem != "" {
		bin = installPath
	}
	c.Binary = bin
	plan := service.Plan{Binary: bin, Hour: hour, Minute: minute, Realtime: c.Watch.Realtime, Args: dirArgs(g)}
	if err := plan.Validate(); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	sys := newSystem(g)

	if *dryRun {
		return enableDryRun(g, c, sys, plan, exe, problem)
	}

	if problem != "" {
		copied, err := service.InstallBinary(exe, bin)
		if err != nil {
			fmt.Fprintf(g.stderr, "spoor: could not install %s: %v\n", bin, err)
			return exitError
		}
		if copied {
			fmt.Fprintf(g.stdout, "Installed a copy of spoor at %s (0755, root), because %s.\nThe service runs that copy.\n", bin, problem)
		}
		_ = state.WriteFileAtomic(installedMarker(g.dirs), []byte(bin+"\n"), 0o600)
	}
	firstTime := baselineNotice(g)
	if err := config.Save(g.dirs.ConfigPath(), c, time.Now()); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	if err := os.MkdirAll(g.dirs.State, 0o700); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	mode, err := sys.Install(plan)
	if err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	if mode == "cron" {
		// cron starts the watcher at boot and every 5 minutes if it
		// stopped; restart it now so it runs with the new settings.
		if pid, err := watch.Stop(g.dirs); err != nil {
			fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		} else if pid > 0 {
			waitStopped(g)
		}
		if c.Watch.Realtime {
			wargs := append(append([]string{"watch"}, plan.Args...), "--log", "syslog", "--if-not-running")
			if pid, err := startDetached(bin, wargs...); err != nil {
				fmt.Fprintf(g.stderr, "spoor: could not start the watcher (cron will start it within 5 minutes): %v\n", err)
			} else {
				fmt.Fprintf(g.stdout, "started the watcher (pid %d)\n", pid)
			}
		}
	}

	fmt.Fprintln(g.stdout)
	fmt.Fprintf(g.stdout, "Background watching is on (%s).\n", mode)
	if c.Watch.Realtime {
		q, _ := c.QuickEvery()
		fmt.Fprintf(g.stdout, "  realtime:   trace locations are watched; changes are checked within seconds,\n              processes, ports and kernel modules every %s\n", q)
	} else {
		fmt.Fprintln(g.stdout, "  realtime:   off (daily scan only)")
	}
	fmt.Fprintf(g.stdout, "  daily scan: %02d:%02d (full scan)\n", hour, minute)
	fmt.Fprintf(g.stdout, "  alerts:     %s\n", channelsLine(c))
	if len(c.Notify.Channels) == 0 {
		fmt.Fprintln(g.stdout, "              add a channel with --notify, e.g. --notify mail:you@example.com (see docs/notify.md)")
	}
	fmt.Fprintf(g.stdout, "Settings are in %s. Check with `spoor status`; try the alert channels with `sudo spoor notify test`.\n", g.dirs.ConfigPath())
	if firstTime {
		fmt.Fprintln(g.stdout, "Turn it off with `sudo spoor disable`.")
	}
	return exitOK
}

// baselineNotice explains seeding when watching starts without an
// accepted baseline. It reports whether watching starts for the first time.
func baselineNotice(g *globals) bool {
	if _, err := os.Stat(g.dirs.AlertsPath()); err == nil {
		return false
	}
	bl, err := state.LoadBaseline(g.dirs)
	if err == nil && bl == nil {
		fmt.Fprintln(g.stdout, "Note: no findings have been accepted yet (no baseline). What is on the server now is")
		fmt.Fprintln(g.stdout, "treated as known when watching starts: info and needs-review items are not alerted,")
		fmt.Fprintln(g.stdout, "suspicious and malicious ones are alerted once (\"present when watching started\").")
		fmt.Fprintln(g.stdout, "Best first review them: `sudo spoor scan`, then `sudo spoor accept <ID>` (or --all-info)")
		fmt.Fprintln(g.stdout, "for what is normal. Everything new from now on is alerted.")
		fmt.Fprintln(g.stdout)
	}
	return true
}

func enableDryRun(g *globals, c *config.Config, sys *service.System, plan service.Plan, exe, problem string) int {
	w := g.stdout
	fmt.Fprintln(w, "# Dry run: nothing is written. These files would be written.")
	if problem != "" {
		fmt.Fprintf(w, "# %s would be copied to %s (0755, root), because %s.\n", exe, plan.Binary, problem)
	}
	fmt.Fprintf(w, "\n# ==> %s (mode 0600; secrets shown as ***)\n", g.dirs.ConfigPath())
	enc := toml.NewEncoder(w)
	enc.Indent = ""
	if err := enc.Encode(c.Redacted()); err != nil {
		return exitError
	}
	var files []service.File
	if sys.HasSystemd() {
		files = service.Units(plan)
	} else {
		fmt.Fprintln(w, "\n# systemd is not running: a cron entry is used instead.")
		files = []service.File{service.Cron(plan)}
	}
	for _, f := range files {
		fmt.Fprintf(w, "\n# ==> %s (mode %04o)\n%s", f.Path, f.Mode, f.Content)
	}
	return exitOK
}

// waitStopped waits a little for a stopped watcher to release its lock.
func waitStopped(g *globals) {
	for i := 0; i < 50; i++ {
		if _, running, _ := watch.Running(g.dirs); !running {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func cmdDisable(g *globals, args []string) int {
	fset := newFlagSet(g, "disable")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}
	if !needRoot(g, "disable") {
		return exitError
	}
	code := exitOK
	if err := newSystem(g).Remove(); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		code = exitError
	}
	if pid, err := watch.Stop(g.dirs); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
	} else if pid > 0 {
		fmt.Fprintf(g.stdout, "stopped the watcher (pid %d)\n", pid)
		waitStopped(g)
	}
	if _, err := os.Stat(g.dirs.ConfigPath()); err == nil {
		c, err := loadConfig(g)
		if err == nil {
			c.Watch.Enabled = false
			err = config.Save(g.dirs.ConfigPath(), c, time.Now())
		}
		if err != nil {
			fmt.Fprintf(g.stderr, "spoor: %v\n", err)
			code = exitError
		}
	}
	fmt.Fprintln(g.stdout, "Background watching is off.")
	fmt.Fprintf(g.stdout, "Settings (%s) and the baseline are kept; `sudo spoor enable` turns watching on again.\n", g.dirs.ConfigPath())
	return code
}

func cmdStatus(g *globals, args []string) int {
	fset := newFlagSet(g, "status")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}
	w := g.stdout
	line := func(k, format string, a ...any) { fmt.Fprintf(w, "%-12s %s\n", k+":", fmt.Sprintf(format, a...)) }
	var warnings []string

	c, cfgErr := loadConfig(g)
	sys := newSystem(g)
	units, cron := sys.Installed()
	switch {
	case cfgErr != nil:
		line("Watching", "unknown (%v)", cfgErr)
		c = nil
	case c.Watch.Enabled:
		what := "realtime watcher + daily scan"
		if !c.Watch.Realtime {
			what = "daily scan only"
		}
		line("Watching", "on (%s at %s)", what, c.Watch.Daily)
	case len(units) > 0 || cron:
		line("Watching", "off in the settings, but service files are installed (run `sudo spoor enable` or `sudo spoor disable`)")
	default:
		line("Watching", "off (turn on with `sudo spoor enable`)")
	}

	systemd := sys.HasSystemd()
	if systemd {
		for _, u := range units {
			if u == service.DailyService {
				continue
			}
			active, enabled := sys.UnitState(u)
			line("Service", "%s: %s, %s", u, active, enabled)
		}
	}
	if cron {
		line("Cron", "%s", service.CronPath)
	}

	pid, running, rerr := watch.Running(g.dirs)
	switch {
	case rerr != nil:
		line("Watcher", "unknown (run with sudo)")
	case running:
		line("Watcher", "running (pid %d)", pid)
	default:
		line("Watcher", "not running")
		if c != nil && c.Watch.Enabled && c.Watch.Realtime {
			warnings = append(warnings, "watching is enabled but the watcher is not running — was it stopped? `sudo spoor enable` starts it again.")
		}
	}

	var last scan.Result
	switch err := state.LoadJSON(g.dirs.LastScanPath(), &last); {
	case err == nil:
		applyBaseline(g, &last)
		cn := last.Counts
		line("Last scan", "%s (took %s): %d malicious, %d suspicious, %d need review, %d info; %d accepted",
			last.Started.Local().Format("2006-01-02 15:04"), last.Duration.Round(time.Second),
			cn["malicious"], cn["suspicious"], cn["review"], cn["info"], cn["accepted"])
	case errors.Is(err, fs.ErrNotExist):
		line("Last scan", "none saved (run `sudo spoor scan`)")
	case errors.Is(err, fs.ErrPermission):
		line("Last scan", "unknown (run with sudo)")
	default:
		line("Last scan", "unreadable: %v", err)
	}

	if c != nil && c.Watch.Enabled {
		next := ""
		if systemd && len(units) > 0 {
			next = sys.NextDaily()
		}
		if next == "" {
			if h, m, err := c.DailyTime(); err == nil {
				next = nextAt(time.Now(), h, m).Format("2006-01-02 15:04")
			}
		}
		line("Next scan", "%s", next)
	}
	if c != nil {
		line("Alerts to", "%s", channelsLine(c))
		if c.Notify.SMTP != "" {
			line("Mail via", "%s", c.RedactedSMTP())
		}
	} else {
		line("Alerts to", "unknown (settings are private; run with sudo)")
	}

	bl, blErr := state.LoadBaseline(g.dirs)
	switch {
	case errors.Is(blErr, state.ErrTampered):
		line("Baseline", "%d accepted, signature TAMPERED", len(bl.Accepted))
		warnings = append(warnings, "the baseline was changed outside spoor; check it, then `sudo spoor accept --reset`.")
	case errors.Is(blErr, fs.ErrPermission):
		line("Baseline", "unknown (run with sudo)")
	case blErr != nil:
		line("Baseline", "unreadable: %v", blErr)
	case bl == nil:
		line("Baseline", "none (nothing accepted yet)")
	default:
		line("Baseline", "%d accepted, signature OK", len(bl.Accepted))
	}
	if st, existed, err := alerts.Load(g.dirs.AlertsPath()); err == nil && existed {
		line("Alerted", "%d findings alerted so far (%d recorded as known)", st.AlertedCount(), len(st.Alerted)-st.AlertedCount())
	}
	if st, err := os.Stat(g.dirs.ConfigPath()); err == nil && st.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, fmt.Sprintf("%s is readable by other users (mode %04o) but may hold tokens: sudo chmod 600 %s", g.dirs.ConfigPath(), st.Mode().Perm(), g.dirs.ConfigPath()))
	}
	if err := unsafeDirs(g); err != nil {
		warnings = append(warnings, err.Error())
	}
	for _, wmsg := range warnings {
		fmt.Fprintf(w, "WARNING: %s\n", wmsg)
	}
	return exitOK
}

// nextAt returns the next local time h:m after now.
func nextAt(now time.Time, h, m int) time.Time {
	t := time.Date(now.Year(), now.Month(), now.Day(), h, m, 0, 0, now.Location())
	if !t.After(now) {
		t = t.AddDate(0, 0, 1)
	}
	return t
}

func cmdUninstall(g *globals, args []string) int {
	fset := newFlagSet(g, "uninstall")
	yes := fset.Bool("yes", false, "do not ask for confirmation")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}
	if !needRoot(g, "uninstall") {
		return exitError
	}
	files := []string{
		g.dirs.ConfigPath(), g.dirs.KeyPath(),
		g.dirs.BaselinePath(), g.dirs.SigPath(), g.dirs.LastScanPath(), g.dirs.AlertsPath(),
		alerts.LockPath(g.dirs.AlertsPath()), watch.LockPath(g.dirs), installedMarker(g.dirs),
	}
	var copyPath string
	if b, err := os.ReadFile(installedMarker(g.dirs)); err == nil {
		if p := strings.TrimSpace(string(b)); p == installPath {
			copyPath = p
		}
	}
	if !*yes {
		fmt.Fprintln(g.stdout, "This removes spoor's background watching (service, timer or cron entry), its settings")
		fmt.Fprintf(g.stdout, "(%s, including alert channels) and the accepted baseline and alert record (%s).\n", g.dirs.Config, g.dirs.State)
		if copyPath != "" {
			fmt.Fprintf(g.stdout, "It also removes the copy of spoor at %s.\n", copyPath)
		}
		fmt.Fprint(g.stdout, "Remove? [y/N] ")
		ans, _ := bufio.NewReader(stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			fmt.Fprintln(g.stdout, "Nothing removed.")
			return exitError
		}
	}
	code := exitOK
	if err := newSystem(g).Remove(); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		code = exitError
	}
	if pid, err := watch.Stop(g.dirs); err == nil && pid > 0 {
		fmt.Fprintf(g.stdout, "stopped the watcher (pid %d)\n", pid)
		waitStopped(g)
	}
	if copyPath != "" {
		files = append(files, copyPath)
	}
	// Only spoor's own files are removed, never whole directories: the
	// directories may have been pointed elsewhere with --state-dir.
	for _, f := range files {
		err := os.Remove(f)
		switch {
		case err == nil:
			fmt.Fprintf(g.stdout, "removed %s\n", f)
		case !errors.Is(err, fs.ErrNotExist):
			fmt.Fprintf(g.stderr, "spoor: %v\n", err)
			code = exitError
		}
	}
	for _, d := range []string{g.dirs.State, g.dirs.Config} {
		if os.Remove(d) == nil {
			fmt.Fprintf(g.stdout, "removed %s\n", d)
		} else if _, err := os.Stat(d); err == nil {
			fmt.Fprintf(g.stdout, "kept %s (it holds other files, e.g. your own indicator lists)\n", d)
		}
	}
	fmt.Fprintln(g.stdout, "spoor's background watching, settings and baseline are removed.")
	return code
}
