// Command spoor checks a Linux server for intrusion traces and watches the
// places intruders leave them.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	_ "github.com/corvus-gateway/spoor/checks/all"
	"github.com/corvus-gateway/spoor/internal/i18n"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// Exit codes. 0/1/2 follow the scan result; errors use 3 so automation can
// tell "something is wrong with the server" from "spoor could not run".
const (
	exitOK         = 0
	exitReview     = 1
	exitSuspicious = 2
	exitError      = 3
)

type command struct {
	name    string
	summary string
	run     func(g *globals, args []string) int
	hidden  bool
}

var commands []command

func init() {
	commands = []command{
		{name: "scan", summary: "check this server once and print what was found (default)", run: cmdScan},
		{name: "accept", summary: "mark findings as checked and normal; they become the baseline", run: cmdAccept},
		{name: "enable", summary: "start background watching (systemd service + daily timer)", run: cmdEnable},
		{name: "disable", summary: "stop background watching (keeps settings and baseline)", run: cmdDisable},
		{name: "status", summary: "show whether watching is on, last and next scan, alert channels", run: cmdStatus},
		{name: "notify", summary: "notify test: send a test alert to every channel; notify list: show channels", run: cmdNotify},
		{name: "uninstall", summary: "remove service, settings and baseline", run: cmdUninstall},
		{name: "checks", summary: "list the checks and the ATT&CK techniques they cover", run: cmdChecks},
		{name: "version", summary: "print the version", run: cmdVersion},
		{name: "watch", summary: "run the watcher in the foreground (used by the systemd service)", run: cmdWatch, hidden: true},
		{name: "daily", summary: "run the daily full scan and send alerts (used by the timer)", run: cmdDaily, hidden: true},
	}
}

// globals are options valid for every command, given before or after it.
type globals struct {
	dirs    state.Dirs
	lang    i18n.Lang
	noColor bool
	stdout  io.Writer
	stderr  io.Writer
}

func main() {
	scan.Version = version
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	g := &globals{dirs: state.Default(), stdout: stdout, stderr: stderr}
	g.lang = i18n.Detect("")
	if os.Getenv("NO_COLOR") != "" {
		g.noColor = true
	}
	name := "scan"
	if len(args) > 0 {
		switch args[0] {
		case "-h", "-help", "--help":
			args[0] = "help"
		case "-version", "--version":
			args[0] = "version"
		}
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	switch name {
	case "help":
		usage(stdout)
		return exitOK
	}
	for _, c := range commands {
		if c.name == name {
			return c.run(g, args)
		}
	}
	fmt.Fprintf(stderr, "spoor: unknown command %q\n\n", name)
	usage(stderr)
	return exitError
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "spoor — find intrusion traces on a Linux server, then watch for new ones")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage: spoor [command] [options]")
	fmt.Fprintln(w)
	for _, c := range commands {
		if !c.hidden {
			fmt.Fprintf(w, "  %-10s %s\n", c.name, c.summary)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run `spoor <command> -h` for the options of a command.")
	fmt.Fprintln(w, "Exit codes: 0 nothing found, 1 needs review, 2 suspicious or malicious, 3 error.")
}

// newFlagSet returns a flag set with the global options registered.
func newFlagSet(g *globals, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("spoor "+name, flag.ContinueOnError)
	fs.SetOutput(g.stderr)
	fs.Func("lang", "output language: en or ko (default from LANG)", func(s string) error {
		g.lang = i18n.Detect(s)
		return nil
	})
	fs.BoolVar(&g.noColor, "no-color", g.noColor, "do not color the output")
	fs.Func("state-dir", "where the baseline and last scan are kept (default /var/lib/spoor)", func(s string) error {
		g.dirs.State = s
		return nil
	})
	fs.Func("config-dir", "where settings and the signing key are kept (default /etc/spoor)", func(s string) error {
		g.dirs.Config = s
		return nil
	})
	return fs
}

// parse parses flags, allowing flags after positional arguments
// ("spoor accept ID --note x").
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// listFlag collects a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error {
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

func flagErr(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	return exitError
}

func cmdVersion(g *globals, args []string) int {
	fmt.Fprintf(g.stdout, "spoor %s\n", version)
	return exitOK
}
