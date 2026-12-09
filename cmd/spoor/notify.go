package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/config"
	"github.com/corvus-gateway/spoor/internal/notify"
)

func notifyUsage(g *globals) {
	fmt.Fprintln(g.stderr, "usage: spoor notify test [--notify CHANNEL]... [--smtp URL] [--mail-from ADDR]")
	fmt.Fprintln(g.stderr, "       spoor notify list")
	fmt.Fprintln(g.stderr)
	fmt.Fprintln(g.stderr, "  test  send a test alert to every configured channel (or only to the")
	fmt.Fprintln(g.stderr, "        --notify channels given, to try one before `spoor enable`)")
	fmt.Fprintln(g.stderr, "  list  show the configured channels (tokens hidden)")
	fmt.Fprintln(g.stderr)
	fmt.Fprintln(g.stderr, "Channels: mail:ADDR, telegram:TOKEN@CHAT, discord:URL, slack:URL, ntfy:TOPIC, webhook:URL")
	fmt.Fprintln(g.stderr, "The system log always gets every alert. See docs/notify.md.")
}

// loadConfig reads config.toml, explaining permission problems.
func loadConfig(g *globals) (*config.Config, error) {
	c, err := config.Load(g.dirs.ConfigPath())
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("cannot read %s (it is private because it may hold tokens); run with sudo", g.dirs.ConfigPath())
	}
	return c, err
}

func cmdNotify(g *globals, args []string) int {
	if len(args) == 0 {
		notifyUsage(g)
		return exitError
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "test":
		return cmdNotifyTest(g, args)
	case "list":
		return cmdNotifyList(g, args)
	case "-h", "--help", "help":
		notifyUsage(g)
		return exitOK
	}
	fmt.Fprintf(g.stderr, "spoor notify: unknown subcommand %q\n\n", sub)
	notifyUsage(g)
	return exitError
}

func cmdNotifyList(g *globals, args []string) int {
	fset := newFlagSet(g, "notify list")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}
	c, err := loadConfig(g)
	if err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	for _, ch := range c.RedactedChannels() {
		fmt.Fprintln(g.stdout, ch)
	}
	if c.Notify.SMTP != "" {
		fmt.Fprintf(g.stdout, "(mail via %s)\n", c.RedactedSMTP())
	}
	fmt.Fprintln(g.stdout, "system log (always)")
	if err := c.Validate(); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %s has problems:\n%v\n", g.dirs.ConfigPath(), err)
		return exitError
	}
	return exitOK
}

func cmdNotifyTest(g *globals, args []string) int {
	fset := newFlagSet(g, "notify test")
	var only listFlag
	fset.Var(&only, "notify", "send only to this channel instead of the configured ones (repeatable)")
	smtpURL := fset.String("smtp", "", "mail server, smtp://user:pass@host:587 or smtps://user:pass@host:465 (default from config, else local sendmail)")
	mailFrom := fset.String("mail-from", "", "sender address for mail (default from config, else spoor@<hostname>)")
	timeout := fset.Duration("timeout", 2*time.Minute, "give up after this long")
	if _, err := parse(fset, args); err != nil {
		return flagErr(err)
	}

	var c *config.Config
	if len(only) > 0 && !configReadable(g) {
		// Trying a channel before `spoor enable`: no config needed.
		c = config.Default()
	} else {
		var err error
		if c, err = loadConfig(g); err != nil {
			fmt.Fprintf(g.stderr, "spoor: %v\n", err)
			return exitError
		}
	}
	if len(only) > 0 {
		c.Notify.Channels = only
	}
	if *smtpURL != "" {
		c.Notify.SMTP = *smtpURL
	}
	if *mailFrom != "" {
		c.Notify.MailFrom = *mailFrom
	}

	host, _ := os.Hostname()
	n, err := notify.New(c.Notify.Channels, c.NotifyOptions(host, version))
	if err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	if len(n.Channels) == 0 {
		fmt.Fprintln(g.stdout, "No alert channels configured; sending the test to the system log only.")
	} else {
		fmt.Fprintf(g.stdout, "Sending a test alert to %d channel(s) and the system log...\n", len(n.Channels))
	}
	res := n.Send(ctx, &notify.Message{Kind: notify.KindTest, Host: host, Time: time.Now()})
	for _, r := range res {
		if r.Err != nil {
			fmt.Fprintf(g.stdout, "  FAIL  %s: %v\n", r.Channel, r.Err)
		} else {
			fmt.Fprintf(g.stdout, "  ok    %s\n", r.Channel)
		}
	}
	fmt.Fprintln(g.stdout, "  ok    system log (journalctl -t spoor, or /var/log/syslog)")
	if len(n.Channels) == 0 {
		fmt.Fprintln(g.stdout, "Add a channel with: sudo spoor enable --notify mail:you@example.com (see docs/notify.md)")
	}
	if notify.Failed(res) > 0 {
		return exitError
	}
	return exitOK
}

// configReadable reports whether the config file can be read (or is
// absent, which reads as defaults).
func configReadable(g *globals) bool {
	f, err := os.Open(g.dirs.ConfigPath())
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	f.Close()
	return true
}
