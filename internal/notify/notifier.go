package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"
)

// Channel delivers messages to one destination.
type Channel interface {
	// Name is the redacted spec, safe to print.
	Name() string
	// Send delivers one message. It returns a *PermanentError when
	// retrying cannot help (bad token, unknown chat).
	Send(ctx context.Context, m *Message) error
	// secrets lists strings to scrub from errors.
	secrets() []string
}

// PermanentError marks a failure that retrying will not fix.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

func permanent(err error) error { return &PermanentError{Err: err} }

// Options configures the channels.
type Options struct {
	// SMTP is the mail server URL (smtp://user:pass@host:587 or
	// smtps://user:pass@host:465). Empty means local sendmail.
	SMTP string
	// MailFrom is the sender address (default spoor@<host>).
	MailFrom string
	// Host is the server's host name, used for defaults.
	Host string
	// Version goes into the User-Agent and the webhook body.
	Version string

	// Sendmail is the sendmail binary (default /usr/sbin/sendmail).
	Sendmail string
	// TelegramAPI is the Bot API base URL (default https://api.telegram.org).
	TelegramAPI string
	// TLS overrides the TLS settings for mail (tests).
	TLS *tls.Config
}

// Notifier sends a message to every channel and to the system log.
type Notifier struct {
	Channels []Channel
	// Log receives every message (system log). Nil disables logging.
	Log Logger
	// Timeout bounds one delivery attempt.
	Timeout time.Duration
	// Attempts is how many times a delivery is tried (>= 1).
	Attempts int
	// Backoff is the wait before the second attempt; it doubles.
	Backoff time.Duration

	extraSecrets []string
}

// Result is the outcome for one channel.
type Result struct {
	Channel string
	Err     error
}

// New builds a notifier for the given specs. The system log is always on.
func New(specs []string, o Options) (*Notifier, error) {
	parsed, err := ParseSpecs(specs)
	if err != nil {
		return nil, err
	}
	n := &Notifier{
		Log:      SystemLogger(),
		Timeout:  15 * time.Second,
		Attempts: 3,
		Backoff:  2 * time.Second,
	}
	var smtpURL *url.URL
	if o.SMTP != "" {
		smtpURL, err = ParseSMTP(o.SMTP)
		if err != nil {
			return nil, err
		}
		n.extraSecrets = urlSecrets(smtpURL)
	}
	for _, s := range parsed {
		c, err := newChannel(s, o, smtpURL)
		if err != nil {
			return nil, err
		}
		n.Channels = append(n.Channels, c)
	}
	return n, nil
}

func newChannel(s Spec, o Options, smtpURL *url.URL) (Channel, error) {
	h := newHTTP(o.Version)
	switch s.Type {
	case TypeTelegram:
		api := o.TelegramAPI
		if api == "" {
			api = "https://api.telegram.org"
		}
		return &telegram{spec: s, api: api, http: h}, nil
	case TypeDiscord:
		return &discord{spec: s, http: h}, nil
	case TypeSlack:
		return &slack{spec: s, http: h}, nil
	case TypeNtfy:
		return &ntfy{spec: s, http: h}, nil
	case TypeWebhook:
		return &webhook{spec: s, http: h, version: o.Version}, nil
	case TypeMail:
		return newMail(s, o, smtpURL)
	}
	return nil, fmt.Errorf("unknown channel type %q", s.Type)
}

// Names returns the redacted channel names.
func (n *Notifier) Names() []string {
	out := make([]string, len(n.Channels))
	for i, c := range n.Channels {
		out[i] = c.Name()
	}
	return out
}

// Send logs the message and delivers it to all channels concurrently. A
// slow or failing channel does not hold up the others. Errors never contain
// tokens or passwords.
func (n *Notifier) Send(ctx context.Context, m *Message) []Result {
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	if n.Log != nil {
		n.Log.Message(m)
	}
	res := make([]Result, len(n.Channels))
	var wg sync.WaitGroup
	for i, c := range n.Channels {
		wg.Add(1)
		go func(i int, c Channel) {
			defer wg.Done()
			err := n.deliver(ctx, c, m)
			if err != nil {
				err = errors.New(scrub(err.Error(), append(c.secrets(), n.extraSecrets...)))
				if n.Log != nil {
					n.Log.Error(fmt.Sprintf("spoor notify: %s failed: %v", c.Name(), err))
				}
			}
			res[i] = Result{Channel: c.Name(), Err: err}
		}(i, c)
	}
	wg.Wait()
	return res
}

func (n *Notifier) deliver(ctx context.Context, c Channel, m *Message) error {
	attempts := max(n.Attempts, 1)
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	wait := n.Backoff
	var err error
	for a := 0; a < attempts; a++ {
		if a > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return fmt.Errorf("%w (last error: %v)", ctx.Err(), err)
			case <-t.C:
			}
			wait *= 2
		}
		actx, cancel := context.WithTimeout(ctx, timeout)
		err = c.Send(actx, m)
		cancel()
		if err == nil {
			return nil
		}
		var pe *PermanentError
		if errors.As(err, &pe) {
			return err
		}
	}
	if attempts > 1 {
		return fmt.Errorf("%v (after %d attempts)", err, attempts)
	}
	return err
}

// Failed counts the results with an error.
func Failed(res []Result) int {
	n := 0
	for _, r := range res {
		if r.Err != nil {
			n++
		}
	}
	return n
}
