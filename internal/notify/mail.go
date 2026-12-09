package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DefaultSendmail is used when no SMTP server is configured.
const DefaultSendmail = "/usr/sbin/sendmail"

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// ParseSMTP parses smtp://user:pass@host:587 (STARTTLS) or
// smtps://user:pass@host:465 (implicit TLS).
func ParseSMTP(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("smtp server %s: expected smtp://user:pass@host:587 or smtps://user:pass@host:465", RedactURL(raw))
	}
	switch u.Scheme {
	case "smtp":
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "587")
		}
	case "smtps":
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "465")
		}
	default:
		return nil, fmt.Errorf("smtp server %s: scheme must be smtp:// (STARTTLS) or smtps:// (TLS)", RedactURL(raw))
	}
	return u, nil
}

type mailer struct {
	spec     Spec
	from     string
	host     string
	smtp     *url.URL
	sendmail string
	tls      *tls.Config
}

func newMail(s Spec, o Options, smtpURL *url.URL) (*mailer, error) {
	from := o.MailFrom
	if from == "" {
		h := o.Host
		if h == "" {
			h, _ = os.Hostname()
		}
		if h == "" || !strings.Contains(h, ".") {
			h = "localhost"
			if o.Host != "" {
				h = o.Host
			}
		}
		from = "spoor@" + h
	}
	a, err := mail.ParseAddress(from)
	if err != nil || strings.ContainsAny(from, "\r\n") {
		return nil, fmt.Errorf("mail from %q: not a valid address", from)
	}
	sm := o.Sendmail
	if sm == "" {
		sm = DefaultSendmail
	}
	return &mailer{spec: s, from: a.Address, host: o.Host, smtp: smtpURL, sendmail: sm, tls: o.TLS}, nil
}

func (m *mailer) Name() string {
	if m.smtp != nil {
		return m.spec.Redacted() + " via " + RedactURL(m.smtp.String())
	}
	return m.spec.Redacted() + " via sendmail"
}

func (m *mailer) secrets() []string { return urlSecrets(m.smtp) }

// compose builds an RFC 5322 message with a quoted-printable UTF-8 body.
func (m *mailer) compose(msg *Message) []byte {
	var b bytes.Buffer
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := "spoor.local"
	if _, d, ok := strings.Cut(m.from, "@"); ok {
		domain = d
	}
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", (&mail.Address{Name: "spoor", Address: m.from}).String())
	hdr("To", m.spec.Addr)
	hdr("Subject", mime.QEncoding.Encode("utf-8", OneLine(msg.Subject(), 200)))
	hdr("Date", msg.Time.Format(time.RFC1123Z))
	hdr("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	hdr("Auto-Submitted", "auto-generated")
	hdr("X-Spoor-Kind", string(msg.Kind))
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	text := strings.ReplaceAll(msg.Text(0), "\n", "\r\n")
	_, _ = qp.Write([]byte(text))
	_ = qp.Close()
	return b.Bytes()
}

func (m *mailer) Send(ctx context.Context, msg *Message) error {
	body := m.compose(msg)
	if m.smtp == nil {
		return m.viaSendmail(ctx, body)
	}
	return m.viaSMTP(ctx, body)
}

func (m *mailer) viaSendmail(ctx context.Context, body []byte) error {
	if _, err := os.Stat(m.sendmail); err != nil {
		return permanent(fmt.Errorf("no SMTP server set (--smtp) and %s not found; install a mail transfer agent or use --smtp smtp://user:pass@host:587", m.sendmail))
	}
	cmd := exec.CommandContext(ctx, m.sendmail, "-t", "-i")
	cmd.Stdin = bytes.NewReader(body)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sendmail: %v: %s", err, OneLine(string(out), 200))
	}
	return nil
}

func (m *mailer) viaSMTP(ctx context.Context, body []byte) error {
	host := m.smtp.Hostname()
	tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if m.tls != nil {
		tc = m.tls.Clone()
		if tc.ServerName == "" {
			tc.ServerName = host
		}
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if m.smtp.Scheme == "smtps" {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tc}).DialContext(ctx, "tcp", m.smtp.Host)
	} else {
		conn, err = d.DialContext(ctx, "tcp", m.smtp.Host)
	}
	if err != nil {
		return fmt.Errorf("smtp: %v", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp: %v", err)
	}
	defer c.Close()
	helo := m.host
	if helo == "" || strings.ContainsAny(helo, " \r\n") {
		helo = "localhost"
	}
	if err := c.Hello(helo); err != nil {
		return fmt.Errorf("smtp hello: %v", err)
	}
	if m.smtp.Scheme == "smtp" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tc); err != nil {
				return fmt.Errorf("smtp starttls: %v", err)
			}
		} else if m.smtp.User != nil && !isLoopback(host) {
			return permanent(errors.New("smtp: server does not offer STARTTLS; refusing to send the password in clear text (use smtps://...:465)"))
		}
	}
	if m.smtp.User != nil {
		pw, _ := m.smtp.User.Password()
		// smtp.PlainAuth refuses unencrypted connections except to
		// localhost, which is what we want.
		if err := c.Auth(smtp.PlainAuth("", m.smtp.User.Username(), pw, host)); err != nil {
			return smtpErr("smtp auth", err)
		}
	}
	if err := c.Mail(m.from); err != nil {
		return smtpErr("smtp MAIL FROM", err)
	}
	if err := c.Rcpt(m.spec.Addr); err != nil {
		return smtpErr("smtp RCPT TO", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %v", err)
	}
	if _, err := w.Write(body); err != nil {
		return fmt.Errorf("smtp DATA: %v", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp DATA: %v", err)
	}
	return c.Quit()
}

// smtpErr marks 5xx replies as permanent; 4xx and network errors are
// retried.
func smtpErr(what string, err error) error {
	e := fmt.Errorf("%s: %v", what, err)
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 {
		return permanent(e)
	}
	if te == nil && strings.Contains(err.Error(), "unencrypted connection") {
		return permanent(e)
	}
	return e
}
