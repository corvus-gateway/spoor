package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"mime/quotedprintable"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is a minimal SMTP server: EHLO, STARTTLS, AUTH PLAIN, MAIL,
// RCPT, DATA, QUIT.
type fakeSMTP struct {
	ln        net.Listener
	tls       *tls.Config // offer STARTTLS when set (and not implicit)
	implicit  bool
	rejectRcp bool

	mu       sync.Mutex
	auth     string
	from     string
	rcpt     []string
	data     string
	startTLS bool
	wasTLS   bool
}

func newFakeSMTP(t *testing.T, tc *tls.Config, implicit bool) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if implicit {
		ln = tls.NewListener(ln, tc)
	}
	s := &fakeSMTP{ln: ln, tls: tc, implicit: implicit}
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *fakeSMTP) addr() string { return s.ln.Addr().String() }

func (s *fakeSMTP) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *fakeSMTP) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, isTLS := c.(*tls.Conn)
	r := bufio.NewReader(c)
	w := func(line string) { c.Write([]byte(line + "\r\n")) }
	w("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch verb {
		case "EHLO", "HELO":
			w("250-fake")
			if s.tls != nil && !isTLS && !s.implicit {
				w("250-STARTTLS")
			}
			w("250-AUTH PLAIN")
			w("250 8BITMIME")
		case "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(c, s.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c, isTLS = tc, true
			r = bufio.NewReader(c)
			s.mu.Lock()
			s.startTLS = true
			s.mu.Unlock()
		case "AUTH":
			parts := strings.Fields(line)
			if len(parts) < 3 {
				w("501 syntax")
				continue
			}
			dec, _ := base64.StdEncoding.DecodeString(parts[2])
			s.mu.Lock()
			s.auth = string(dec)
			s.mu.Unlock()
			w("235 ok")
		case "MAIL":
			s.mu.Lock()
			s.from = line
			s.mu.Unlock()
			w("250 ok")
		case "RCPT":
			if s.rejectRcp {
				w("550 no such user")
				continue
			}
			s.mu.Lock()
			s.rcpt = append(s.rcpt, line)
			s.mu.Unlock()
			w("250 ok")
		case "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.data = b.String()
			s.wasTLS = isTLS
			s.mu.Unlock()
			w("250 queued")
		case "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func testCert(t *testing.T) (server, client *tls.Config) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{RootCAs: pool}
}

func decodeBody(t *testing.T, data string) string {
	_, body, ok := strings.Cut(data, "\r\n\r\n")
	if !ok {
		t.Fatalf("no body in %q", data)
	}
	b, err := readAllQP(body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readAllQP(s string) (string, error) {
	b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(s)))
	return string(b), err
}

func checkMail(t *testing.T, s *fakeSMTP) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth != "\x00bob\x00p@ss w0rd" {
		t.Errorf("auth %q", s.auth)
	}
	if !strings.Contains(s.from, "<spoor@example.org>") || len(s.rcpt) != 1 || !strings.Contains(s.rcpt[0], "<ops@example.com>") {
		t.Errorf("envelope %q %q", s.from, s.rcpt)
	}
	for _, h := range []string{"To: ops@example.com\r\n", "Subject: [spoor] web1:", "Content-Type: text/plain; charset=utf-8", "From: \"spoor\" <spoor@example.org>"} {
		if !strings.Contains(s.data, h) {
			t.Errorf("header %q missing in\n%s", h, s.data)
		}
	}
	body := decodeBody(t, s.data)
	if !strings.Contains(body, "sudo spoor accept cron-deadbeef") {
		t.Errorf("body %q", body)
	}
}

func TestMailPlainLocalhost(t *testing.T) {
	s := newFakeSMTP(t, nil, false)
	smtpURL := "smtp://bob:" + "p%40ss%20w0rd" + "@" + s.addr()
	n := mustNew(t, []string{"mail:ops@example.com"}, Options{SMTP: smtpURL, MailFrom: "spoor@example.org", Host: "web1"})
	if res := n.Send(context.Background(), sampleMessage()); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	checkMail(t, s)
	if name := n.Names()[0]; strings.Contains(name, "w0rd") || !strings.Contains(name, "via smtp://bob:***@") {
		t.Fatalf("name %q", name)
	}
}

func TestMailSTARTTLS(t *testing.T) {
	srvTLS, cliTLS := testCert(t)
	s := newFakeSMTP(t, srvTLS, false)
	n := mustNew(t, []string{"mail:ops@example.com"}, Options{SMTP: "smtp://bob:p%40ss%20w0rd@" + s.addr(), MailFrom: "spoor@example.org", Host: "web1", TLS: cliTLS})
	if res := n.Send(context.Background(), sampleMessage()); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	checkMail(t, s)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.startTLS || !s.wasTLS {
		t.Fatal("STARTTLS not used")
	}
}

func TestMailImplicitTLS(t *testing.T) {
	srvTLS, cliTLS := testCert(t)
	s := newFakeSMTP(t, srvTLS, true)
	n := mustNew(t, []string{"mail:ops@example.com"}, Options{SMTP: "smtps://bob:p%40ss%20w0rd@" + s.addr(), MailFrom: "spoor@example.org", Host: "web1", TLS: cliTLS})
	if res := n.Send(context.Background(), sampleMessage()); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	checkMail(t, s)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.wasTLS {
		t.Fatal("not TLS")
	}
}

func TestMailBadCertFails(t *testing.T) {
	srvTLS, _ := testCert(t)
	s := newFakeSMTP(t, srvTLS, true)
	n := mustNew(t, []string{"mail:ops@example.com"}, Options{SMTP: "smtps://bob:hunter2secret@" + s.addr(), MailFrom: "spoor@example.org"})
	n.Attempts = 1
	res := n.Send(context.Background(), sampleMessage())
	if res[0].Err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if strings.Contains(res[0].Err.Error(), "hunter2secret") {
		t.Fatal("password leaked")
	}
}

func TestMailRejectedRecipientIsPermanent(t *testing.T) {
	s := newFakeSMTP(t, nil, false)
	s.rejectRcp = true
	n := mustNew(t, []string{"mail:ops@example.com"}, Options{SMTP: "smtp://" + s.addr(), MailFrom: "spoor@example.org"})
	n.Backoff = time.Second
	start := time.Now()
	res := n.Send(context.Background(), sampleMessage())
	if res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "550") {
		t.Fatalf("err %v", res[0].Err)
	}
	if time.Since(start) > 900*time.Millisecond {
		t.Fatal("5xx was retried")
	}
}

func TestSendmailFallback(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := filepath.Join(dir, "sendmail")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" > "+out+".args\ncat > "+out+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	n := mustNew(t, []string{"mail:ops@example.com"}, Options{Sendmail: script, MailFrom: "spoor@example.org", Host: "web1"})
	if res := n.Send(context.Background(), sampleMessage()); res[0].Err != nil {
		t.Fatal(res[0].Err)
	}
	args, _ := os.ReadFile(out + ".args")
	if strings.TrimSpace(string(args)) != "-t -i" {
		t.Fatalf("args %q", args)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "To: ops@example.com") || !strings.Contains(decodeBody(t, string(data)), "spoor accept") {
		t.Fatalf("mail %q", data)
	}
}

func TestSendmailMissing(t *testing.T) {
	n := mustNew(t, []string{"mail:ops@example.com"}, Options{Sendmail: "/nonexistent/sendmail"})
	res := n.Send(context.Background(), &Message{Kind: KindTest})
	if res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "--smtp") {
		t.Fatalf("err %v", res[0].Err)
	}
}
