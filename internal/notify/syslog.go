package notify

import (
	"fmt"
	"io"
	"log/syslog"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Logger is the always-on system log channel.
type Logger interface {
	// Message logs a notification (one line per finding).
	Message(m *Message)
	// Error logs a delivery problem (already redacted).
	Error(line string)
}

// Syslog priorities used (RFC 5424 numbers, also understood by journald's
// "<N>" stderr prefix).
const (
	prioErr     = 3
	prioWarning = 4
	prioInfo    = 6
)

func messagePriority(m *Message) int {
	switch {
	case m.Urgent():
		return prioErr
	case m.Kind == KindAlert || m.Kind == KindStarted:
		return prioWarning
	}
	return prioInfo
}

// UnderSystemd reports whether stderr is connected to the journal: systemd
// sets JOURNAL_STREAM to the device and inode of that stream.
func UnderSystemd() bool {
	js := os.Getenv("JOURNAL_STREAM")
	if js == "" {
		return false
	}
	dev, ino, ok := strings.Cut(js, ":")
	if !ok {
		return false
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(os.Stderr.Fd()), &st); err != nil {
		return false
	}
	return dev == strconv.FormatUint(uint64(st.Dev), 10) && ino == strconv.FormatUint(st.Ino, 10)
}

// SystemLogger returns the journal logger when running under systemd
// (stderr lines with "<N>" priority prefixes) and a syslog logger
// otherwise. When neither is available, logging is silently skipped: the
// other channels still work.
func SystemLogger() Logger {
	if UnderSystemd() {
		return &StreamLogger{W: os.Stderr, Prefix: true}
	}
	return &sysLogger{}
}

// StreamLogger writes lines to W. With Prefix, each line starts with the
// sd-daemon priority prefix ("<4>") that journald turns into a priority.
type StreamLogger struct {
	W      io.Writer
	Prefix bool
	mu     sync.Mutex
}

func (l *StreamLogger) write(prio int, line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.Prefix {
		fmt.Fprintf(l.W, "<%d>%s\n", prio, line)
	} else {
		fmt.Fprintln(l.W, line)
	}
}

// Message implements Logger.
func (l *StreamLogger) Message(m *Message) {
	p := messagePriority(m)
	for _, line := range m.LogLines() {
		l.write(p, line)
	}
}

// Error implements Logger.
func (l *StreamLogger) Error(line string) { l.write(prioErr, line) }

type sysLogger struct {
	once sync.Once
	w    *syslog.Writer
	mu   sync.Mutex
}

func (l *sysLogger) writer() *syslog.Writer {
	l.once.Do(func() {
		w, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_WARNING, "spoor")
		if err == nil {
			l.w = w
		}
	})
	return l.w
}

func (l *sysLogger) write(prio int, line string) {
	w := l.writer()
	if w == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	line = strings.TrimSpace(line)
	switch prio {
	case prioErr:
		_ = w.Err(line)
	case prioWarning:
		_ = w.Warning(line)
	default:
		_ = w.Info(line)
	}
}

func (l *sysLogger) Message(m *Message) {
	p := messagePriority(m)
	for _, line := range m.LogLines() {
		l.write(p, line)
	}
}

func (l *sysLogger) Error(line string) { l.write(prioErr, line) }
