package watch

import (
	"fmt"
	"io"
	"log/syslog"
	"strings"
	"sync"

	"github.com/corvus-gateway/spoor/internal/notify"
)

// Logger writes the watcher's own log lines (not alerts): to stderr, with
// journald priority prefixes when stderr is the journal, or to syslog.
type Logger struct {
	mu     sync.Mutex
	w      io.Writer
	prefix bool
	sys    *syslog.Writer
	// Debug enables chatty lines (each re-run).
	Debug bool
}

// Log modes.
const (
	LogAuto   = "auto"
	LogStderr = "stderr"
	LogSyslog = "syslog"
)

// NewLogger returns a logger for mode ("auto", "stderr", "syslog"). With
// "syslog" and no syslog socket, lines go to stderr.
func NewLogger(mode string, stderr io.Writer) (*Logger, error) {
	switch mode {
	case "", LogAuto, LogStderr:
		return &Logger{w: stderr, prefix: notify.UnderSystemd()}, nil
	case LogSyslog:
		w, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_INFO, "spoor")
		if err != nil {
			return &Logger{w: stderr}, nil
		}
		return &Logger{w: stderr, sys: w}, nil
	}
	return nil, fmt.Errorf("--log %q: expected auto, stderr or syslog", mode)
}

func (l *Logger) write(prio int, format string, args ...any) {
	if l == nil {
		return
	}
	line := strings.TrimSpace(fmt.Sprintf(format, args...))
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sys != nil {
		switch prio {
		case 3:
			_ = l.sys.Err(line)
		case 4:
			_ = l.sys.Warning(line)
		case 7:
			_ = l.sys.Debug(line)
		default:
			_ = l.sys.Info(line)
		}
		return
	}
	if l.w == nil {
		return
	}
	if l.prefix {
		fmt.Fprintf(l.w, "<%d>%s\n", prio, line)
	} else {
		fmt.Fprintln(l.w, line)
	}
}

// Infof logs a normal event.
func (l *Logger) Infof(format string, args ...any) { l.write(6, format, args...) }

// Warnf logs a problem that limits watching.
func (l *Logger) Warnf(format string, args ...any) { l.write(4, format, args...) }

// Errorf logs a failure.
func (l *Logger) Errorf(format string, args ...any) { l.write(3, format, args...) }

// Debugf logs only with Debug set.
func (l *Logger) Debugf(format string, args ...any) {
	if l != nil && l.Debug {
		l.write(7, format, args...)
	}
}
