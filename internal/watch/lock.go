package watch

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/corvus-gateway/spoor/internal/state"
)

// LockPath is the file the running watcher holds locked. It contains the
// watcher's PID. The daily scan and `spoor status` test the lock to tell
// whether a watcher runs, the same way with systemd and with cron.
func LockPath(d state.Dirs) string { return filepath.Join(d.State, "watch.lock") }

// ErrRunning means another watcher holds the lock.
var ErrRunning = errors.New("another spoor watcher is already running")

// Lock takes the watcher lock. Release it with the returned function.
func Lock(d state.Dirs) (release func(), err error) {
	f, err := state.OpenLock(LockPath(d))
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			if pid, ok, _ := Running(d); ok && pid > 0 {
				return nil, fmt.Errorf("%w (pid %d)", ErrRunning, pid)
			}
			return nil, ErrRunning
		}
		return nil, err
	}
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// Running reports whether a watcher holds the lock, and its PID. err is
// set when that cannot be known (no permission).
func Running(d state.Dirs) (pid int, running bool, err error) {
	f, err := os.OpenFile(LockPath(d), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err == nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return 0, false, nil
	} else if !errors.Is(err, syscall.EWOULDBLOCK) {
		return 0, false, err
	}
	b := make([]byte, 32)
	n, _ := f.Read(b)
	pid, _ = strconv.Atoi(strings.TrimSpace(string(b[:n])))
	return pid, true, nil
}

// Stop sends SIGTERM to a running watcher (cron mode) and reports its PID
// (0 if none ran). The PID is only signalled when its command line is a
// spoor watcher.
func Stop(d state.Dirs) (int, error) {
	pid, running, err := Running(d)
	if err != nil || !running || pid <= 0 {
		return 0, err
	}
	cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || !strings.Contains(string(cmd), "\x00watch") {
		return 0, fmt.Errorf("pid %d holding %s is not a spoor watcher; not stopping it", pid, LockPath(d))
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return 0, err
	}
	return pid, nil
}
