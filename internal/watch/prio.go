package watch

import (
	"os"
	"strconv"
	"syscall"
)

// LowerPriority gives the process nice 10 and the idle I/O class, like the
// systemd unit does (Nice=10, IOSchedulingClass=idle), for runs from cron
// or by hand. On Linux both are per thread, so every existing thread is
// changed; threads created later inherit the setting. Errors are ignored:
// this is only politeness.
func LowerPriority() {
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return
	}
	const (
		ioprioWhoProcess = 1
		ioprioClassIdle  = 3
		ioprioClassShift = 13
	)
	for _, t := range tasks {
		tid, err := strconv.Atoi(t.Name())
		if err != nil {
			continue
		}
		// getpriority returns 20-nice; only make it nicer, never less nice.
		if p, err := syscall.Getpriority(syscall.PRIO_PROCESS, tid); err == nil && 20-p < 10 {
			_ = syscall.Setpriority(syscall.PRIO_PROCESS, tid, 10)
		}
		_, _, _ = syscall.Syscall(syscall.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), ioprioClassIdle<<ioprioClassShift)
	}
}
