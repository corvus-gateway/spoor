//go:build linux

package fileattrs

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// osFlags reads inode flags with the FS_IOC_GETFLAGS ioctl, like lsattr.
type osFlags struct{}

func defaultReader() FlagReader { return osFlags{} }

// getFlagsRequest is FS_IOC_GETFLAGS = _IOR('f', 1, long). The encoding of
// the direction bits differs on a few architectures.
func getFlagsRequest() uintptr {
	size := unsafe.Sizeof(uintptr(0)) // sizeof(long)
	const nr = uintptr('f')<<8 | 1
	switch runtime.GOARCH {
	case "mips", "mipsle", "mips64", "mips64le", "ppc", "ppc64", "ppc64le", "sparc64":
		// _IOC_READ is 2 with 3 direction bits above 13 size bits.
		return 2<<29 | size<<16 | nr
	}
	return 2<<30 | size<<16 | nr
}

func (osFlags) Flags(hostPath string) (uint32, error) {
	// O_NONBLOCK: never wait on a FIFO or a device someone swapped in;
	// O_NOFOLLOW: never leave the scanned root through a link. Opening
	// read-only changes nothing on the file.
	fd, err := syscall.Open(hostPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NOCTTY, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: hostPath, Err: err}
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return 0, &os.PathError{Op: "fstat", Path: hostPath, Err: err}
	}
	if t := st.Mode & syscall.S_IFMT; t != syscall.S_IFREG && t != syscall.S_IFDIR {
		return 0, ErrUnsupported
	}
	// The kernel declares the argument as long but every file system
	// writes an int: read the first four bytes in native byte order.
	var buf uint64
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), getFlagsRequest(), uintptr(unsafe.Pointer(&buf))); e != 0 {
		switch e {
		case syscall.ENOTTY, syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.EINVAL:
			return 0, ErrUnsupported
		}
		return 0, &os.PathError{Op: "ioctl", Path: hostPath, Err: e}
	}
	return *(*uint32)(unsafe.Pointer(&buf)), nil
}
