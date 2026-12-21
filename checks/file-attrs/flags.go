package fileattrs

import "errors"

// Inode flags of interest (linux/fs.h FS_IMMUTABLE_FL, FS_APPEND_FL), as
// chattr sets them and lsattr prints them ("i" and "a").
const (
	FlagImmutable uint32 = 0x10
	FlagAppend    uint32 = 0x20
)

// ErrUnsupported is returned by a FlagReader when the file system has no
// inode flags (tmpfs before Linux 6.0, NFS, FAT, overlayfs on old kernels)
// or the platform cannot read them.
var ErrUnsupported = errors.New("file system does not report inode flags")

// FlagReader reads the inode flags of a file or directory. The check goes
// through this small interface so tests can pretend a file is immutable
// without root privileges.
type FlagReader interface {
	// Flags returns the inode flags of the host path, which must name a
	// regular file or a directory; the last component is never followed
	// when it is a symbolic link. Errors: ErrUnsupported, a permission
	// error (fs.ErrPermission), or whatever open returned.
	Flags(hostPath string) (uint32, error)
}

// flagLetters renders the two flags the way lsattr does: "i", "a" or "ia".
func flagLetters(fl uint32) string {
	s := ""
	if fl&FlagImmutable != 0 {
		s += "i"
	}
	if fl&FlagAppend != 0 {
		s += "a"
	}
	return s
}
