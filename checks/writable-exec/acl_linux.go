package writableexec

import "syscall"

// readACL reads the access ACL of a host path that is not a link. Errors
// (no ACL, no xattr support) mean "no extended ACL".
func readACL(h string) *acl {
	const name = "system.posix_acl_access"
	n, err := syscall.Getxattr(h, name, nil)
	if err != nil || n <= 0 || n > 64<<10 {
		return nil
	}
	buf := make([]byte, n)
	n, err = syscall.Getxattr(h, name, buf)
	if err != nil || n <= 0 {
		return nil
	}
	return parseACL(buf[:n])
}
