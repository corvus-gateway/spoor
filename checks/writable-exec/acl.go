package writableexec

import "encoding/binary"

// acl is a POSIX access ACL (the system.posix_acl_access attribute).
type acl struct {
	groupObj int // rights of the owning group
	mask     int // -1 when there is no mask entry
	users    []aclEntry
	groups   []aclEntry
}

type aclEntry struct{ id, perm int }

// maskAllows reports whether the mask lets named entries and the owning
// group write.
func (a *acl) maskAllows() bool { return a.mask < 0 || a.mask&2 != 0 }

// ACL entry tags (linux/posix_acl.h).
const (
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclOther    = 0x20
)

// parseACL decodes the little-endian xattr form: a 4-byte version (2) and
// 8-byte entries of tag (2), perm (2) and id (4). It returns nil when the
// value holds no named entries (a minimal ACL is just the mode bits).
func parseACL(b []byte) *acl {
	if len(b) < 4 || binary.LittleEndian.Uint32(b) != 2 || (len(b)-4)%8 != 0 {
		return nil
	}
	a := &acl{mask: -1, groupObj: -1}
	named := false
	for i := 4; i+8 <= len(b); i += 8 {
		tag := binary.LittleEndian.Uint16(b[i:])
		perm := int(binary.LittleEndian.Uint16(b[i+2:]))
		id := int(binary.LittleEndian.Uint32(b[i+4:]))
		switch tag {
		case aclUser:
			a.users = append(a.users, aclEntry{id, perm})
			named = true
		case aclGroup:
			a.groups = append(a.groups, aclEntry{id, perm})
			named = true
		case aclGroupObj:
			a.groupObj = perm
		case aclMask:
			a.mask = perm
		}
	}
	if !named || a.groupObj < 0 {
		return nil
	}
	return a
}
