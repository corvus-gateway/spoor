package sysview

import (
	"strconv"
	"strings"
)

// UIDMin reads UID_MIN from /etc/login.defs of the scanned system: accounts
// below it are system accounts. 1000 when the file does not say.
func (r *Root) UIDMin() int {
	b, err := r.ReadFileLimit("/etc/login.defs", 1<<20)
	if err != nil {
		return 1000
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "UID_MIN" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 && n <= 65000 {
				return n
			}
		}
	}
	return 1000
}

// ServiceUID reports whether uid belongs to an account that runs a service
// rather than to a person or root: a system account (below uidMin),
// "nobody" (65534), or one of systemd's dynamic users (61184-65519).
func ServiceUID(uid, uidMin int) bool {
	switch {
	case uid <= 0:
		return false
	case uid < uidMin, uid == 65534, uid >= 61184 && uid <= 65519:
		return true
	}
	return false
}
