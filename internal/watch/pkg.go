package watch

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// pkgDBFiles are the package database files whose change means packages
// were installed, removed or upgraded. rpm's -shm file is left out: plain
// queries (rpm -q) touch it.
var pkgDBFiles = []string{
	"/var/lib/dpkg/status",
	"/var/lib/dpkg/updates",
	"/var/lib/rpm/rpmdb.sqlite",
	"/var/lib/rpm/rpmdb.sqlite-wal",
	"/var/lib/rpm/Packages",
	"/var/lib/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite-wal",
	"/usr/lib/sysimage/rpm/Packages.db",
	"/lib/apk/db/installed",
}

// pkgManagers are process names (/proc/PID/comm, at most 15 characters) of
// package managers. While one runs, files change before the package
// database records them; checks wait until it is done.
//
// Long-running daemons are not listed: unattended-upgrade-shutdown (its
// comm is also "unattended-upgr") and packagekitd run all the time on
// many systems. Their work is caught by the database lock test instead.
var pkgManagers = map[string]bool{
	"apt": true, "apt-get": true, "aptitude": true, "dpkg": true,
	"unattended-upgr": true, "unattended-upgrade": true,
	"dnf": true, "dnf-3": true, "dnf5": true, "microdnf": true, "yum": true, "rpm": true,
	"dnf-automatic": true, "zypper": true, "apk": true,
}

// pkgLocks are lock files package managers hold (fcntl locks) while they
// change the system, whoever runs them (apt, PackageKit, python-apt).
var pkgLocks = []string{
	"/var/lib/dpkg/lock",
	"/var/lib/dpkg/lock-frontend",
	"/var/lib/rpm/.rpm.lock",
	"/usr/lib/sysimage/rpm/.rpm.lock",
	"/lib/apk/db/lock",
}

// pkgState is the size and modification time of the package database
// files, to tell when it changed.
type pkgState struct {
	sig    string
	newest time.Time
}

func readPkgState(root *sysview.Root) pkgState {
	var b strings.Builder
	var st pkgState
	for _, p := range pkgDBFiles {
		fi, err := os.Stat(root.Lexical(p))
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "%s:%d:%d;", p, fi.Size(), fi.ModTime().UnixNano())
		if fi.ModTime().After(st.newest) {
			st.newest = fi.ModTime()
		}
	}
	st.sig = b.String()
	return st
}

// runningPkgManager returns the name of a running package manager found
// in procPath ("" if none).
func runningPkgManager(procPath string) string {
	if procPath == "" {
		return ""
	}
	ents, err := os.ReadDir(procPath)
	if err != nil {
		return ""
	}
	self := os.Getpid()
	// Package managers inside containers (docker build running apt-get)
	// change the container, not this system: only processes in the mount
	// namespace of PID 1 count. When namespaces cannot be read (not root),
	// every process counts.
	hostNS, _ := os.Readlink(filepath.Join(procPath, "1", "ns", "mnt"))
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procPath, e.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(b))
		if !pkgManagers[name] {
			continue
		}
		if hostNS != "" {
			if ns, err := os.Readlink(filepath.Join(procPath, e.Name(), "ns", "mnt")); err == nil && ns != hostNS {
				continue
			}
		}
		if name == "unattended-upgr" {
			// Tell unattended-upgrade from the always-running
			// unattended-upgrade-shutdown.
			cmd, _ := os.ReadFile(filepath.Join(procPath, e.Name(), "cmdline"))
			if strings.Contains(string(cmd), "unattended-upgrade-shutdown") {
				continue
			}
		}
		return name
	}
	return ""
}

// heldPkgLock returns a package database lock file that some process
// holds ("" if none). The test (F_GETLK) only asks; it never takes the
// lock, so it cannot get in a package manager's way.
func heldPkgLock(root *sysview.Root) string {
	for _, p := range pkgLocks {
		f, err := os.OpenFile(root.Lexical(p), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
		err = syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk)
		f.Close()
		if err == nil && lk.Type != syscall.F_UNLCK {
			return p
		}
	}
	return ""
}
