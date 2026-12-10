package pkgdb

import (
	"bytes"
	"io"
	"syscall"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// VendorFile is a file that a vendor package's maintainer script copies
// out of the package's own files, so the package database does not list
// it at its final path.
type VendorFile struct {
	// Path is where the maintainer script puts the file.
	Path string
	// Vendor names the software for people ("Oracle Cloud unified
	// monitoring agent").
	Vendor string
	// Package must be installed for the rule to apply.
	Package string
	// Template is the packaged file that Path is a copy of.
	Template string
}

// vendorFiles is a narrow, exact list of such files, keyed by path. A
// file there is accepted only when it is a byte-for-byte copy of its
// template, the template is an unchanged file of the required package, and
// the copy is a regular file with the template's owner that only its owner
// can write (see VendorCopy). Never add a rule by name pattern.
var vendorFiles = map[string]VendorFile{}

func init() {
	for _, v := range []VendorFile{
		// Oracle Cloud's unified-monitoring-agent (fluentd): its postinst
		// copies these from /opt/unified-monitoring-agent with cp -f.
		{Path: "/etc/init.d/unified-monitoring-agent", Vendor: "Oracle Cloud unified monitoring agent", Package: "unified-monitoring-agent", Template: "/opt/unified-monitoring-agent/etc/init.d/unified-monitoring-agent"},
		{Path: "/usr/sbin/unified-monitoring-agent-gem", Vendor: "Oracle Cloud unified monitoring agent", Package: "unified-monitoring-agent", Template: "/opt/unified-monitoring-agent/usr/sbin/unified-monitoring-agent-gem"},
	} {
		vendorFiles[v.Path] = v
	}
}

// maxVendorFile caps the size of a vendor file that is compared.
const maxVendorFile = 1 << 20

// VendorCopy reports whether guest path p is a known vendor file in the
// state its package's maintainer script leaves it: the package is
// installed, the template is owned by that package and unchanged, and p is
// a regular file (not a link) with the same owner as the template, not
// writable by group or others, and identical to the template.
func VendorCopy(db DB, root *sysview.Root, p string) (VendorFile, bool) {
	v, ok := vendorFiles[p]
	if !ok || db == nil || root == nil || !db.Known() || !db.Installed(v.Package) {
		return VendorFile{}, false
	}
	if res := db.Verify(v.Template); res.Status != Match || res.File.Pkg != v.Package {
		return VendorFile{}, false
	}
	st, err := root.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Size() > maxVendorFile {
		return VendorFile{}, false
	}
	tst, err := root.Stat(v.Template)
	if err != nil || tst.Size() != st.Size() || owner(st.Sys()) != owner(tst.Sys()) || owner(st.Sys()) < 0 {
		return VendorFile{}, false
	}
	a, err := readAll(root, p)
	if err != nil {
		return VendorFile{}, false
	}
	b, err := readAll(root, v.Template)
	if err != nil || !bytes.Equal(a, b) {
		return VendorFile{}, false
	}
	return v, true
}

func owner(sys any) int64 {
	if s, ok := sys.(*syscall.Stat_t); ok {
		return int64(s.Uid)
	}
	return -1
}

func readAll(root *sysview.Root, p string) ([]byte, error) {
	f, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxVendorFile+1))
}
