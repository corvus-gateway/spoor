package pkgdb

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

func TestVendorCopy(t *testing.T) {
	const (
		p    = "/usr/sbin/unified-monitoring-agent-gem"
		tmpl = "/opt/unified-monitoring-agent/usr/sbin/unified-monitoring-agent-gem"
		body = "#!/bin/sh\n/opt/unified-monitoring-agent/embedded/bin/fluent-gem \"$@\"\n"
	)
	setup := func(t *testing.T, partial bool) (*Index, *sysview.Root, string) {
		d := t.TempDir()
		put(t, d, tmpl[1:], body)
		put(t, d, p[1:], body)
		r, err := sysview.NewRoot(d)
		if err != nil {
			t.Fatal(err)
		}
		x := NewIndex("dpkg", r)
		x.Add(File{Listed: tmpl, Pkg: "unified-monitoring-agent", Algo: "md5", Digest: md5hex(body)})
		if partial {
			x.markPartial("unified-monitoring-agent")
		}
		return x, r, d
	}
	x, r, d := setup(t, false)
	v, ok := VendorCopy(x, r, p)
	if !ok || v.Package != "unified-monitoring-agent" || v.Template != tmpl {
		t.Fatalf("VendorCopy = %+v, %v", v, ok)
	}
	if _, ok := VendorCopy(x, r, tmpl); ok {
		t.Error("a path not in the list was accepted")
	}
	if _, ok := VendorCopy(None(r), r, p); ok {
		t.Error("accepted without a package database")
	}
	// Replaced by a link to the template.
	if err := os.Remove(filepath.Join(d, p[1:])); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(d, tmpl[1:]), filepath.Join(d, p[1:])); err != nil {
		t.Fatal(err)
	}
	if _, ok := VendorCopy(x, r, p); ok {
		t.Error("a symbolic link was accepted")
	}
	// Only configuration files left (dpkg "deinstall ok config-files").
	x, r, _ = setup(t, true)
	if _, ok := VendorCopy(x, r, p); ok {
		t.Error("accepted for a package that is not fully installed")
	}
}
