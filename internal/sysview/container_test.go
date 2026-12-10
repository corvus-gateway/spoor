package sysview_test

import (
	"testing"

	"github.com/corvus-gateway/spoor/internal/checktest"
)

func TestContainers(t *testing.T) {
	fs := checktest.NewFS(t)
	add := func(pid int, ns, root string) {
		fs.Process(checktest.FakeProcess{PID: pid, Comm: "p", Exe: "/usr/bin/p", MountNS: ns, Root: root})
	}
	add(1, checktest.HostMountNS, "/")
	add(10, checktest.HostMountNS, "/")                          // ordinary host process
	add(20, checktest.SandboxMountNS, "/")                       // systemd PrivateTmp= service
	add(30, checktest.ContainerMountNS, checktest.ContainerRoot) // container
	add(40, checktest.ContainerMountNS, "")                      // root unreadable: namespace decides
	add(50, "", "")                                              // nothing readable
	add(60, checktest.HostMountNS, "/srv/chroot")                // chroot without a mount namespace
	ctx := fs.Context()
	c := ctx.Proc.Containers(ctx.Root)
	for _, tc := range []struct {
		pid             int
		foreign, mounts bool
	}{{1, false, false}, {10, false, false}, {20, false, true}, {30, true, true}, {40, true, true}, {50, false, false}, {60, false, false}, {99, false, false}} {
		if got := c.Foreign(tc.pid); got != tc.foreign {
			t.Errorf("Foreign(%d) = %v", tc.pid, got)
		}
		if got := c.OwnMounts(tc.pid); got != tc.mounts {
			t.Errorf("OwnMounts(%d) = %v", tc.pid, got)
		}
	}
}

// Without PID 1's mount namespace (spoor not root) nothing is foreign.
func TestContainersNoReference(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd"})
	fs.Process(checktest.FakeProcess{PID: 30, Comm: "p", Exe: "/usr/bin/p", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot})
	ctx := fs.Context()
	if ctx.Proc.Containers(ctx.Root).Foreign(30) {
		t.Error("foreign without a reference namespace")
	}
}

// PID 1's root may be unreadable while the scanned root still identifies
// the host (and the other way round).
func TestContainersScannedRootReference(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS})
	fs.Process(checktest.FakeProcess{PID: 20, Comm: "p", Exe: "/usr/bin/p", MountNS: checktest.SandboxMountNS, Root: "/"})
	fs.Process(checktest.FakeProcess{PID: 30, Comm: "p", Exe: "/usr/bin/p", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot})
	ctx := fs.Context()
	c := ctx.Proc.Containers(ctx.Root)
	if c.Foreign(20) || !c.Foreign(30) {
		t.Errorf("Foreign(20)=%v Foreign(30)=%v", c.Foreign(20), c.Foreign(30))
	}
}

func TestOpenInRoot(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File(checktest.ContainerRoot+"/tmp/x.sh", "#!/bin/sh\n", 0o755)
	fs.Process(checktest.FakeProcess{PID: 30, Comm: "p", Exe: "/usr/bin/p", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot})
	ctx := fs.Context()
	f, err := ctx.Proc.OpenInRoot(30, "/tmp/x.sh")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ctx.Proc.OpenInRoot(30, "/tmp"); err == nil {
		t.Error("directory opened as a regular file")
	}
}

// shadowFS has PID 1 and a sandboxed service (own mount namespace, PID 1's
// root) whose view is the guest directory /hostview, while the scanned root
// is the fake root itself: the files under /hostview stand in for what the
// service sees after mounts in its namespace (mount --bind over a path).
func shadowFS(t *testing.T) *checktest.FS {
	fs := checktest.NewFS(t)
	fs.File("/usr/lib/libz.so.1", "zlib", 0o644)
	fs.File("/hostview/usr/lib/libz.so.1", "evil", 0o644)
	fs.File("/hostview/usr/lib/libonly.so", "evil", 0o644)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS, Root: "/hostview"})
	fs.Process(checktest.FakeProcess{PID: 20, Comm: "p", ExeContent: "evil", MountNS: checktest.SandboxMountNS, Root: "/hostview"})
	fs.Process(checktest.FakeProcess{PID: 10, Comm: "p", ExeContent: "evil", MountNS: checktest.HostMountNS, Root: "/hostview"})
	fs.Process(checktest.FakeProcess{PID: 30, Comm: "p", ExeContent: "evil", MountNS: checktest.ContainerMountNS, Root: checktest.ContainerRoot})
	return fs
}

// A file mounted over a path in a private mount namespace, or one that
// exists only there, is not the scanned root's file.
func TestShadowed(t *testing.T) {
	fs := shadowFS(t)
	fs.File("/hostview/usr/lib/same", "x", 0o644)
	ctx := fs.Context()
	c := ctx.Proc.Containers(ctx.Root)
	if c.Foreign(20) || !c.OwnMounts(20) {
		t.Fatalf("pid 20: Foreign=%v OwnMounts=%v", c.Foreign(20), c.OwnMounts(20))
	}
	for _, tc := range []struct {
		pid  int
		p    string
		want bool
	}{
		{20, "/usr/lib/libz.so.1", true},   // mounted over
		{20, "/usr/lib/libonly.so", true},  // only in the namespace
		{20, "/usr/lib/missing.so", false}, // nowhere: nothing to compare
		{10, "/usr/lib/libz.so.1", false},  // host namespace: its view is the root
		{30, "/usr/lib/libz.so.1", false},  // a container is judged as one
		{99, "/usr/lib/libz.so.1", false},  // no such process
	} {
		if got := c.Shadowed(tc.pid, tc.p); got != tc.want {
			t.Errorf("Shadowed(%d, %s) = %v", tc.pid, tc.p, got)
		}
	}
	if !c.ExeShadowed(20, "/usr/lib/libz.so.1") {
		t.Error("ExeShadowed: a program that is not the root's file at its path")
	}
	if c.ExeShadowed(10, "/usr/lib/libz.so.1") || c.ExeShadowed(30, "/usr/lib/libz.so.1") {
		t.Error("ExeShadowed outside a private mount namespace on the host root")
	}
}

// The same file seen through the process's root is not shadowed.
func TestNotShadowed(t *testing.T) {
	fs := checktest.NewFS(t)
	fs.File("/usr/lib/libz.so.1", "zlib", 0o644)
	fs.Process(checktest.FakeProcess{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", MountNS: checktest.HostMountNS, Root: "/"})
	fs.Process(checktest.FakeProcess{PID: 20, Comm: "p", Exe: "/usr/bin/p", MountNS: checktest.SandboxMountNS, Root: "/"})
	ctx := fs.Context()
	if ctx.Proc.Containers(ctx.Root).Shadowed(20, "/usr/lib/libz.so.1") {
		t.Error("the root's own file is shadowed")
	}
}
