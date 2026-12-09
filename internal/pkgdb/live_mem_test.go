package pkgdb

import (
	"os"
	"runtime"
	"testing"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

// TestLiveMemory reports the heap used by the index of this machine's
// package database. Run with SPOOR_LIVE_MEM=1.
func TestLiveMemory(t *testing.T) {
	if os.Getenv("SPOOR_LIVE_MEM") == "" {
		t.Skip("set SPOOR_LIVE_MEM=1")
	}
	root, _ := sysview.NewRoot("/")
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	db, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&b)
	x := db.(*Index)
	t.Logf("%s: %d packages, %d files, heap %.1f MB", db.Kind(), db.Packages(), x.Len(), float64(b.HeapAlloc-a.HeapAlloc)/(1<<20))
	runtime.KeepAlive(db)
}
