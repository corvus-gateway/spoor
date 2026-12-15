package systemdunits

import (
	"github.com/corvus-gateway/spoor/internal/check"
)

// UnitFile is a unit file or drop-in that systemd would load, as found by
// this check (masked units left out).
type UnitFile struct {
	// Path is where the file was found (a link for linked units).
	Path string
	// File is the file whose contents count: Path, or the link target.
	File string
	// Unit is the unit name ("foo.service"); for drop-ins the unit they
	// apply to ("foo.service", "service" for top-level drop-ins,
	// "foo-.service" for prefix drop-ins).
	Unit   string
	Dropin bool
	// Prio is the priority of the unit directory it was found in, 0 being
	// the highest (/etc/systemd/system.control).
	Prio int
}

// Units lists the system unit files and drop-ins, for other checks that
// need to know what systemd runs.
func Units(ctx *check.Context) []UnitFile {
	s := newScanner(ctx)
	s.collect()
	prio := map[string]int{}
	for i, d := range s.dirs {
		prio[d] = i
	}
	out := make([]UnitFile, 0, len(s.items))
	for _, it := range s.items {
		p, ok := prio[it.dir]
		if !ok {
			p = len(s.dirs)
		}
		out = append(out, UnitFile{Path: it.path, File: it.file(), Unit: it.unit, Dropin: it.dropin, Prio: p})
	}
	return out
}
