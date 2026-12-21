package tempfiles

import (
	"encoding/binary"
	"io"
)

// elfKind says what an ELF file is, as far as the grading cares.
type elfKind int

const (
	// elfNone: not ELF, or an ELF kind the check ignores (object files,
	// core dumps).
	elfNone elfKind = iota
	// elfProgram can be started directly: an executable, a
	// position-independent executable, or anything that cannot be shown to
	// be a plain library.
	elfProgram
	// elfLibrary is a shared object made to be loaded by another program:
	// no interpreter, not marked as a position-independent executable, and
	// either no entry point at all or a list of libraries it needs (which
	// only a dynamic loader can provide).
	elfLibrary
)

// elfInfo is what the check reads from an ELF header.
type elfInfo struct {
	kind    elfKind
	bits    int    // 32 or 64
	machine uint16 // e_machine
	static  bool   // a program without an interpreter
	broken  bool   // the header could not be parsed completely
}

const (
	etRel  = 1
	etExec = 2
	etDyn  = 3
	etCore = 4

	ptDynamic = 2
	ptInterp  = 3

	dtNull   = 0
	dtNeeded = 1
	dtFlags1 = 0x6ffffffb
	df1PIE   = 0x08000000

	// maxPhdrs and maxDynamic bound what is read from a file an intruder
	// may have crafted.
	maxPhdrs   = 128
	maxDynamic = 64 << 10
)

// isELF reports whether head starts with the ELF magic number.
func isELF(head []byte) bool {
	return len(head) >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F'
}

// parseELF classifies an ELF file from its header (head, at least the
// first 64 bytes when the file has them) and program headers (read from r).
// The mode bits and the file name play no part.
//
// What counts as a library was measured on the libraries Java, Python and
// Node programs unpack into /tmp (see README): they are shared objects
// without an interpreter and without the PIE flag, and they either need
// other libraries (DT_NEEDED) or have no entry address. The entry address
// alone tells nothing: prebuilt JNI libraries have one (the linker points it
// at the start of the code). Programs seen in the wild differ in at least
// one of these: ordinary and Go programs have an interpreter or are
// ET_EXEC, static PIE programs carry the PIE flag and need no library,
// UPX-packed programs have no dynamic section at all. Everything that is
// not clearly a library is a program.
func parseELF(r io.ReaderAt, head []byte) elfInfo {
	if !isELF(head) {
		return elfInfo{}
	}
	// Anything unparseable is treated as a program: the cautious reading.
	bad := elfInfo{kind: elfProgram, broken: true}
	if len(head) < 52 {
		return bad
	}
	var bo binary.ByteOrder
	switch head[5] {
	case 1:
		bo = binary.LittleEndian
	case 2:
		bo = binary.BigEndian
	default:
		return bad
	}
	info := elfInfo{}
	var entry, phoff uint64
	var phentsize, phnum uint16
	typ := bo.Uint16(head[16:18])
	info.machine = bo.Uint16(head[18:20])
	switch head[4] {
	case 1:
		info.bits = 32
		entry = uint64(bo.Uint32(head[24:28]))
		phoff = uint64(bo.Uint32(head[28:32]))
		phentsize = bo.Uint16(head[42:44])
		phnum = bo.Uint16(head[44:46])
	case 2:
		if len(head) < 64 {
			return bad
		}
		info.bits = 64
		entry = bo.Uint64(head[24:32])
		phoff = bo.Uint64(head[32:40])
		phentsize = bo.Uint16(head[54:56])
		phnum = bo.Uint16(head[56:58])
	default:
		return bad
	}
	switch typ {
	case etRel, etCore:
		return elfInfo{} // object files and core dumps are not reported
	case etExec:
		info.kind = elfProgram
	case etDyn:
		// decided below
	default:
		info.kind, info.broken = elfProgram, true
		return info
	}

	interp, pie, needed, ok := readPhdrs(r, bo, info.bits, phoff, phentsize, phnum)
	if !ok {
		info.kind, info.broken = elfProgram, true
		return info
	}
	info.static = !interp
	if typ == etDyn {
		if !interp && !pie && (needed || entry == 0) {
			info.kind = elfLibrary
			info.static = false
		} else {
			info.kind = elfProgram
		}
	}
	return info
}

// readPhdrs looks for an interpreter segment and, in the dynamic section,
// for the "this is a position-independent executable" flag and for needed
// libraries.
func readPhdrs(r io.ReaderAt, bo binary.ByteOrder, bits int, phoff uint64, phentsize, phnum uint16) (interp, pie, needed, ok bool) {
	want := uint16(56)
	if bits == 32 {
		want = 32
	}
	if phnum == 0 {
		return false, false, false, true
	}
	if phentsize != want || phnum > maxPhdrs || phoff == 0 || phoff > 1<<40 {
		return false, false, false, false
	}
	buf := make([]byte, int(phentsize)*int(phnum))
	if _, err := r.ReadAt(buf, int64(phoff)); err != nil {
		return false, false, false, false
	}
	for i := 0; i < int(phnum); i++ {
		ph := buf[i*int(phentsize):]
		var off, filesz uint64
		ptype := bo.Uint32(ph[0:4])
		if bits == 64 {
			off, filesz = bo.Uint64(ph[8:16]), bo.Uint64(ph[32:40])
		} else {
			off, filesz = uint64(bo.Uint32(ph[4:8])), uint64(bo.Uint32(ph[16:20]))
		}
		switch ptype {
		case ptInterp:
			interp = true
		case ptDynamic:
			if off > 1<<40 {
				continue
			}
			if filesz > maxDynamic {
				filesz = maxDynamic
			}
			dyn := make([]byte, filesz)
			n, _ := r.ReadAt(dyn, int64(off))
			dyn = dyn[:n]
			step := 16
			if bits == 32 {
				step = 8
			}
			for j := 0; j+step <= len(dyn); j += step {
				var tag, val uint64
				if bits == 64 {
					tag, val = bo.Uint64(dyn[j:]), bo.Uint64(dyn[j+8:])
				} else {
					tag, val = uint64(bo.Uint32(dyn[j:])), uint64(bo.Uint32(dyn[j+4:]))
				}
				if tag == dtNull {
					break
				}
				switch {
				case tag == dtFlags1 && val&df1PIE != 0:
					pie = true
				case tag == dtNeeded:
					needed = true
				}
			}
		}
	}
	return interp, pie, needed, true
}

var machines = map[uint16]string{
	3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "s390", 40: "ARM",
	62: "x86-64", 183: "aarch64", 243: "RISC-V", 258: "LoongArch",
}

// describe renders the file type for evidence ("ELF program, x86-64,
// statically linked").
func (e elfInfo) describe() string {
	s := "ELF program"
	if e.kind == elfLibrary {
		s = "ELF shared library"
	}
	if e.broken {
		return s + " (damaged or unusual header)"
	}
	if m, ok := machines[e.machine]; ok {
		s += ", " + m
	}
	if e.kind == elfProgram && e.static {
		s += ", statically linked"
	}
	return s
}
