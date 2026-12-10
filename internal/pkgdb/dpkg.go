package pkgdb

import (
	"bufio"
	"bytes"
	"fmt"
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/internal/sysview"
)

const dpkgInfo = "/var/lib/dpkg/info"

type dpkgPkg struct {
	name      string // without :arch
	arch      string
	multiSame bool
	conffiles map[string]string // path -> md5
	installed bool
	full      bool // state "installed" (not config-files, half-configured, ...)
}

// parseDpkgStatus parses /var/lib/dpkg/status.
func parseDpkgStatus(b []byte) []dpkgPkg {
	var out []dpkgPkg
	for _, para := range bytes.Split(b, []byte("\n\n")) {
		p := dpkgPkg{conffiles: map[string]string{}}
		inConf := false
		for _, line := range strings.Split(string(para), "\n") {
			if inConf && strings.HasPrefix(line, " ") {
				f := strings.Fields(line)
				if len(f) >= 2 {
					p.conffiles[cleanPath(f[0])] = f[1]
				}
				continue
			}
			inConf = false
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch k {
			case "Package":
				p.name = v
			case "Architecture":
				p.arch = v
			case "Multi-Arch":
				p.multiSame = v == "same"
			case "Status":
				f := strings.Fields(v)
				// "install ok installed", "hold ok installed",
				// "deinstall ok config-files", "install ok half-configured"
				p.installed = len(f) == 3 && f[2] != "not-installed"
				p.full = len(f) == 3 && f[2] == "installed"
			case "Conffiles":
				inConf = true
			}
		}
		if p.name != "" && p.installed {
			out = append(out, p)
		}
	}
	return out
}

// parseDiversions parses /var/lib/dpkg/diversions: groups of three lines
// (diverted path, new path, diverting package or ":" for a local diversion).
func parseDiversions(b []byte) map[string][2]string {
	out := map[string][2]string{}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	for i := 0; i+2 < len(lines); i += 3 {
		out[cleanPath(lines[i])] = [2]string{cleanPath(lines[i+1]), lines[i+2]}
	}
	return out
}

func loadDpkg(root *sysview.Root) (DB, error) {
	st, err := root.ReadFileLimit("/var/lib/dpkg/status", 256<<20)
	if err != nil {
		return nil, fmt.Errorf("dpkg: %w", err)
	}
	pkgs := parseDpkgStatus(st)
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("dpkg: no installed packages in status file")
	}
	var div map[string][2]string
	if b, err := root.ReadFileLimit("/var/lib/dpkg/diversions", 16<<20); err == nil {
		div = parseDiversions(b)
	}
	x := NewIndex("dpkg", root)
	for _, p := range pkgs {
		x.AddPackage(p.name)
		if !p.full {
			x.markPartial(p.name)
		}
		base := p.name
		if p.multiSame || !root.Exists(path.Join(dpkgInfo, base+".list")) {
			if root.Exists(path.Join(dpkgInfo, p.name+":"+p.arch+".list")) {
				base = p.name + ":" + p.arch
			}
		}
		sums := map[string]string{}
		if b, err := root.ReadFileLimit(path.Join(dpkgInfo, base+".md5sums"), 64<<20); err == nil {
			sums = parseMD5Sums(b)
		}
		list, err := root.ReadFileLimit(path.Join(dpkgInfo, base+".list"), 64<<20)
		if err != nil {
			// Packages in config-files state may have no .list; their
			// conffiles are still theirs.
			for cf, sum := range p.conffiles {
				x.Add(File{Listed: cf, Pkg: p.name, Algo: algoIf(sum), Digest: digestIf(sum), Conffile: true})
			}
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(list))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			listed := strings.TrimSpace(sc.Text())
			if listed == "" || listed == "/." {
				continue
			}
			listed = cleanPath(listed)
			f := File{Listed: listed, Pkg: p.name}
			if sum, ok := sums[listed]; ok {
				f.Algo, f.Digest = "md5", sum
			}
			if sum, ok := p.conffiles[listed]; ok {
				f.Conffile = true
				if f.Digest == "" {
					f.Algo, f.Digest = algoIf(sum), digestIf(sum)
				}
			}
			// A file diverted away by another package (or locally) lives at
			// the diversion target.
			if d, ok := div[listed]; ok && d[1] != p.name {
				x.Add(File{Listed: d[0], Pkg: p.name, Algo: f.Algo, Digest: f.Digest, Conffile: f.Conffile})
				continue
			}
			x.Add(f)
		}
	}
	return x, nil
}

func algoIf(sum string) string {
	if digestIf(sum) == "" {
		return ""
	}
	return "md5"
}

// digestIf drops placeholder conffile hashes ("newconffile", "obsolete").
func digestIf(sum string) string {
	if len(sum) != 32 {
		return ""
	}
	return strings.ToLower(sum)
}

// parseMD5Sums parses a dpkg .md5sums file ("<md5>  <path without />").
func parseMD5Sums(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if len(line) < 35 {
			continue
		}
		sum := line[:32]
		p := strings.TrimLeft(line[32:], " *")
		if p == "" {
			continue
		}
		out[cleanPath(p)] = strings.ToLower(sum)
	}
	return out
}
