package redisabuse

import (
	"bytes"
	"path"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// confGlobs are where the packages of Debian, Ubuntu, RHEL and source
// installs keep the configuration of Redis, Valkey and KeyDB.
var confGlobs = []string{
	"/etc/redis*.conf", "/etc/redis/*.conf", "/etc/redis/*/*.conf",
	"/etc/valkey*.conf", "/etc/valkey/*.conf", "/etc/valkey/*/*.conf",
	"/etc/keydb*.conf", "/etc/keydb/*.conf", "/etc/keydb/*/*.conf",
	"/usr/local/etc/redis*.conf", "/usr/local/etc/redis*/*.conf",
	"/usr/local/etc/valkey*.conf", "/usr/local/etc/valkey*/*.conf",
	"/usr/local/etc/keydb*.conf", "/usr/local/etc/keydb*/*.conf",
	// Installs from source, which is how old and unprotected versions
	// usually got onto a server.
	"/usr/local/redis*/*.conf", "/usr/local/redis*/etc/*.conf", "/usr/local/redis*/conf/*.conf",
	"/usr/local/valkey*/*.conf", "/usr/local/valkey*/etc/*.conf", "/usr/local/valkey*/conf/*.conf",
	"/opt/redis*/*.conf", "/opt/redis*/etc/*.conf", "/opt/redis*/conf/*.conf",
	"/opt/valkey*/*.conf", "/opt/valkey*/etc/*.conf", "/opt/valkey*/conf/*.conf",
	"/opt/keydb*/*.conf", "/opt/keydb*/etc/*.conf", "/opt/keydb*/conf/*.conf",
}

// nearConfs are tried next to a running server's program and working
// directory: its process title no longer names the file it was started
// with ("redis-server *:6379").
var nearConfs = []string{"redis*.conf", "valkey*.conf", "keydb*.conf", "[0-9]*.conf", "sentinel*.conf"}

// near returns the configuration files lying around a running server.
func (r *run) near(s server) []string {
	dirs := map[string]bool{}
	if c := s.p.Cwd; strings.HasPrefix(c, "/") {
		dirs[path.Clean(c)] = true
	}
	if e := strings.TrimSuffix(s.p.Exe, " (deleted)"); strings.HasPrefix(e, "/") {
		d := path.Dir(e) // .../bin or .../src
		up := path.Dir(d)
		dirs[d] = true
		if up != "/" && up != "/usr" {
			dirs[up], dirs[path.Join(up, "etc")], dirs[path.Join(up, "conf")] = true, true, true
		}
	}
	var out []string
	for _, d := range sortedKeys(dirs) {
		for _, n := range nearConfs {
			ms, _ := r.ctx.Root.Glob(path.Join(globEscape(d), n))
			out = append(out, ms...)
		}
	}
	return out
}

// globEscape makes a directory name safe as the fixed part of a pattern.
func globEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(s)
}

// unitGlobs are systemd units whose ExecStart may name another
// configuration file.
var unitGlobs = []string{
	"/etc/systemd/system/*.service",
	"/usr/lib/systemd/system/redis*.service", "/usr/lib/systemd/system/valkey*.service", "/usr/lib/systemd/system/keydb*.service",
	"/lib/systemd/system/redis*.service", "/lib/systemd/system/valkey*.service", "/lib/systemd/system/keydb*.service",
}

// defaultDataDirs are the directories the packages give the server to
// write to: for its data and for its log.
var defaultDataDirs = []string{"/var/lib/redis", "/var/lib/valkey", "/var/lib/keydb", "/var/log/redis", "/var/log/valkey", "/var/log/keydb"}

// maxInclude bounds how deep "include" lines are followed.
const maxInclude = 3

// configs reads every Redis configuration file of the scanned system and
// reports settings that make the server write or load an attacker's file.
// Servers in containers have their configuration in another root and are
// not covered here.
func (r *run) configs(procs []server) {
	cand := map[string]bool{}
	for _, g := range confGlobs {
		ms, _ := r.ctx.Root.Glob(g)
		for _, m := range ms {
			cand[m] = true
		}
	}
	// The packages keep these directories closed to other users; without
	// root say so instead of reporting nothing.
	for _, d := range []string{"/etc/redis", "/etc/valkey", "/etc/keydb"} {
		if _, err := r.ctx.Root.ReadDir(d); err != nil && !isNotExist(err) {
			r.deny(d, err)
		}
	}
	for _, p := range r.unitConfs() {
		cand[p] = true
	}
	for _, s := range procs {
		if s.foreign {
			continue
		}
		for _, p := range s.confs {
			cand[p] = true
		}
		for _, p := range r.near(s) {
			cand[p] = true
		}
	}
	// Files that another one includes are judged as part of it.
	included := map[string]bool{}
	parsed := map[string][]directive{}
	n := 0
	for _, p := range sortedKeys(cand) {
		if n++; n > maxConfs {
			r.ctx.Note("redis-abuse: more than %d configuration files; the rest were skipped", maxConfs)
			break
		}
		c := r.canon(p)
		if _, dup := parsed[c]; dup {
			continue
		}
		if ds, ok := r.loadConf(c, 0, included); ok {
			parsed[c] = ds
		}
	}
	paths := map[string]bool{}
	for p := range parsed {
		paths[p] = true
	}
	for _, p := range sortedKeys(paths) {
		if included[p] {
			continue
		}
		c := newConf(p, parsed[p])
		r.confs = append(r.confs, c)
		r.judgeTarget(c)
		r.judgeModules(c)
	}
	r.dataDirs()
}

func (r *run) canon(p string) string {
	if c, err := r.ctx.Root.Resolve(p); err == nil {
		return c
	}
	return p
}

// loadConf parses one configuration file, with the files it includes put
// where the include line stands.
func (r *run) loadConf(p string, depth int, included map[string]bool) ([]directive, bool) {
	st, err := r.ctx.Root.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		if err != nil && !isNotExist(err) {
			r.deny(p, err)
		}
		return nil, false
	}
	b, err := r.ctx.Root.ReadFileLimit(p, maxConfSize)
	if err != nil {
		r.deny(p, err)
		return nil, false
	}
	var out []directive
	for _, d := range parseConf(p, b) {
		if d.Name != "include" || depth >= maxInclude {
			out = append(out, d)
			continue
		}
		for _, a := range d.Args {
			if !strings.HasPrefix(a, "/") {
				a = path.Join(path.Dir(p), a)
			}
			ms, _ := r.ctx.Root.Glob(a)
			for i, m := range ms {
				if i >= maxConfs {
					break
				}
				m = r.canon(m)
				if m == p {
					continue
				}
				included[m] = true
				if ds, ok := r.loadConf(m, depth+1, included); ok {
					out = append(out, ds...)
				}
			}
		}
	}
	return out, true
}

// unitConfs returns configuration files named on the ExecStart lines of
// systemd units that start a Redis server.
func (r *run) unitConfs() []string {
	var out []string
	n := 0
	for _, g := range unitGlobs {
		ms, _ := r.ctx.Root.Glob(g)
		for _, u := range ms {
			if n++; n > maxDirFiles {
				return out
			}
			b, err := r.ctx.Root.ReadFileLimit(u, 256<<10)
			if err != nil {
				continue
			}
			for _, l := range strings.Split(string(b), "\n") {
				l = strings.TrimSpace(l)
				if !strings.HasPrefix(l, "ExecStart") || !namesServer(l) {
					continue
				}
				_, cmd, _ := strings.Cut(l, "=")
				out = append(out, confTokens(strings.Fields(cmd), "")...)
			}
		}
	}
	return out
}

func namesServer(s string) bool {
	for n := range serverNames {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// judgeTarget grades where a configuration makes Redis save its database.
func (r *run) judgeTarget(c *conf) {
	dir, name := value(c.Dir), value(c.DBFile)
	kind := classifyDir(dir)
	// The same directory reached through a symbolic link.
	real := ""
	if strings.HasPrefix(dir, "/") {
		if g, err := r.ctx.Root.Resolve(dir); err == nil && g != path.Clean(dir) {
			if k := classifyDir(g); k != placeNone && (kind == placeNone || k.strong() && !kind.strong()) {
				kind, real = k, g
			}
		}
	}
	why := hostileName(name)
	if kind == placeNone && why == "" {
		return
	}
	file := name
	if file == "" {
		file = "dump.rdb"
	}
	f := check.Finding{
		Severity:    check.Suspicious,
		Key:         "conf-target:" + c.Path,
		Path:        c.Path,
		Benign:      "Practically never legitimate. Normal values are a data directory such as /var/lib/redis and the name dump.rdb.",
		Evidence:    map[string]string{"config": c.Path},
		Fingerprint: check.HashString(dir, name),
	}
	how := "Redis writes its database file to the place its \"dir\" and \"dbfilename\" settings name. Attackers who reach a Redis server that has no password change these two settings so that the dump lands where cron, sshd or a web server reads it, and the job line, key or code they stored in the database gets used. "
	saved := "The values stand in the configuration file, so the change was saved (CONFIG REWRITE writes the running settings back to the file) or the file was edited."
	src := c.DBFile
	switch {
	case kind != placeNone:
		src = c.Dir
		f.Title = "Redis configuration " + c.Path + " saves the database into " + kind.what() + ": " + path.Join(dir, file)
		f.Reason = how + saved
		if !kind.strong() && why == "" {
			f.Severity = check.Review
			f.Reason = "Redis is set to keep its database file in " + kind.what() + " (" + dir + "). That is what remains when Redis was started by hand from that directory and later saved its settings. It is also a place attackers point Redis at, to write a file that a shell or the web server then runs. Check the directory for files you do not know."
			f.Benign = "Redis started by hand from that directory (redis-server typed in a shell), with its settings saved later."
		}
	default:
		f.Title = "Redis configuration " + c.Path + " gives the database file " + why + ": " + name
		f.Reason = how + saved
	}
	if dir != "" {
		f.Evidence["dir"] = dir
	}
	if real != "" {
		f.Evidence["dir_resolves_to"] = real
		f.Reason += " The directory named is a symbolic link to " + real + "."
	}
	if name != "" {
		f.Evidence["dbfilename"] = name
	}
	if src != nil {
		f.Evidence["line"] = src.File + ":" + strconv.Itoa(src.Line)
		if src.Rewritten {
			f.Evidence["saved_by"] = "CONFIG REWRITE (the server wrote this line itself)"
		}
	}
	f.Verify = "sudo grep -nE '^[[:space:]]*(dir|dbfilename)[[:space:]]' " + check.Quote(c.Path)
	if strings.HasPrefix(dir, "/") {
		f.Verify += "; sudo ls -la " + check.Quote(path.Clean(dir))
	}
	r.add(f)
}

// moduleReason is the common part of every finding about a module.
const moduleReason = "A Redis module is a program library that runs inside the server with all its rights. Attackers who can talk to Redis load one (MODULE LOAD) to run commands on the server. Real modules are installed under /usr/lib, /usr/local/lib or /opt. "

// judgeModules grades the "loadmodule" lines of a configuration.
func (r *run) judgeModules(c *conf) {
	dir := value(c.Dir)
	for _, d := range c.Modules {
		mod := d.Args[0]
		abs := mod
		if !strings.HasPrefix(abs, "/") {
			if !strings.HasPrefix(dir, "/") {
				continue // relative to a start directory that is not known
			}
			abs = path.Join(dir, mod)
		}
		abs = path.Clean(abs)
		f := check.Finding{
			Severity: check.Suspicious,
			Key:      "conf-module:" + c.Path + ":" + abs,
			Path:     abs,
			Verify:   "sudo ls -l " + check.Quote(abs) + "; sudo grep -n loadmodule " + check.Quote(d.File),
			Benign:   "Rarely legitimate: a module someone was trying out and forgot.",
			Evidence: map[string]string{"config": d.File + ":" + strconv.Itoa(d.Line), "module": abs},
		}
		where := ""
		switch {
		case heur.IsTempPath(abs):
			where = "a temporary directory"
			f.Reason = moduleReason + "This one is loaded at every start from a temporary directory, where any user and any service can put a file."
		case hidden(abs):
			where = "a hidden path"
			f.Reason = moduleReason + "This one is loaded at every start from a hidden directory or under a hidden name."
		case strings.HasPrefix(dir, "/") && path.Dir(abs) == path.Clean(dir):
			where = "Redis's own data directory"
			f.Severity = check.Review
			f.Reason = moduleReason + "This one lies in the directory Redis writes its database to, so the server may have written the file itself: attackers make it fetch a module through replication (REPLICAOF) and then load it."
			f.Benign = "An add-on module an administrator keeps next to the data."
		default:
			continue
		}
		f.Title = "Redis configuration " + c.Path + " loads a module from " + where + ": " + abs
		if d.Rewritten {
			f.Evidence["saved_by"] = "CONFIG REWRITE (the server wrote this line itself)"
		}
		r.fileFacts(abs, f.Evidence)
		r.add(f)
	}
}

// fileFacts adds what is known about a file to evidence.
func (r *run) fileFacts(p string, ev map[string]string) {
	st, err := r.ctx.Root.Stat(p)
	if err != nil {
		if isNotExist(err) {
			ev["exists"] = "no (deleted, or not written yet)"
		}
		return
	}
	ev["size"] = strconv.FormatInt(st.Size(), 10)
	ev["modified"] = st.ModTime().UTC().Format("2006-01-02 15:04 UTC")
	if o := r.owner(st); o != "" {
		ev["owner"] = o
	}
	if r.ctx.Pkg.Known() {
		if pf, ok := r.ctx.Pkg.Lookup(p); ok {
			ev["package"] = pf.Pkg
		} else {
			ev["package"] = "none"
		}
	}
}

// dataDirs looks for compiled programs in the directories Redis writes its
// database to. A module fetched through replication arrives there: the
// attacker's server sends a library where the dump would be.
func (r *run) dataDirs() {
	type want struct {
		any   bool            // every compiled file counts (a package's data directory)
		names map[string]bool // dump file names of the configurations using the directory
	}
	dirs := map[string]*want{}
	get := func(d string) *want {
		if dirs[d] == nil {
			dirs[d] = &want{names: map[string]bool{}}
		}
		return dirs[d]
	}
	for _, d := range defaultDataDirs {
		get(d).any = true
	}
	for _, c := range r.confs {
		d := value(c.Dir)
		if !strings.HasPrefix(d, "/") {
			continue
		}
		w := get(path.Clean(d))
		if n := value(c.DBFile); n != "" {
			w.names[n] = true
		} else {
			w.names["dump.rdb"] = true
		}
	}
	names := map[string]bool{}
	for d := range dirs {
		names[d] = true
	}
	for _, d := range sortedKeys(names) {
		w := dirs[d]
		if st, err := r.ctx.Root.Stat(d); err != nil || !st.IsDir() {
			continue
		}
		for _, p := range r.list(d) {
			base := path.Base(p)
			// The configured dump name, or any name that says "database
			// dump" (the configuration may point elsewhere by now).
			isDump := w.names[base] || strings.HasSuffix(strings.ToLower(base), ".rdb")
			// In a directory only a configuration names (it may hold other
			// software), only a library or the dump file itself counts.
			if !w.any && !isDump && !strings.HasSuffix(base, ".so") {
				continue
			}
			b, err := r.head(p, 4)
			if err != nil {
				r.deny(p, err)
				continue
			}
			if !bytes.Equal(b, []byte("\x7fELF")) {
				continue
			}
			if r.ctx.Pkg.Known() && r.ctx.Pkg.Owned(p) {
				continue
			}
			f := check.Finding{
				Severity: check.Review,
				Key:      "data-elf:" + p,
				Path:     p,
				Title:    "Compiled program among Redis's data files: " + p,
				Reason:   "Redis keeps only database files (dump.rdb, append-only files) or logs in this directory, and the account Redis runs as can write to it. A compiled program or library in this directory is what remains when an attacker made Redis fetch a module through replication: the attacker's server sends a library where the database dump would be, and Redis is then told to load it.",
				Verify:   "sudo ls -l " + check.Quote(p) + "; sudo sha256sum " + check.Quote(p),
				Benign:   "An add-on module an administrator keeps next to the data.",
				Evidence: map[string]string{"data_directory": d},
			}
			if isDump {
				f.Severity = check.Suspicious
				f.Title = "Redis's database file is a compiled program: " + p
				f.Reason = "The file carries the name of Redis's database dump but is a compiled program or library. That is what remains when an attacker made Redis fetch a module through replication: the attacker's server sends a library where the dump would be, and Redis is then told to load it."
				f.Benign = "Practically never legitimate."
			}
			r.fileFacts(p, f.Evidence)
			f.Fingerprint = f.Evidence["size"]
			r.add(f)
		}
	}
}
