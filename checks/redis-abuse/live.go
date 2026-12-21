package redisabuse

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// server is one running Redis, Valkey or KeyDB server.
type server struct {
	p        *sysview.Process
	name     string // "redis-server"
	product  string // "Redis"
	foreign  bool   // runs in a container: its paths are not the scanned root's
	sentinel bool
	confs    []string // configuration files named on its command line
}

// servers finds the running servers by program name. Without a process
// view (offline disk, --proc -) there are none.
func (r *run) servers() []server {
	if r.ctx.Proc == nil {
		return nil
	}
	procs, err := r.ctx.Proc.Processes()
	if err != nil {
		r.ctx.Note("redis-abuse: cannot list processes: %v", err)
		return nil
	}
	cont := r.ctx.Proc.Containers(r.ctx.Root)
	var out []server
	for _, p := range procs {
		if p.Kernel {
			continue
		}
		name := serverName(p)
		if name == "" {
			continue
		}
		s := server{p: p, name: name, product: serverNames[name], foreign: cont.Foreign(p.PID)}
		words := strings.Fields(strings.Join(p.Cmdline, " "))
		s.sentinel = strings.HasSuffix(name, "-sentinel")
		for _, w := range words {
			if w == "[sentinel]" || w == "--sentinel" {
				s.sentinel = true
			}
		}
		if s.sentinel && !strings.Contains(s.product, "Sentinel") {
			s.product += " Sentinel"
		}
		s.confs = confTokens(words, p.Cwd)
		out = append(out, s)
	}
	return out
}

// serverName returns the server program a process runs, "" for any other
// process. The names can be forged; a process that takes the name of a
// Redis server is then judged like one, which only adds findings.
func serverName(p *sysview.Process) string {
	cands := []string{path.Base(p.Exe), p.Comm}
	if len(p.Cmdline) > 0 {
		first, _, _ := strings.Cut(p.Cmdline[0], " ")
		cands = append(cands, path.Base(first))
	}
	for _, c := range cands {
		if _, ok := serverNames[c]; ok {
			return c
		}
	}
	return ""
}

// live judges the running servers by what /proc shows.
func (r *run) live(procs []server) {
	if len(procs) == 0 {
		return
	}
	var host []server
	for _, s := range procs {
		if r.ctx.Err() != nil {
			return
		}
		r.cwd(s)
		r.loaded(s)
		if !s.foreign && !s.sentinel {
			host = append(host, s)
		}
	}
	if len(host) > 0 && len(r.confs) > 0 {
		r.exposed(host)
	}
}

// facts is the evidence common to findings about a process.
func (r *run) facts(s server) map[string]string {
	ev := map[string]string{"pid": itoa(s.p.PID), "program": s.name, "user": r.userName(uint32(s.p.UID))}
	if s.foreign {
		ev["container"] = "yes (paths are inside the container; users are the container's)"
		ev["user"] = "uid " + itoa(s.p.UID)
	}
	return ev
}

func containerSuffix(s server) string {
	if s.foreign {
		return ":container"
	}
	return ""
}

// cwd reports a server whose working directory, the place it saves its
// database to, is one an attacker would choose.
func (r *run) cwd(s server) {
	dir := s.p.Cwd
	kind := classifyDir(dir)
	if kind == placeNone {
		return
	}
	// A container's start directory is whatever its image sets; /root and
	// web directories are common there.
	if !kind.strong() && s.foreign {
		return
	}
	pid := itoa(s.p.PID)
	f := check.Finding{
		Severity: check.Suspicious,
		Key:      "cwd:" + s.name + ":" + dir + containerSuffix(s),
		PID:      s.p.PID,
		Title:    s.product + " server (PID " + pid + ") saves its database into " + kind.what() + ": " + dir,
		Reason:   "The working directory of a Redis server is where it writes its database file; normally a data directory such as /var/lib/redis. Attackers who reach a Redis server that has no password move it (CONFIG SET dir) to where cron or sshd reads files, so that the next save plants their job line or key. This server is pointed there right now.",
		Verify:   "sudo ls -l /proc/" + pid + "/cwd; sudo ls -la /proc/" + pid + "/cwd/",
		Benign:   "Practically never legitimate.",
		Evidence: r.facts(s),
	}
	f.Evidence["working_directory"] = dir
	if !kind.strong() {
		f.Severity = check.Review
		f.Reason = "The working directory of a Redis server is where it writes its database file; normally a data directory such as /var/lib/redis. This server works in " + kind.what() + ", which usually means it was started by hand from there. It is also a place attackers point Redis at (CONFIG SET dir), to write a file that a shell or the web server then runs. Check the directory for files you do not know."
		f.Benign = "Redis started by hand from that directory (redis-server typed in a shell)."
	}
	r.add(f)
}

// mapping is one file a process has mapped as program code.
type mapping struct {
	path    string
	deleted bool
}

// codeMappings returns the files mapped executable into a process.
func (r *run) codeMappings(pid int) ([]mapping, error) {
	f, err := os.Open(r.ctx.Proc.File(itoa(pid) + "/maps"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []mapping
	seen := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(f, 16<<20))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		// address perms offset dev inode path (the path may hold spaces)
		rest := sc.Text()
		var fields [5]string
		ok := true
		for i := range fields {
			rest = strings.TrimLeft(rest, " ")
			j := strings.IndexByte(rest, ' ')
			if j < 0 {
				ok = false
				break
			}
			fields[i], rest = rest[:j], rest[j:]
		}
		p := strings.TrimLeft(rest, " ")
		if !ok || !strings.Contains(fields[1], "x") || !strings.HasPrefix(p, "/") || seen[p] {
			continue
		}
		seen[p] = true
		m := mapping{path: p}
		if strings.HasSuffix(p, " (deleted)") {
			m.path, m.deleted = strings.TrimSuffix(p, " (deleted)"), true
		}
		out = append(out, m)
	}
	return out, sc.Err()
}

// noProgramDirs hold logs, runtime files, queues, settings and web pages.
// No package installs a shared library there, and a service account can
// often write to its own corner of them (/var/log/redis, /run/redis).
var noProgramDirs = []string{"/var/log", "/var/spool", "/var/run", "/run", "/var/cache", "/var/lock", "/var/mail", "/var/backups",
	"/var/www", "/srv/www", "/srv/http", "/etc", "/dev", "/boot"}

// libDirs are where packages and administrators install libraries; a
// package update leaves the old file mapped as "(deleted)" there.
var libDirs = []string{"/usr", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/snap", "/nix", "/gnu", "/var/lib/snapd", "/var/lib/flatpak"}

// loaded reports program code a server has loaded from a place no real
// module is installed in.
func (r *run) loaded(s server) {
	maps, err := r.codeMappings(s.p.PID)
	if err != nil {
		if !isNotExist(err) {
			r.deny("/proc/"+itoa(s.p.PID)+"/maps", err)
		}
		return
	}
	pid := itoa(s.p.PID)
	cwd := ""
	if s.p.Cwd != "" {
		cwd = path.Clean(s.p.Cwd)
	}
	for _, m := range maps {
		if m.path == s.p.Exe {
			continue
		}
		f := check.Finding{
			Severity: check.Suspicious,
			Key:      "module:" + s.name + ":" + m.path + containerSuffix(s),
			PID:      s.p.PID,
			Verify:   "sudo grep -F -- " + check.Quote(m.path) + " /proc/" + pid + "/maps; redis-cli MODULE LIST",
			Benign:   "Rarely legitimate: a module someone is trying out.",
			Evidence: r.facts(s),
		}
		where := ""
		switch {
		case strings.HasPrefix(m.path, "/memfd:"):
			where = "memory only (no file on disk)"
			f.Reason = moduleReason + "This server runs code that was loaded from memory and never was a file, which leaves nothing on disk to find."
		case heur.IsTempPath(m.path):
			where = "a temporary directory"
			f.Reason = moduleReason + "This server has one loaded from a temporary directory, where any user and any service can put a file."
		case hidden(m.path):
			where = "a hidden path"
			f.Reason = moduleReason + "This server has one loaded from a hidden directory or under a hidden name."
		case cwd != "" && cwd != "/" && m.path != cwd && within(m.path, []string{cwd}):
			where = "its own data directory"
			f.Reason = moduleReason + "This server has one loaded from the directory it writes its database to, so it may have written the file itself: attackers make Redis fetch a module through replication (REPLICAOF) and then load it."
			if !m.deleted && !r.wroteItself(s, m.path) {
				f.Severity = check.Review
				f.Benign = "An add-on module an administrator keeps next to the data."
			}
		case within(m.path, noProgramDirs):
			// CONFIG SET dir to a log or runtime directory the service
			// account can write to, fetch the library, load it, and set
			// dir back: the working directory no longer gives it away.
			where = "a directory for data, not programs"
			f.Reason = moduleReason + "This server has one loaded from a directory that holds logs, runtime files, settings or web pages. No package installs program libraries there, but the account Redis runs as can often write there."
			f.Benign = "Practically never legitimate."
		case m.deleted && !within(m.path, libDirs):
			where = "a file that was deleted"
			f.Reason = moduleReason + "This server has one loaded from a file outside the system's library directories that no longer exists. Attack tools delete the module once it is loaded."
		case !s.foreign && r.wroteItself(s, m.path):
			where = "a file its own account owns"
			f.Severity = check.Review
			f.Reason = moduleReason + "This server has one loaded from a file that belongs to the account the server runs as, so the server could have written the file itself: attackers make Redis fetch a module through replication (REPLICAOF) and then load it."
			f.Benign = "Redis and its modules installed by hand under the account that runs them."
		default:
			continue
		}
		if m.deleted {
			f.Reason += " The file was deleted after it was loaded, which hides it from anyone looking at the disk."
			f.Evidence["deleted"] = "yes"
		}
		f.Title = s.product + " server (PID " + pid + ") has loaded program code from " + where + ": " + m.path
		f.Evidence["library"] = m.path
		r.add(f)
	}
}

// wroteItself reports whether the file at p (as the server sees it)
// belongs to the non-root user the server runs as: then the server could
// have created it. An administrator's module is normally root's.
func (r *run) wroteItself(s server, p string) bool {
	if s.p.UID == 0 {
		return false
	}
	st, err := r.ctx.Proc.ProcRoot(s.p.PID).Stat(p)
	if err != nil {
		return false
	}
	uid, ok := uidOf(st)
	return ok && int(uid) == s.p.UID
}

// titleAddrRe matches the listening address Redis puts in its process
// title: "redis-server 127.0.0.1:6379", "redis-server *:6379".
var titleAddrRe = regexp.MustCompile(`(?:^|\s)(\*|[0-9a-fA-F.:\[\]]+):([0-9]{1,5})(?:\s|$)`)

// listening returns the addresses each server listens on, by port. The
// kernel's socket table says it exactly when the server's file descriptors
// can be read (root); otherwise the address in the process title is used.
func (r *run) listening(host []server) map[int]map[int][]netip.Addr {
	out := map[int]map[int][]netip.Addr{}
	add := func(pid, port int, a netip.Addr) {
		if out[pid] == nil {
			out[pid] = map[int][]netip.Addr{}
		}
		out[pid][port] = append(out[pid][port], a)
	}
	mine := map[int]bool{}
	for _, s := range host {
		mine[s.p.PID] = true
	}
	if socks, err := r.ctx.Proc.Sockets(); err == nil {
		owners := r.ctx.Proc.SocketOwners()
		for _, sk := range socks {
			if sk.State != "LISTEN" || !strings.HasPrefix(sk.Proto, "tcp") {
				continue
			}
			for _, pid := range owners[sk.Inode] {
				if mine[pid] {
					add(pid, int(sk.Local.Port()), sk.Local.Addr())
				}
			}
		}
	}
	for _, s := range host {
		if out[s.p.PID] != nil {
			continue
		}
		m := titleAddrRe.FindStringSubmatch(strings.Join(s.p.Cmdline, " "))
		if m == nil {
			continue
		}
		port, _ := strconv.Atoi(m[2])
		addr := netip.IPv4Unspecified()
		if m[1] != "*" {
			a, err := netip.ParseAddr(strings.Trim(m[1], "[]"))
			if err != nil {
				continue
			}
			addr = a
		}
		if port > 0 {
			add(s.p.PID, port, addr)
		}
	}
	return out
}

// exposed reports servers that answer on a network address although their
// configuration sets no password and protected mode does not apply. That
// is a misconfiguration, not a trace; it is how the attack gets in.
func (r *run) exposed(host []server) {
	listen := r.listening(host)
	for _, s := range host {
		ports := make([]int, 0, len(listen[s.p.PID]))
		for port := range listen[s.p.PID] {
			ports = append(ports, port)
		}
		sort.Ints(ports)
		for _, port := range ports {
			var open []string
			for _, a := range listen[s.p.PID][port] {
				if !a.IsLoopback() {
					open = append(open, netip.AddrPortFrom(a, uint16(port)).String())
				}
			}
			if len(open) == 0 {
				continue
			}
			sort.Strings(open)
			// Which configuration file the server was started with is
			// not visible in /proc once Redis has set its process title,
			// so every file for this port must agree.
			var cs []*conf
			for _, c := range r.candidates(s) {
				// A file that binds to this machine only is not the one
				// a server on a network address was started with (a
				// sample file left next to the real one).
				if c.Port == port && !c.loopbackOnly() {
					cs = append(cs, c)
				}
			}
			if len(cs) == 0 {
				continue
			}
			why, version := "", ""
			all := true
			for _, c := range cs {
				w, v, ok := r.unprotected(c)
				if !ok {
					all = false
					break
				}
				if why == "" {
					why, version = w, v
				}
			}
			if !all {
				continue
			}
			pid := itoa(s.p.PID)
			f := check.Finding{
				Severity: check.Review,
				Key:      "open:" + s.name + ":" + itoa(port),
				PID:      s.p.PID,
				Path:     cs[0].Path,
				Title:    s.product + " on port " + itoa(port) + " is open to the network without a password",
				Reason:   "The server (PID " + pid + ") accepts connections on " + strings.Join(open, ", ") + ", its configuration sets no password (requirepass), and " + why + ". This is a misconfiguration, not a trace of a break-in. But it is how these attacks get in: anyone who can reach the port can make Redis write files as the user it runs as.",
				Verify:   "sudo grep -nE '^[[:space:]]*(bind|port|protected-mode)[[:space:]]' " + check.Quote(cs[0].Path) + "; sudo ss -ltnp 'sport = :" + itoa(port) + "'",
				Benign:   "A firewall or cloud security group keeps the port closed to the internet, or the address belongs to a private network of your own servers. Setting a password is still the safe choice.",
				Evidence: r.facts(s),
			}
			f.Evidence["listens_on"] = strings.Join(open, ", ")
			f.Evidence["config"] = cs[0].Path
			if version != "" {
				f.Evidence["redis_version"] = version
			}
			f.Fingerprint = check.HashString(f.Evidence["listens_on"])
			r.add(f)
		}
	}
}

// candidates returns the configurations a server may be running with: the
// ones its command line names, else every one of the scanned system.
func (r *run) candidates(s server) []*conf {
	var named, all []*conf
	for _, c := range r.confs {
		if c.Sentinel {
			continue
		}
		all = append(all, c)
		for _, p := range s.confs {
			if r.canon(p) == c.Path {
				named = append(named, c)
				break
			}
		}
	}
	if len(named) > 0 {
		return named
	}
	return all
}

// unprotected reports whether a configuration lets strangers in: no
// password, and protected mode off or without effect. Protected mode
// refuses connections from other machines while no password is set; before
// Redis 7 it does so only when no "bind" address is configured. The
// version is taken from the dump file, and when it is not known protected
// mode is taken to work.
func (r *run) unprotected(c *conf) (why, version string, ok bool) {
	if c.Auth {
		return "", "", false
	}
	if !c.Protected {
		return "protected mode is switched off (protected-mode no)", "", true
	}
	if !c.BindSet {
		return "", "", false
	}
	dir, name := value(c.Dir), value(c.DBFile)
	if !strings.HasPrefix(dir, "/") {
		return "", "", false
	}
	if name == "" {
		name = "dump.rdb"
	}
	b, err := r.head(path.Join(dir, name), 256)
	if err != nil {
		return "", "", false
	}
	info, isDump := sniffRDB(b)
	if !isDump || info.Version == "" || majorVersion(info.Version) >= 7 {
		return "", "", false
	}
	return "protected mode does not help here: before version 7 it is ignored once a bind address is set (the dump file was written by version " + info.Version + ")", info.Version, true
}
