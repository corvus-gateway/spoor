package dockerabuse

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
)

const daemonJSON = "/etc/docker/daemon.json"

// maxSocketUnits bounds the socket units read to find those that belong
// to docker.service; a server has a few dozen.
const maxSocketUnits = 400

// settings is what one place (daemon.json, a dockerd command line) says
// about the API and the data directory.
type settings struct {
	hosts     []string
	tls       bool
	tlsverify bool
	dataRoot  string
	config    string // --config-file
}

// listener is a TCP address the Docker API is set to listen on.
type listener struct {
	host     string // "0.0.0.0", "127.0.0.1", "::"
	port     int
	loopback bool
}

func (l listener) addr() string { return net.JoinHostPort(l.host, strconv.Itoa(l.port)) }

// exposure is one TCP address with everything known about it.
type exposure struct {
	l         listener
	sources   []string // where it is configured, in plain words
	file      string   // the first configuration file that names it
	tls       bool
	tlsverify bool
	nested    bool // only a dockerd whose port is not open in this network namespace
	live      string
}

// daemon is the result of reading Docker's configuration.
type daemon struct {
	exp   map[string]*exposure
	roots []string
}

func (d *daemon) dataRoots() []string { return d.roots }

func (d *daemon) addRoot(p string) {
	if p == "" || !strings.HasPrefix(p, "/") {
		return
	}
	p = path.Clean(p)
	for _, r := range d.roots {
		if r == p {
			return
		}
	}
	d.roots = append(d.roots, p)
}

func (d *daemon) add(l listener, source, file string, tls, tlsverify, nested bool) {
	k := l.addr()
	e, ok := d.exp[k]
	if !ok {
		e = &exposure{l: l, tls: tls, tlsverify: tlsverify, nested: nested, file: file}
		d.exp[k] = e
	} else {
		// The least protected and the most direct description wins.
		e.tls = e.tls && tls
		e.tlsverify = e.tlsverify && tlsverify
		e.nested = e.nested && nested
		if e.file == "" {
			e.file = file
		}
	}
	for _, s := range e.sources {
		if s == source {
			return
		}
	}
	e.sources = append(e.sources, source)
}

// readDaemon collects the API addresses and data directories from
// daemon.json, the systemd units and the running dockerd.
func readDaemon(ctx *check.Context) *daemon {
	d := &daemon{exp: map[string]*exposure{}}
	d.addRoot("/var/lib/docker")
	d.addRoot("/var/snap/docker/common/var-lib-docker") // the Docker snap

	js, jsOK := readDaemonJSON(ctx, daemonJSON)
	d.addRoot(js.dataRoot)

	// What the files say: daemon.json plus the unit's command line.
	unit, unitFile, socketStreams, socketFile := readUnits(ctx)
	d.addRoot(unit.dataRoot)
	fileJS := js
	if unit.config != "" && path.Clean(unit.config) != daemonJSON {
		fileJS, _ = readDaemonJSON(ctx, unit.config)
		d.addRoot(fileJS.dataRoot)
	}
	tls := fileJS.tls || unit.tls || fileJS.tlsverify || unit.tlsverify
	verify := fileJS.tlsverify || unit.tlsverify
	fd := false
	if jsOK || unit.config != "" {
		for _, h := range fileJS.hosts {
			fd = fd || strings.HasPrefix(h, "fd://")
			if l, ok := parseHost(h, tls); ok {
				cf := daemonJSON
				if unit.config != "" {
					cf = path.Clean(unit.config)
				}
				d.add(l, cf+` ("hosts")`, cf, tls, verify, false)
			}
		}
	}
	for _, h := range unit.hosts {
		fd = fd || strings.HasPrefix(h, "fd://")
		if l, ok := parseHost(h, tls); ok {
			d.add(l, "docker.service command line ("+unitFile+")", unitFile, tls, verify, false)
		}
	}
	if fd {
		for _, v := range socketStreams {
			if l, ok := parseListenStream(v); ok {
				d.add(l, "docker.socket ListenStream ("+socketFile+")", socketFile, tls, verify, false)
			}
		}
	}

	d.readProcesses(ctx, js)
	return d
}

// readProcesses adds what running dockerd processes were started with, and
// notes for every address whether the port is open right now.
func (d *daemon) readProcesses(ctx *check.Context, js settings) {
	if ctx.Proc == nil {
		return
	}
	open := map[int]bool{}
	socketsKnown := false
	if socks, err := ctx.Proc.Sockets(); err == nil {
		socketsKnown = true
		for _, s := range socks {
			if s.State == "LISTEN" && strings.HasPrefix(s.Proto, "tcp") {
				open[int(s.Local.Port())] = true
			}
		}
	}
	procs, err := ctx.Proc.Processes()
	if err != nil {
		return
	}
	cont := ctx.Proc.Containers(ctx.Root)
	running := false
	for _, p := range procs {
		if len(p.Cmdline) == 0 || p.Kernel {
			continue
		}
		name := path.Base(p.Exe)
		if p.Exe == "" {
			name = path.Base(p.Cmdline[0])
		}
		if name != "dockerd" {
			continue
		}
		foreign := cont.Foreign(p.PID)
		if !foreign {
			running = true
		}
		st := parseFlags(p.Cmdline[1:])
		pjs := js
		if foreign {
			// Its daemon.json is a file of the container, not of this root.
			pjs = settings{}
		} else if st.config != "" && path.Clean(st.config) != daemonJSON {
			pjs, _ = readDaemonJSON(ctx, st.config)
		}
		if !foreign {
			d.addRoot(st.dataRoot)
			d.addRoot(pjs.dataRoot)
		}
		tls := pjs.tls || st.tls || pjs.tlsverify || st.tlsverify
		verify := pjs.tlsverify || st.tlsverify
		for _, h := range st.hosts {
			l, ok := parseHost(h, tls)
			if !ok {
				continue
			}
			nested := foreign || (socketsKnown && !open[l.port])
			d.add(l, "running dockerd (PID "+strconv.Itoa(p.PID)+")", "", tls, verify, nested)
		}
	}
	if !socketsKnown {
		return
	}
	for _, e := range d.exp {
		switch {
		case e.nested:
		case open[e.l.port]:
			e.live = "yes, port " + strconv.Itoa(e.l.port) + " is open now"
		case running:
			e.live = "no, dockerd runs but port " + strconv.Itoa(e.l.port) + " is not open (restart pending, or it failed to bind)"
		default:
			e.live = "no, Docker is not running now; the port opens when it starts"
		}
	}
}

// readDaemonJSON reads the API and data directory settings of a
// daemon.json. ok is false when the file does not exist or is not JSON.
func readDaemonJSON(ctx *check.Context, p string) (settings, bool) {
	var st settings
	b, err := ctx.Root.ReadFile(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			ctx.Note("docker-abuse: cannot read %s: %v", p, err)
		}
		return st, false
	}
	// dockerd accepts a byte order mark (a file saved by a Windows editor).
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		ctx.Note("docker-abuse: %s is not valid JSON, its settings were not checked: %v", p, err)
		return st, false
	}
	_ = json.Unmarshal(raw["hosts"], &st.hosts)
	_ = json.Unmarshal(raw["tls"], &st.tls)
	_ = json.Unmarshal(raw["tlsverify"], &st.tlsverify)
	_ = json.Unmarshal(raw["data-root"], &st.dataRoot)
	if st.dataRoot == "" {
		_ = json.Unmarshal(raw["graph"], &st.dataRoot)
	}
	return st, true
}

// readUnits returns what docker.service starts dockerd with and the
// ListenStream= addresses of docker.socket, following systemd's rules for
// drop-ins (later files add to or reset earlier ones).
func readUnits(ctx *check.Context) (st settings, unitFile string, streams []string, socketFile string) {
	units := systemdunits.Units(ctx)
	env := map[string]string{}
	var cmd string
	for _, f := range unitFiles(units, "docker.service") {
		b, err := ctx.Root.ReadFile(f)
		if err != nil {
			continue
		}
		for _, e := range systemdunits.Parse(b) {
			if e.Section != "Service" {
				continue
			}
			switch e.Key {
			case "ExecStart":
				v := systemdunits.StripPrefixes(e.Value)
				if v == "" {
					cmd = ""
				} else {
					cmd, unitFile = v, f
				}
			case "Environment":
				for _, w := range systemdunits.SplitCommand(e.Value) {
					if k, v, ok := strings.Cut(w, "="); ok {
						env[k] = v
					}
				}
			case "EnvironmentFile":
				readEnvFile(ctx, strings.TrimPrefix(e.Value, "-"), env)
			}
		}
	}
	if cmd != "" {
		argv := systemdunits.SplitCommand(expandEnv(cmd, env))
		if len(argv) > 0 && path.Base(argv[0]) == "dockerd" {
			st = parseFlags(argv[1:])
		} else {
			unitFile = ""
		}
	}
	// docker.socket, and any other socket unit that hands its connections
	// to docker.service ("Service=docker.service", the docker-tcp.socket
	// of older guides).
	names := []string{"docker.socket"}
	seen := map[string]bool{"docker.socket": true}
	for _, u := range units {
		if !u.Dropin && strings.HasSuffix(u.Unit, ".socket") && !seen[u.Unit] && len(names) < maxSocketUnits {
			seen[u.Unit] = true
			names = append(names, u.Unit)
		}
	}
	for _, name := range names {
		var mine []string
		file := ""
		forDocker := name == "docker.socket"
		for _, f := range unitFiles(units, name) {
			b, err := ctx.Root.ReadFileLimit(f, 1<<20)
			if err != nil {
				continue
			}
			for _, e := range systemdunits.Parse(b) {
				if e.Section != "Socket" {
					continue
				}
				switch e.Key {
				case "Service":
					forDocker = e.Value == "docker.service"
				case "ListenStream":
					if e.Value == "" {
						mine, file = nil, ""
						continue
					}
					mine = append(mine, e.Value)
					if _, ok := parseListenStream(e.Value); ok {
						file = f
					}
				}
			}
		}
		if forDocker {
			streams = append(streams, mine...)
			if file != "" && socketFile == "" {
				socketFile = file
			}
		}
	}
	return st, unitFile, streams, socketFile
}

// unitFiles returns the files systemd reads for a unit in the order it
// applies them: the unit file of the highest-priority directory, then the
// drop-ins by file name (the highest-priority directory wins per name).
func unitFiles(units []systemdunits.UnitFile, name string) []string {
	var main *systemdunits.UnitFile
	drop := map[string]systemdunits.UnitFile{}
	for i, u := range units {
		if u.Unit != name {
			continue
		}
		if !u.Dropin {
			if main == nil || u.Prio < main.Prio {
				main = &units[i]
			}
			continue
		}
		b := path.Base(u.Path)
		if old, ok := drop[b]; !ok || u.Prio < old.Prio {
			drop[b] = u
		}
	}
	var out []string
	if main != nil {
		out = append(out, main.File)
	}
	names := make([]string, 0, len(drop))
	for n := range drop {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, drop[n].File)
	}
	return out
}

// readEnvFile reads KEY=VALUE lines of a systemd EnvironmentFile=.
func readEnvFile(ctx *check.Context, p string, env map[string]string) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") {
		return
	}
	b, err := ctx.Root.ReadFileLimit(p, 1<<20)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		env[strings.TrimSpace(k)] = v
	}
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// expandEnv replaces $NAME and ${NAME} with the unit's environment
// (unknown names become empty, as in systemd).
func expandEnv(cmd string, env map[string]string) string {
	return envRef.ReplaceAllStringFunc(cmd, func(m string) string {
		return env[strings.Trim(m, "${}")]
	})
}

// parseFlags reads the dockerd options that matter here.
func parseFlags(args []string) settings {
	var st settings
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		next := func() string {
			if hasVal {
				return val
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		truth := func() bool {
			if !hasVal {
				return true
			}
			b, err := strconv.ParseBool(val)
			return err != nil || b
		}
		switch name {
		case "-H", "--host":
			st.hosts = append(st.hosts, next())
		case "--tls":
			st.tls = truth()
		case "--tlsverify":
			st.tlsverify = truth()
		case "--data-root", "-g", "--graph":
			st.dataRoot = next()
		case "--config-file":
			st.config = next()
		default:
			// "-Htcp://0.0.0.0:2375": a short option with its value attached.
			if strings.HasPrefix(a, "-H") && !strings.HasPrefix(a, "--") {
				st.hosts = append(st.hosts, strings.TrimPrefix(a, "-H"))
			}
		}
	}
	return st
}

// parseHost understands a dockerd host value. ok is true for TCP addresses
// only. dockerd binds 127.0.0.1 when the address has no host part
// ("tcp://:2375", ":2375", "tcp://"); measured with dockerd 29.
func parseHost(raw string, tls bool) (listener, bool) {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		if !strings.EqualFold(s[:i], "tcp") {
			return listener{}, false
		}
		s = s[i+3:]
	} else if s == "" || strings.HasPrefix(s, "/") {
		return listener{}, false
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	port := 2375
	if tls {
		port = 2376
	}
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = h
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return listener{}, false
		}
		port = n
	}
	host = printable(strings.Trim(host, "[]"), 255)
	if host == "" {
		host = "127.0.0.1"
	}
	return listener{host: host, port: port, loopback: isLoopback(host)}, true
}

// parseListenStream understands a systemd ListenStream= value. ok is true
// for TCP addresses only ("2375" means every address).
func parseListenStream(v string) (listener, bool) {
	v = strings.TrimSpace(v)
	if v == "" || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "@") || strings.HasPrefix(v, "vsock:") {
		return listener{}, false
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n <= 0 || n > 65535 {
			return listener{}, false
		}
		return listener{host: "::", port: n}, true
	}
	h, p, err := net.SplitHostPort(v)
	if err != nil {
		return listener{}, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return listener{}, false
	}
	h = printable(strings.Trim(h, "[]"), 255)
	if h == "" {
		h = "::"
	}
	return listener{host: h, port: n, loopback: isLoopback(h)}, true
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// findings grades the API addresses.
func (d *daemon) findings() []check.Finding {
	keys := make([]string, 0, len(d.exp))
	for k := range d.exp {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []check.Finding
	for _, k := range keys {
		e := d.exp[k]
		if f, ok := e.finding(); ok {
			out = append(out, f)
		}
	}
	return out
}

func (e *exposure) finding() (check.Finding, bool) {
	addr := "tcp://" + e.l.addr()
	port := strconv.Itoa(e.l.port)
	tlsState := "off"
	switch {
	case e.tlsverify:
		tlsState = "on, client certificates required (tlsverify)"
	case e.tls:
		tlsState = "on, but clients are not checked (no tlsverify)"
	}
	ev := map[string]string{
		"address":       addr,
		"tls":           tlsState,
		"configured_in": strings.Join(e.sources, "; "),
	}
	if e.live != "" {
		ev["listening"] = e.live
	}
	f := check.Finding{
		Key:      "api:" + e.l.addr(),
		Path:     e.file,
		Evidence: ev,
		Verify: "sudo ss -ltnp | grep -w " + port + "; cat " + daemonJSON +
			"; systemctl cat docker.service docker.socket | grep -E 'ExecStart|ListenStream'",
	}
	encrypts := ""
	if e.tls && !e.tlsverify {
		encrypts = " TLS is switched on, but without tlsverify it only encrypts the connection; it does not check who connects."
	}
	switch {
	case e.tlsverify && (e.l.loopback || e.nested):
		return check.Finding{}, false
	case e.nested:
		f.Severity = check.Info
		f.Key = "api-nested:" + e.l.addr()
		f.Title = "A Docker daemon inside a container listens on " + addr
		f.Reason = "A dockerd process was started with this TCP address, but the port is not open on the server itself, so it belongs to a container (Docker-in-Docker). " +
			"Whoever reaches that port controls the inner Docker, and through a privileged container the server."
		f.Benign = "CI systems (GitLab Runner, Jenkins) start Docker-in-Docker containers for builds. Make sure the port is not published to the network."
	case e.tlsverify:
		f.Severity = check.Info
		f.Title = "Docker API reachable over the network with client certificates: " + addr
		f.Reason = "The Docker daemon accepts commands on this TCP address and requires a TLS client certificate. Whoever holds a valid certificate and key is root on this server."
		f.Benign = "This is the documented way to manage Docker remotely. Keep the client keys safe."
	case e.l.loopback:
		f.Severity = check.Review
		f.Title = "Docker API open without authentication on this machine only: " + addr
		f.Reason = "The Docker daemon accepts commands on this local TCP address without checking who connects. It is not reachable from other machines, " +
			"but every local account and every program on the server (a hacked website running as www-data) can use it to become root: one request starts a container with the whole disk mounted." + encrypts
		f.Benign = "Some development tools, IDEs and monitoring agents ask for a local TCP port. The Unix socket /var/run/docker.sock does the same job with file permissions."
	default:
		f.Severity = check.Suspicious
		f.Title = "Docker API open to the network without authentication: " + addr
		f.Reason = "The Docker daemon accepts commands on this TCP address without checking who connects. Anyone who can reach this port is root on this server: " +
			"one request starts a container with the whole disk mounted, which is how cryptomining gangs (TeamTNT, Kinsing) take over servers, usually within hours of the port being reachable from the internet." +
			encrypts + " Look at the containers and cron jobs on this server for things you did not create."
		f.Benign = "Sometimes opened on purpose for a remote Docker client, Portainer or a CI system and guarded only by a firewall. That is fragile: " +
			"use SSH (docker -H ssh://user@host) or tlsverify with client certificates. If a firewall really limits the port to trusted machines, accept this finding."
	}
	f.Fingerprint = check.HashString(f.Severity.String(), tlsState)
	return f, true
}
