package dockerabuse

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

const (
	// maxContainers bounds the container records read per data directory.
	maxContainers = 5000
	// maxFindings bounds the container findings of one scan.
	maxFindings = 200
	// maxConfig is the largest config file read; real ones are a few
	// kilobytes, more with many labels or environment variables.
	maxConfig = 8 << 20
)

// configV2 is the part of <data-root>/containers/<id>/config.v2.json this
// check uses.
type configV2 struct {
	ID      string
	Created string
	Path    string
	Args    []string
	Name    string
	Image   string // the image ID ("sha256:...")
	State   struct {
		Running    bool
		Paused     bool
		Restarting bool
		Dead       bool
		ExitCode   int
		StartedAt  string
		FinishedAt string
	}
	Config struct {
		Image  string // the name the container was created from
		User   string
		Labels map[string]string
	}
	MountPoints map[string]struct {
		Source      string
		Destination string
		RW          bool
		Type        string
	}
}

// hostConfig is the part of hostconfig.json this check uses.
type hostConfig struct {
	Binds         []string
	Privileged    bool
	CapAdd        []string
	PidMode       string
	NetworkMode   string
	UsernsMode    string
	SecurityOpt   []string
	RestartPolicy struct{ Name string }
	Mounts        []struct {
		Type     string
		Source   string
		Target   string
		ReadOnly bool
	}
}

// mount is a host path bound into a container.
type mount struct {
	src, dst string
	rw       bool
}

func (m mount) String() string {
	mode := "read-only"
	if m.rw {
		mode = "read-write"
	}
	return m.src + " -> " + m.dst + " (" + mode + ")"
}

// container is one container record, ready to grade.
type container struct {
	file    string // guest path of config.v2.json
	id      string
	name    string
	image   string
	imageID string
	created string
	state   string
	restart string
	cmd     string
	compose string
	mounts  []mount
	hc      hostConfig
}

// containerFindings reads every container record under the given Docker
// data directories.
func containerFindings(ctx *check.Context, roots []string) []check.Finding {
	var out []check.Finding
	seen := map[string]bool{}
	unreadable := 0
	for _, root := range roots {
		dir := path.Join(root, "containers")
		ents, err := ctx.Root.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				ctx.Note("docker-abuse: cannot read %s without root; the containers on this server were not checked (run spoor as root)", dir)
			} else if !errors.Is(err, fs.ErrNotExist) && ctx.Root.Exists(root) {
				ctx.Note("docker-abuse: cannot read %s: %v", dir, err)
			}
			continue
		}
		if len(ents) > maxContainers {
			ctx.Note("docker-abuse: %s has more than %d entries; the rest were not checked", dir, maxContainers)
			ents = ents[:maxContainers]
		}
		for _, e := range ents {
			if ctx.Err() != nil {
				return out
			}
			if !e.IsDir() {
				continue
			}
			c, err := readContainer(ctx, path.Join(dir, e.Name()), e.Name())
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					unreadable++
				}
				continue
			}
			f, ok := c.finding(ctx)
			if !ok {
				continue
			}
			if seen[f.Key] {
				// The same name under two data directories: keep both.
				f.Key += "@" + short(c.id)
			}
			seen[f.Key] = true
			out = append(out, f)
		}
	}
	if unreadable > 0 {
		ctx.Note("docker-abuse: the records of %d containers could not be read or understood and were not checked", unreadable)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > maxFindings {
		ctx.Note("docker-abuse: more than %d container findings; the least serious were left out", maxFindings)
		out = out[:maxFindings]
	}
	return out
}

// readContainer reads config.v2.json and hostconfig.json of one container
// directory. A missing hostconfig.json leaves the host settings empty.
func readContainer(ctx *check.Context, dir, dirName string) (*container, error) {
	file := path.Join(dir, "config.v2.json")
	b, err := ctx.Root.ReadFileLimit(file, maxConfig)
	if err != nil {
		return nil, err
	}
	var cfg configV2
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	c := &container{file: file, id: cfg.ID, imageID: strings.TrimPrefix(cfg.Image, "sha256:"), created: cfg.Created}
	if c.id == "" {
		c.id = dirName
	}
	c.name = strings.TrimPrefix(cfg.Name, "/")
	if c.name == "" {
		c.name = short(c.id)
	}
	c.image = cfg.Config.Image
	if c.image == "" {
		c.image = short(c.imageID)
	}
	c.cmd = strings.TrimSpace(cfg.Path + " " + strings.Join(cfg.Args, " "))
	switch st := cfg.State; {
	case st.Running && st.Paused:
		c.state = "paused, started " + st.StartedAt
	case st.Restarting:
		c.state = "restarting, last exit code " + strconv.Itoa(st.ExitCode)
	case st.Running:
		c.state = "running since " + st.StartedAt
	case st.Dead:
		c.state = "dead"
	case st.StartedAt == "" || strings.HasPrefix(st.StartedAt, "0001-"):
		c.state = "created, never started"
	default:
		c.state = "exited with code " + strconv.Itoa(st.ExitCode) + " at " + st.FinishedAt
	}
	if p := cfg.Config.Labels["com.docker.compose.project"]; p != "" {
		c.compose = p
		if f := cfg.Config.Labels["com.docker.compose.project.config_files"]; f != "" {
			c.compose += " (" + f + ")"
		}
	}
	if hb, err := ctx.Root.ReadFileLimit(path.Join(dir, "hostconfig.json"), maxConfig); err == nil {
		_ = json.Unmarshal(hb, &c.hc)
	}
	c.restart = c.hc.RestartPolicy.Name

	have := map[string]bool{}
	add := func(src, dst string, rw bool) {
		if !strings.HasPrefix(src, "/") || have[dst] {
			return
		}
		have[dst] = true
		c.mounts = append(c.mounts, mount{src: path.Clean(src), dst: path.Clean(dst), rw: rw})
	}
	dsts := make([]string, 0, len(cfg.MountPoints))
	for d := range cfg.MountPoints {
		dsts = append(dsts, d)
	}
	sort.Strings(dsts)
	for _, d := range dsts {
		m := cfg.MountPoints[d]
		if m.Type != "" && m.Type != "bind" {
			continue // a named volume or tmpfs
		}
		if m.Destination != "" {
			d = m.Destination
		}
		add(m.Source, d, m.RW)
	}
	for _, m := range c.hc.Mounts {
		if m.Type == "bind" {
			add(m.Source, m.Target, !m.ReadOnly)
		}
	}
	for _, bind := range c.hc.Binds {
		p := strings.Split(bind, ":")
		if len(p) < 2 {
			continue
		}
		rw := true
		if len(p) > 2 {
			for _, o := range strings.Split(p[2], ",") {
				if o == "ro" {
					rw = false
				}
			}
		}
		add(p[0], p[1], rw)
	}
	return c, nil
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// socketPaths are the control sockets of container engines, and the
// directories that hold them: whoever can talk to one can start a
// container with the host's disk mounted.
var socketPaths = map[string]bool{
	"/var/run/docker.sock": true, "/run/docker.sock": true,
	"/run/containerd/containerd.sock": true, "/var/run/containerd/containerd.sock": true,
	"/run/podman/podman.sock": true, "/var/run/podman/podman.sock": true,
	"/run/crio/crio.sock": true, "/var/run/crio/crio.sock": true,
	"/run": true, "/var/run": true, "/run/containerd": true, "/var/run/containerd": true,
	"/run/podman": true, "/var/run/podman": true,
}

// hostPaths are host directories and files whose write access is root on
// the host: programs root runs, accounts, cron, systemd, SSH keys, sudo.
var hostPaths = map[string]bool{
	"/etc": true, "/root": true, "/usr": true, "/bin": true, "/sbin": true, "/lib": true, "/lib64": true,
	"/usr/bin": true, "/usr/sbin": true, "/usr/lib": true, "/usr/lib64": true, "/usr/local/bin": true, "/usr/local/sbin": true,
	"/boot": true, "/var": true, "/var/spool": true, "/proc": true,
	"/etc/systemd": true, "/etc/systemd/system": true, "/usr/lib/systemd": true, "/usr/lib/systemd/system": true,
	"/lib/systemd": true, "/lib/systemd/system": true, "/etc/ssh": true, "/etc/sudoers.d": true, "/etc/pam.d": true,
	"/etc/init.d": true, "/etc/profile.d": true, "/etc/passwd": true, "/etc/shadow": true, "/etc/sudoers": true,
	"/etc/ld.so.preload": true, "/etc/profile": true, "/etc/rc.local": true, "/etc/bash.bashrc": true,
	"/root/.bashrc": true, "/root/.profile": true,
}

// sensitive reports whether writing to host path p gives root on the host.
func sensitive(p string) bool {
	if hostPaths[p] {
		return true
	}
	if strings.HasPrefix(p, "/var/spool/cron") || strings.HasPrefix(p, "/etc/cron") {
		return true
	}
	return strings.HasSuffix(p, "/.ssh") || strings.HasSuffix(p, "/.ssh/authorized_keys")
}

var (
	chrootRe  = regexp.MustCompile(`\bchroot\s+(?:--\s+)?["']?(/[^\s"';|&]*)`)
	nsenterRe = regexp.MustCompile(`\bnsenter\b[^\n;|&]*(?:\s-t\s*1\b|\s--target[= ]1\b)`)
	// persistRe matches the places an intruder writes to from a container
	// to get back in as root on the host.
	persistRe = regexp.MustCompile(`authorized_keys|/spool/cron|/etc/cron|ld\.so\.preload|/etc/sudoers|/etc/shadow|/etc/passwd|/etc/systemd/system|rc\.local`)
	// pipedB64Re is the part of heur's base64-exec rule that runs what was
	// decoded. The other part (echo <base64> | base64 -d > file) is how
	// some containers unpack a certificate or key given on the command
	// line, and is not enough on its own.
	pipedB64Re = regexp.MustCompile(`(?i)base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?((ba|da|z)?sh|python[0-9.]*|perl|php)\b|\b(exec|eval)\s*\(?\s*["'$(]*[^\n]*b64decode|eval\s*\(?\s*base64_decode`)
)

// dropperRules are the heur rules that say "dropper or miner" on their own.
var dropperRules = map[string]bool{"download-exec": true, "download-tmp-exec": true, "reverse-shell": true, "miner": true}

// dangerousCaps are capabilities that let a container take over the host:
// SYS_ADMIN (mount, and with it the classic cgroup release_agent escape),
// SYS_MODULE (load a kernel module).
var dangerousCaps = map[string]bool{"SYS_ADMIN": true, "SYS_MODULE": true}

// finding grades one container. ok is false when there is nothing to say.
func (c *container) finding(ctx *check.Context) (check.Finding, bool) {
	var rootRW, rootRO bool
	var hostRW, socks []mount
	rootDst := map[string]bool{} // where the host's / is mounted, and whether writable
	for _, m := range c.mounts {
		switch {
		case m.src == "/":
			rootDst[m.dst] = m.rw
			if m.rw {
				rootRW = true
			} else {
				rootRO = true
			}
		case socketPaths[m.src]:
			socks = append(socks, m)
		case m.rw && sensitive(m.src):
			hostRW = append(hostRW, m)
		}
	}
	privileged := c.hc.Privileged
	var caps []string
	capAll, ptrace := false, false
	for _, raw := range c.hc.CapAdd {
		k := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "CAP_")
		switch {
		case k == "ALL":
			capAll = true
			caps = append(caps, k)
		case dangerousCaps[k]:
			caps = append(caps, k)
		case k == "SYS_PTRACE":
			ptrace = true
		}
	}
	pidHost := c.hc.PidMode == "host"
	netHost := c.hc.NetworkMode == "host"
	if ptrace && pidHost {
		caps = append(caps, "SYS_PTRACE")
	}
	sort.Strings(caps)
	fullPower := privileged || capAll

	// What the command does.
	var dropper, other []heur.Hit
	for _, h := range heur.Scan(c.cmd) {
		if h.Level != heur.Strong {
			continue
		}
		if dropperRules[h.Rule] || (h.Rule == "base64-exec" && pipedB64Re.MatchString(c.cmd)) {
			dropper = append(dropper, h)
		} else {
			other = append(other, h)
		}
	}
	var escape []string
	if m := chrootRe.FindStringSubmatch(c.cmd); m != nil && chrootsHost(rootDst, path.Clean(m[1]), fullPower) {
		escape = append(escape, "its command changes into the server's own file system (chroot "+path.Clean(m[1])+")")
	}
	if (rootRW || len(hostRW) > 0) && persistRe.MatchString(c.cmd) {
		escape = append(escape, "its command names a place used to get back in as root (cron, SSH keys, accounts) while the server's files are mounted writable")
	}
	if pidHost && (fullPower || len(caps) > 0) && nsenterRe.MatchString(c.cmd) {
		escape = append(escape, "its command enters the server's own namespaces (nsenter into PID 1), which is a root shell on the server")
	}

	// What it holds.
	var holds []string
	if rootRW {
		holds = append(holds, "the server's whole file system mounted read-write")
	}
	for _, m := range hostRW {
		holds = append(holds, "host "+m.src+" mounted read-write")
	}
	for _, m := range socks {
		if strings.HasSuffix(m.src, ".sock") {
			holds = append(holds, "the container engine's control socket "+m.src+" mounted")
		} else {
			holds = append(holds, "host "+m.src+" (which holds the container engine's control socket) mounted")
		}
	}
	if privileged {
		holds = append(holds, "privileged mode")
	}
	if len(caps) > 0 {
		holds = append(holds, "added capabilities "+strings.Join(caps, ", "))
	}

	sev := check.Info
	switch {
	case len(dropper) > 0, len(escape) > 0, rootRW && (fullPower || len(other) > 0):
		sev = check.Suspicious
	case len(holds) > 0, len(other) > 0:
		sev = check.Review
	case rootRO:
	default:
		return check.Finding{}, false
	}

	who := "Container " + c.name + " (image " + c.image + ")"
	ev := map[string]string{
		"container": c.name,
		"id":        short(c.id),
		"image":     c.image,
		"state":     c.state,
	}
	if c.imageID != "" {
		ev["image_id"] = short(c.imageID)
	}
	if c.created != "" {
		ev["created"] = c.created
	}
	persists := false
	switch c.restart {
	case "always", "unless-stopped":
		persists = true
		ev["restart_policy"] = c.restart + " (starts again after every reboot)"
	case "":
	default:
		ev["restart_policy"] = c.restart
	}
	var ms []string
	for _, m := range c.mounts {
		if m.src == "/" || socketPaths[m.src] || sensitive(m.src) {
			ms = append(ms, m.String())
		}
	}
	if len(ms) > 8 {
		ms = append(ms[:8], "…")
	}
	if len(ms) > 0 {
		ev["mounts"] = strings.Join(ms, "; ")
	}
	if privileged {
		ev["privileged"] = "yes"
	}
	if len(c.hc.CapAdd) > 0 {
		ev["cap_add"] = heur.Truncate(strings.Join(c.hc.CapAdd, ", "), 120)
	}
	if pidHost {
		ev["pid_mode"] = "host (sees and can signal the server's processes)"
	}
	if netHost {
		ev["network_mode"] = "host"
	}
	if c.cmd != "" {
		ev["command"] = heur.Truncate(redact(c.cmd), 240)
	}
	if c.compose != "" {
		ev["compose_project"] = heur.Truncate(c.compose, 160)
	}
	var rules []string
	for _, h := range append(append([]heur.Hit(nil), dropper...), other...) {
		rules = append(rules, h.Rule)
	}
	if len(rules) > 0 {
		ev["rules"] = strings.Join(rules, ", ")
	}

	f := check.Finding{
		Severity: sev,
		Key:      "container:" + c.name,
		Path:     c.file,
		Evidence: ev,
		Verify:   c.verify(ctx),
		Fingerprint: check.HashString(c.image, c.cmd, strings.Join(holds, "|"), c.restart,
			strconv.FormatBool(rootRO), strconv.FormatBool(pidHost)),
	}
	again := ""
	if persists {
		again = " Its restart policy (" + c.restart + ") starts it again after every reboot."
	}
	switch sev {
	case check.Suspicious:
		var why []string
		if len(dropper)+len(other) > 0 {
			why = append(why, "its command "+lowerFirst(heur.Describe(append(append([]heur.Hit(nil), dropper...), other...))))
		}
		why = append(why, escape...)
		if len(holds) > 0 {
			why = append(why, "it has "+strings.Join(holds, ", "))
		}
		switch {
		case len(escape) > 0 || (rootRW && fullPower):
			f.Title = who + " looks like a takeover of this server from a container"
		default:
			f.Title = who + " runs a command typical of a dropper or miner"
		}
		f.Reason = "This is what intruders do after reaching an open Docker API or the docker group: start a small container (often a plain alpine or ubuntu image) " +
			"that mounts the server's disk to plant a cron job or SSH key, or that downloads and runs a miner. Here: " + strings.Join(why, "; ") + "." + again +
			" The container record stays after it has exited, so this may be the trace of something that already ran."
		f.Benign = "Rare. An administrator's own rescue or debugging container (docker run --privileged -v /:/host ...) or a mining container you started yourself looks the same. " +
			"If you did not create it, treat the server as compromised: look at cron jobs, SSH keys and the Docker API settings."
	case check.Review:
		if len(holds) == 0 {
			f.Title = who + " was started with an unusual command"
			f.Reason = "Its command " + lowerFirst(heur.Describe(other)) + ". Containers started by intruders often do this, although on its own it does not prove anything." + again
			f.Benign = "Some images unpack a certificate or key given on the command line, or preload a library on purpose. If you know this container, accept the finding."
			break
		}
		f.Title = who + " has root-level power over this server: " + summary(holds)
		f.Reason = "A container is normally shut off from the server it runs on. This one is not: " + reviewWhy(rootRW, hostRW, socks, privileged, caps, other) + again +
			" Whoever controls the container (or breaks into the software in it) controls the server, and intruders create exactly such containers to get out of Docker."
		f.Benign = "Common for tools that manage or watch the server: Portainer, Watchtower, Traefik, CI runners (GitLab Runner, Jenkins) and backup tools mount the Docker socket; " +
			"cAdvisor, Netdata and other monitoring agents run privileged or with extra capabilities; WireGuard containers add SYS_MODULE, headless Chrome and FUSE mounts add SYS_ADMIN. " +
			"If you know this container and where its image comes from, accept the finding."
	default:
		f.Title = who + " can read the server's whole file system (/ mounted read-only)"
		f.Reason = "The container sees every file of the server, including password hashes and private keys, but cannot change them."
		f.Benign = "Monitoring agents (node-exporter, cAdvisor, Netdata) mount / read-only to measure disks."
	}
	return f, true
}

// reviewWhy explains in plain words what each kind of access means.
func reviewWhy(rootRW bool, hostRW, socks []mount, privileged bool, caps []string, other []heur.Hit) string {
	var s []string
	if rootRW {
		s = append(s, "it can change every file of the server (the host's / is mounted read-write), for example add a cron job or an SSH key for root")
	}
	if len(hostRW) > 0 {
		var p []string
		for _, m := range hostRW {
			p = append(p, m.src)
		}
		s = append(s, "it can change "+strings.Join(p, ", ")+" of the server, where programs, accounts, scheduled jobs or keys that root uses live")
	}
	if len(socks) > 0 {
		s = append(s, "it can give orders to the container engine through its control socket (also when mounted read-only), and so start another container with the whole disk mounted")
	}
	if privileged {
		s = append(s, "it runs in privileged mode, with every kernel permission and access to the server's disks and devices")
	}
	if len(caps) > 0 {
		s = append(s, "it was given kernel permissions ("+strings.Join(caps, ", ")+") that allow leaving the container")
	}
	if len(other) > 0 {
		s = append(s, "its command "+lowerFirst(heur.Describe(other)))
	}
	return strings.Join(s, "; ") + "."
}

// chrootsHost reports whether "chroot dir" enters the host's file system:
// dir is where the host's / is mounted, writable or in a container with
// every kernel permission.
func chrootsHost(rootDst map[string]bool, dir string, fullPower bool) bool {
	rw, ok := rootDst[dir]
	return ok && (rw || fullPower)
}

// summary is the short list for the title.
func summary(holds []string) string {
	var s []string
	for _, h := range holds {
		s = append(s, strings.TrimPrefix(h, "the "))
	}
	if len(s) > 3 {
		s = append(s[:3], "…")
	}
	return strings.Join(s, ", ")
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// verify is the command that shows the container's settings: docker on the
// running system, the record itself on an offline disk.
func (c *container) verify(ctx *check.Context) string {
	h, err := ctx.Root.HostPath(c.file)
	if err != nil {
		h = c.file
	}
	return verifyCmd(ctx.Root.IsLive(), c.name, path.Dir(h))
}

func verifyCmd(live bool, name, dir string) string {
	if live {
		return "sudo docker inspect " + check.Quote(name) + " | less; sudo docker logs --tail 50 " + check.Quote(name)
	}
	return "cat " + check.Quote(path.Join(dir, "config.v2.json")) + " " + check.Quote(path.Join(dir, "hostconfig.json"))
}

var (
	credURL   = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`)
	credParam = regexp.MustCompile(`(?i)((?:password|passwd|pwd|pass|token|secret|api[_-]?key|auth)[A-Za-z_]*(?:\s*[=:]\s*|\s+))("[^"]*"|'[^']*'|\S+)`)
)

// redact hides passwords and tokens in a command line before it goes into
// evidence, which may be sent in notifications.
func redact(s string) string {
	s = credURL.ReplaceAllString(s, "${1}***@")
	return credParam.ReplaceAllString(s, "${1}***")
}
