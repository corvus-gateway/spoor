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
	"unicode/utf8"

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
	// maxVolumeOpts is the largest opts.json of a volume read; real ones
	// are under a kilobyte.
	maxVolumeOpts = 64 << 10
	// maxEnv bounds the environment variables looked at per container,
	// maxEnvValue the part of each value that is read.
	// maxMounts bounds the host paths looked at per container.
	maxMounts   = 500
	maxEnv      = 500
	maxEnvValue = 8 << 10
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
		Image       string // the name the container was created from
		User        string
		Labels      map[string]string
		Env         []string
		Healthcheck *struct{ Test []string }
	}
	MountPoints map[string]struct {
		Source      string
		Destination string
		RW          bool
		Type        string
		Name        string // of a volume
		Driver      string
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
	Devices []struct {
		PathOnHost        string
		PathInContainer   string
		CgroupPermissions string
	}
}

// volumeOpts is <data-root>/volumes/<name>/opts.json: what a volume of the
// "local" driver mounts. A volume made with "o=bind,device=/" is the
// host's / under another name.
type volumeOpts struct {
	MountType   string
	MountOpts   string
	MountDevice string
}

// mount is a host path bound into a container.
type mount struct {
	src, dst string
	rw       bool
	via      string // how it was given when not as src itself: a link, a volume
}

func (m mount) String() string {
	mode := "read-only"
	if m.rw {
		mode = "read-write"
	}
	if m.via != "" {
		mode += ", " + m.via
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
	health  string   // the health check command, run inside the container again and again
	env     []string // NAME=value
	compose string
	mounts  []mount
	disks   []string // host disks given to the container, in plain words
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
			c, err := readContainer(ctx, root, path.Join(dir, e.Name()), e.Name())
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
// dataRoot is where the volumes of the container's engine live.
func readContainer(ctx *check.Context, dataRoot, dir, dirName string) (*container, error) {
	file := path.Join(dir, "config.v2.json")
	b, err := ctx.Root.ReadFileLimit(file, maxConfig)
	if err != nil {
		return nil, err
	}
	var cfg configV2
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	c := &container{file: file, id: printable(cfg.ID, 64), imageID: printable(strings.TrimPrefix(cfg.Image, "sha256:"), 64), created: printable(cfg.Created, 40)}
	if c.id == "" {
		c.id = dirName
	}
	// Docker allows [a-zA-Z0-9_.-] in names, but the record is a file
	// that whoever is root can write: nothing from it reaches the
	// terminal unchecked.
	c.name = printable(strings.TrimPrefix(cfg.Name, "/"), 128)
	if c.name == "" {
		c.name = short(c.id)
	}
	c.image = printable(cfg.Config.Image, 200)
	if c.image == "" {
		c.image = short(c.imageID)
	}
	cfg.State.StartedAt, cfg.State.FinishedAt = printable(cfg.State.StartedAt, 40), printable(cfg.State.FinishedAt, 40)
	c.cmd = strings.TrimSpace(cfg.Path + " " + strings.Join(cfg.Args, " "))
	if h := cfg.Config.Healthcheck; h != nil && len(h.Test) > 1 && (h.Test[0] == "CMD" || h.Test[0] == "CMD-SHELL") {
		c.health = strings.TrimSpace(strings.Join(h.Test[1:], " "))
	}
	c.env = cfg.Config.Env
	if len(c.env) > maxEnv {
		c.env = c.env[:maxEnv]
	}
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
	add := func(src, dst string, rw bool, via string) {
		if !strings.HasPrefix(src, "/") || have[dst] || len(c.mounts) >= maxMounts {
			return
		}
		have[dst] = true
		src, how := hostSource(ctx, src)
		if via == "" {
			via = how
		}
		c.mounts = append(c.mounts, mount{src: printable(src, 300), dst: printable(path.Clean(dst), 300), rw: rw, via: printable(via, 340)})
	}
	dsts := make([]string, 0, len(cfg.MountPoints))
	for d := range cfg.MountPoints {
		dsts = append(dsts, d)
	}
	sort.Strings(dsts)
	for _, d := range dsts {
		m := cfg.MountPoints[d]
		if m.Destination != "" {
			d = m.Destination
		}
		switch m.Type {
		case "", "bind":
			add(m.Source, d, m.RW, "")
		case "volume":
			if m.Driver != "" && m.Driver != "local" {
				continue
			}
			o, ok := readVolumeOpts(ctx, dataRoot, m.Name)
			if !ok {
				continue
			}
			switch {
			case o.binds():
				add(o.MountDevice, d, m.RW, "through volume "+short(m.Name))
			case diskDevRe.MatchString(path.Clean(o.MountDevice)):
				c.disks = append(c.disks, "host disk "+path.Clean(o.MountDevice)+" mounted at "+d+" through volume "+short(m.Name))
			}
		}
	}
	for _, m := range c.hc.Mounts {
		if m.Type == "bind" {
			add(m.Source, m.Target, !m.ReadOnly, "")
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
		add(p[0], p[1], rw, "")
	}
	for _, d := range c.hc.Devices {
		if p := path.Clean(d.PathOnHost); diskDevRe.MatchString(p) {
			c.disks = append(c.disks, "host device "+p+" given to it")
		}
	}
	if len(c.disks) > 8 {
		c.disks = append(c.disks[:8], "…")
	}
	return c, nil
}

var (
	volumeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)
	// procRootRe is the host's / as seen through a process: Docker
	// resolves the path on the host, so /proc/1/root is /.
	procRootRe = regexp.MustCompile(`^/proc/(?:[0-9]+|self|thread-self)/(?:root|cwd)(/.*)?$`)
	// diskDevRe matches the server's disks and memory as device files:
	// whoever can write one changes any file without asking the file
	// system (debugfs), or mounts it.
	diskDevRe = regexp.MustCompile(`^/dev/(?:(?:sd|vd|xvd|hd)[a-z]+[0-9]*|nvme[0-9]+n[0-9]+(?:p[0-9]+)?|mmcblk[0-9]+(?:p[0-9]+)?|dm-[0-9]+|md[0-9]+(?:p[0-9]+)?|mapper/[^/]+|disk/.+|mem|kmem|port)$`)
)

// readVolumeOpts reads the options of a volume of the "local" driver.
func readVolumeOpts(ctx *check.Context, dataRoot, name string) (volumeOpts, bool) {
	var o volumeOpts
	if !volumeNameRe.MatchString(name) || name == "." || name == ".." {
		return o, false
	}
	b, err := ctx.Root.ReadFileLimit(path.Join(dataRoot, "volumes", name, "opts.json"), maxVolumeOpts)
	if err != nil || json.Unmarshal(b, &o) != nil {
		return o, false
	}
	return o, true
}

// binds reports whether the volume is a bind mount of a host directory
// ("o=bind,device=/srv/data", as compose files write it).
func (o volumeOpts) binds() bool {
	if !strings.HasPrefix(o.MountDevice, "/") {
		return false
	}
	for _, w := range strings.Split(o.MountOpts, ",") {
		if w = strings.TrimSpace(w); w == "bind" || w == "rbind" {
			return true
		}
	}
	return false
}

// hostSource returns the host path a bind mount really names and, when
// that is not the path as given, how it was given: "/proc/1/root" and a
// symbolic link to / are the host's /.
func hostSource(ctx *check.Context, src string) (string, string) {
	src = path.Clean(src)
	if m := procRootRe.FindStringSubmatch(src); m != nil {
		return path.Clean("/" + m[1]), "given as " + src
	}
	// A link counts only when it changes what the mount is: /bin for
	// /usr/bin or /var/run/docker.sock for /run/docker.sock stay as given.
	if r, err := ctx.Root.Resolve(src); err == nil && r != src && kind(r) != kind(src) {
		return r, "given as " + src + ", a link"
	}
	return src, ""
}

// kind sorts a host path into what mounting it means.
func kind(p string) string {
	switch {
	case p == "/":
		return "root"
	case socketPaths[p]:
		return "socket"
	case sensitive(p):
		return "sensitive"
	}
	return ""
}

// printable makes text from a record safe to show: control characters
// (terminal escape sequences, line breaks) become "?", and it is cut to max
// bytes.
func printable(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == utf8.RuneError || r == 0x2028 || r == 0x2029 || r == 0x202e {
			return '?'
		}
		return r
	}, s)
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
	chrootAny = regexp.MustCompile(`\bchroot\b`)
	nsenterRe = regexp.MustCompile(`\bnsenter\b[^\n;|&]*(?:\s-[A-Za-z]*t\s*1\b|\s--target[= ]1\b)`)
	// persistRe matches the places an intruder writes to from a container
	// to get back in as root on the host.
	persistRe = regexp.MustCompile(`authorized_keys|/spool/cron|/etc/cron|ld\.so\.preload|/etc/sudoers|/etc/shadow|/etc/passwd|/etc/systemd/system|rc\.local`)
	// diskMountRe is "mount /dev/sda1 /mnt": what a privileged container
	// does to reach the server's files when nothing was bind-mounted.
	diskMountRe = regexp.MustCompile(`\bmount\b[^\n;|&]*\s/dev/(?:sd|vd|xvd|hd|nvme|mmcblk|dm-|md|mapper/|disk/)`)
	// kernelHookRe matches the kernel settings that make the server run a
	// program of the container's choosing (the cgroup release_agent and
	// core_pattern escapes).
	kernelHookRe = regexp.MustCompile(`\brelease_agent\b|\bnotify_on_release\b|\buevent_helper\b|["']\|[^\n"']*["']\s*>\s*/proc/sys/kernel/core_pattern`)
	// engineRunRe matches a command that asks the container engine, over
	// its mounted control socket, for a container with host access.
	engineRunRe = regexp.MustCompile(`\b(?:docker|podman|nerdctl|ctr)\b[^\n]*\b(?:run|create)\b[^\n]*(?:--privileged\b|(?:\s-v|--volume)[= ]\s*["']?/:|--mount[= ]\S*(?:source|src)=/,|--pid[= ]host\b)|/containers/create\b`)
	// pipedB64Re is the part of heur's base64-exec rule that runs what was
	// decoded. The other part (echo <base64> | base64 -d > file) is how
	// some containers unpack a certificate or key given on the command
	// line, and is not enough on its own.
	pipedB64Re = regexp.MustCompile(`(?i)base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?((ba|da|z)?sh|python[0-9.]*|perl|php)\b|\b(exec|eval)\s*\(?\s*["'$(]*[^\n]*b64decode|eval\s*\(?\s*base64_decode`)

	// downloadRe finds "curl -o FILE" / "wget -O FILE" / "curl ... > FILE";
	// FILE is the first group.
	downloadRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n;|&]*?(?:\s-[A-Za-z]*[oO]|\s--output(?:-document)?|>)[= ]?\s*["']?([^\s"';&|>]+)`)
	bareIPRe   = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b|\b(?:curl|wget)\b[^\n;|&]*\s[0-9]{1,3}(?:\.[0-9]{1,3}){3}[:/]`)
)

// dropperRules are the heur rules that say "dropper or miner" on their own.
var dropperRules = map[string]bool{"download-exec": true, "download-tmp-exec": true, "reverse-shell": true, "miner": true}

// moreDroppers are dropper and miner command lines the shared rules of
// internal/heur do not match, as seen in containers started through an
// open Docker API.
var moreDroppers = []struct {
	name, desc string
	re         *regexp.Regexp
}{
	// "wget -qO- http://host/a | /bin/sh": the shell given with its path.
	{"download-exec", "downloads a script and runs it immediately",
		regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?/[^\s|;&]*/(?:ba|da|z|k)?sh\b`)},
	{"download-exec", "downloads a script and runs it immediately",
		regexp.MustCompile(`(?i)\bpython[0-9.]*\s+-c\b[^\n]*\b(?:urlopen|urlretrieve|requests\.get)\b[^\n]*\b(?:exec|os\.system|subprocess)\b|\bpython[0-9.]*\s+-c\b[^\n]*\b(?:exec|os\.system)\b[^\n]*\b(?:urlopen|urlretrieve|requests\.get)\b`)},
	{"tor-download", "downloads from a Tor hidden service",
		regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]*\b[a-z2-7]{16,56}\.onion\b`)},
	{"mining-pool", "connects to a cryptocurrency mining pool",
		regexp.MustCompile(`(?i)\b(?:supportxmr|nanopool|minexmr|moneroocean|hashvault|2miners|c3pool|f2pool|nicehash|herominers|unmineable|xmrpool|monerohash|dwarfpool|kryptex|minergate|ethermine|flexpool|zergpool|viabtc|antpool)\.[a-z]{2,6}\b`)},
	{"mining-wallet", "names a Monero wallet address, as miners do",
		regexp.MustCompile(`(?:^|[\s=:'"])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:$|[\s.'"+/:])`)},
}

// hit is one thing a command, health check or environment variable does.
type hit struct {
	rule, desc string
}

// scanText returns what the text does: droppers (a dropper or miner on
// their own) and others (unusual, not enough alone).
func scanText(text string) (droppers, others []hit) {
	if text == "" {
		return nil, nil
	}
	for _, h := range heur.Scan(text) {
		if h.Level != heur.Strong || (h.Rule == "reverse-shell" && portProbeOnly(text)) {
			continue
		}
		if dropperRules[h.Rule] || (h.Rule == "base64-exec" && pipedB64Re.MatchString(text)) {
			droppers = append(droppers, hit{h.Rule, h.Desc})
		} else {
			others = append(others, hit{h.Rule, h.Desc})
		}
	}
	for _, r := range moreDroppers {
		if r.re.MatchString(text) {
			droppers = append(droppers, hit{r.name, r.desc})
		}
	}
	if downloadsAndRuns(text) {
		if bareIPRe.MatchString(text) {
			droppers = append(droppers, hit{"download-run", "downloads a file from a bare IP address and runs it"})
		} else {
			others = append(others, hit{"download-run", "downloads a file and runs it"})
		}
	}
	return droppers, others
}

var (
	devTCPRe = regexp.MustCompile(`/dev/(?:tcp|udp)/[^/\s]+/[0-9]+`)
	// shellWiredRe matches a shell given the connection as its input:
	// "sh -i", "0>&1", "sh <&5", "while read l; do $l", "| sh".
	shellWiredRe = regexp.MustCompile(`(?:^|[\s/;(&|'"])(?:ba|da|z|k)?sh\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*i\b|(?:^|[^0-9])0\s*[<>]&\s*[0-9]+|(?:^|[\s/;(&|'"])(?:ba|da|z|k)?sh\s*[0-9]*<&\s*[0-9]+|\bdo\s+(?:eval\s+)?["']?\$|\|\s*(?:/\S*/)?(?:ba|da|z|k)?sh\b`)
)

// portProbeOnly reports whether the only thing in text that looks like a
// reverse shell is bash's /dev/tcp used to see if a port answers
// ("until (echo > /dev/tcp/db/5432); do sleep 1; done", a health check
// "bash -c '</dev/tcp/localhost/8080'"): no shell is connected to it.
func portProbeOnly(text string) bool {
	if !devTCPRe.MatchString(text) || shellWiredRe.MatchString(text) {
		return false
	}
	for _, h := range heur.Scan(devTCPRe.ReplaceAllString(text, "")) {
		if h.Rule == "reverse-shell" {
			return false
		}
	}
	return true
}

// downloadsAndRuns reports whether text saves a download to a file and
// then makes that file executable or runs it ("wget URL -O /x; chmod +x
// /x; /x", "curl -o i.sh URL; sh i.sh").
func downloadsAndRuns(text string) bool {
	for _, m := range downloadRe.FindAllStringSubmatchIndex(text, 8) {
		file := text[m[2]:m[3]]
		if strings.Contains(file, "://") {
			file = path.Base(file) // "curl -O URL" keeps the remote name
		}
		if file == "-" || file == "" || strings.HasPrefix(file, "/dev/") || strings.HasPrefix(file, "$") {
			continue
		}
		rest := text[m[1]:]
		q := regexp.QuoteMeta(file)
		ran, err := regexp.Compile(`(?:\bchmod\s+(?:[0-7]*[1357][0-7]*|[ugoa]*\+[rwXst]*x[rwXst]*)\s+(?:-\S+\s+)*|\b(?:ba|da|z|k)?sh\s+|\bpython[0-9.]*\s+|\bperl\s+|\bnohup\s+|\bexec\s+|(?:;|&&|\|\||&)\s*)["']?(?:\./)?` + q + `(?:$|["'\s;&|])`)
		if err == nil && ran.MatchString(rest) {
			return true
		}
	}
	return false
}

// describe joins what the hits say, each once.
func describe(hits []hit) string {
	var parts []string
	seen := map[string]bool{}
	for _, h := range hits {
		if !seen[h.desc] {
			seen[h.desc] = true
			parts = append(parts, h.desc)
		}
	}
	return strings.Join(parts, "; ")
}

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
	capAll, ptrace, sysAdmin := false, false, false
	for _, raw := range c.hc.CapAdd {
		k := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "CAP_")
		switch {
		case k == "ALL":
			capAll = true
			caps = append(caps, k)
		case dangerousCaps[k]:
			sysAdmin = sysAdmin || k == "SYS_ADMIN"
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

	// What it runs: the command, the health check (run inside the
	// container again and again) and what the environment hands to them.
	var why []string // what the texts do, in plain words, for the reason
	var rules []string
	note := func(what string, hs []hit) {
		if len(hs) == 0 {
			return
		}
		why = append(why, what+" "+describe(hs))
		for _, h := range hs {
			rules = append(rules, h.rule)
		}
	}
	dropper, other := scanText(c.cmd)
	note("its command", append(append([]hit(nil), dropper...), other...))
	hd, ho := scanText(c.health)
	note("its health check, which Docker runs inside it again and again,", append(append([]hit(nil), hd...), ho...))
	dropper, other = append(dropper, hd...), append(other, ho...)
	var envShown []string
	for _, kv := range c.env {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || val == "" {
			continue
		}
		if len(val) > maxEnvValue {
			val = val[:maxEnvValue]
		}
		// Only what is a dropper or miner on its own counts here: the
		// environment is data until something runs it.
		ed, _ := scanText(val)
		if len(ed) == 0 {
			continue
		}
		note("its environment variable "+name, ed)
		dropper = append(dropper, ed...)
		if len(envShown) < 4 {
			envShown = append(envShown, heur.Truncate(redact(name+"="+val), 160))
		}
	}

	script := c.cmd + "\n" + c.health
	var escape []string
	if m := chrootRe.FindStringSubmatch(script); m != nil && chrootsHost(rootDst, path.Clean(m[1]), fullPower) {
		escape = append(escape, "its command changes into the server's own file system (chroot "+path.Clean(m[1])+")")
	} else if rootRW && chrootAny.MatchString(script) {
		escape = append(escape, "its command uses chroot while the server's whole file system is mounted writable, which is how a container becomes a root shell on the server")
	}
	if (rootRW || len(hostRW) > 0) && persistRe.MatchString(script) {
		escape = append(escape, "its command names a place used to get back in as root (cron, SSH keys, accounts) while the server's files are mounted writable")
	}
	if pidHost && (fullPower || len(caps) > 0) && nsenterRe.MatchString(script) {
		escape = append(escape, "its command enters the server's own namespaces (nsenter into PID 1), which is a root shell on the server")
	}
	if (fullPower || sysAdmin || len(c.disks) > 0) && diskMountRe.MatchString(script) {
		escape = append(escape, "its command mounts a disk of the server, which gives it every file without a bind mount")
	}
	if (fullPower || len(caps) > 0) && kernelHookRe.MatchString(script) {
		escape = append(escape, "its command sets a kernel hook (release_agent, core_pattern) that makes the server run a program outside the container")
	}
	if len(socks) > 0 && engineRunRe.MatchString(script) {
		escape = append(escape, "its command uses the mounted control socket to start another container with access to the server")
	}

	// What it holds.
	var holds []string
	if rootRW {
		holds = append(holds, "the server's whole file system mounted read-write")
	}
	seenHold := map[string]bool{}
	hold := func(h string) {
		if !seenHold[h] && len(seenHold) < 12 {
			seenHold[h] = true
			holds = append(holds, h)
		}
	}
	for _, m := range hostRW {
		hold("host " + m.src + " mounted read-write")
	}
	for _, m := range socks {
		if strings.HasSuffix(m.src, ".sock") {
			hold("the container engine's control socket " + m.src + " mounted")
		} else {
			hold("host " + m.src + " (which holds the container engine's control socket) mounted")
		}
	}
	holds = append(holds, c.disks...)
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
	case "", "no":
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
	if len(c.disks) > 0 {
		ev["disks"] = strings.Join(c.disks, "; ")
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
	if c.health != "" && (len(hd)+len(ho) > 0 || len(escape) > 0) {
		ev["healthcheck"] = heur.Truncate(redact(c.health), 240)
	}
	if len(envShown) > 0 {
		ev["environment"] = strings.Join(envShown, "; ")
	}
	if c.compose != "" {
		ev["compose_project"] = heur.Truncate(c.compose, 160)
	}
	if len(rules) > 0 {
		ev["rules"] = strings.Join(dedupe(rules), ", ")
	}

	f := check.Finding{
		Severity: sev,
		Key:      "container:" + c.name,
		Path:     c.file,
		Evidence: ev,
		Verify:   c.verify(ctx),
		Fingerprint: check.HashString(c.image, c.cmd, c.health, strings.Join(holds, "|"), strings.Join(envShown, "|"), c.restart,
			strconv.FormatBool(rootRO), strconv.FormatBool(pidHost)),
	}
	for k, v := range ev {
		ev[k] = printable(v, 2000)
	}
	for i := range why {
		why[i] = printable(why[i], 600)
	}
	again := ""
	if persists {
		again = " Its restart policy (" + c.restart + ") starts it again after every reboot."
	}
	switch sev {
	case check.Suspicious:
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
			f.Reason = upperFirst(strings.Join(why, "; ")) + ". Containers started by intruders often do this, although on its own it does not prove anything." + again
			f.Benign = "Some images unpack a certificate or key given on the command line, preload a library on purpose, or fetch a tool when they start. If you know this container, accept the finding."
			break
		}
		f.Title = who + " has root-level power over this server: " + summary(holds)
		f.Reason = "A container is normally shut off from the server it runs on. This one is not: " + reviewWhy(rootRW, hostRW, socks, c.disks, privileged, caps, why) + again +
			" Whoever controls the container (or breaks into the software in it) controls the server, and intruders create exactly such containers to get out of Docker."
		var normal []string
		if len(socks) > 0 {
			normal = append(normal, "Tools that manage the server's containers mount the Docker socket: Portainer, Watchtower, Traefik, nginx-proxy, CI runners (GitLab Runner, Jenkins) and backup tools.")
		}
		if privileged || len(caps) > 0 {
			normal = append(normal, "Monitoring agents (cAdvisor, Netdata, Falco) run privileged or with extra capabilities; WireGuard containers add SYS_MODULE; headless Chrome and FUSE mounts add SYS_ADMIN.")
		}
		if len(c.disks) > 0 {
			normal = append(normal, "Disk health tools (smartctl exporters, Scrutiny) and storage software are given the disks.")
		}
		if rootRW || len(hostRW) > 0 {
			normal = append(normal, "Few tools need the server's own system directories writable: backup and configuration agents, or an administrator's rescue container that was never removed.")
		}
		f.Benign = strings.Join(normal, " ") + " If you know this container and where its image comes from, accept the finding."
	default:
		f.Title = who + " can read the server's whole file system (/ mounted read-only)"
		f.Reason = "The container sees every file of the server, including password hashes and private keys, but cannot change them."
		f.Benign = "Monitoring agents (node-exporter, cAdvisor, Netdata) mount / read-only to measure disks."
	}
	return f, true
}

// reviewWhy explains in plain words what each kind of access means.
func reviewWhy(rootRW bool, hostRW, socks []mount, disks []string, privileged bool, caps []string, does []string) string {
	var s []string
	if rootRW {
		s = append(s, "it can change every file of the server (the host's / is mounted read-write), for example add a cron job or an SSH key for root")
	}
	if len(hostRW) > 0 {
		var p []string
		for _, m := range hostRW {
			p = append(p, m.src)
		}
		if p = dedupe(p); len(p) > 6 {
			p = append(p[:6], "…")
		}
		s = append(s, "it can change "+strings.Join(p, ", ")+" of the server, where programs, accounts, scheduled jobs or keys that root uses live")
	}
	if len(socks) > 0 {
		s = append(s, "it can give orders to the container engine through its control socket (also when mounted read-only), and so start another container with the whole disk mounted")
	}
	if len(disks) > 0 {
		s = append(s, "it was given a disk of the server as a device ("+strings.Join(disks, "; ")+"), which can be read and written directly, past all file permissions")
	}
	if privileged {
		s = append(s, "it runs in privileged mode, with every kernel permission and access to the server's disks and devices")
	}
	if len(caps) > 0 {
		s = append(s, "it was given kernel permissions ("+strings.Join(caps, ", ")+") that allow leaving the container")
	}
	s = append(s, does...)
	return strings.Join(s, "; ") + "."
}

func dedupe(v []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range v {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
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

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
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
	return "sudo cat " + check.Quote(path.Join(dir, "config.v2.json")) + " " + check.Quote(path.Join(dir, "hostconfig.json"))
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
