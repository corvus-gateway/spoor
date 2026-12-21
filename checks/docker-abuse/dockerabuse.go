// Package dockerabuse implements the "docker-abuse" check: a Docker API
// that is open to the network, containers that hold the host (the host's
// file system mounted read-write, the Docker socket, privileged mode) or
// run a dropper or miner command, and the accounts in the docker group.
//
// An exposed Docker API is one of the most used ways into Linux servers
// (TeamTNT, Kinsing, Commando Cat and the Docker API cryptojacking
// campaigns): whoever reaches it starts a container that mounts the host's
// "/" and writes a cron job or an SSH key, or simply runs a miner image.
//
// The check only reads files: /etc/docker/daemon.json, the docker.service
// and docker.socket units, dockerd's command line, the per-container
// config.v2.json and hostconfig.json under Docker's data directory, and the
// opts.json of local volumes (a volume can be a bind mount of /). It
// never talks to the Docker socket or API and never runs docker, so it
// works on an offline disk (--root) and cannot disturb running containers.
package dockerabuse

import (
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

func init() { check.Register(Check{}) }

// Check is the "docker-abuse" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "docker-abuse",
		Title:  "Docker API exposure and containers that hold the host",
		Attack: []string{"T1610", "T1611", "T1133"},
		Tier:   check.TierFile,
		Watch: []string{"/etc/docker", "/etc/docker/daemon.json", "/var/lib/docker/containers",
			"/etc/systemd/system/docker.service", "/etc/systemd/system/docker.service.d",
			"/etc/systemd/system/docker.socket", "/etc/systemd/system/docker.socket.d", "/etc/group"},
		NeedsProc: false,
	}
}

// Run reads Docker's configuration and container records.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	d := readDaemon(ctx)
	out := d.findings()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out = append(out, containerFindings(ctx, d.dataRoots())...)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if f, ok := dockerGroup(ctx); ok {
		out = append(out, f)
	}
	return out, nil
}

// humanUIDMin is the first uid distributions give to accounts of people;
// 65534 is "nobody".
const (
	humanUIDMin = 1000
	nobodyUID   = 65534
)

// dockerGroup lists the accounts of people in the "docker" group. Being in
// that group is the same as being root (docker run -v /:/host), which is
// how Docker is normally used, so this is a listing, not a judgement: the
// watcher reports when the list changes.
func dockerGroup(ctx *check.Context) (check.Finding, bool) {
	groups, err := ctx.Root.Groups()
	if err != nil {
		return check.Finding{}, false
	}
	gid := -1
	in := map[string]bool{}
	for _, g := range groups {
		if g.Name != "docker" {
			continue
		}
		gid = g.GID
		for _, m := range g.Members {
			in[m] = true
		}
	}
	if gid < 0 {
		return check.Finding{}, false
	}
	users, err := ctx.Root.Users()
	if err != nil {
		return check.Finding{}, false
	}
	var people, services []string
	seen := map[string]bool{}
	for _, u := range users {
		if seen[u.Name] || u.UID == 0 || (!in[u.Name] && u.GID != gid) {
			continue
		}
		seen[u.Name] = true
		if u.UID >= humanUIDMin && u.UID != nobodyUID {
			people = append(people, u.Name)
		} else {
			services = append(services, u.Name)
		}
	}
	if len(people) == 0 {
		return check.Finding{}, false
	}
	sort.Strings(people)
	sort.Strings(services)
	ev := map[string]string{"group": "docker", "members": strings.Join(people, ", ")}
	if len(services) > 0 {
		ev["service_accounts"] = strings.Join(services, ", ")
	}
	return check.Finding{
		Severity: check.Info,
		Key:      "group:docker",
		Title:    "Accounts in the docker group (as powerful as root): " + strings.Join(people, ", "),
		Reason: "Whoever may use Docker can start a container with the server's whole disk mounted and so read and change every file: " +
			"membership of the docker group is root access without a password. An intruder who gets into one of these accounts is root; adding an account to this group is also a quiet way to keep root access.",
		Verify:      "getent group docker",
		Benign:      "This is how Docker is normally set up for the people who administer the server. Check that every listed account is someone who should be root.",
		Path:        "/etc/group",
		Evidence:    ev,
		Fingerprint: check.HashString(people...),
	}, true
}
