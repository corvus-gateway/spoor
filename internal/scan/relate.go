package scan

import (
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
)

// With many checks, one planted file is often reported several times: a
// program in /dev/shm by temp-files, file-attrs and known-malware, a crontab
// written through Redis by redis-abuse and cron. Relate links such findings
// so the report can say that they are about one thing.
//
// Two findings are related when they come from different checks and name
// the same object. What a finding names is taken only from fields checks
// fill on purpose, never from titles or reasons:
//
//   - Path, and the evidence values listed in pathEvidence when they are an
//     absolute path (cleaned: "/tmp//x/" and "/tmp/x" are one file);
//   - PID, and the process IDs in the evidence values "pid" and "pids";
//   - the evidence value "unit" (a systemd unit name).
//
// A directory and a file inside it are different objects, and so are two
// files in one directory. Findings of the same check are not linked to each
// other: several rules in one sudoers file are several things to look at,
// and the report already prints them next to each other.
//
// Two processes are two objects even when they run the same program: a web
// application and a script talking to a mining pool are not one thing
// because both are /usr/bin/python3. So two findings that each name their
// processes, with no process in common, are not linked through a path. A
// finding about the program file itself (it is in /dev/shm, others can
// change it) names no process and is linked to both.
//
// What the fields hold comes from the scanned server, so the work and the
// result are bounded: a finding names at most MaxRelated others, the worst
// first. Only when an object has more findings than that can a link be
// one-way (a crontab with 5000 hostile lines: every line names the Redis
// finding about the file, the Redis finding names the first 64 lines).

// MaxRelated bounds the findings one finding names in Related.
const MaxRelated = 64

// pathEvidence are the evidence keys whose value is the path of the object
// a finding is about, or of the file it leads to (the target of a link, the
// program a unit starts). Values that are not a single absolute path ("yes",
// a relative link target, a path followed by a remark) are ignored.
var pathEvidence = []string{"path", "resolves_to", "link_target", "file", "program", "exe", "library", "script"}

// pidEvidence are the evidence keys that hold process IDs, one or a list
// separated by commas.
var pidEvidence = []string{"pid", "pids"}

// names is what a finding is about: the objects (each with a prefix for its
// kind: "path:/dev/shm/x", "pid:4242", "unit:x.service") and, apart, the
// processes it names.
type names struct {
	objects []string
	pids    []int
	// allPIDs is false when a list of process IDs was cut ("1, 2, …"), so
	// the finding may be about processes it does not name
	allPIDs bool
}

// maxPIDs bounds the process IDs read from one finding; checks cut their
// lists far below it.
const maxPIDs = 64

// maxLook bounds how far relate looks through the findings of one object
// for a finding whose shared list did not serve it.
const maxLook = 4096

func objects(f *check.Finding) names {
	n := names{allPIDs: true}
	add := func(k string) {
		for _, o := range n.objects {
			if o == k {
				return
			}
		}
		n.objects = append(n.objects, k)
	}
	addPath := func(p string) {
		// "/" is every file's ancestor, not an object of its own
		if strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\n\x00") {
			if p = path.Clean(p); p != "/" {
				add("path:" + p)
			}
		}
	}
	addPID := func(pid int) {
		for _, p := range n.pids {
			if p == pid {
				return
			}
		}
		if len(n.pids) == maxPIDs {
			n.allPIDs = false
			return
		}
		n.pids = append(n.pids, pid)
		add("pid:" + strconv.Itoa(pid))
	}
	addPath(f.Path)
	if f.PID > 0 {
		addPID(f.PID)
	}
	for _, k := range pathEvidence {
		addPath(f.Evidence[k])
	}
	for _, k := range pidEvidence {
		v := strings.TrimSpace(f.Evidence[k])
		if v == "" {
			continue
		}
		for _, s := range strings.Split(v, ",") {
			if pid, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && pid > 0 {
				addPID(pid)
			} else {
				n.allPIDs = false
			}
		}
	}
	if u := strings.TrimSpace(f.Evidence["unit"]); u != "" && !strings.ContainsAny(u, "\n\x00") {
		add("unit:" + u)
	}
	return n
}

// otherProcesses reports whether a and b each name their processes in full
// and have none in common.
func otherProcesses(a, b *names) bool {
	if len(a.pids) == 0 || len(b.pids) == 0 || !a.allPIDs || !b.allPIDs {
		return false
	}
	for _, p := range a.pids {
		for _, q := range b.pids {
			if p == q {
				return false
			}
		}
	}
	return true
}

// Relate fills Related of every finding in r.Findings with the IDs of the
// findings of other checks that concern the same object, in the order of
// r.Findings (worst first), at most MaxRelated. Accepted findings are
// hidden, so they are neither linked nor linked to. Relate changes nothing
// else: IDs, keys, grades, order and counts stay as they are. Call it again
// after r.Findings changed (the baseline was applied).
func (r *Result) Relate() {
	relate(r.Findings)
	for i := range r.Accepted {
		r.Accepted[i].Related = nil
	}
}

func relate(fs []check.Finding) {
	ns := make([]names, len(fs))
	by := map[string][]int{} // object -> findings that name it, in order
	for i := range fs {
		ns[i] = objects(&fs[i])
		for _, o := range ns[i].objects {
			by[o] = append(by[o], i)
		}
	}
	// For every object and every check with a finding about it: the first
	// findings of other checks. All findings of that check share the list
	// (less the ones about another process), so a file that thousands of
	// findings name costs its length per check, not its square.
	type list struct {
		idx  []int
		more bool // the object has further findings of other checks
	}
	others := map[string]map[string]*list{}
	firstOthers := func(o, chk string) *list {
		m := others[o]
		if m == nil {
			m = map[string]*list{}
			others[o] = m
		}
		l := m[chk]
		if l == nil {
			l = &list{}
			for _, j := range by[o] {
				if fs[j].Check == chk {
					continue
				}
				if len(l.idx) == 2*MaxRelated {
					l.more = true
					break
				}
				l.idx = append(l.idx, j)
			}
			m[chk] = l
		}
		return l
	}
	for i := range fs {
		// a fresh slice every time: copies of the finding made earlier
		// (the saved scan) keep theirs
		fs[i].Related = nil
		var js []int
		seen := map[int]bool{}
		take := func(o string, j int) {
			if j == i || seen[j] || fs[j].Check == fs[i].Check || fs[j].ID == fs[i].ID {
				return
			}
			if strings.HasPrefix(o, "path:") && otherProcesses(&ns[i], &ns[j]) {
				return
			}
			seen[j] = true
			js = append(js, j)
		}
		for _, o := range ns[i].objects {
			if len(by[o]) < 2 {
				continue
			}
			l := firstOthers(o, fs[i].Check)
			before := len(js)
			for _, j := range l.idx {
				take(o, j)
			}
			// the shared list was cut and this finding dropped entries of
			// it (other processes): look further for its own
			if l.more && len(js)-before < MaxRelated {
				for k, j := range by[o] {
					if len(js)-before >= MaxRelated || k == maxLook {
						break
					}
					take(o, j)
				}
			}
		}
		if len(js) == 0 {
			continue
		}
		sort.Ints(js)
		if len(js) > MaxRelated {
			js = js[:MaxRelated]
		}
		ids := make([]string, len(js))
		for k, j := range js {
			ids[k] = fs[j].ID
		}
		fs[i].Related = ids
	}
}

// Objects groups findings that are linked through Related, directly or over
// other findings in fs, and returns for each finding the number of its
// group (numbered from 0 in the order of fs) and the number of groups. A
// finding without relatives in fs is a group of its own. A link counts in
// either direction (Related is cut at MaxRelated, so one side may lack it).
// The report uses it to keep related findings together and to say how many
// separate things the findings are about.
func Objects(fs []check.Finding) (group []int, n int) {
	at := make(map[string]int, len(fs))
	for i, f := range fs {
		at[f.ID] = i
	}
	parent := make([]int, len(fs))
	for i := range parent {
		parent[i] = i
	}
	root := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	for i := range fs {
		for _, id := range fs[i].Related {
			if j, ok := at[id]; ok {
				// the smaller index stays the root: groups are numbered
				// by their first finding
				a, b := root(i), root(j)
				if a < b {
					parent[b] = a
				} else if b < a {
					parent[a] = b
				}
			}
		}
	}
	group = make([]int, len(fs))
	num := make(map[int]int)
	for i := range fs {
		r := root(i)
		g, ok := num[r]
		if !ok {
			g = n
			num[r] = g
			n++
		}
		group[i] = g
	}
	return group, n
}
