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

// pathEvidence are the evidence keys whose value is the path of the object
// a finding is about, or of the file it leads to (the target of a link, the
// program a unit starts). Values that are not a single absolute path ("yes",
// a relative link target, a path followed by a remark) are ignored.
var pathEvidence = []string{"path", "resolves_to", "link_target", "file", "program", "exe", "library", "script"}

// pidEvidence are the evidence keys that hold process IDs, one or a list
// separated by commas.
var pidEvidence = []string{"pid", "pids"}

// objects returns the names of the objects f is about, each with a prefix
// for its kind ("path:/dev/shm/x", "pid:4242", "unit:x.service").
func objects(f *check.Finding) []string {
	var out []string
	add := func(k string) {
		for _, o := range out {
			if o == k {
				return
			}
		}
		out = append(out, k)
	}
	addPath := func(p string) {
		// "/" is every file's ancestor, not an object of its own
		if strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\n\x00") {
			if p = path.Clean(p); p != "/" {
				add("path:" + p)
			}
		}
	}
	addPath(f.Path)
	if f.PID > 0 {
		add("pid:" + strconv.Itoa(f.PID))
	}
	for _, k := range pathEvidence {
		addPath(f.Evidence[k])
	}
	for _, k := range pidEvidence {
		for _, s := range strings.Split(f.Evidence[k], ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
				add("pid:" + strconv.Itoa(n))
			}
		}
	}
	if u := strings.TrimSpace(f.Evidence["unit"]); u != "" {
		add("unit:" + u)
	}
	return out
}

// Relate fills Related of every finding in r.Findings with the IDs of the
// findings of other checks that concern the same object, in the order of
// r.Findings (worst first). Accepted findings are hidden, so they are neither
// linked nor linked to. Relate changes nothing else: IDs, keys, grades,
// order and counts stay as they are. Call it again after r.Findings changed
// (the baseline was applied).
func (r *Result) Relate() {
	relate(r.Findings)
	for i := range r.Accepted {
		r.Accepted[i].Related = nil
	}
}

func relate(fs []check.Finding) {
	by := map[string][]int{}
	for i := range fs {
		for _, o := range objects(&fs[i]) {
			by[o] = append(by[o], i)
		}
	}
	rel := make([]map[int]bool, len(fs))
	for _, idx := range by {
		for _, i := range idx {
			for _, j := range idx {
				if fs[i].Check == fs[j].Check || fs[i].ID == fs[j].ID {
					continue
				}
				if rel[i] == nil {
					rel[i] = map[int]bool{}
				}
				rel[i][j] = true
			}
		}
	}
	for i := range fs {
		// a fresh slice every time: copies of the finding made earlier
		// (the saved scan) keep theirs
		fs[i].Related = nil
		if len(rel[i]) == 0 {
			continue
		}
		js := make([]int, 0, len(rel[i]))
		for j := range rel[i] {
			js = append(js, j)
		}
		sort.Ints(js)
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
// finding without relatives in fs is a group of its own. The report uses it
// to keep related findings together and to say how many separate things
// the findings are about.
func Objects(fs []check.Finding) (group []int, n int) {
	at := make(map[string]int, len(fs))
	for i, f := range fs {
		at[f.ID] = i
	}
	group = make([]int, len(fs))
	for i := range group {
		group[i] = -1
	}
	for i := range fs {
		if group[i] >= 0 {
			continue
		}
		group[i] = n
		for todo := []int{i}; len(todo) > 0; {
			k := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			for _, id := range fs[k].Related {
				if j, ok := at[id]; ok && group[j] < 0 {
					group[j] = n
					todo = append(todo, j)
				}
			}
		}
		n++
	}
	return group, n
}
