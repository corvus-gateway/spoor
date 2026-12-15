package pam

import "strings"

// Referenced returns what a PAM configuration file makes login services
// load or run: module paths as written (absolute or bare names), and the
// programs and scripts of pam_exec rules. Included files are not followed.
func Referenced(file string, b []byte) (modules, programs []string) {
	for _, e := range parse(file, b, strings.HasSuffix(file, "/pam.conf")) {
		if e.include != "" || e.typ == "" {
			continue
		}
		modules = append(modules, e.module)
		if strings.TrimSuffix(pathBase(e.module), ".so") == "pam_exec" {
			prog, script, _ := execProgram(e.args)
			for _, p := range []string{prog, script} {
				if p != "" {
					programs = append(programs, p)
				}
			}
		}
	}
	return modules, programs
}

func pathBase(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// ConfDirs are the directories holding per-service PAM files.
func ConfDirs() []string { return append([]string(nil), confDirs...) }
