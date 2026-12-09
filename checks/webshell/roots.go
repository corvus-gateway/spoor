package webshell

import (
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// fixedRoots are the usual web roots of Debian, Ubuntu and Red Hat style
// systems.
var fixedRoots = []string{"/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"}

// rootGlobs are Tomcat application directories.
var rootGlobs = []string{"/var/lib/tomcat*/webapps", "/opt/tomcat*/webapps", "/usr/share/tomcat*/webapps"}

// configDirs hold web server configuration whose root, alias and
// DocumentRoot directives name more web roots.
var configDirs = []string{"/etc/nginx", "/etc/apache2", "/etc/httpd"}

var (
	// nginxRe matches "root /path;" and "alias /path;".
	nginxRe = regexp.MustCompile(`(?m)(?:^|[{;])[ \t]*(?:root|alias)[ \t]+["']?(/[^;"'\s]*)["']?[ \t]*;`)
	// apacheRe matches DocumentRoot and the target of Alias/ScriptAlias.
	apacheRe = regexp.MustCompile(`(?mi)^[ \t]*(DocumentRoot[ \t]+|(?:Script)?Alias[ \t]+\S+[ \t]+)["']?(/[^"'\s]*)["']?`)
)

// tooBroad are directories never walked as a web root, even when a
// configuration names them: they hold the whole system.
var tooBroad = map[string]bool{"/": true, "/usr": true, "/usr/share": true, "/usr/lib": true, "/usr/local": true, "/usr/local/share": true, "/var": true, "/var/lib": true, "/etc": true, "/home": true, "/opt": true, "/srv": true, "/root": true, "/tmp": true, "/bin": true, "/sbin": true, "/lib": true, "/boot": true, "/proc": true, "/sys": true, "/dev": true, "/run": true}

// webRoots returns the web roots of the scanned system (canonical,
// existing directories, none inside another) and the configured CGI
// directories (every script in them runs as a program).
func webRoots(ctx *check.Context) (roots, cgiDirs []string) {
	cand := append([]string(nil), fixedRoots...)
	for _, g := range rootGlobs {
		ms, _ := ctx.Root.Glob(g)
		cand = append(cand, ms...)
	}
	conf := configRoots(ctx)
	for _, d := range conf {
		cand = append(cand, d.path)
	}
	canon := func(c string) string {
		g, err := ctx.Root.Resolve(c)
		if err != nil || tooBroad[g] {
			return ""
		}
		st, err := ctx.Root.Stat(g)
		if err != nil || !st.IsDir() {
			return ""
		}
		return g
	}
	for _, d := range conf {
		if g := canon(d.path); g != "" && d.cgi {
			cgiDirs = append(cgiDirs, g)
		}
	}
	set := map[string]bool{}
	for _, c := range cand {
		if g := canon(c); g != "" {
			set[g] = true
		}
	}
	var all []string
	for r := range set {
		all = append(all, r)
	}
	sort.Strings(all)
	for _, r := range all {
		if len(roots) > 0 && within(r, roots[len(roots)-1]) {
			continue
		}
		roots = append(roots, r)
	}
	return roots, cgiDirs
}

// within reports whether p is dir or below it.
func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// confDir is a directory named in a web server configuration.
type confDir struct {
	path string
	cgi  bool // ScriptAlias target
}

// configRoots parses web server configuration files for directories.
func configRoots(ctx *check.Context) []confDir {
	var out []confDir
	for _, d := range configDirs {
		apache := !strings.HasSuffix(d, "nginx")
		n := 0
		_ = ctx.Root.Walk(d, sysview.WalkOptions{MaxDepth: 4}, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return nil
			}
			n++
			if n > 2000 || ctx.Err() != nil {
				return fs.SkipAll
			}
			// Follow links (sites-enabled entries are links), but read only
			// regular files.
			b, err := ctx.Root.ReadFileLimit(p, 1<<20)
			if err != nil {
				return nil
			}
			out = append(out, parseRoots(string(b), apache)...)
			return nil
		})
	}
	return out
}

// parseRoots extracts directories from an nginx (apache=false) or Apache
// configuration. Values with variables are ignored.
func parseRoots(conf string, apache bool) []confDir {
	re := nginxRe
	if apache {
		re = apacheRe
	}
	var out []confDir
	for _, m := range re.FindAllStringSubmatch(stripComments(conf), -1) {
		v := m[len(m)-1]
		if v == "" || strings.ContainsAny(v, "$%*") {
			continue
		}
		cgi := apache && strings.HasPrefix(strings.ToLower(strings.TrimSpace(m[1])), "scriptalias")
		out = append(out, confDir{path: path.Clean(v), cgi: cgi})
	}
	return out
}

// stripComments removes "#" comments that start a line or follow
// whitespace.
func stripComments(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		t := strings.TrimLeft(l, " \t")
		if strings.HasPrefix(t, "#") {
			lines[i] = ""
			continue
		}
		if j := strings.Index(l, " #"); j >= 0 {
			lines[i] = l[:j]
		}
	}
	return strings.Join(lines, "\n")
}
