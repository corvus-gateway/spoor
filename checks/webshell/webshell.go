// Package webshell implements the "webshell" check: web shells in web
// roots.
//
// A web shell is a small script an intruder uploads to a web server (often
// through a vulnerable plugin or upload form) that runs commands or code
// sent in web requests. This check walks the web roots (fixed locations
// plus the root, alias and DocumentRoot directories named in the nginx and
// Apache configuration), reads server-side scripts (PHP, JSP, CGI) and
// looks for code that hands request input to eval or a system command, for
// well-known web shell names, and for PHP files in upload directories.
// Files a package installed and that are unchanged are skipped.
package webshell

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "webshell" check.
type Check struct{}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:        "webshell",
		Title:     "Web shells in web roots",
		Attack:    []string{"T1505.003"},
		Tier:      check.TierDaily,
		Watch:     nil,
		NeedsProc: false,
	}
}

const (
	// maxRead is how much of each file is examined.
	maxRead = 1 << 20
	// maxDepth limits how deep web roots are walked.
	maxDepth = 15
	// maxEntries caps the directory entries visited per web root.
	maxEntries = 300000
	// maxScripts caps the script files examined in total.
	maxScripts = 100000
	// maxFindings caps the findings reported.
	maxFindings = 200
)

// phpExt are extensions the PHP interpreter runs in common configurations.
var phpExt = map[string]bool{".php": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true, ".php8": true, ".phtml": true, ".phar": true, ".pht": true}

// cgiExt are script extensions examined inside cgi-bin directories.
var cgiExt = map[string]bool{".pl": true, ".py": true, ".sh": true, ".cgi": true, ".rb": true}

// skipDirs are directories of version control data and JavaScript
// packages, which a web server does not execute as server-side scripts.
var skipDirs = map[string]bool{".git": true, ".svn": true, ".hg": true, "node_modules": true}

// userIniWhere names a per-directory PHP settings file in the texts.
const userIniWhere = ".user.ini file in the web root"

// job is one file to examine.
type job struct {
	path string
	lang lang
}

// run is the state of one Run.
type run struct {
	ctx      *check.Context
	cgiDirs  []string
	mu       sync.Mutex
	out      []check.Finding
	examined int
	// userIni holds other names PHP reads per-directory settings from
	// (the user_ini.filename setting). Filled before the web roots are
	// walked, only read after.
	userIni map[string]bool
}

// Run walks the web roots and examines their scripts.
func (Check) Run(ctx *check.Context) ([]check.Finding, error) {
	roots, cgiDirs := webRoots(ctx)
	r := &run{ctx: ctx, cgiDirs: cgiDirs}
	// PHP settings that run a file on every page are read whether or not
	// a web root was found.
	r.phpConfig()
	if len(roots) == 0 {
		return r.out, ctx.Err()
	}
	workers := ctx.Workers
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan job, 256)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() == nil {
					r.examine(j)
				}
			}
		}()
	}
	scripts := 0
	for _, root := range roots {
		if ctx.Err() != nil || scripts >= maxScripts {
			break
		}
		scripts += r.walk(root, scripts, jobs)
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if scripts >= maxScripts {
		ctx.Note("webshell: stopped after %d script files", maxScripts)
	}
	ctx.Note("webshell: examined %d script files in %s", r.examined, strings.Join(roots, ", "))
	sort.Slice(r.out, func(i, k int) bool {
		if r.out[i].Severity != r.out[k].Severity {
			return r.out[i].Severity > r.out[k].Severity
		}
		return r.out[i].Path < r.out[k].Path
	})
	if len(r.out) > maxFindings {
		ctx.Note("webshell: %d findings, only the first %d are reported", len(r.out), maxFindings)
		r.out = r.out[:maxFindings]
	}
	return r.out, nil
}

// walk queues the script files below root and returns how many it queued.
func (r *run) walk(root string, already int, jobs chan<- job) int {
	base := strings.Count(root, "/")
	if root == "/" {
		base = 0
	}
	entries, queued := 0, 0
	_ = r.ctx.Root.Walk(root, sysview.WalkOptions{SameDevice: false, Skip: sysview.DefaultSkip}, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		entries++
		if entries > maxEntries {
			r.ctx.Note("webshell: stopped after %d entries in %s", maxEntries, root)
			return fs.SkipAll
		}
		if entries%512 == 0 && r.ctx.Err() != nil {
			return fs.SkipAll
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.Count(p, "/")-base >= maxDepth) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		l, ok := classify(p, r.inCGIDir(p))
		if r.userIni[d.Name()] {
			l, ok = langUserIni, true
		}
		if !ok {
			return nil
		}
		if already+queued >= maxScripts {
			return fs.SkipAll
		}
		select {
		case jobs <- job{path: p, lang: l}:
			queued++
		case <-r.ctx.Done():
			return fs.SkipAll
		}
		return nil
	})
	return queued
}

// inCGIDir reports whether p is in a configured CGI directory.
func (r *run) inCGIDir(p string) bool {
	for _, d := range r.cgiDirs {
		if within(p, d) {
			return true
		}
	}
	return false
}

// classify decides from the name whether a file is a server-side script
// and which kind. cgi is true inside a configured CGI directory. ".inc"
// files are PHP only if they contain a PHP open tag (checked when reading).
func classify(p string, cgi bool) (lang, bool) {
	ext := strings.ToLower(path.Ext(p))
	switch {
	case path.Base(p) == ".htaccess":
		return langHtaccess, true
	case path.Base(p) == ".user.ini":
		return langUserIni, true
	case phpExt[ext] || ext == ".inc":
		return langPHP, true
	case ext == ".jsp" || ext == ".jspx":
		return langJSP, true
	case ext == ".cgi":
		return langCGI, true
	case cgiExt[ext] && (cgi || inCGIBin(p)):
		return langCGI, true
	}
	return 0, false
}

// inCGIBin reports whether p is inside a cgi-bin directory.
func inCGIBin(p string) bool {
	for _, c := range strings.Split(path.Dir(p), "/") {
		if strings.EqualFold(c, "cgi-bin") {
			return true
		}
	}
	return false
}

// uploadDir returns the upload-like directory a path is in, or "".
// Directory names are matched case-sensitively: PHP libraries keep classes
// in capitalized directories ("Upload/"), while sites store uploads in
// lowercase ones. Third-party libraries (vendor/) are not upload
// directories.
func uploadDir(p string) string {
	parts := strings.Split(path.Dir(p), "/")
	for _, c := range parts {
		if c == "vendor" {
			return ""
		}
	}
	for i, c := range parts {
		switch c {
		case "uploads", "upload":
			return strings.Join(parts[:i+1], "/")
		case "images":
			// Source trees name code directories after features
			// ("src/images/Application/" in Yoast SEO); a capitalized
			// directory below marks such a PSR-4 code tree.
			if !capitalizedBelow(parts[i+1:]) {
				return strings.Join(parts[:i+1], "/")
			}
		case "files":
			// Drupal: sites/<site>/files
			if i >= 2 && parts[i-2] == "sites" {
				return strings.Join(parts[:i+1], "/")
			}
		}
	}
	return ""
}

// capitalizedBelow reports whether a directory name starts with an
// upper-case letter.
func capitalizedBelow(dirs []string) bool {
	for _, d := range dirs {
		if d != "" && d[0] >= 'A' && d[0] <= 'Z' {
			return true
		}
	}
	return false
}

// examine reads and analyses one file.
func (r *run) examine(j job) {
	if r.ctx.Pkg.Known() {
		if res := r.ctx.Pkg.Verify(j.path); res.Status == pkgdb.Match {
			return // installed by a package and unchanged
		}
	}
	f, err := r.ctx.Root.Open(j.path)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		return
	}
	r.mu.Lock()
	r.examined++
	r.mu.Unlock()
	ext := strings.ToLower(path.Ext(j.path))
	if ext == ".inc" && !strings.Contains(strings.ToLower(string(b)), "<?php") {
		return
	}
	switch j.lang {
	case langHtaccess:
		r.htaccess(j.path, b, st)
		if text, ok := r.settingsText(j.path, b, st.Size()); ok {
			for _, s := range phpSettings(j.path, ".htaccess file in the web root", stripComments(text), phpApacheRe) {
				r.phpSetting(s)
			}
		}
		return
	case langUserIni:
		if text, ok := r.settingsText(j.path, b, st.Size()); ok {
			for _, s := range phpSettings(j.path, userIniWhere, text, phpIniRe) {
				r.phpSetting(s)
			}
		}
		return
	}
	res := analyze(j.lang, b)
	up := ""
	if j.lang == langPHP && phpExt[ext] {
		if up = uploadDir(j.path); up != "" && trivialPHP(b) {
			up = ""
		}
	}
	if len(res.hits) == 0 && up == "" {
		return
	}
	sum := sha256.Sum256(b)
	fsum := hex.EncodeToString(sum[:])
	f2 := check.Finding{
		Key:         j.path,
		Path:        j.path,
		Fingerprint: fsum,
		Evidence: map[string]string{
			"modified": st.ModTime().UTC().Format(time.RFC3339),
			"size":     strconv.FormatInt(st.Size(), 10),
			"sha256":   fsum,
		},
		Verify: fmt.Sprintf("sudo ls -la %s; sudo grep -n -E 'eval|assert|system|exec|passthru|base64_decode|\\$_(GET|POST|REQUEST|COOKIE)' %s | cut -c1-200 | head -20", check.Quote(j.path), check.Quote(j.path)),
	}
	if int64(len(b)) < st.Size() {
		f2.Evidence["note"] = "only the first 1 MiB was examined"
	}
	var pats, descs []string
	for _, h := range res.hits {
		pats = append(pats, fmt.Sprintf("%s (line %d)", h.rule, h.line))
		if len(descs) < 2 {
			descs = append(descs, h.desc)
		}
	}
	if len(pats) > 0 {
		f2.Evidence["patterns"] = strings.Join(pats, ", ")
	}
	switch {
	case res.strong():
		f2.Severity = check.Suspicious
		f2.Title = fmt.Sprintf("Possible web shell: %s", j.path)
		f2.Reason = fmt.Sprintf("The script %s. Web shells planted by intruders do exactly this; legitimate web applications almost never do.", strings.Join(descs, " and "))
		f2.Benign = "A server administration tool installed on purpose (a web-based file manager or terminal), or a security scanner's test files."
		if up != "" {
			f2.Evidence["upload directory"] = up
		}
	case up != "":
		f2.Severity = check.Suspicious
		f2.Title = fmt.Sprintf("PHP script in an upload directory: %s", j.path)
		f2.Reason = fmt.Sprintf("The PHP file is inside %s, a directory meant for uploaded pictures and documents. Web shells are commonly uploaded there through a vulnerable upload form or plugin.", up)
		f2.Benign = "A plugin or cache that stores PHP files in the uploads directory (some backup, cache and security plugins do)."
		f2.Evidence["upload directory"] = up
		if len(descs) > 0 {
			f2.Reason += " It also " + strings.Join(descs, " and ") + "."
		}
	default:
		f2.Severity = check.Review
		f2.Title = fmt.Sprintf("Obfuscated server-side script: %s", j.path)
		f2.Reason = fmt.Sprintf("The script %s. Intruders hide web shells this way; some commercial themes and plugins also obfuscate their code for licensing.", strings.Join(descs, " and "))
		f2.Benign = "A commercial theme or plugin protected by an obfuscator, or a licensing check."
	}
	r.mu.Lock()
	r.out = append(r.out, f2)
	r.mu.Unlock()
}

// htaccess reports an Apache .htaccess file that makes the PHP interpreter
// run files with picture or text extensions. Intruders upload one next to
// a "picture" that is really a web shell, to get past upload filters that
// only allow images.
func (r *run) htaccess(p string, b []byte, st fs.FileInfo) {
	line, ok := htaccessPHP(b)
	if !ok {
		return
	}
	sum := sha256.Sum256(b)
	fsum := hex.EncodeToString(sum[:])
	f := check.Finding{
		Severity:    check.Suspicious,
		Key:         p,
		Path:        p,
		Fingerprint: fsum,
		Title:       fmt.Sprintf("Web server setting runs pictures or text files as PHP code: %s", p),
		Reason:      "This .htaccess file tells Apache to run files with picture or text extensions (.jpg, .png, .txt, ...) as PHP programs. Intruders do this so that a web shell uploaded as a \"picture\" can be run.",
		Benign:      "Very rare: an old site that deliberately keeps PHP code in files with unusual extensions.",
		Verify:      fmt.Sprintf("sudo ls -la %s; sudo cat %s", check.Quote(p), check.Quote(p)),
		Evidence: map[string]string{
			"line":     line,
			"modified": st.ModTime().UTC().Format(time.RFC3339),
			"sha256":   fsum,
		},
	}
	r.mu.Lock()
	r.out = append(r.out, f)
	r.mu.Unlock()
}
