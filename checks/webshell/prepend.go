package webshell

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// PHP can be told to run a file before (auto_prepend_file) or after
// (auto_append_file) every script. An intruder who sets it gets a web shell
// on every page of a site without changing any of the site's files, and
// the file may be a "picture" in the uploads directory. The setting can be
// made in php.ini, in an FPM pool, in the web server configuration, and by
// whoever can write to the web root, in .user.ini and .htaccess.

// phpIniGlobs are php.ini files and their drop-in directories: Debian and
// Ubuntu, Red Hat family, Remi, SUSE, source builds, the official docker
// image, and the layouts of common control panels (aaPanel/BT, cPanel,
// CloudLinux, Plesk, LiteSpeed, Bitnami).
var phpIniGlobs = []string{
	"/etc/php/*/*/php.ini", "/etc/php/*/*/conf.d/*.ini", "/etc/php/*/mods-available/*.ini",
	"/etc/php.ini", "/etc/php.d/*.ini",
	"/etc/php[0-9]*/*/php.ini", "/etc/php[0-9]*/conf.d/*.ini", "/etc/php[0-9]*/*/conf.d/*.ini",
	"/etc/opt/remi/php*/php.ini", "/etc/opt/remi/php*/php.d/*.ini",
	"/usr/local/etc/php/php.ini", "/usr/local/etc/php/conf.d/*.ini", "/usr/local/etc/php.ini", "/usr/local/lib/php.ini",
	"/usr/local/php*/etc/php.ini", "/usr/local/php*/lib/php.ini", "/usr/local/php*/etc/php.d/*.ini",
	"/www/server/php/*/etc/php.ini", "/www/server/php/*/etc/php-cli.ini", "/www/server/php/*/etc/php.d/*.ini",
	"/opt/cpanel/ea-php*/root/etc/php.ini", "/opt/cpanel/ea-php*/root/etc/php.d/*.ini",
	"/opt/alt/php*/etc/php.ini", "/opt/alt/php*/etc/php.d/*.ini",
	"/opt/plesk/php/*/etc/php.ini", "/opt/plesk/php/*/etc/php.d/*.ini",
	"/usr/local/lsws/lsphp*/etc/php.ini", "/usr/local/lsws/lsphp*/etc/php/*/litespeed/php.ini", "/usr/local/lsws/lsphp*/etc/php.d/*.ini",
	"/opt/bitnami/php/etc/php.ini", "/opt/bitnami/php/etc/conf.d/*.ini",
}

// phpFpmGlobs are PHP-FPM main and pool files, where a pool can set PHP
// settings with php_value[...] and php_admin_value[...].
var phpFpmGlobs = []string{
	"/etc/php/*/fpm/php-fpm.conf", "/etc/php/*/fpm/pool.d/*.conf",
	"/etc/php-fpm.conf", "/etc/php-fpm.d/*.conf",
	"/etc/php[0-9]*/fpm/php-fpm.conf", "/etc/php[0-9]*/fpm/php-fpm.d/*.conf",
	"/etc/opt/remi/php*/php-fpm.conf", "/etc/opt/remi/php*/php-fpm.d/*.conf",
	"/usr/local/etc/php-fpm.conf", "/usr/local/etc/php-fpm.d/*.conf",
	"/usr/local/php*/etc/php-fpm.conf", "/usr/local/php*/etc/php-fpm.d/*.conf",
	"/www/server/php/*/etc/php-fpm.conf", "/www/server/php/*/etc/php-fpm.d/*.conf",
	"/opt/cpanel/ea-php*/root/etc/php-fpm.conf", "/opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf",
	"/opt/alt/php*/etc/php-fpm.conf", "/opt/alt/php*/etc/php-fpm.d/*.conf",
	"/opt/plesk/php/*/etc/php-fpm.conf", "/opt/plesk/php/*/etc/php-fpm.d/*.conf",
	"/opt/bitnami/php/etc/php-fpm.conf", "/opt/bitnami/php/etc/php-fpm.d/*.conf",
}

// phpServerConfDirs hold web server configuration that can pass PHP
// settings (Apache php_admin_value, nginx fastcgi_param PHP_VALUE).
var phpServerConfDirs = []string{"/etc/nginx", "/etc/apache2", "/etc/httpd", "/www/server/panel/vhost", "/www/server/nginx/conf", "/www/server/apache/conf", "/usr/local/nginx/conf", "/usr/local/lsws/conf"}

const phpNames = `(auto_prepend_file|auto_append_file|allow_url_include|user_ini\.filename)`

var (
	// "auto_prepend_file = /path" in php.ini, conf.d and .user.ini (lines
	// starting with ";" are comments).
	phpIniRe = regexp.MustCompile(`(?im)^[ \t]*` + phpNames + `[ \t]*=[ \t]*([^\r\n]*)$`)
	// "php_admin_value[auto_prepend_file] = /path" in an FPM pool.
	phpFpmRe = regexp.MustCompile(`(?im)^[ \t]*php_(?:admin_)?(?:value|flag)\[[ \t]*` + phpNames + `[ \t]*\][ \t]*=[ \t]*([^\r\n]*)$`)
	// "php_value auto_prepend_file /path" in Apache configuration and
	// .htaccess.
	phpApacheRe = regexp.MustCompile(`(?im)^[ \t]*php_(?:admin_)?(?:value|flag)[ \t]+` + phpNames + `[ \t]+([^\r\n]*)$`)
	// fastcgi_param PHP_VALUE "auto_prepend_file=/path"; in nginx.
	phpNginxRe  = regexp.MustCompile(`(?is)fastcgi_param\s+PHP_(?:ADMIN_)?VALUE\s+(?:"([^"]*)"|'([^']*)'|([^;]*));`)
	phpNginxVal = regexp.MustCompile(`(?i)` + phpNames + `\s*=\s*([^\s"';\\]*)`)
)

// phpSetting is one of the settings found in a file.
type phpSetting struct {
	file  string // the file that holds the setting
	where string // what kind of file it is, for the texts
	name  string // "auto_prepend_file", lower case
	value string
	line  string // the line, for evidence
}

// phpValue cleans the value of an ini-style setting: comments and quotes
// removed.
func phpValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		if j := strings.IndexByte(v[1:], v[0]); j >= 0 {
			return v[1 : 1+j]
		}
		return v[1:]
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// phpText prepares a settings text for the line patterns: a byte order
// mark at the start is dropped, Windows line ends become plain ones, and
// lines ending in a backslash are joined
// with the next one, as Apache does for .htaccess and its configuration.
func phpText(text string, apache bool) string {
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	if strings.Contains(text, "\r") {
		// Windows line ends, which the line patterns do not match.
		text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	}
	if apache && strings.Contains(text, "\\\n") {
		text = strings.ReplaceAll(text, "\\\n", " ")
	}
	return text
}

// maxSettings is how much of a settings file is read. It is far above the
// size of real ones, so that padding a file with comments does not move
// the setting out of sight.
const maxSettings = sysview.DefaultMaxRead

// settingsText returns the whole text of a per-directory settings file
// (.htaccess, .user.ini) of which head, the first maxRead bytes, was read.
// A file too large to read is reported: PHP and Apache read all of it.
func (r *run) settingsText(p string, head []byte, size int64) (string, bool) {
	if size <= int64(len(head)) {
		return string(head), true
	}
	b, err := r.ctx.Root.ReadFileLimit(p, maxSettings)
	if err == nil {
		return string(b), true
	}
	r.addFinding(check.Finding{
		Severity:    check.Review,
		Key:         "php:" + p + ":too-large",
		Path:        p,
		Title:       "Settings file in the web root is too large to read: " + p,
		Reason:      fmt.Sprintf("The file is %d bytes; real ones are a few lines. The web server and PHP read all of it, so a setting that runs a file on every page (auto_prepend_file) may be hidden behind the padding.", size),
		Verify:      "sudo ls -la " + check.Quote(p) + "; sudo grep -a -n -i -E 'auto_(prepend|append)_file|allow_url_include' " + check.Quote(p),
		Benign:      "Rarely legitimate; a file another program wrote into by mistake.",
		Evidence:    map[string]string{"size": fmt.Sprint(size)},
		Fingerprint: check.HashString(fmt.Sprint(size)),
	})
	return "", false
}

// phpSettings extracts the settings from a file's text with the given
// syntaxes.
func phpSettings(file, where, text string, res ...*regexp.Regexp) []phpSetting {
	var out []phpSetting
	text = phpText(text, where != "PHP settings file" && where != "PHP-FPM pool file" && where != userIniWhere)
	for _, re := range res {
		if re == phpNginxRe {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				for _, kv := range phpNginxVal.FindAllStringSubmatch(m[1]+m[2]+m[3], -1) {
					out = append(out, phpSetting{file: file, where: where, name: strings.ToLower(kv[1]), value: kv[2], line: strings.Join(strings.Fields(m[0]), " ")})
				}
			}
			continue
		}
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out = append(out, phpSetting{file: file, where: where, name: strings.ToLower(m[1]), value: phpValue(m[2]), line: strings.TrimSpace(m[0])})
		}
	}
	return out
}

// unchanged reports whether a package installed p and it was not changed.
func (r *run) unchanged(p string) bool {
	return r.ctx.Pkg.Known() && r.ctx.Pkg.Verify(p).Status == pkgdb.Match
}

// phpConfig reads the PHP, PHP-FPM and web server configuration files for
// auto_prepend_file, auto_append_file and allow_url_include.
func (r *run) phpConfig() {
	seen := map[string]bool{}
	read := func(p, where string, res ...*regexp.Regexp) {
		c, err := r.ctx.Root.Resolve(p)
		if err != nil || seen[c] {
			return
		}
		seen[c] = true
		if r.unchanged(c) {
			return
		}
		b, err := r.ctx.Root.ReadFileLimit(p, maxSettings)
		if err != nil {
			return
		}
		text := string(b)
		if where == "web server configuration" {
			text = stripComments(text)
		}
		for _, s := range phpSettings(p, where, text, res...) {
			r.phpSetting(s)
		}
	}
	for _, g := range phpIniGlobs {
		ms, _ := r.ctx.Root.Glob(g)
		for _, p := range ms {
			read(p, "PHP settings file", phpIniRe)
		}
	}
	for _, g := range phpFpmGlobs {
		ms, _ := r.ctx.Root.Glob(g)
		for _, p := range ms {
			read(p, "PHP-FPM pool file", phpFpmRe)
		}
	}
	for _, d := range phpServerConfDirs {
		n := 0
		_ = r.ctx.Root.Walk(d, sysview.WalkOptions{MaxDepth: 4}, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return nil
			}
			if n++; n > 2000 || r.ctx.Err() != nil {
				return fs.SkipAll
			}
			read(p, "web server configuration", phpApacheRe, phpNginxRe)
			return nil
		})
	}
}

// phpTarget resolves the file a setting names. Relative names in a
// directory's own settings file are looked up next to it (PHP also tries
// its include_path, which is not known here).
func (r *run) phpTarget(s phpSetting) (target string, known bool) {
	v := s.value
	if strings.HasPrefix(v, "/") {
		return path.Clean(v), true
	}
	base := path.Base(s.file)
	if base == ".user.ini" || base == ".htaccess" || r.userIni[base] {
		t := path.Join(path.Dir(s.file), v)
		if st, err := r.ctx.Root.Stat(t); err == nil && st.Mode().IsRegular() {
			return t, true
		}
	}
	return v, false
}

// hiddenPart returns the first path component that starts with a dot.
func hiddenPart(p string) string {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return c
		}
	}
	return ""
}

// phpSetting grades one setting.
func (r *run) phpSetting(s phpSetting) {
	f := check.Finding{
		Path:     s.file,
		Evidence: map[string]string{"line": heur.Truncate(s.line, 200), "set_in": s.where},
	}
	grep := "grep -n -i -E 'auto_(prepend|append)_file|allow_url_include' " + check.Quote(s.file)
	if s.name == "user_ini.filename" {
		// PHP reads per-directory settings from files of this name
		// instead of ".user.ini": they are read the same way.
		if v := s.value; v != "" && !strings.Contains(v, "/") && len(v) <= 255 {
			r.mu.Lock()
			if r.userIni == nil {
				r.userIni = map[string]bool{}
			}
			r.userIni[v] = true
			r.mu.Unlock()
		}
		return
	}
	if s.name == "allow_url_include" {
		switch strings.ToLower(s.value) {
		case "on", "1", "true", "yes":
		default:
			return
		}
		f.Severity = check.Review
		f.Key = "php:" + s.file + ":allow_url_include"
		f.Title = "PHP may load code from web addresses (allow_url_include is on): " + s.file
		f.Reason = "With allow_url_include on, an include or require in a PHP page can fetch and run code from another server, or from the request itself (php://input, data:). It has been off by default since PHP 5.2 because it turns a small bug in a page into remote code execution, and intruders switch it on to load their web shell from outside."
		f.Benign = "A very old application that includes files over HTTP; such an application should be changed."
		f.Verify = grep
		f.Fingerprint = check.HashString(s.value)
		r.addFinding(f)
		return
	}
	if s.value == "" || strings.EqualFold(s.value, "none") {
		return // the default: no file
	}
	when := "before"
	if s.name == "auto_append_file" {
		when = "after"
	}
	f.Key = "php:" + s.file + ":" + s.name + ":" + s.value
	f.Evidence["file"] = s.value
	var why []string
	var contentHash string
	target, known := r.phpTarget(s)
	lower := strings.ToLower(s.value)
	switch {
	case strings.Contains(s.value, "://") || strings.HasPrefix(lower, "data:"):
		why = append(why, "is not a file on this server but a web address or a stream (the code comes from outside, or from the request itself)")
	case known:
		f.Evidence["file"] = target
		if heur.IsTempPath(target) {
			why = append(why, "is in a temporary directory")
		}
		if up := uploadDir(target); up != "" {
			why = append(why, "is in "+up+", a directory for uploaded pictures and documents")
		}
		if h := hiddenPart(target); h != "" {
			why = append(why, "is hidden (the name "+h+" starts with a dot)")
		}
		if ext := strings.ToLower(path.Ext(target)); htPictureExt[ext] {
			why = append(why, "is named like a picture or text file ("+ext+") although PHP runs it as code")
		}
		if b, err := r.ctx.Root.ReadFileLimit(target, maxRead); err == nil {
			sum := sha256.Sum256(b)
			contentHash = hex.EncodeToString(sum[:])
			f.Evidence["file_sha256"] = contentHash
			if st, err := r.ctx.Root.Stat(target); err == nil {
				f.Evidence["file_modified"] = st.ModTime().UTC().Format(time.RFC3339)
			}
			if res := analyze(langPHP, b); res.strong() {
				for _, h := range res.hits {
					if h.strong {
						why = append(why, h.desc)
						f.Evidence["patterns"] = fmt.Sprintf("%s (line %d)", h.rule, h.line)
						break
					}
				}
			}
			if pf, ok := r.ctx.Pkg.Lookup(target); ok {
				f.Evidence["file_package"] = pf.Pkg
			}
		} else {
			f.Evidence["note"] = "the file could not be read (missing, too large or no permission)"
		}
	default:
		f.Evidence["note"] = "a relative name: PHP looks it up in its include_path"
		if h := hiddenPart(target); h != "" {
			why = append(why, "is hidden (the name "+h+" starts with a dot)")
		}
		if ext := strings.ToLower(path.Ext(target)); htPictureExt[ext] {
			why = append(why, "is named like a picture or text file ("+ext+") although PHP runs it as code")
		}
	}
	f.Fingerprint = check.HashString(s.value, contentHash)
	f.Verify = grep
	if known {
		f.Verify += "; sudo ls -la " + check.Quote(target) + "; sudo head -n 20 " + check.Quote(target) + " | cut -c1-200"
	}
	if len(why) > 0 {
		f.Severity = check.Suspicious
		f.Title = fmt.Sprintf("PHP runs %s %s every page (%s in %s)", target, when, s.name, s.file)
		f.Reason = fmt.Sprintf("The %s setting makes PHP run this file %s every page of the site, and the file %s. Intruders use this setting to put a web shell on every page without changing any page: the site's own files stay untouched.", s.name, when, strings.Join(why, " and "))
		f.Benign = "Rarely legitimate. Security plugins use the same setting, but they point it at a .php file of their own (Wordfence: wordfence-waf.php in the site's folder)."
	} else {
		f.Severity = check.Review
		f.Title = fmt.Sprintf("PHP runs %s %s every page (%s in %s)", target, when, s.name, s.file)
		f.Reason = fmt.Sprintf("The %s setting makes PHP run this file %s every page of the site. Web application firewalls and profilers use it on purpose; intruders use it to run their own code on every page without changing any page. Nothing in the file's name, place or content looks wrong, so check that the file is one you or a plugin installed.", s.name, when)
		f.Benign = "A security plugin's firewall (Wordfence writes wordfence-waf.php into the site's folder and sets this in .user.ini or .htaccess; NinjaFirewall does the same), a profiler (XHProf, Tideways, Blackfire) or an application's own bootstrap file."
	}
	r.addFinding(f)
}

// addFinding records a finding once per key.
func (r *run) addFinding(f check.Finding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.out {
		if o.Key == f.Key {
			return
		}
	}
	r.out = append(r.out, f)
}
