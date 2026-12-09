# webshell — web shells in web roots

**ATT&CK:** T1505.003 (Server Software Component: Web Shell)
**Tier:** daily (full scans)

## What it looks at

A web shell is a small script an intruder places in a web site (usually
through a vulnerable plugin or upload form) that runs commands or code
sent in web requests.

**Web roots:** `/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html`,
Tomcat `webapps` directories (`/var/lib/tomcat*`, `/opt/tomcat*`,
`/usr/share/tomcat*`), and every `root`/`alias` (nginx) and
`DocumentRoot`/`Alias`/`ScriptAlias` (Apache) directory named in
`/etc/nginx`, `/etc/apache2` and `/etc/httpd`. Values with variables are
ignored, and system-wide directories (`/`, `/usr`, `/usr/share`, `/var`,
`/home`, ...) are never walked even if a configuration names them.

**Files:** `*.php`, `*.php3`–`*.php8`, `*.phtml`, `*.phar`, `*.pht`,
`*.inc` (only with a `<?php` tag), `*.jsp`, `*.jspx`, `*.cgi`, and `*.pl`,
`*.py`, `*.sh`, `*.rb` in `cgi-bin` and `ScriptAlias` directories. The first
1 MiB of each file is read. `.git`, `.svn`, `.hg` and `node_modules`
directories are skipped; walks are capped (depth 15, 300 000 entries per
root, 100 000 scripts, 200 findings). Files installed by a package and
unchanged (package database hash matches) are skipped.

**PHP patterns (strong):** request input (`$_GET`, `$_POST`, `$_REQUEST`,
`$_COOKIE`, `$_SERVER['HTTP_…']`), possibly wrapped in decoders
(`base64_decode`, `gzinflate`, `str_rot13`, ...), passed to `eval`/`assert`,
to `system`/`exec`/`shell_exec`/`passthru`/`popen`/`proc_open`, to the
backtick operator, to `create_function`, to `preg_replace` with the `/e`
modifier, used as a function name (`$_GET['f'](...)`, or as the callback
of `call_user_func`, `array_map`, `usort`, `array_filter`, ...), passed to
a function stored in a variable (`$f($_POST['x'])`), or assigned to a
variable that is later passed to `eval`/`system` or the backtick operator; `eval(gzinflate(...))`-style execution of
decoded code; names of well-known shells (c99shell, r57shell, WSO,
`FilesMan`, b374k, IndoXploit, Alfa Shell). Comment-only lines are ignored
(WordPress documents `` `$_GET` `` in comments).

**JSP patterns (strong):** `Runtime.getRuntime().exec(request.getParameter…)`,
`new ProcessBuilder(… request.getParameter …)`, and class-loader shells
(Behinder/Godzilla style: `defineClass` + decryption/decoding + request
input).

**CGI patterns (strong):** commands built from `QUERY_STRING` or form
input (`eval $QUERY_STRING`, `system($ENV{QUERY_STRING})`,
`os.system(form.getvalue(...))`), and the shared command-line heuristics
(reverse shells, download-and-run, miners).

**Upload directories:** PHP files in directories named `uploads`, `upload`,
`images` (not inside `vendor/` and not in capitalized PSR-4 code trees such
as `src/images/Application/`), and Drupal's `sites/<site>/files`.
"Silence is golden" index files (only comments, `header()`, `die`/`exit`)
are ignored.

**Apache `.htaccess` files** (anywhere in a web root) that make PHP run
files with picture or text extensions (`AddType application/x-httpd-php
.jpg`, `AddHandler … .png`, or `SetHandler` for a `<FilesMatch>` of
pictures). Intruders upload such a file next to a web shell disguised as
a picture. Running `.html` files as PHP is an old legitimate practice and
is not reported.

## Severities

| Severity | When | Why |
|---|---|---|
| Suspicious | Any strong pattern | Legitimate web applications practically never hand request input to eval or a shell. |
| Suspicious | An `.htaccess` file makes PHP run pictures or text files | Used to run web shells uploaded as pictures; practically never legitimate. |
| Suspicious | A PHP file (not a do-nothing index file) in an upload directory | Upload directories are for pictures and documents; web shells are commonly uploaded there. |
| Review | A PHP file that calls `eval`/`assert`/`create_function` and contains heavy obfuscation (a base64-like run of 1000+ characters, a chain of 8+ `chr()` calls, or 40+ `\x` escapes in a row) | Web shells are hidden this way, but so are some commercial themes and plugins. |

Weak signs on their own (`base64_decode`, `eval` without request input)
are not reported.

Evidence: matched rule names with line numbers, modification time, size,
SHA-256 (never file content). Key: the path. Fingerprint: SHA-256 of the
examined content, so an accepted file that changes is reported again.

## Validation

Zero findings (not even Review) on: WordPress 7.2 (wordpress.org tarball,
1 684 scripts), Debian 12's `wordpress`, `phpmyadmin` and `/usr/share/php`
(2 506), phpMyAdmin 5.2.2 (2 275), Drupal 10.3.6 including vendor
(12 510), and twelve popular WordPress plugins (WooCommerce, Elementor,
Jetpack, Wordfence, Yoast SEO, UpdraftPlus, WPForms, LiteSpeed Cache,
All-in-One WP Migration, WP File Manager, Contact Form 7, Akismet;
16 493 scripts). Re-checked 2026-12 in a Debian 12 container with nginx and php-fpm: the
latest WordPress tarball with twenty plugins (the twelve above plus WP Mail
SMTP, Site Kit, Really Simple SSL, Redirection, W3 Total Cache, WP Super
Cache, Duplicator, Classic Editor) and four themes (Astra, GeneratePress,
OceanWP, Kadence), phpMyAdmin 5.2.2 and Drupal 10.3.10: 43 136 scripts and
37 `.htaccess` files, zero findings.
Run `SPOOR_WEBSHELL_CORPUS=<dir> go test -run TestCorpus
./checks/webshell/` to check another code base.

## Common false positives

- Web-based administration tools that run commands on purpose (web
  terminals, some file managers).
- Plugins that keep PHP files in `wp-content/uploads` (some backup, cache
  and security plugins).
- Obfuscated commercial themes or plugins (Review).

## How to verify by hand

```sh
sudo ls -la /var/www/html/wp-content/uploads/2026/12/x.php
sudo grep -n -E 'eval|assert|system|exec|passthru|base64_decode|\$_(GET|POST|REQUEST|COOKIE)' <file> | cut -c1-200
find /var/www -name '*.php' -newer /var/www/html/wp-config.php -ls   # recently changed PHP files
grep -E '"(POST|GET) /[^ ]*x\.php' /var/log/nginx/access.log         # who called it
```

If it is a web shell: take the site offline or block the file, keep a copy,
find how it got there (access logs, outdated plugins), change all
passwords and keys of the site, and restore from a clean backup.
