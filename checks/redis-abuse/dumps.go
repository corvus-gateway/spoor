package redisabuse

import (
	"errors"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func itoa(n int) string { return strconv.Itoa(n) }

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// crontabDirs hold crontabs (the cron check's list) and the scripts cron
// runs; every file in them is read by cron or run-parts.
var crontabDirs = []string{"/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs",
	"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"}

// systemFileDirs are looked at file by file: the account files, sudo
// rules, login scripts, boot scripts.
var systemFileDirs = []string{"/etc", "/etc/sudoers.d", "/etc/profile.d", "/etc/init.d", "/etc/rc.d", "/etc/systemd/system", "/etc/ld.so.conf.d", "/etc/pam.d"}

// programDirs are system trees that some service accounts have as their
// home directory.
var programDirs = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/dev", "/proc", "/sys", "/run", "/boot", "/etc"}

// dumps looks for Redis database dumps where no database belongs.
func (r *run) dumps() {
	r.sniff("/etc/crontab", placeCron)
	r.sniff("/etc/anacrontab", placeCron)
	for _, d := range crontabDirs {
		for _, p := range r.list(d) {
			r.sniff(p, placeCron)
		}
	}
	homes := r.homes()
	for _, h := range homes {
		for _, p := range r.list(path.Join(h.Dir, ".ssh")) {
			r.sniff(p, placeSSH)
		}
	}
	for _, p := range r.list("/etc/ssh") {
		r.sniff(p, placeSSH)
	}
	// Key files kept per user below /etc/ssh (AuthorizedKeysFile
	// /etc/ssh/authorized_keys/%u).
	if subs, err := r.ctx.Root.ReadDir("/etc/ssh"); err == nil {
		n := 0
		for _, e := range subs {
			if !e.IsDir() {
				continue
			}
			if n++; n > 20 {
				break
			}
			for _, p := range r.list(path.Join("/etc/ssh", e.Name())) {
				r.sniff(p, placeSSH)
			}
		}
	}
	for _, d := range systemFileDirs {
		for _, p := range r.list(d) {
			r.sniff(p, placeSystem)
		}
	}
	for _, h := range homes {
		if r.ctx.Err() != nil {
			return
		}
		// Service accounts have homes such as /usr/sbin, /bin and /dev:
		// program directories are not looked through.
		if within(h.Dir, programDirs) {
			continue
		}
		// Only names that something else reads or runs: a dump.rdb (or a
		// copy of one) in a home directory is ordinary, whatever it holds.
		for _, p := range r.list(h.Dir) {
			if hostileName(path.Base(p)) != "" {
				r.sniff(p, placeRoot)
			}
		}
	}
	for _, d := range webDirs {
		r.web(d)
	}
}

// web looks at the scripts of a web root: a dump saved as shell.php is a
// web shell (the PHP code stored in the database runs when the page is
// requested).
func (r *run) web(dir string) {
	if st, err := r.ctx.Root.Stat(dir); err != nil || !st.IsDir() {
		return
	}
	n := 0
	_ = r.ctx.Root.Walk(dir, sysview.WalkOptions{SameDevice: true, MaxDepth: maxWebDepth}, func(p string, d fs.DirEntry, err error) error {
		if err != nil || r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		if n++; n > maxWebFiles {
			r.ctx.Note("redis-abuse: %s has more than %d entries; the rest were skipped", dir, maxWebFiles)
			return fs.SkipAll
		}
		if !d.Type().IsRegular() {
			return nil
		}
		l := strings.ToLower(d.Name())
		for _, e := range hostileExts {
			if strings.HasSuffix(l, e) {
				r.sniff(p, placeWeb)
				break
			}
		}
		return nil
	})
}

// sniff reads the beginning of a file and reports it when it is a Redis
// dump. Cron and key files are small and read up to maxHead, so dump parts
// further inside are seen too; elsewhere only the header is looked for
// first.
func (r *run) sniff(p string, kind placeKind) {
	if !r.claim(p) {
		return
	}
	n := int64(sniffLen)
	if kind == placeCron || kind == placeSSH {
		n = maxHead
	}
	b, err := r.head(p, n)
	if err != nil {
		if !isNotExist(err) {
			r.deny(p, err)
		}
		return
	}
	info, ok := sniffRDB(b)
	if !ok {
		return
	}
	if n < maxHead && int64(len(b)) == n {
		if more, err := r.head(p, maxHead); err == nil {
			b = more
			info, _ = sniffRDB(b)
		}
	}
	r.dumpFinding(p, kind, info, findPayload(b))
}

// dumpFinding grades a dump by where it lies.
func (r *run) dumpFinding(p string, kind placeKind, info rdbInfo, pl payload) {
	name := path.Base(p)
	f := check.Finding{
		Severity:    check.Suspicious,
		Key:         "dump:" + p,
		Path:        p,
		Verify:      "sudo ls -l " + check.Quote(p) + "; sudo head -c 600 " + check.Quote(p) + " | cat -v",
		Benign:      "Practically never legitimate: files here are plain text, and nothing normal saves a database in this place.",
		Evidence:    map[string]string{},
		Fingerprint: check.HashString(info.Header, pl.Cron, pl.Key, pl.Code),
	}
	use := ""
	switch kind {
	case placeCron:
		f.Title = "Redis database dump in place of a cron file: " + p
		use = "Cron skips the unreadable parts of such a file and runs the job line stored in the database."
	case placeSSH:
		f.Title = "Redis database dump in place of an SSH key file: " + p
		if !strings.HasPrefix(name, "authorized_keys") {
			f.Title = "Redis database dump in an SSH directory: " + p
		}
		use = "sshd skips the unreadable parts of such a file and accepts the key stored in the database, so the attacker can log in."
	case placeSystem:
		f.Title = "Redis database dump in a system directory: " + p
		use = "Files here are read by the system (accounts, sudo rules, login and boot scripts), and the text stored in the database is used as if it were written there."
		if strings.HasSuffix(strings.ToLower(name), ".rdb") {
			f.Severity = check.Review
			f.Benign = "A copy of a Redis dump that someone put here by hand, or a Redis server that was started from this directory."
		}
	case placeRoot:
		f.Title = "Redis database dump under a misleading name in a home directory: " + p
		use = "The text stored in the database is then read as a shell start file, a key file or a script."
	case placeWeb:
		f.Title = "Redis database dump saved as a script in a web directory: " + p
		use = "The web server runs the code stored in the database when the page is requested (a web shell)."
	}
	what := "starts with the header of a Redis database dump (" + info.Header + ") instead of text"
	if info.Header == "" {
		what = "contains parts of a Redis database dump"
	}
	f.Reason = "The file " + what + ". Someone who reaches a Redis server that has no password can tell it to save its database under any path (CONFIG SET dir, CONFIG SET dbfilename, SAVE), and attackers pick this place. " + use
	var found []string
	if info.Header != "" {
		f.Evidence["header"] = info.Header
	}
	if info.Version != "" {
		f.Evidence["redis_version"] = info.Version
	}
	if pl.Cron != "" {
		f.Evidence["cron_line"] = pl.Cron
		found = append(found, "a cron job line")
	}
	if pl.Key != "" {
		f.Evidence["ssh_key"] = pl.Key
		found = append(found, "an SSH public key")
	}
	if pl.Code != "" {
		f.Evidence["code"] = pl.Code
		found = append(found, "script code")
	}
	if len(found) > 0 {
		f.Reason += " Found between the binary parts: " + strings.Join(found, ", ") + "."
	}
	// The cron and ssh-keys checks read the same file and report the line
	// or key by what it does. Say that the findings belong together, so a
	// reader does not take them for two separate break-ins.
	switch {
	case kind == placeCron && pl.Cron != "":
		f.Reason += " A cron finding about this file is about that same line; this one says how the line got there."
	case kind == placeSSH && pl.Key != "":
		f.Reason += " An ssh-keys finding about this file is about that same key; this one says how the key got there."
	}
	if st, err := r.ctx.Root.Stat(p); err == nil {
		f.Evidence["size"] = strconv.FormatInt(st.Size(), 10)
		f.Evidence["modified"] = st.ModTime().UTC().Format("2006-01-02 15:04 UTC")
		if o := r.owner(st); o != "" {
			f.Evidence["owner"] = o
		}
	}
	r.add(f)
}
