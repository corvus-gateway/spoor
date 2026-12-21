// Package fileattrs implements the "file-attrs" check: files and
// directories locked with the immutable or append-only inode flag
// (chattr +i, +a) in the places intruders protect, and the tools that
// would unlock them (chattr, lsattr) missing, replaced or renamed.
//
// Cron-miner droppers (Kinsing, TeamTNT, 8220, Outlaw, perfctl) lock their
// cron files, authorized_keys, /etc/ld.so.preload and programs so that the
// administrator's cleanup fails with "Operation not permitted", and many
// remove or rename chattr so the lock cannot be lifted. Neither shows up in
// the content of any file: the flag lives in the inode.
package fileattrs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/pkgdb"
)

func init() { check.Register(Check{}) }

// Check is the "file-attrs" check.
type Check struct {
	// Flags reads inode flags; nil means the FS_IOC_GETFLAGS ioctl. Tests
	// set it to pretend files are locked.
	Flags FlagReader
}

// Meta describes the check.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "file-attrs",
		Title:  "Files locked with chattr +i/+a, and missing or renamed chattr",
		Attack: []string{"T1222.002", "T1562.001"},
		Tier:   check.TierFile,
		// Setting a flag raises no file event, but droppers set it right
		// after writing the file, and writing does.
		Watch: []string{"/etc/crontab", "/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/tabs",
			"~/.ssh", "~/.ssh/authorized_keys", "/etc/ld.so.preload", "/etc/systemd/system", "/etc/profile.d", "/etc/init.d", "/etc/rc.local"},
		NeedsProc: false,
	}
}

// maxFindings bounds the report when a whole tree was locked.
const maxFindings = 100

// foldOver is the number of locked entries in one directory from which
// they are reported as one finding.
const foldOver = 5

// hit is a target that has the immutable or append-only flag.
type hit struct {
	target
	flags   uint32
	program bool         // execute bit or ELF header
	elf     bool         // ELF header: a compiled program or library
	pkg     pkgdb.Result // regular files, when the package database is known
	// packagedDir: a locked directory in which every entry is a packaged,
	// unchanged file (or which is empty).
	packagedDir bool
	sev         check.Severity
}

// Run reads the flags of the listed places and looks at chattr and lsattr.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	rd := c.Flags
	if rd == nil {
		rd = defaultReader()
	}
	col := &collector{ctx: ctx, seen: map[string]bool{}}
	col.collect()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, d := range col.capped {
		ctx.Note("file-attrs: %s; the rest were not looked at", d)
	}

	var (
		hits        []hit
		read        int
		unsupported int
		denied      []string
	)
	for i, t := range col.list {
		if i%512 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fl, err := rd.Flags(ctx.Root.Lexical(t.path))
		switch {
		case err == nil:
			read++
		case errors.Is(err, ErrUnsupported):
			unsupported++
			continue
		case errors.Is(err, fs.ErrPermission):
			denied = append(denied, t.path)
			continue
		default: // vanished meanwhile, or an I/O error on one file
			continue
		}
		if fl&(FlagImmutable|FlagAppend) == 0 {
			continue
		}
		hits = append(hits, c.judge(ctx, t, fl))
	}
	switch {
	case read == 0 && unsupported > 0:
		ctx.Note("file-attrs: the file systems of the scanned system do not report inode flags here (tmpfs, NFS, overlay on an old kernel, or a copy of the files instead of the disk); locked files cannot be seen. chattr and lsattr were still looked at")
	case unsupported > 0:
		ctx.Note("file-attrs: read the flags of %d files and directories; %d more are on file systems without inode flags", read, unsupported)
	default:
		ctx.Note("file-attrs: read the flags of %d files and directories", read)
	}
	if len(denied) > 0 {
		sort.Strings(denied)
		ex := denied
		if len(ex) > 5 {
			ex = ex[:5]
		}
		ctx.Note("file-attrs: could not read the flags of %d paths (permission denied); run as root to check them: %s", len(denied), strings.Join(ex, ", "))
	}

	out := c.report(ctx, hits)
	out = append(out, toolFindings(ctx)...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > maxFindings {
		ctx.Note("file-attrs: %d findings; only the first %d are reported", len(out), maxFindings)
		out = out[:maxFindings]
	}
	return out, nil
}

// isELF reports whether the guest file starts with the ELF magic.
func isELF(ctx *check.Context, p string) bool {
	return bytes.HasPrefix(head(ctx, p, 4), []byte("\x7fELF"))
}

// head returns up to n first bytes of a regular file (nil when unreadable).
func head(ctx *check.Context, p string, n int) []byte {
	f, err := ctx.Root.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, n)
	m, _ := io.ReadFull(f, b)
	return b[:m]
}

// judge grades one locked path.
func (c Check) judge(ctx *check.Context, t target, fl uint32) hit {
	h := hit{target: t, flags: fl}
	if !t.dir {
		h.elf = isELF(ctx, t.path)
		h.program = h.elf || t.info.Mode().Perm()&0o111 != 0
		if ctx.Pkg.Known() {
			h.pkg = ctx.Pkg.Verify(t.path)
		}
	}
	unchanged := h.pkg.Status == pkgdb.Match
	if t.dir && t.cl == clPersist {
		unchanged = allPackaged(ctx, t.path)
		h.packagedDir = unchanged
	}
	switch t.cl {
	case clPersist:
		h.sev = check.Suspicious
		if unchanged {
			// The packaged file, byte for byte: the lock protects nothing
			// an intruder wrote.
			h.sev = check.Review
		}
	case clAccount, clConfig:
		h.sev = check.Review
	case clResolv:
		h.sev = check.Info // raised in report when other files are locked too
	case clTemp:
		h.sev = check.Review
		if h.program {
			h.sev = check.Suspicious
		}
	case clSysProg, clSystem:
		h.sev = check.Review
		if h.program && ctx.Pkg.Known() && (h.pkg.Status == pkgdb.NotOwned || h.pkg.Status == pkgdb.Mismatch) {
			h.sev = check.Suspicious
		}
	case clLocal:
		h.sev = check.Info
		if h.program {
			h.sev = check.Review
		}
	case clRunning:
		// A program that runs now and cannot be deleted. Only the
		// packaged copy, unchanged, is less than that.
		h.sev = check.Suspicious
		if unchanged || underLocal(t.path) {
			// Under /opt and /usr/local the grade is the one of a locked
			// program there (some agents lock their own files).
			h.sev = check.Review
		}
	case clUserStart:
		h.sev = check.Review
	case clEtc:
		// /etc holds configuration; a compiled program or library there
		// that was also locked is a miner's layout (/etc/sysupdate,
		// /etc/libsystem.so). The grade follows from what the file is and
		// what the package database says, never from its name.
		h.sev = check.Review
		if h.elf && ctx.Pkg.Known() && (h.pkg.Status == pkgdb.NotOwned || h.pkg.Status == pkgdb.Mismatch) {
			h.sev = check.Suspicious
		}
	case clHome:
		// Only root can set the flag, so nothing in a home directory is
		// locked by its user. Packages install nothing there.
		switch {
		case h.elf && !unchanged:
			h.sev = check.Suspicious
		case h.program || t.dir:
			h.sev = check.Review
		default:
			h.sev = check.Info
		}
	}
	return h
}

// maxDirEntries bounds the entries verified to decide what a locked
// directory protects.
const maxDirEntries = 200

// allPackaged reports whether a locked directory holds nothing but files
// that are byte for byte what their packages installed (or nothing at
// all): then the lock protects nothing an intruder wrote. A link, a
// subdirectory, a file without a recorded hash or too many entries make it
// false.
func allPackaged(ctx *check.Context, dir string) bool {
	if !ctx.Pkg.Known() {
		return false
	}
	ents, err := ctx.Root.ReadDir(dir)
	if err != nil || len(ents) > maxDirEntries {
		return false
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || ctx.Pkg.Verify(path.Join(dir, e.Name())).Status != pkgdb.Match {
			return false
		}
	}
	return true
}

// underLocal reports whether p lies under /opt or /usr/local, where
// software installed without a package lives.
func underLocal(p string) bool {
	return strings.HasPrefix(p, "/opt/") || strings.HasPrefix(p, "/usr/local/")
}

// report turns hits into findings: the account files as one finding, many
// locked entries of one directory as one finding, the rest one by one.
func (c Check) report(ctx *check.Context, hits []hit) []check.Finding {
	var out []check.Finding
	var accounts, rest []hit
	combined := false
	for _, h := range hits {
		if h.sev >= check.Suspicious {
			combined = true
		}
		if h.cl == clAccount {
			accounts = append(accounts, h)
		} else {
			rest = append(rest, h)
		}
	}
	if len(accounts) > 0 {
		out = append(out, accountFinding(accounts))
	}
	type group struct {
		dir string
		sev check.Severity
	}
	groups := map[group][]hit{}
	for i := range rest {
		h := &rest[i]
		if h.cl == clResolv && combined {
			h.sev = check.Review
		}
		g := group{path.Dir(h.path), h.sev}
		groups[g] = append(groups[g], *h)
	}
	for g, hs := range groups {
		if len(hs) > foldOver {
			out = append(out, folded(g.dir, hs))
			continue
		}
		for _, h := range hs {
			out = append(out, finding(ctx, h, combined))
		}
	}
	return out
}

// flagWords names the flags in plain words.
func flagWords(fl uint32) string {
	switch {
	case fl&FlagImmutable != 0 && fl&FlagAppend != 0:
		return "immutable and append-only flags"
	case fl&FlagImmutable != 0:
		return "immutable flag"
	}
	return "append-only flag"
}

// effect says what the flags do to the path.
func effect(fl uint32, dir bool) string {
	switch {
	case dir && fl&FlagImmutable != 0:
		return "Nothing in this directory can be added, renamed or removed, even by root, until the flag is taken off."
	case dir:
		return "Files can be added to this directory but none can be renamed or removed, even by root, until the flag is taken off."
	case fl&FlagImmutable != 0:
		return "The file cannot be changed, renamed or deleted, even by root, until the flag is taken off."
	}
	return "The file can only be added to and cannot be emptied, renamed or deleted, even by root, until the flag is taken off."
}

func unlockHint(p string) string {
	return "To unlock it after you have looked at it: chattr -ia " + check.Quote(p) + " (spoor itself never changes anything)."
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func stamp(h hit) string {
	if h.dir {
		return check.HashString(h.path, flagLetters(h.flags))
	}
	return check.HashString(h.path, flagLetters(h.flags), fmt.Sprint(h.info.Size()), h.info.ModTime().UTC().Format("20060102150405"))
}

// finding builds the finding for one locked path.
func finding(ctx *check.Context, h hit, combined bool) check.Finding {
	letters := flagLetters(h.flags)
	ev := map[string]string{
		"flags": letters,
		"mode":  h.info.Mode().String(),
	}
	if !h.dir {
		ev["size"] = fmt.Sprint(h.info.Size())
		ev["modified"] = h.info.ModTime().UTC().Format("2006-01-02 15:04:05Z")
		if h.program {
			ev["type"] = "program"
		}
		if ctx.Pkg.Known() {
			switch h.pkg.Status {
			case pkgdb.NotOwned:
				ev["package"] = "none"
			case pkgdb.Match:
				ev["package"] = h.pkg.File.Pkg + " (unchanged)"
			case pkgdb.Mismatch:
				ev["package"] = h.pkg.File.Pkg + " (content changed)"
			default:
				ev["package"] = h.pkg.File.Pkg
			}
		}
	}
	what := h.what
	switch {
	case what != "file":
	case h.elf && strings.Contains(path.Base(h.path), ".so"):
		what = "library"
	case h.program:
		what = "program"
	}
	f := check.Finding{
		Severity:    h.sev,
		Key:         "attr:" + h.path,
		Path:        h.path,
		Title:       fmt.Sprintf("%s %s is locked with the %s (chattr +%s)", capitalize(what), h.path, flagWords(h.flags), letters),
		Verify:      "lsattr -d " + check.Quote(h.path),
		Evidence:    ev,
		Fingerprint: stamp(h),
	}
	eff := effect(h.flags, h.dir)
	const droppers = "Cron-miner droppers (Kinsing, TeamTNT, 8220, Outlaw, perfctl) lock their cron jobs, SSH keys, start-up files and programs this way so that cleanup fails with \"Operation not permitted\"."
	const hardening = "An administrator or a hardening tool (some hosting panels have a \"system hardening\" switch) locked it on purpose. If that was not you, read it before anything else. "
	switch h.cl {
	case clPersist:
		f.Reason = eff + " No package sets this flag: someone did, by hand or by script. " + droppers
		f.Benign = hardening + unlockHint(h.path)
		if h.pkg.Status == pkgdb.Match {
			f.Reason = eff + " No package sets this flag: someone did, by hand or by script. The content is still what package " + h.pkg.File.Pkg +
				" installed, so the lock does not protect something an intruder wrote; it may be part of locking a whole directory."
		}
		if h.packagedDir {
			f.Reason = eff + " No package sets this flag: someone did, by hand or by script. Everything in the directory is still what its packages installed, so the lock does not protect something an intruder wrote; hardening tools lock such directories."
			ev["content"] = "only unchanged package files"
		}
	case clConfig:
		f.Reason = eff + " No package sets this flag. Intruders lock /etc/hosts after pointing update or security servers elsewhere, and PAM or SSH server files after weakening them; some administrators lock them as hardening."
		f.Benign = hardening + unlockHint(h.path)
	case clResolv:
		f.Reason = eff + " This is very often done on purpose, to stop DHCP or NetworkManager from rewriting the DNS servers; droppers also do it after pointing DNS at a server of theirs."
		if combined {
			f.Reason += " Here other files are locked in a way droppers do, so check which DNS servers it names."
		}
		f.Benign = "You or your hosting provider fixed the DNS servers. " + unlockHint(h.path)
	case clTemp:
		f.Reason = eff + " Nothing locks files in a temporary directory in normal operation. " + droppers
		f.Benign = "Rare: someone testing chattr. " + unlockHint(h.path)
	case clRunning:
		f.Reason = eff + " A process is running from it right now. No package sets this flag: someone locked the program so that it cannot be removed. " + droppers
		f.Benign = "A security agent that protects its own program, or an administrator who locked it. " + unlockHint(h.path)
		if h.pkg.Status != pkgdb.Match && h.sev < check.Suspicious {
			f.Reason = eff + " A process is running from it right now. Intruders lock their programs so they survive cleanup; some hosting panels and security agents also lock their own."
		}
		if h.pkg.Status == pkgdb.Match {
			f.Reason = eff + " A process is running from it right now. The program is still what package " + h.pkg.File.Pkg +
				" installed, but no package sets this flag, and with it the program cannot be updated."
			f.Benign = hardening + unlockHint(h.path)
		}
	case clUserStart:
		f.Reason = eff + " This file runs commands at every login of the account. Only root can set the flag. Administrators lock it for restricted accounts; intruders lock a start file after adding a command of their own."
		f.Benign = "An administrator locked the start file of a restricted account (a common recipe for rbash or SFTP-only users). " + unlockHint(h.path)
	case clEtc:
		switch {
		case h.dir:
			f.Reason = eff + " No package sets this flag. Intruders lock a directory so that the files they put there cannot be removed; some hardening tools lock configuration directories."
		case h.sev >= check.Suspicious:
			f.Reason = eff + " It is a compiled program or library, in /etc, where only configuration belongs, and no package installed this content. Cron miners keep their program and the library they load into every process there (/etc/sysupdate, /etc/libsystem.so) and lock them against removal."
		default:
			f.Reason = eff + " No package sets this flag: someone locked this file, by hand or by script. Miners lock their configuration and scripts in /etc so that cleanup fails; administrators and hardening tools lock configuration files they do not want changed."
		}
		f.Benign = hardening + unlockHint(h.path)
	case clHome:
		switch {
		case h.sev >= check.Suspicious:
			f.Reason = eff + " It is a compiled program in a home directory, and only root can set this flag. " + droppers
			f.Benign = "Rare: an administrator who locked a program kept in a home directory. " + unlockHint(h.path)
		default:
			f.Reason = eff + " Only root can set this flag, so the account itself did not lock it. Intruders lock what they leave in home directories (often in hidden directories) so that it survives cleanup; administrators lock files of restricted accounts."
			f.Benign = "An administrator locked it on purpose. " + unlockHint(h.path)
		}
	case clSysProg, clSystem:
		switch {
		case h.dir:
			f.Reason = eff + " With it packages that keep files here cannot be installed or updated. Done by a few hardening scripts, and by intruders to keep what they put or replaced here from being removed or reinstalled."
		case h.sev >= check.Suspicious && h.pkg.Status == pkgdb.Mismatch:
			f.Reason = eff + " Its content also differs from what package " + h.pkg.File.Pkg + " installed: a replaced system file that was locked so that reinstalling the package fails."
		case h.sev >= check.Suspicious:
			f.Reason = eff + " No package installed it, and it was locked against removal. " + droppers
		default:
			f.Reason = eff + " Packages never set this flag, and with it the file cannot be updated. Intruders lock tools they replaced; a few hardening scripts lock programs such as su or passwd."
		}
		f.Benign = hardening + unlockHint(h.path)
	case clLocal:
		f.Reason = eff + " Intruders lock their programs so they survive cleanup; some hosting panels and security agents also lock their own files."
		f.Benign = "A hosting panel, a security agent or an administrator locked its own file. " + unlockHint(h.path)
	}
	return f
}

// accountFinding reports locked passwd/shadow/group/gshadow/sudoers files
// together: a hardened server gets one line, not six.
func accountFinding(hs []hit) check.Finding {
	sort.Slice(hs, func(i, j int) bool { return hs[i].path < hs[j].path })
	var names, stamps []string
	var all uint32
	for _, h := range hs {
		names = append(names, h.path)
		stamps = append(stamps, stamp(h))
		all |= h.flags
	}
	list := strings.Join(names, ", ")
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = check.Quote(n)
	}
	return check.Finding{
		Severity: check.Review,
		Key:      "account-files",
		Path:     names[0],
		Title:    fmt.Sprintf("Account and sudo files are locked with the %s: %s", flagWords(all), list),
		Reason: "While the flag is set no password can be changed and no account or sudo rule added or removed, even by root. " +
			"Some hardening guides recommend this; intruders also do it after adding an account or a sudo rule of their own, so that it cannot be taken out again.",
		Verify:      "lsattr -d " + strings.Join(quoted, " "),
		Benign:      "You or a hardening tool locked the account files on purpose (useradd and passwd then fail until they are unlocked). To unlock: chattr -ia <file> (spoor itself never changes anything).",
		Evidence:    map[string]string{"files": list, "flags": flagLetters(all)},
		Fingerprint: check.HashString(stamps...),
	}
}

// folded reports many locked entries of one directory as one finding.
func folded(dir string, hs []hit) check.Finding {
	sort.Slice(hs, func(i, j int) bool { return hs[i].path < hs[j].path })
	var names, stamps []string
	var all uint32
	for _, h := range hs {
		if len(names) < 8 {
			names = append(names, path.Base(h.path))
		}
		stamps = append(stamps, stamp(h))
		all |= h.flags
	}
	ex := strings.Join(names, ", ")
	if len(hs) > len(names) {
		ex += ", ..."
	}
	short := strings.Join(names[:3], ", ") + ", ..."
	return check.Finding{
		Severity: hs[0].sev,
		Key:      "attr-dir:" + dir + ":" + hs[0].sev.String(),
		Path:     dir,
		Title:    fmt.Sprintf("%d entries of %s are locked with the %s (%s)", len(hs), dir, flagWords(all), short),
		Reason: "These files cannot be changed or deleted, even by root, until the flag is taken off. No package sets it: someone locked them, by hand or by script (chattr -R). " +
			"Droppers lock cron jobs, start-up files and their programs this way so that cleanup fails with \"Operation not permitted\"; hardening tools lock whole directories too.",
		Verify:      "lsattr -a " + check.Quote(dir),
		Benign:      "An administrator or a hardening tool locked the directory's files on purpose. To unlock one after you have looked at it: chattr -ia <file> (spoor itself never changes anything).",
		Evidence:    map[string]string{"count": fmt.Sprint(len(hs)), "entries": ex, "flags": flagLetters(all)},
		Fingerprint: check.HashString(stamps...),
	}
}
