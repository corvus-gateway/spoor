// Package sshkeys implements the "ssh-keys" check: every public key that may
// log in over SSH (authorized_keys of every home directory and the
// locations set with AuthorizedKeysFile in sshd_config).
//
// Adding a key is the most common way intruders keep access, so each key is
// listed for review; keys on accounts that should never log in, or keys
// that force a suspicious command, are graded higher.
package sshkeys

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/corvus-gateway/spoor/checks/accounts"
	sshdconfig "github.com/corvus-gateway/spoor/checks/sshd-config"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

func init() { check.Register(Check{}) }

// Check is the "ssh-keys" check.
type Check struct{}

// Meta describes the check. sshd_config is watched too, because a new
// AuthorizedKeysFile location changes which files hold keys.
func (Check) Meta() check.Meta {
	return check.Meta{
		ID:     "ssh-keys",
		Title:  "SSH authorized_keys of every account",
		Attack: []string{"T1098.004"},
		Tier:   check.TierFile,
		Watch: []string{"~/.ssh/authorized_keys", "~/.ssh/authorized_keys2", "~/.ssh",
			"~/.ssh/rc", "~/.ssh/environment",
			"/etc/ssh/authorized_keys", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"},
		NeedsProc: false,
	}
}

// Limits on hostile input.
const (
	// maxFileBytes is the most read from one key file. sshd reads files of
	// any size, so a larger file is reported instead of skipped quietly.
	maxFileBytes = sysview.DefaultMaxRead
	// maxKeys is the number of ordinary (Review) keys listed per file;
	// keys graded higher are always reported.
	maxKeys  = 2000
	maxFiles = 5000
)

// keyFile is one authorized_keys file and the accounts it applies to.
type keyFile struct {
	Path     string
	Home     string         // home directory it was derived from ("" for a shared file)
	Accounts []sysview.User // empty for orphan homes and shared files
	Shared   bool           // an absolute AuthorizedKeysFile without tokens: applies to every account
	Orphan   bool           // home directory that no account uses
	Real     string         // Path with symbolic links resolved (inside the root)
}

// Run lists every authorized key.
func (c Check) Run(ctx *check.Context) ([]check.Finding, error) {
	cfg := sshdconfig.Load(ctx.Root)
	patterns := cfg.AuthorizedKeysFiles()
	for _, d := range sshdconfig.DefaultAuthorizedKeysFiles {
		patterns = appendUnique(patterns, d)
	}
	users, err := ctx.Root.Users()
	if err != nil {
		ctx.Note("ssh-keys: cannot read /etc/passwd: %v", err)
	}
	files := collect(ctx.Root, patterns, users)
	if len(files) > maxFiles {
		ctx.Note("ssh-keys: %d candidate files, only the first %d checked", len(files), maxFiles)
		files = files[:maxFiles]
	}
	sc := scanCtx{rng: accounts.LoadUIDRange(ctx.Root), rootOwner: fsRootOwner(ctx.Root), sftpOnly: sftpForced(cfg)}
	var out []check.Finding
	for _, kf := range files {
		if ctx.Err() != nil {
			return sanitize(out), ctx.Err()
		}
		out = append(out, scanFile(ctx, kf, sc)...)
	}
	out = append(out, loginScripts(ctx, users, cfg)...)
	return sanitize(out), nil
}

// collect expands the AuthorizedKeysFile patterns for every home directory
// and account into the list of existing files.
func collect(root *sysview.Root, patterns []string, users []sysview.User) []keyFile {
	byPath := map[string]*keyFile{}
	var order []string
	add := func(p string, kf keyFile) {
		if old, ok := byPath[p]; ok {
			for _, u := range kf.Accounts {
				if !hasUser(old.Accounts, u.Name) {
					old.Accounts = append(old.Accounts, u)
				}
			}
			old.Orphan = old.Orphan && kf.Orphan
			return
		}
		st, err := root.Stat(p)
		if err != nil || st.IsDir() {
			return
		}
		kf.Path = p
		kf.Real = p
		if r, err := root.Resolve(p); err == nil {
			kf.Real = r
		}
		byPath[p] = &kf
		order = append(order, p)
	}
	homes := root.Homes()
	for _, pat := range patterns {
		perUser := strings.Contains(pat, "%u") || strings.Contains(pat, "%U")
		home := !strings.HasPrefix(pat, "/") || strings.Contains(pat, "%h")
		switch {
		case home || perUser:
			// Every account, whatever its home: sshd uses the home from
			// /etc/passwd even when it is "/" or "/nonexistent" (an
			// intruder can create /nonexistent/.ssh for "nobody").
			for _, u := range users {
				if u.Home == "" && home {
					continue
				}
				h := path.Clean("/" + u.Home)
				p := sshdconfig.ExpandTokens(pat, h, u.Name, strconv.Itoa(u.UID))
				add(p, keyFile{Home: h, Accounts: []sysview.User{u}})
			}
			if perUser || !home {
				continue
			}
			// Home directories no account uses any more.
			for _, h := range homes {
				if len(h.Users) == 0 {
					add(sshdconfig.ExpandTokens(pat, h.Dir, "", ""), keyFile{Home: h.Dir, Orphan: true})
				}
			}
		default:
			add(path.Clean(pat), keyFile{Shared: true})
		}
	}
	sort.Strings(order)
	out := make([]keyFile, 0, len(order))
	for _, p := range order {
		out = append(out, *byPath[p])
	}
	return out
}

func hasUser(us []sysview.User, name string) bool {
	for _, u := range us {
		if u.Name == name {
			return true
		}
	}
	return false
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// scanCtx holds facts shared by all files of one run.
type scanCtx struct {
	rng       accounts.UIDRange
	rootOwner uint32
	sftpOnly  bool // sshd forces internal-sftp somewhere
}

// sftpForced reports whether sshd_config forces SFTP for some connections
// (ForceCommand internal-sftp), the usual setup for upload-only accounts.
func sftpForced(cfg *sshdconfig.Config) bool {
	if cfg == nil {
		return false
	}
	for _, d := range cfg.All("forcecommand") {
		if v := d.Value(); strings.Contains(v, "internal-sftp") || strings.Contains(v, "sftp-server") {
			return true
		}
	}
	return false
}

// accountKind classifies who a key file lets in.
type accountKind int

const (
	kindNormal  accountKind = iota // root or a regular login account
	kindService                    // only system or nologin accounts
	kindOrphan                     // a /home directory without account
	kindShared                     // file shared by every account
)

// classify returns the kind of the accounts of a file and a display name.
func classify(kf keyFile, rng accounts.UIDRange) (accountKind, string, *sysview.User) {
	switch {
	case kf.Shared:
		return kindShared, "any account", nil
	case len(kf.Accounts) == 0:
		return kindOrphan, "deleted account (" + kf.Home + ")", nil
	}
	for i, u := range kf.Accounts {
		if u.UID == 0 || (u.CanLogin() && !rng.IsSystem(u)) {
			return kindNormal, u.Name, &kf.Accounts[i]
		}
	}
	return kindService, kf.Accounts[0].Name, &kf.Accounts[0]
}

// scanFile reads one authorized_keys file and returns its findings.
func scanFile(ctx *check.Context, kf keyFile, sc scanCtx) []check.Finding {
	var out []check.Finding
	kind, who, acct := classify(kf, sc.rng)
	if f, ok := permFinding(ctx.Root, kf, who, sc.rootOwner); ok {
		out = append(out, f)
	}
	b, tooLarge, err := readPrefix(ctx.Root, kf.Path, maxFileBytes)
	if err != nil {
		ctx.Note("ssh-keys: %s: %v", kf.Path, err)
		return out
	}
	if tooLarge {
		out = append(out, check.Finding{
			Severity: check.Suspicious,
			Key:      "too-large:" + kf.Path,
			Title:    "SSH key file of " + who + " is too large to check completely",
			Reason:   fmt.Sprintf("%s is larger than %d MB; only the beginning was checked. Real key files are a few kilobytes, and sshd reads all of it, so junk lines may be hiding a key.", kf.Path, maxFileBytes>>20),
			Verify:   "ls -l " + shellQuote(kf.Path) + "; sudo ssh-keygen -lf " + shellQuote(kf.Path) + " | tail",
			Benign:   "Practically never legitimate.",
			Path:     kf.Path,
		})
	}
	listed, bad := 0, 0
	seen, seenFP := map[string]bool{}, map[string]bool{}
	for i, line := range strings.Split(string(b), "\n") {
		if i&1023 == 0 && ctx.Err() != nil {
			return out
		}
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, err := ParseLine(t)
		if err != nil {
			if bad++; bad <= maxKeys {
				out = append(out, badLine(kf, who, i+1, t, err))
			}
			continue
		}
		// The same key on several lines: sshd uses the first line whose
		// from= (and similar) restrictions match, so a later line with
		// other options can still apply. Identical lines are listed once.
		id := k.Fingerprint + "\x00" + k.Options
		if seen[id] {
			continue
		}
		again := seenFP[k.Fingerprint]
		seen[id], seenFP[k.Fingerprint] = true, true
		f := keyFinding(kf, kind, who, acct, k, i+1, sc)
		if again {
			f.Key += ":" + check.HashString(k.Options)
			f.Reason += " The same key appears earlier in this file with other options."
		}
		if f.Severity <= check.Review {
			if listed++; listed > maxKeys {
				continue
			}
		}
		out = append(out, f)
	}
	if listed > maxKeys || bad > maxKeys {
		out = append(out, check.Finding{
			Severity: check.Review,
			Key:      "too-many:" + kf.Path,
			Title:    fmt.Sprintf("SSH key file of %s has more than %d keys or lines; only the first are listed", who, maxKeys),
			Reason:   "An unusually large key file. Keys graded higher than Review are still all reported, but ordinary keys beyond the limit are not listed one by one.",
			Verify:   "sudo ssh-keygen -lf " + shellQuote(kf.Path) + " | wc -l",
			Benign:   "Very large teams that share one account.",
			Path:     kf.Path,
			Evidence: map[string]string{"keys": strconv.Itoa(listed), "bad_lines": strconv.Itoa(bad)},
		})
	}
	return out
}

// readPrefix reads at most max bytes of a regular file and reports whether
// there was more.
func readPrefix(root *sysview.Root, p string, max int64) ([]byte, bool, error) {
	f, err := root.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > max {
		return b[:max], true, nil
	}
	return b, false, nil
}

// keyFinding grades one key.
func keyFinding(kf keyFile, kind accountKind, who string, acct *sysview.User, k Key, line int, sc scanCtx) check.Finding {
	ev := map[string]string{
		"file":        kf.Path,
		"line":        strconv.Itoa(line),
		"type":        k.Type,
		"fingerprint": k.Fingerprint,
		"account":     who,
	}
	if k.Comment != "" {
		ev["comment"] = heur.Truncate(k.Comment, 60)
	}
	if k.Options != "" {
		ev["options"] = heur.Truncate(k.Options, 160)
	}
	if acct != nil {
		ev["uid"] = strconv.Itoa(acct.UID)
		ev["shell"] = acct.Shell
	}
	title := fmt.Sprintf("SSH key for %s: %s %s", who, shortType(k.Type), shortFP(k.Fingerprint))
	if k.Comment != "" {
		title += " (" + heur.Truncate(k.Comment, 40) + ")"
	}
	f := check.Finding{
		Severity:    check.Review,
		Key:         kf.Path + ":" + k.Fingerprint,
		Title:       title,
		Path:        kf.Path,
		Verify:      fmt.Sprintf("sudo ssh-keygen -lf %s; sudo cat %s", shellQuote(kf.Path), shellQuote(kf.Path)),
		Benign:      "A key the administrator or a team member added, or one installed by the hosting provider or cloud-init.",
		Evidence:    ev,
		Fingerprint: check.HashString(k.Options, k.Type, k.Fingerprint, who),
	}
	var reasons []string
	switch kind {
	case kindNormal:
		reasons = append(reasons, fmt.Sprintf("Anyone holding the private half of this key can log in as %s. Make sure you know whose key it is.", who))
	case kindShared:
		reasons = append(reasons, "This file is set with AuthorizedKeysFile for every account, so the key can log in as any user.")
	case kindOrphan:
		reasons = append(reasons, fmt.Sprintf("The key is in %s, a home directory no current account uses. It does nothing unless an account with that home is created again, but it may be left over from an intruder or an old user.", kf.Home))
	case kindService:
		f.Severity = check.Suspicious
		reasons = append(reasons, fmt.Sprintf("%s is a service account that should not log in, yet this key lets someone in as it (for tunnels or commands even without a shell). Intruders hide keys on such accounts.", who))
		f.Benign = "Git hosting (Gitea, GitLab), backup or deployment tools that log in as a service user; such keys usually carry a command= option."
		switch {
		case k.Command != "" && fixedCommand(k.Command):
			f.Severity = check.Review
			reasons = append(reasons, "The key is limited to a fixed command, which is how Git hosting and backup tools use service accounts.")
		case sc.sftpOnly && acct != nil && !sc.rng.IsSystem(*acct):
			f.Severity = check.Review
			reasons = append(reasons, "The SSH server forces SFTP (ForceCommand internal-sftp), so this is probably a file-transfer-only user.")
			f.Benign = "SFTP-only accounts with a nologin shell that upload files with a key."
		case acct != nil && acct.CanLogin() && standardShell(acct.Shell):
			// A system account with a real shell: database replication
			// and backup tools (barman, pgBackRest) log in as postgres.
			f.Severity = check.Review
			reasons = append(reasons, fmt.Sprintf("It has a normal shell (%s), as database and backup accounts sometimes do.", acct.Shell))
			f.Benign = "Database replication or backup tools that log in as a service account (for example postgres for barman or pgBackRest)."
		}
	}
	if k.Command != "" {
		f.Title += ", forced command: " + heur.Truncate(k.Command, 40)
		ev["command"] = heur.Truncate(k.Command, 120)
		if user, disabled, ok := cloudStub(k); ok && stubOptionsSafe(k) {
			// The key can only print "Please login as ..." and exit: a
			// cloud image's way to turn root (or opc, ...) logins away.
			f.Severity = check.Info
			f.Benign = "Cloud images (cloud-init disable_root) copy the default user's key to root, or to another account they turn away, this way."
			reasons = []string{fmt.Sprintf("This key only prints \"Please login as the user %s rather than the user %s\" and disconnects, and port forwarding is disabled, so it cannot be used to log in or open tunnels.", user, disabled)}
		} else if ok {
			reasons = append(reasons, "The forced command is cloud-init's stub that only prints a message and disconnects, but the key's options do not disable port forwarding (or enable something else), so it can still be used to open tunnels.")
		} else if tempOrStrong(k.Command) {
			f.Severity = check.Suspicious
			reasons = append(reasons, "The key forces a command that "+commandWhy(k.Command)+".")
		} else if fixedCommand(k.Command) {
			reasons = append(reasons, "The key may only run a fixed command (command= option).")
		} else {
			reasons = append(reasons, "The forced command starts a shell or chains commands, so it does not really limit what the key can do.")
		}
	}
	for _, env := range k.Environment {
		if hits := heur.Scan(env); heur.Strongest(hits) == heur.Strong || strings.HasPrefix(env, "LD_") {
			f.Severity = check.Suspicious
			reasons = append(reasons, "The key sets the environment variable "+heur.Truncate(env, 60)+", which can load foreign code at login.")
		}
	}
	if k.From != "" {
		ev["from"] = heur.Truncate(k.From, 80)
	}
	if k.CertAuthority {
		reasons = append(reasons, "It is a certificate authority: every key signed by it can log in.")
	}
	if path.Base(kf.Path) == "authorized_keys2" {
		reasons = append(reasons, "It is in authorized_keys2, an old file name that OpenSSH still reads but few people look at.")
	}
	if oddKeyLocation(kf.Path) || oddKeyLocation(kf.Real) {
		f.Severity = check.Suspicious
		where := "The key file is"
		if kf.Real != kf.Path {
			where = "The key file is a link to " + kf.Real + ", which is"
			ev["link_target"] = kf.Real
		}
		reasons = append(reasons, where+" in a temporary or hidden directory, where nobody keeps real login keys.")
		f.Benign = "Practically never legitimate."
	}
	f.Reason = strings.Join(reasons, " ")
	return f
}

// cloudStubRe matches the forced command cloud-init puts on the key of the
// account it turns away (disable_root: true; usually root, on Oracle Cloud
// Ubuntu also opc). Its disable_root_opts are
//
//	no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo 'Please login as the user \"$USER\" rather than the user \"$DISABLE_USER\".';echo;sleep 10;exit 142"
//
// Both names are account names (letters, digits, ".", "_", "-"; at most
// 32 characters), so no quote or shell operator can slip in.
var cloudStubRe = regexp.MustCompile(`^echo 'Please login as the user "([A-Za-z0-9._][A-Za-z0-9._-]{0,31})" rather than the user "([A-Za-z0-9._][A-Za-z0-9._-]{0,31})".';echo;sleep 10;exit 142$`)

// cloudStub reports whether a key's forced command is exactly cloud-init's
// "please log in as the default user" stub, with no environment= or
// cert-authority option that could change what the key does, and returns
// the two account names.
func cloudStub(k Key) (user, disabled string, ok bool) {
	m := cloudStubRe.FindStringSubmatch(k.Command)
	if m == nil || len(k.Environment) != 0 || k.CertAuthority {
		return "", "", false
	}
	return m[1], m[2], true
}

// stubSafeOptions are the options a cloud-init stub key may carry. A
// forced command does not stop "ssh -N -L/-R/-D": port forwarding must be
// off (no-port-forwarding, or restrict), and nothing may turn it back on
// (port-forwarding, permitopen, permitlisten, tunnel).
var stubSafeOptions = map[string]bool{
	"command": true, "no-port-forwarding": true, "no-agent-forwarding": true,
	"no-x11-forwarding": true, "no-pty": true, "no-user-rc": true,
	"restrict": true, "from": true,
}

// stubOptionsSafe reports whether a stub key's options disable port
// forwarding and enable nothing else.
func stubOptionsSafe(k Key) bool {
	off := false
	for _, n := range k.OptionNames {
		if !stubSafeOptions[n] {
			return false
		}
		if n == "no-port-forwarding" || n == "restrict" {
			off = true
		}
	}
	return off
}

// oddKeyLocation reports whether a key file is in a temporary directory or
// below a hidden directory other than .ssh.
func oddKeyLocation(p string) bool {
	if heur.IsTempPath(p) {
		return true
	}
	parts := strings.Split(path.Dir(p), "/")
	for _, c := range parts {
		if len(c) > 1 && c[0] == '.' && c != ".." && c != ".ssh" {
			return true
		}
	}
	return false
}

// standardShell reports whether sh is an ordinary shell in a system
// directory, written without tricks (no spaces or control characters).
func standardShell(sh string) bool {
	switch path.Dir(sh) {
	case "/bin", "/usr/bin", "/usr/local/bin":
	default:
		return false
	}
	switch path.Base(sh) {
	case "sh", "bash", "dash", "zsh", "ksh", "rbash":
		return true
	}
	return false
}

// shellPrograms are programs that, as a forced command, give a shell or
// run arbitrary code, so the command does not limit what the key can do.
var shellPrograms = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "tcsh": true,
	"fish": true, "ash": true, "rbash": true, "busybox": true, "env": true, "su": true, "sudo": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "php": true,
	"node": true, "lua": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
	"script": true, "screen": true, "tmux": true, "exec": true, "eval": true, "nohup": true, "setsid": true,
}

// fixedCommand reports whether a forced command really limits the key to
// one program (Gitea, GitLab shell, borg serve, rrsync): no shell or
// interpreter, no shell operators, no temporary path or strong heuristic.
func fixedCommand(cmd string) bool {
	if tempOrStrong(cmd) || strings.ContainsAny(cmd, ";|&`$<>\n") {
		return false
	}
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return false
	}
	base := strings.TrimRight(path.Base(strings.Trim(f[0], `"'`)), "0123456789.")
	return !shellPrograms[base] && !heur.IsHiddenPath(f[0])
}

// tempOrStrong reports whether a forced command runs from a temporary
// directory or matches a strong heuristic.
func tempOrStrong(cmd string) bool {
	return commandWhy(cmd) != ""
}

func commandWhy(cmd string) string {
	hits := heur.Scan(cmd)
	var strong []heur.Hit
	for _, h := range hits {
		if h.Level == heur.Strong || h.Rule == "temp-exec" {
			strong = append(strong, h)
		}
	}
	if len(strong) > 0 {
		return strings.ToLower(heur.Describe(strong)[:1]) + heur.Describe(strong)[1:]
	}
	for _, w := range strings.Fields(cmd) {
		if heur.IsTempPath(strings.Trim(w, `"';`)) {
			return "runs a program from a temporary directory"
		}
	}
	return ""
}

// badLine reports a line that is neither a comment nor a valid key. Its
// content is not included (it could be a pasted private key).
func badLine(kf keyFile, who string, line int, text string, err error) check.Finding {
	return check.Finding{
		Severity:    check.Review,
		Key:         kf.Path + ":line:" + check.HashString(text),
		Title:       fmt.Sprintf("Unreadable line %d in SSH key file of %s", line, who),
		Reason:      fmt.Sprintf("Line %d of %s is not a valid public key (%v). sshd ignores it, but someone edited this file by hand.", line, kf.Path, err),
		Verify:      fmt.Sprintf("sudo sed -n '%dp' %s | cut -c1-60", line, shellQuote(kf.Path)),
		Benign:      "A key broken by copy and paste (wrapped line), or a note written without a leading #.",
		Path:        kf.Path,
		Evidence:    map[string]string{"file": kf.Path, "line": strconv.Itoa(line), "length": strconv.Itoa(len(text))},
		Fingerprint: check.HashString(text),
	}
}

// permFinding reports key files or .ssh directories that others can write
// or that belong to the wrong user. sshd's StrictModes ignores such files,
// but they are still odd.
func permFinding(root *sysview.Root, kf keyFile, who string, rootOwner uint32) (check.Finding, bool) {
	var problems []string
	check1 := func(p string, st fs.FileInfo) {
		uid := uidOf(st)
		if uid == rootOwner {
			uid = 0
		}
		if st.Mode().Perm()&0o022 != 0 {
			problems = append(problems, fmt.Sprintf("%s is writable by group or others (%s)", p, st.Mode().Perm()))
		}
		// Files in a home no account uses still belong to the old UID.
		if uid != 0 && !kf.Orphan && !ownedByAccount(kf.Accounts, uid) {
			problems = append(problems, fmt.Sprintf("%s is owned by UID %d, not by %s", p, uid, who))
		}
	}
	st, err := root.Stat(kf.Path)
	if err != nil {
		return check.Finding{}, false
	}
	check1(kf.Path, st)
	if dir := path.Dir(kf.Path); path.Base(dir) == ".ssh" {
		if dst, err := root.Stat(dir); err == nil {
			check1(dir, dst)
		}
	}
	if len(problems) == 0 {
		return check.Finding{}, false
	}
	return check.Finding{
		Severity:    check.Review,
		Key:         "perm:" + kf.Path,
		Title:       "SSH key file of " + who + " has unsafe owner or permissions",
		Reason:      upperFirst(strings.Join(problems, "; ")) + ". Another user could add keys here; sshd normally refuses such files (StrictModes), but this is not how SSH sets them up.",
		Verify:      fmt.Sprintf("ls -la %s %s", shellQuote(path.Dir(kf.Path)), shellQuote(kf.Path)),
		Benign:      "Files copied as root or with a wrong chmod (for example chmod 664).",
		Path:        kf.Path,
		Evidence:    map[string]string{"file": kf.Path, "problems": heur.Truncate(strings.Join(problems, "; "), 200)},
		Fingerprint: check.HashString(problems...),
	}, true
}

// ownedByAccount reports whether uid is one of the accounts of a file.
func ownedByAccount(us []sysview.User, uid uint32) bool {
	for _, u := range us {
		if uint32(u.UID) == uid {
			return true
		}
	}
	return false
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// fsRootOwner is the owner of "/" of the scanned system: 0 on real systems,
// the test user in unit tests (where it stands for root).
func fsRootOwner(root *sysview.Root) uint32 {
	st, err := root.Stat("/")
	if err != nil {
		return 0
	}
	return uidOf(st)
}

func uidOf(st fs.FileInfo) uint32 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Uid
	}
	return 0
}

// shortType turns "ssh-ed25519" into "ed25519".
func shortType(t string) string {
	t = strings.TrimPrefix(t, "ssh-")
	if strings.HasPrefix(t, "ecdsa-sha2-") {
		return "ecdsa"
	}
	return t
}

// shortFP shortens a fingerprint for titles.
func shortFP(fp string) string {
	if len(fp) > 19 {
		return fp[:19] + "…"
	}
	return fp
}

// Key is one parsed authorized_keys line.
type Key struct {
	Options       string // raw options field, "" if none
	Type          string
	Fingerprint   string // "SHA256:..." like ssh-keygen -lf
	Comment       string
	Command       string   // command= value
	Environment   []string // environment= values
	From          string   // from= value
	CertAuthority bool
	OptionNames   []string // every option name, lower case, in order
}

// ParseLine parses an authorized_keys line (not a comment or blank).
func ParseLine(line string) (Key, error) {
	var k Key
	rest := strings.TrimSpace(line)
	first, _ := cutField(rest)
	if !isKeyType(first) {
		opts, after, err := cutOptions(rest)
		if err != nil {
			return k, err
		}
		k.Options = opts
		rest = strings.TrimSpace(after)
		if err := k.parseOptions(opts); err != nil {
			return k, err
		}
	}
	typ, rest := cutField(rest)
	if !isKeyType(typ) {
		return k, fmt.Errorf("unknown key type")
	}
	blob, rest := cutField(rest)
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil || len(raw) < 4 {
		return k, fmt.Errorf("key data is not valid base64")
	}
	k.Type = typ
	sum := sha256.Sum256(raw)
	k.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	k.Comment = strings.TrimSpace(rest)
	return k, nil
}

// cutField splits off the first whitespace-separated word.
func cutField(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

// cutOptions splits the options field (which may contain quoted spaces)
// from the rest of the line.
func cutOptions(s string) (string, string, error) {
	inQ := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && inQ && i+1 < len(s):
			i++
		case c == '"':
			inQ = !inQ
		case (c == ' ' || c == '\t') && !inQ:
			return s[:i], s[i:], nil
		}
	}
	if inQ {
		return "", "", fmt.Errorf("unterminated quote in options")
	}
	return s, "", fmt.Errorf("no key after options")
}

// parseOptions extracts the options that matter.
func (k *Key) parseOptions(opts string) error {
	for _, o := range splitOptions(opts) {
		name, val, hasVal := strings.Cut(o, "=")
		name = strings.ToLower(name)
		k.OptionNames = append(k.OptionNames, name)
		if hasVal {
			val = unquote(val)
		}
		switch name {
		case "command":
			k.Command = val
		case "environment":
			k.Environment = append(k.Environment, val)
		case "from":
			k.From = val
		case "cert-authority":
			k.CertAuthority = true
		}
	}
	return nil
}

// splitOptions splits on commas outside double quotes.
func splitOptions(s string) []string {
	var out []string
	start, inQ := 0, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQ {
				i++
			}
		case '"':
			inQ = !inQ
		case ',':
			if !inQ {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func unquote(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	return strings.ReplaceAll(v, `\"`, `"`)
}

// isKeyType reports whether s names an OpenSSH public key algorithm.
func isKeyType(s string) bool {
	switch s {
	case "ssh-rsa", "ssh-dss", "ssh-ed25519", "ssh-ed448",
		"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ssh-ed25519@openssh.com":
		return true
	}
	return strings.HasSuffix(s, "-cert-v01@openssh.com") &&
		(strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-") || strings.HasPrefix(s, "sk-"))
}
