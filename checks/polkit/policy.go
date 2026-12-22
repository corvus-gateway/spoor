package polkit

import (
	"path"
	"regexp"
	"strings"

	systemdunits "github.com/corvus-gateway/spoor/checks/systemd-units"
	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
)

// Action definitions (*.policy) say what polkit answers when no rule
// does. A definition with <allow_any>yes</allow_any> and an
// org.freedesktop.policykit.exec.path annotation is "pkexec PROGRAM runs
// as root for anyone, no password".

var (
	xmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	actionRe     = regexp.MustCompile(`(?s)<action\s+id\s*=\s*["']([^"']*)["']\s*>(.*?)</action\s*>`)
	allowRe      = regexp.MustCompile(`(?s)<(allow_any|allow_inactive|allow_active)\s*>\s*([a-z_]+)\s*</`)
	annotateRe   = regexp.MustCompile(`(?s)<annotate\s+key\s*=\s*["']([^"']*)["']\s*>(.*?)</annotate\s*>`)
)

func xmlText(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "<![CDATA[") && strings.HasSuffix(s, "]]>") {
		s = s[9 : len(s)-3]
	}
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'").Replace(strings.TrimSpace(s))
}

func (r *run) policies() {
	for _, p := range r.files(policyDir, ".policy") {
		if r.ctx.Err() != nil {
			return
		}
		own, pkg := systemdunits.Own(r.ctx, p)
		if own == systemdunits.OwnSame {
			continue
		}
		src, ok := r.read(p, "polkit action file")
		if !ok {
			continue
		}
		r.policy(p, src, own, pkg)
	}
}

func (r *run) policy(p, src string, own systemdunits.Ownership, pkg string) {
	verify := "sudo cat -n " + check.Quote(p)
	if pkg != "" {
		verify += "; " + systemdunits.VerifyPkgCmd(r.ctx, p, pkg)
	}
	origin := ownText(own, pkg)
	worst := check.Info
	var open []string
	for _, m := range actionRe.FindAllStringSubmatch(xmlCommentRe.ReplaceAllString(src, ""), -1) {
		id, body := m[1], m[2]
		allow := map[string]string{}
		for _, a := range allowRe.FindAllStringSubmatch(body, -1) {
			allow[a[1]] = a[2]
		}
		var yes []string
		for _, k := range []string{"allow_any", "allow_inactive", "allow_active"} {
			if allow[k] == "yes" {
				yes = append(yes, k)
			}
		}
		if len(yes) == 0 {
			continue
		}
		// allow_any and allow_inactive reach SSH sessions and services;
		// allow_active only people at the machine's own screen.
		remote := yes[0] != "allow_active"
		prog := ""
		for _, a := range annotateRe.FindAllStringSubmatch(body, -1) {
			if a[1] == "org.freedesktop.policykit.exec.path" {
				prog = xmlText(a[2])
			}
		}
		root := false
		for _, ra := range rootActions {
			root = root || id == ra
		}
		f := check.Finding{
			Key: "action:" + p + ":" + id, Path: p, Verify: verify + "; pkaction --verbose --action-id " + check.Quote(id), Fingerprint: check.HashString(src),
			Evidence: map[string]string{"file": p, "action": id, "yes_for": strings.Join(yes, ", ")},
			Benign:   "An installer's own helper that is meant to be started by anyone.",
		}
		whom := "every user, also over SSH and from services"
		if !remote {
			whom = "anyone at the machine's own screen"
		}
		why, sev := "", check.Info
		switch {
		case root:
			sev = check.Suspicious
			why = "The action " + id + " is allowed to " + whom + " without a password, and " + rootWhy(id) + "."
			f.Title = "polkit action " + id + " is open without a password (" + path.Base(p) + ")"
		case prog != "":
			f.Evidence["program"] = prog
			f.Title = "polkit lets " + whom + " run " + heur.Truncate(prog, 80) + " as root without a password (" + path.Base(p) + ")"
			lead := "The action " + id + " in " + p + " makes \"pkexec " + prog + "\" run as root for " + whom + ", with no password asked. "
			pown, ppkg := systemdunits.Own(r.ctx, prog)
			st, serr := r.ctx.Root.Stat(prog)
			switch {
			case systemdunits.BadLocation(prog):
				sev, why = check.Suspicious, lead+"The program is kept in a temporary or hidden place."
			case systemdunits.IsInterpreter(path.Base(prog)):
				sev, why = check.Suspicious, lead+"The program is a shell or script interpreter, so this is a root shell for whoever asks."
			case serr == nil && st.Mode().Perm()&0o002 != 0:
				sev, why = check.Suspicious, lead+"Every user may overwrite that program."
			case pown == systemdunits.OwnNone:
				sev, why = check.Suspicious, lead+"No package installed that program."
				if serr != nil {
					sev, why = check.Review, lead+"The program does not exist (yet)."
				}
			case pown == systemdunits.OwnChanged || pown == systemdunits.OwnConfEdit:
				sev, why = check.Suspicious, lead+"The program differs from what package "+ppkg+" installed."
			default:
				// A packaged program: many of them give a shell when run
				// as root (editors, pagers, interpreters behind wrappers).
				sev, why = check.Review, lead+"Check that the program cannot be made to run other commands."
			}
			if !remote && sev == check.Suspicious {
				sev = check.Review
			}
		case own == systemdunits.OwnChanged || own == systemdunits.OwnConfEdit:
			sev = check.Review
			f.Title = "changed polkit action file allows " + id + " without a password (" + path.Base(p) + ")"
			why = "The file differs from what package " + pkg + " installed, and it allows " + id + " to " + whom + " without a password. Compare it with the packaged file to see whether this answer was changed."
			origin = ""
		default:
			open = append(open, id)
			continue
		}
		f.Severity, f.Reason = sev, why
		if origin != "" {
			f.Reason += " " + origin
		}
		if sev > worst {
			worst = sev
		}
		r.add(f)
	}
	if worst == check.Info && own != systemdunits.OwnUnknown {
		f := check.Finding{
			Key: "file:" + p, Path: p, Severity: check.Info, Verify: verify, Fingerprint: check.HashString(src),
			Title:    "polkit action file not installed by a package: " + p,
			Reason:   "Listed so that new or changed polkit action files are noticed.",
			Benign:   "Software installed without the package manager (a vendor installer, a build from source).",
			Evidence: map[string]string{"file": p},
		}
		if pkg != "" {
			f.Title = "polkit action file changed after installation: " + p
		}
		if len(open) > 0 {
			f.Evidence["allowed_without_password"] = heur.Truncate(strings.Join(open, ", "), 300)
		}
		r.add(f)
	}
}
