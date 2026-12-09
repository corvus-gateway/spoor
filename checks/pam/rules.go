package pam

import (
	"regexp"
	"strconv"
	"strings"
)

// actions parses a bracketed control ("[success=1 default=ignore]") into
// lower-case value=action pairs. Plain controls return nil.
func actions(control string) map[string]string {
	c := strings.ToLower(strings.TrimSpace(control))
	if !strings.HasPrefix(c, "[") {
		return nil
	}
	out := map[string]string{}
	for _, kv := range strings.Fields(strings.Trim(c, "[]")) {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

// jump reports whether a bracket action skips the following rules ("1",
// "2", ...).
func jump(a string) bool {
	n, err := strconv.Atoi(a)
	return err == nil && n > 0
}

// successEnds reports whether a module's success ends the stack, or skips
// over the rules that follow it: "sufficient", or a bracketed control whose
// success (or default, which then also covers success) action is "done" or
// a jump. Placed in front of the password check, such a rule on a module
// that always succeeds (pam_permit) makes any password work. Debian's
// common-auth uses "auth required pam_permit.so" after "requisite
// pam_deny.so", which is harmless and not matched.
func successEnds(control string) bool {
	if strings.EqualFold(control, "sufficient") {
		return true
	}
	a := actions(control)
	if a == nil {
		return false
	}
	s, ok := a["success"]
	if !ok {
		s = a["default"]
	}
	return s == "done" || jump(s)
}

// credentialModules check a password (or another secret) in auth stacks.
var credentialModules = map[string]bool{
	"pam_unix.so": true, "pam_unix2.so": true, "pam_sss.so": true, "pam_ldap.so": true,
	"pam_krb5.so": true, "pam_winbind.so": true, "pam_userdb.so": true, "pam_pwdb.so": true,
}

// failureAccepted reports whether a bracketed control treats a failed
// password check like a success: the action for "default" or "auth_err" is
// "ok" or "done", or the same jump as for "success" (so a wrong password
// skips over pam_deny exactly like a right one). Distribution files use
// "default=ignore" or "default=die" on password modules.
func failureAccepted(control string) bool {
	a := actions(control)
	if a == nil {
		return false
	}
	for _, k := range []string{"default", "auth_err"} {
		v, ok := a[k]
		if !ok {
			continue
		}
		if v == "ok" || v == "done" || (jump(v) && v == a["success"]) {
			return true
		}
	}
	return false
}

// succeedIfOptions are pam_succeed_if arguments that are not conditions.
var succeedIfOptions = map[string]bool{
	"debug": true, "use_uid": true, "quiet": true, "quiet_fail": true, "quiet_success": true, "audit": true,
}

// alwaysTrue reports whether pam_succeed_if's conditions hold for every
// user ("uid >= 0", "uid > -1", "user =~ *"), which turns
// "auth sufficient pam_succeed_if.so ..." into "any password works".
// Conditions that select some users (gdm's "user ingroup nopasswdlogin",
// RHEL's "uid < 500") are not matched.
func alwaysTrue(args []string) bool {
	var conds []string
	for _, a := range args {
		if !succeedIfOptions[strings.ToLower(a)] {
			conds = append(conds, a)
		}
	}
	if len(conds) == 0 || len(conds)%3 != 0 {
		return false
	}
	for i := 0; i < len(conds); i += 3 {
		field, op, val := strings.ToLower(conds[i]), strings.ToLower(conds[i+1]), conds[i+2]
		ok := false
		switch field {
		case "uid", "gid":
			n, err := strconv.Atoi(val)
			if err != nil {
				return false
			}
			switch op {
			case ">=", "ge":
				ok = n <= 0
			case ">", "gt":
				ok = n < 0
			}
		case "user", "service", "shell", "home", "ruser", "rhost", "tty":
			ok = (op == "=~" || op == "glob") && strings.Trim(val, "*") == ""
		}
		if !ok {
			return false
		}
	}
	return true
}

// rootDaemonServices are services whose program runs as root while it
// authenticates someone else (sshd, login, display managers). For them
// pam_rootok, which only checks that the calling program runs as root,
// always succeeds. su, runuser, chfn and chsh use it legitimately: there
// it means "the caller already is root".
var rootDaemonServices = map[string]bool{
	"sshd": true, "login": true, "remote": true, "other": true, "cockpit": true,
	"gdm-password": true, "lightdm": true, "sddm": true, "xrdp-sesman": true, "vsftpd": true,
}

// secretRe matches credentials written on a command line (a password
// option, a token variable, user:password in a URL); evidence is sent in
// notifications, so they are masked.
var secretRe = regexp.MustCompile(`(?i)(://[^/\s:@]+:)[^@\s]+@|\b((?:[a-z0-9_]*(?:pass(?:word|wd)?|token|secret|api_?key)[a-z0-9_]*)\s*[=:]\s*|--?(?:pass(?:word)?|token|secret)[= ]\s*)("[^"]*"|'[^']*'|[^\s;&|]+)`)

// userPassRe matches "curl -u user:password".
var userPassRe = regexp.MustCompile(`(\s-u\s*|--user[= ])([^:\s'"]+:)[^\s'"]+`)

// redact masks credentials in a line used as evidence.
func redact(s string) string {
	s = userPassRe.ReplaceAllString(s, "${1}${2}***")
	return secretRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := secretRe.FindStringSubmatch(m)
		if sm[1] != "" {
			return sm[1] + "***@"
		}
		return sm[2] + "***"
	})
}
