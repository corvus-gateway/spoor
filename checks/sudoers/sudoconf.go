package sudoers

import (
	"fmt"
	"path"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/heur"
	"github.com/corvus-gateway/spoor/internal/sysview"
)

// sudoConfPath is the sudo front-end configuration. It chooses the policy
// plugin (normally sudoers.so reading /etc/sudoers) and helper libraries.
const sudoConfPath = "/etc/sudo.conf"

// pluginDirs are where sudo looks for plugins given without a directory.
var pluginDirs = []string{"/usr/libexec/sudo", "/usr/lib/sudo", "/usr/lib64/sudo", "/usr/local/libexec/sudo"}

// confEntry is one Plugin or Path line of sudo.conf.
type confEntry struct {
	Line int
	Kind string // "Plugin" or "Path"
	Name string // plugin symbol or path name ("sudoers_policy", "noexec")
	File string // as written
	Args []string
}

// sudoConf is what spoor needs from sudo.conf.
type sudoConf struct {
	Entries []confEntry
	// SudoersFile is the policy file set with sudoers_file= on the
	// sudoers_policy plugin ("" for the default /etc/sudoers).
	SudoersFile string
	sfLine      int
}

// readSudoConf parses /etc/sudo.conf. A missing file gives an empty value.
func readSudoConf(root *sysview.Root) sudoConf {
	var c sudoConf
	b, err := root.ReadFileLimit(sudoConfPath, 1<<20)
	if err != nil {
		return c
	}
	policySeen := false
	for i, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if f[0] != "Plugin" && f[0] != "Path" {
			continue
		}
		e := confEntry{Line: i + 1, Kind: f[0], Name: f[1], File: f[2], Args: f[3:]}
		c.Entries = append(c.Entries, e)
		// Only the first policy plugin is used.
		if e.Kind == "Plugin" && e.Name == "sudoers_policy" && !policySeen {
			policySeen = true
			for _, a := range e.Args {
				if v, ok := strings.CutPrefix(a, "sudoers_file="); ok && v != "" && path.Clean(v) != MainFile {
					c.SudoersFile = path.Clean(v)
					c.sfLine = e.Line
				}
			}
		}
	}
	return c
}

// stockPlugins are the plugin files sudo ships.
var stockPlugins = map[string]bool{"sudoers.so": true, "audit_json.so": true, "group_file.so": true, "system_group.so": true, "sample_approval.so": true}

// findings grades sudo.conf: a plugin or helper library in a temporary or
// hidden place (Suspicious), one no package installed (Review), and a
// policy file other than /etc/sudoers (Review, Suspicious in a temporary
// or hidden place).
func (c sudoConf) findings(ctx *check.Context) []check.Finding {
	var out []check.Finding
	for _, e := range c.Entries {
		if e.Kind == "Path" && e.Name != "noexec" && e.Name != "intercept" && e.Name != "sesh" && e.Name != "askpass" {
			continue
		}
		file := e.File
		if !strings.HasPrefix(file, "/") {
			if e.Kind == "Plugin" && stockPlugins[file] {
				continue
			}
			for _, d := range pluginDirs {
				if p := path.Join(d, file); ctx.Root.Exists(p) {
					file = p
					break
				}
			}
		}
		sev := check.Info
		var why string
		switch {
		case heur.IsTempPath(file) || heur.IsHiddenPath(file):
			sev, why = check.Suspicious, "it is in a temporary or hidden location"
		case !strings.HasPrefix(file, "/"):
			continue // not found; sudo would fail to load it
		case ctx.Pkg.Known():
			if ctx.Pkg.Owned(file) {
				continue
			}
			if ctx.Root.Exists(file) {
				sev, why = check.Review, "no installed package provides it"
			}
		default:
			if e.Kind == "Plugin" && stockPlugins[path.Base(file)] {
				continue
			}
		}
		if sev == check.Info {
			continue
		}
		what := "plugin " + e.Name
		effect := "makes sudo load " + file + " into every sudo run (as root). A planted sudo plugin sees every password typed into sudo and can grant root to anyone"
		switch e.Name {
		case "noexec", "intercept":
			what = e.Name + " library"
			effect = "makes sudo preload " + file + " into the commands it runs for " + strings.ToUpper(e.Name) + " rules, as root"
		case "sesh", "askpass":
			what = e.Name + " helper"
			effect = "makes sudo run " + file + " as a helper program"
		}
		out = append(out, check.Finding{
			Severity: sev,
			Key:      "sudo.conf:" + e.Kind + ":" + e.Name + ":" + file,
			Title:    fmt.Sprintf("sudo loads a %s from %s", what, file),
			Reason:   fmt.Sprintf("Line %d of %s %s; %s.", e.Line, sudoConfPath, effect, why),
			Verify:   fmt.Sprintf("grep -n -v '^#' %s; ls -l %s", sudoConfPath, shellQuote(file)),
			Benign:   "Third-party sudo plugins (session recording, approval workflows) installed by hand.",
			Path:     sudoConfPath,
			Evidence: map[string]string{"line": fmt.Sprint(e.Line), "entry": heur.Truncate(e.Kind+" "+e.Name+" "+e.File, 160)},
			// The file's hash is not computed here: pkg-unowned and
			// ld-preload look at libraries.
			Fingerprint: check.HashString(e.Kind, e.Name, e.File, strings.Join(e.Args, " ")),
		})
	}
	if c.SudoersFile != "" {
		f := check.Finding{
			Severity:    check.Review,
			Key:         "sudo.conf:sudoers_file:" + c.SudoersFile,
			Title:       "sudo reads its rules from " + c.SudoersFile + " instead of /etc/sudoers",
			Reason:      fmt.Sprintf("Line %d of %s sets sudoers_file=%s, so the rules in /etc/sudoers are not used and people checking that file see the wrong rules. spoor checks %s instead.", c.sfLine, sudoConfPath, c.SudoersFile, c.SudoersFile),
			Verify:      fmt.Sprintf("grep -n sudoers_file %s; sudo cat %s", sudoConfPath, shellQuote(c.SudoersFile)),
			Benign:      "Very rare; some appliances keep the sudo policy elsewhere.",
			Path:        sudoConfPath,
			Evidence:    map[string]string{"line": fmt.Sprint(c.sfLine), "sudoers_file": c.SudoersFile},
			Fingerprint: c.SudoersFile,
		}
		if heur.IsTempPath(c.SudoersFile) || heur.IsHiddenPath(c.SudoersFile) {
			f.Severity = check.Suspicious
			f.Reason += " The file is in a temporary or hidden location."
			f.Benign = "Practically never legitimate."
		}
		out = append(out, f)
	}
	return out
}

// limitFindings reports policy files spoor could not read completely. sudo
// reads files of any size and any number of files, so padding or flooding
// must not hide a rule.
func limitFindings(s *Sudoers) []check.Finding {
	var out []check.Finding
	for _, f := range s.TooLarge {
		out = append(out, check.Finding{
			Severity:    check.Suspicious,
			Key:         "too-large:" + f,
			Title:       "sudo rules file is too large to check: " + f,
			Reason:      fmt.Sprintf("%s is larger than spoor reads (%d MB). Real sudo rule files are a few kilobytes; a huge file can hide a rule among junk lines, and sudo still reads all of it.", f, maxFileBytes>>20),
			Verify:      "ls -l " + shellQuote(f) + "; sudo grep -v -E '^[[:space:]]*(#|$)' " + shellQuote(f) + " | sort | uniq -c | sort -rn | head",
			Benign:      "Practically never legitimate.",
			Path:        f,
			Fingerprint: f,
		})
	}
	if s.Truncated {
		out = append(out, check.Finding{
			Severity: check.Suspicious,
			Key:      "too-many-files",
			Title:    fmt.Sprintf("sudo reads more than %d rule files; not all were checked", maxFiles),
			Reason:   "The sudo policy includes an unusually large number of files, so rules in the files beyond the limit were not checked. Flooding a directory with files is a way to hide one.",
			Verify:   "sudo ls /etc/sudoers.d | wc -l; sudo visudo -c",
			Benign:   "Configuration management that writes one file per user on a very large system.",
			Path:     MainFile,
		})
	}
	return out
}
