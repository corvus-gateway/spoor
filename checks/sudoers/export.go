package sudoers

// Command is one command a rule grants, with Cmnd_Alias names resolved.
type Command struct {
	Command  string // "/usr/local/bin/backup.sh --full", "ALL"
	NoPasswd bool
	// AsRoot is true when the command may be run as root.
	AsRoot bool
}

// Commands returns the commands rule r grants (negated entries left out),
// for other checks that need to know what sudo lets users run as root.
func (s *Sudoers) Commands(r Rule) []Command {
	var out []Command
	for _, c := range expandCmnds(s, r.Cmnds) {
		if c.Negated {
			continue
		}
		root, _ := runasTarget(s, c.Runas)
		out = append(out, Command{Command: c.Command, NoPasswd: c.NoPasswd, AsRoot: root})
	}
	return out
}

// Principals returns the users and groups a rule applies to, User_Alias
// names resolved, in plain words ("alice", "group deploy", "every user").
func (s *Sudoers) Principals(r Rule) []string {
	var out []string
	for _, p := range expandUsers(s, r.Users) {
		out = appendUnique(out, p.Name)
	}
	return out
}
