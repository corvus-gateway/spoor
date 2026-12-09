package sysview

import (
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PasswordState describes the shadow password field without exposing it.
type PasswordState string

const (
	// PasswordSet means a password hash is present (the account can log in
	// with a password).
	PasswordSet PasswordState = "set"
	// PasswordLocked means the field starts with "!" or "*" (no password
	// login).
	PasswordLocked PasswordState = "locked"
	// PasswordEmpty means the field is empty: login without any password.
	PasswordEmpty PasswordState = "empty"
	// PasswordUnknown means no shadow entry was found or readable.
	PasswordUnknown PasswordState = "unknown"
)

// User is one /etc/passwd entry joined with its /etc/shadow state. The
// password hash itself is never kept.
type User struct {
	Name  string
	UID   int
	GID   int
	Gecos string
	Home  string
	Shell string
	// PasswdField is the second field of /etc/passwd ("x" normally). Only
	// its state matters: "" means no password at all.
	PasswdEmpty bool
	// Password is the state of the shadow entry.
	Password PasswordState
	// LastChange is the shadow "last password change" date, zero if unknown.
	LastChange time.Time
	// Line is the 1-based line number in /etc/passwd.
	Line int
}

// CanLogin reports whether the shell allows an interactive login.
func (u User) CanLogin() bool { return LoginShell(u.Shell) }

// LoginShell reports whether shell is an interactive shell (not nologin,
// false, sync, halt, shutdown).
func LoginShell(shell string) bool {
	if shell == "" {
		return true // login(1) falls back to /bin/sh
	}
	switch path.Base(shell) {
	case "nologin", "false", "sync", "halt", "shutdown", "true":
		return false
	}
	return true
}

// Users parses /etc/passwd and /etc/shadow of the scanned system.
func (r *Root) Users() ([]User, error) {
	b, err := r.ReadFileLimit("/etc/passwd", 8<<20)
	if err != nil {
		return nil, err
	}
	shadow := map[string]struct {
		state PasswordState
		last  time.Time
	}{}
	if sb, err := r.ReadFileLimit("/etc/shadow", 8<<20); err == nil {
		for _, line := range strings.Split(string(sb), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 2 || f[0] == "" {
				continue
			}
			var st PasswordState
			switch {
			case f[1] == "":
				st = PasswordEmpty
			case strings.HasPrefix(f[1], "!") || strings.HasPrefix(f[1], "*"):
				st = PasswordLocked
			default:
				st = PasswordSet
			}
			var last time.Time
			if len(f) > 2 {
				if days, err := strconv.Atoi(f[2]); err == nil && days > 0 {
					last = time.Unix(int64(days)*86400, 0).UTC()
				}
			}
			shadow[f[0]] = struct {
				state PasswordState
				last  time.Time
			}{st, last}
		}
	}
	var users []User
	for i, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		u := User{
			Name: f[0], UID: uid, GID: gid, Gecos: f[4], Home: f[5], Shell: f[6],
			PasswdEmpty: f[1] == "", Password: PasswordUnknown, Line: i + 1,
		}
		if s, ok := shadow[u.Name]; ok {
			u.Password = s.state
			u.LastChange = s.last
		}
		users = append(users, u)
	}
	return users, nil
}

// Group is one /etc/group entry.
type Group struct {
	Name    string
	GID     int
	Members []string
}

// Groups parses /etc/group.
func (r *Root) Groups() ([]Group, error) {
	b, err := r.ReadFileLimit("/etc/group", 8<<20)
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || strings.HasPrefix(line, "#") {
			continue
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		var members []string
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, m)
			}
		}
		out = append(out, Group{Name: f[0], GID: gid, Members: members})
	}
	return out, nil
}

// Home is a home directory and the accounts that use it.
type Home struct {
	Dir   string
	Users []User
}

// Homes returns every distinct existing home directory from /etc/passwd,
// plus /root, plus directories under /home that no account names (left over
// from deleted accounts, still worth looking at). Sorted by directory.
func (r *Root) Homes() []Home {
	byDir := map[string]*Home{}
	users, _ := r.Users()
	for _, u := range users {
		if u.Home == "" || u.Home == "/" || u.Home == "/nonexistent" {
			continue
		}
		d := clean(u.Home)
		st, err := r.Stat(d)
		if err != nil || !st.IsDir() {
			continue
		}
		h := byDir[d]
		if h == nil {
			h = &Home{Dir: d}
			byDir[d] = h
		}
		h.Users = append(h.Users, u)
	}
	extra := []string{"/root"}
	if ents, err := r.ReadDir("/home"); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				extra = append(extra, path.Join("/home", e.Name()))
			}
		}
	}
	for _, d := range extra {
		if _, ok := byDir[d]; ok {
			continue
		}
		if st, err := r.Stat(d); err == nil && st.IsDir() {
			byDir[d] = &Home{Dir: d}
		}
	}
	out := make([]Home, 0, len(byDir))
	for _, h := range byDir {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out
}

// ExpandHome expands a pattern starting with "~/" into one pattern per home
// directory. Other patterns are returned unchanged.
func (r *Root) ExpandHome(pattern string) []string {
	if !strings.HasPrefix(pattern, "~/") {
		return []string{pattern}
	}
	var out []string
	for _, h := range r.Homes() {
		out = append(out, path.Join(h.Dir, pattern[2:]))
	}
	return out
}
