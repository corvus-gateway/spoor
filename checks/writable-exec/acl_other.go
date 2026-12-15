//go:build !linux

package writableexec

func readACL(string) *acl { return nil }
