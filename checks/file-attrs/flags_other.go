//go:build !linux

package fileattrs

type osFlags struct{}

func defaultReader() FlagReader { return osFlags{} }

func (osFlags) Flags(string) (uint32, error) { return 0, ErrUnsupported }
