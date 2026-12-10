//go:build !linux

package report

import "os"

// winCols is not implemented outside Linux; COLUMNS still works.
func winCols(*os.File) int { return 0 }
