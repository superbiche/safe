//go:build !linux

package host

import "os"

// IsTerminal answers no where safe has no terminal detection: nobody is then
// taken for the operator.
func IsTerminal(*os.File) bool { return false }
