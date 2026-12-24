//go:build !safetest

// Package seam answers the test parameters of a program under test.
//
// The programs of safe read no variable and no file that changes what they
// check: their constants are constants. The Bash suites used to edit the
// constants in the copies they laid out. A compiled program cannot be edited,
// so the suites build it with the safetest tag and write the values in the
// file safe-test-seams beside the program. The released build has no reader:
// Value is this constant function and the file name is not in the binary
// (tests/go checks both).
package seam

// Enabled reports whether this build reads test parameters.
const Enabled = false

// Value returns the test parameter of that name. Always unset here.
func Value(string) (string, bool) { return "", false }

// Kept returns a variable a suite kept through the entry of the programs.
// Always unset here.
func Kept(string) (string, bool) { return "", false }
