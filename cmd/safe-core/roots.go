package main

import (
	"fmt"
	"io"

	"github.com/superbiche/safe/internal/roots"
)

// loadRoots reads the record beside this program; a test replaces it (the test binary has no record beside it).
var loadRoots = roots.ForExecutable

// rootsCommand prints the roots record beside this program, one key=value per line, then source=: what the
// bash programs' reader answers for the same directory (tests/contract/roots_record.sh holds the two to it),
// and what `safe doctor` reports. A record that cannot be used is exit 100 and one line.
func rootsCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: safe-core roots")
		return 2
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	fmt.Fprintf(stdout, "home=%s\nconfig=%s\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\nsource=%s\nrecord=%s\n",
		r.Home, r.Config, r.Data, r.Bin, r.Completions, r.Cache, r.Zshrc, r.Source, r.Record)
	return 0
}
