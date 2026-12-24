package main

import (
	"fmt"
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/discovery"
)

// scan-discover <absolute target> <home boundary> <mode> <fallback 0|1>
func scanDiscover(args []string, stdout, stderr io.Writer) int {
	if len(args) != 4 || !filepath.IsAbs(args[0]) || !filepath.IsAbs(args[1]) || (args[3] != "0" && args[3] != "1") {
		return 2
	}
	switch args[2] {
	case "deps", "source", "full", "first-party":
	default:
		return 2
	}
	inv, err := discovery.Discover(args[0], discovery.Options{Home: args[1], Source: args[2] == "source", FirstParty: args[2] == "first-party", Fallback: args[3] == "1"})
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project discovery failed: %q\n", err.Error())
		return 3
	}
	if inv.Write(stdout) != nil {
		return 3
	}
	return 0
}
