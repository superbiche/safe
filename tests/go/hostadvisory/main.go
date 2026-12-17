// Command hostadvisory checks the real advisory and malware fixtures in
// tests/contract/lane_auditor.sh with the same reader as --accept-block.
package main

import (
	"errors"
	"log"
	"os"
	"slices"

	"github.com/superbiche/safe/internal/runstore"
)

func read(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	return runstore.BlockingAdvisories(raw, "npm", "fixture", "1.0.0")
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("expected advisory and malware audit files")
	}
	if ids, err := read(os.Args[1]); err != nil || !slices.Equal(ids, []string{"GHSA-crit-0001"}) {
		log.Fatalf("advisory BLOCK: got %q, %v", ids, err)
	}
	if ids, err := read(os.Args[2]); !errors.Is(err, runstore.ErrNotAdvisory) || len(ids) != 0 {
		log.Fatalf("malware BLOCK: got %q, %v", ids, err)
	}
}
