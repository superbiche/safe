// Command checkstatic checks the Linux release binaries without executing
// them. This also covers architectures other than the test host's.
package main

import (
	"bytes"
	"debug/elf"
	"fmt"
	"os"
)

func main() {
	for _, path := range os.Args[1:] {
		if err := check(path); err != nil {
			fmt.Fprintf(os.Stderr, "checkstatic: %s: %v\n", path, err)
			os.Exit(1)
		}
	}
}

func check(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if f.Type != elf.ET_EXEC || f.Entry == 0 {
		return fmt.Errorf("expected static executable")
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return fmt.Errorf("unexpected program header %s", p.Type)
		}
	}
	// The parameters of the test builds must not be readable in a release.
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if bytes.Contains(raw, []byte("safe-test-seams")) {
		return fmt.Errorf("the test parameter reader is in the release build")
	}
	return nil
}
