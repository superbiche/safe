package main

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/superbiche/safe/internal/projectlane"
)

const reportLimit = 16 << 20

// projectReport says whether a file is a report of a lane command: exit 0 for
// a document in its schema and its canonical form, 3 otherwise. The suites hold
// what the lane wrote to it.
func projectReport(args []string, _, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "check" {
		fmt.Fprintln(stderr, "safe-core: usage: safe-core project-report check <file>")
		return 2
	}
	raw, err := readReport(args[1])
	if err == nil {
		err = projectlane.CheckReportDocument(raw)
	}
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-report: not a report of this schema: %v\n", err)
		return 3
	}
	return 0
}

func readReport(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > reportLimit {
		return nil, fmt.Errorf("not a regular file of at most %d bytes", reportLimit)
	}
	return io.ReadAll(file)
}
