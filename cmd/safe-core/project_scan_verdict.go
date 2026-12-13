package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/projectlane"
)

// An explicit mode tag keeps an empty, partial or mismatched response from
// looking like a clean reading. Only audit mode emits human-readable detail
// after the header. No free text participates in a shell decision.
func projectScanVerdict(args []string, stdout, stderr io.Writer) int {
	if len(args) < 3 || args[0] != "--result" ||
		!(len(args) == 3 && (args[2] == "--projected" || args[2] == "--audit") || len(args) == 4 && args[2] == "--preflight") {
		fmt.Fprintln(stderr, "safe-core: usage: project-scan-verdict --result <file> (--preflight <tool> | --projected | --audit)")
		return 2
	}
	f, err := os.OpenFile(args[1], os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 3
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return 3
	}
	s, err := projectlane.ReadInstallScan(f, args[2] == "--audit")
	if err != nil {
		return 3
	}
	switch args[2] {
	case "--preflight":
		scope, gating, others, coverage := s.Preflight(args[3])
		if coverage == "" {
			coverage = "ok"
		}
		fmt.Fprintf(stdout, "preflight|%s|%d|%d|%s|%s\n", scope, gating, s.Total-gating, strings.Join(others, ", "), coverage)
	case "--projected":
		p, err := s.Projected()
		if err != nil {
			return 3
		}
		critical := "-"
		if p.Critical >= 0 {
			critical = fmt.Sprint(p.Critical)
		}
		covered := 0
		if p.NpmCovered {
			covered = 1
		}
		fmt.Fprintf(stdout, "projected|%s|%d|%d|%s\n", critical, covered, p.NpmCritical, strings.Join(p.Broken, ", "))
	case "--audit":
		a, err := s.Audit()
		if err != nil {
			return 3
		}
		fmt.Fprintf(stdout, "audit|%s|%d|%s|%s\n%s\t%s\n", a.Verdict, a.Critical, strings.Join(a.Broken, ", "), strings.Join(a.Sources, ", "), a.Summary, a.Findings)
	}
	return 0
}
