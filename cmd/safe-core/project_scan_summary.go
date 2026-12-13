package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/projectlane"
)

// The failure path must run independently of the bounded result reader. It
// never touches the scan result, even if the reader timed out before opening it.
const projectScanSummaryUsage = "safe-core: usage: project-scan-summary --result <file> | project-scan-summary --render | (project-scan-summary --result <file> | project-scan-incomplete --reason <reason>) --out <file> --judged <file> --before <digest> --after <digest>"

const (
	scanFileLimit   = 16 << 20
	scanRenderLimit = 1 << 20
)

type scanFileError int

const (
	scanFileOK scanFileError = iota
	scanFileOpenErr
	scanFileTypeErr
	scanFileReadErr
)

func readScanFile(path string) ([]byte, scanFileError) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, scanFileOpenErr
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanFileLimit {
		return nil, scanFileTypeErr
	}
	raw, err := io.ReadAll(io.LimitReader(file, scanFileLimit+1))
	if err != nil {
		return nil, scanFileReadErr
	}
	if len(raw) > scanFileLimit {
		return nil, scanFileTypeErr
	}
	return raw, scanFileOK
}

// Publish a complete document once in the command's private scratch. A
// pre-existing output (including a link) must never be opened or truncated.
func writeScanFile(path string, content []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".scan-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(content)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(file.Name(), path)
}

func projectScanSummary(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, projectScanSummaryUsage)
		return 2
	}
	incomplete := args[0] == "project-scan-incomplete"
	args = args[1:]
	values := map[string]string{}
	render := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--render":
			if render {
				return usage()
			}
			render = true
		case "--result", "--out", "--reason", "--judged":
			if i+1 >= len(args) || args[i+1] == "" {
				return usage()
			}
			if _, dup := values[args[i]]; dup {
				return usage()
			}
			values[args[i]] = args[i+1]
			i++
		case "--before", "--after":
			if i+1 >= len(args) {
				return usage()
			}
			if _, dup := values[args[i]]; dup {
				return usage()
			}
			values[args[i]] = args[i+1]
			i++
		default:
			return usage()
		}
	}

	if render {
		if incomplete || len(values) != 0 {
			return usage()
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, scanRenderLimit+1))
		if err != nil {
			fmt.Fprintln(stderr, "safe-core: project-scan-summary: scan-report: the summary cannot be read")
			return 3
		}
		if len(raw) > scanRenderLimit {
			fmt.Fprintln(stderr, "safe-core: project-scan-summary: scan-report: the document is past its bound")
			return 3
		}
		doc, err := projectlane.ParseReportScan(raw)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-scan-summary: scan-report: %v\n", err)
			return 3
		}
		lines, err := projectlane.RenderReportScan(doc)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-scan-summary: scan-report: %v\n", err)
			return 3
		}
		for _, line := range lines {
			fmt.Fprintln(stdout, line)
		}
		return 0
	}

	if outPath, hasOut := values["--out"]; hasOut {
		resultPath, hasResult := values["--result"]
		reason, hasReason := values["--reason"]
		if hasResult == hasReason || hasReason != incomplete || len(values) != 5 || values["--judged"] == "" {
			return usage()
		}
		if hasReason {
			if _, ok := projectlane.ScanReasonMessages[reason]; !ok {
				return usage()
			}
		}
		judgedRaw, _ := readScanFile(values["--judged"])
		published := projectlane.LockfilePublished(judgedRaw, values["--before"], values["--after"])
		var rawResult []byte
		if hasResult {
			if raw, ferr := readScanFile(resultPath); ferr == scanFileOK {
				rawResult = raw
			}
		}
		doc, err := projectlane.AssembleReportScan(rawResult, reason, published)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-scan-summary: %v\n", err)
			return 3
		}
		lines, err := projectlane.RenderReportScan(doc)
		if err != nil {
			fmt.Fprintf(stderr, "safe-core: project-scan-summary: %v\n", err)
			return 3
		}
		encoded, err := json.Marshal(doc)
		if err != nil {
			return 3
		}
		if err := writeScanFile(outPath, append(encoded, '\n')); err != nil {
			fmt.Fprintln(stderr, "safe-core: project-scan-summary: the scan document cannot be written")
			return 3
		}
		for _, line := range lines {
			fmt.Fprintln(stdout, line)
		}
		return 0
	}

	resultPath, hasResult := values["--result"]
	if incomplete || !hasResult || len(values) != 1 {
		return usage()
	}
	raw, ferr := readScanFile(resultPath)
	switch ferr {
	case scanFileOpenErr:
		fmt.Fprintln(stderr, "safe-core: project-scan-summary: the result cannot be opened")
		return 3
	case scanFileTypeErr:
		fmt.Fprintln(stderr, "safe-core: project-scan-summary: the result is not a regular file within bounds")
		return 3
	case scanFileReadErr:
		fmt.Fprintln(stderr, "safe-core: project-scan-summary: the result cannot be read")
		return 3
	}
	summary, err := projectlane.ReadScanSummary(raw)
	if err != nil {
		fmt.Fprintln(stderr, "safe-core: project-scan-summary: the result carries no verdict")
		return 3
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		return 3
	}
	fmt.Fprintln(stdout, string(encoded))
	return 0
}

// The shell needs an explicit success word so an empty response cannot
// silently claim that every scanner ran.
func projectScanCoverage(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "--result" || args[1] == "" {
		fmt.Fprintln(stderr, "safe-core: usage: project-scan-coverage --result <file>")
		return 2
	}
	raw, status := readScanFile(args[1])
	if status != scanFileOK {
		return 3
	}
	warning, err := projectlane.PreflightCoverage(raw)
	if err != nil {
		return 3
	}
	if warning == "" {
		warning = "ok"
	}
	fmt.Fprintln(stdout, warning)
	return 0
}

// Only by_ecosystem crosses stdin. A large inventory elsewhere in the
// result must not change which critical findings gate the install.
func projectScanScope(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = "safe-core: usage: project-scan-scope --scope <ecosystem> --total <count>"
	if len(args) != 4 || args[0] != "--scope" || args[2] != "--total" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	total, err := strconv.Atoi(args[3])
	if err != nil || total < 0 || strconv.Itoa(total) != args[3] {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	const breakdownLimit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(stdin, breakdownLimit+1))
	if err != nil || len(raw) > breakdownLimit {
		return 3
	}
	gating, others, ok := projectlane.ScopedCritical(raw, args[1], total)
	if !ok {
		return 3
	}
	fmt.Fprintf(stdout, "%d\t%d\t%s\n", gating, total-gating, strings.Join(others, ", "))
	return 0
}
