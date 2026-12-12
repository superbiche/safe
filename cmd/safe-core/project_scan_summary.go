package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/superbiche/safe/internal/projectlane"
)

// project-scan-summary reads the result document of the project scan and prints the summary a report may keep (counts per ecosystem of
// the known set, scanner names), never the scan's free text; or assembles the ReportScan document for the project lane (--out) and
// prints its bounded stderr report lines; or strictly validates and renders a ReportScan document from stdin (--render). Exits 0 on
// success, 3 when a document cannot be read/written or fails validation, 2 for usage.
const projectScanSummaryUsage = "safe-core: usage: safe-core project-scan-summary --result <file> | safe-core project-scan-summary --out <file> (--result <file> | --reason <reason>) (--lockfile-published <true|false> | --judged <file> --before <digest> --after <digest>) | safe-core project-scan-summary --render"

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

func writeScanFile(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return fmt.Errorf("not a regular file")
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func projectScanSummary(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, projectScanSummaryUsage)
		return 2
	}
	values := map[string]string{}
	render := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--render":
			if render {
				return usage()
			}
			render = true
		case "--result", "--out", "--reason", "--lockfile-published", "--judged":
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
		if len(values) != 0 {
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
		if hasResult == hasReason {
			return usage()
		}
		if hasReason {
			if _, ok := projectlane.ScanReasonMessages[reason]; !ok {
				return usage()
			}
		}
		pubStr, hasPub := values["--lockfile-published"]
		judgedPath, hasJudged := values["--judged"]
		before, hasBefore := values["--before"]
		after, hasAfter := values["--after"]
		var published bool
		switch {
		case hasPub && !hasJudged && !hasBefore && !hasAfter:
			switch pubStr {
			case "true":
				published = true
			case "false":
				published = false
			default:
				return usage()
			}
		case !hasPub && hasJudged && hasBefore && hasAfter:
			judgedRaw, _ := readScanFile(judgedPath)
			published = projectlane.LockfilePublished(judgedRaw, before, after)
		default:
			return usage()
		}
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
	if !hasResult || len(values) != 1 {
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
