package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/scanreport"
)

// Scanner artifacts can exceed both the argument limit and the size of the
// bounded install summary. Read finished regular files from the scan layout.
func readReportFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	return io.ReadAll(f)
}

// Outputs live in a new private scratch directory. Only the caller publishes
// them, after the JSON and its human rendering have both succeeded.
func writeReportFile(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = write(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func scanReport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 5 && args[0] == "render" && args[1] == "--result" && args[3] == "--display" {
		raw, err := readReportFile(args[2])
		if err != nil {
			return 3
		}
		r, err := scanreport.Parse(raw)
		if err != nil {
			return 3
		}
		summary, err := r.Render(args[4])
		if err != nil {
			return 3
		}
		if _, err = io.WriteString(stdout, summary); err != nil {
			return 3
		}
		return 0
	}
	if len(args) == 0 || args[0] != "build" {
		return 2
	}
	fs := flag.NewFlagSet("scan-report build", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var m scanreport.Metadata
	var in scanreport.Artifacts
	var prev scanreport.Previous
	fs.StringVar(&m.Machine, "machine", "", "")
	fs.StringVar(&m.Date, "date", "", "")
	fs.StringVar(&m.Timestamp, "timestamp", "", "")
	fs.StringVar(&m.Target, "target", "", "")
	fs.StringVar(&m.Strategy, "strategy", "", "")
	fs.StringVar(&m.ScanMode, "mode", "", "")
	fs.StringVar(&m.SBOM, "published-sbom", "", "")
	fs.BoolVar(&in.HasNPMLock, "npm-lock", false, "")
	filtered := fs.Bool("private-filtered", false, "")
	omitted := fs.Int("private-omitted", -1, "")
	out := fs.String("out", "", "")
	summaryPath := fs.String("summary", "", "")
	display := fs.String("display", "", "")
	previous := fs.String("previous-report", "", "")
	oldSBOM := fs.String("previous-sbom", "", "")
	source := fs.String("source", "", "")
	files := []struct {
		path *string
		data *[]byte
	}{
		{fs.String("sbom", "", ""), &in.SBOM},
		{fs.String("osv", "", ""), &in.OSV},
		{fs.String("grype", "", ""), &in.Grype},
		{fs.String("audits", "", ""), &in.Audits},
		{source, &in.Source}, {previous, &prev.Result}, {oldSBOM, &prev.SBOM},
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || m.Machine == "" || m.Date == "" || m.Timestamp == "" || m.Strategy == "" || m.ScanMode == "" || m.SBOM == "" || *out == "" || *summaryPath == "" || *display == "" ||
		(*previous == "") != (*oldSBOM == "") || *omitted < -1 || *filtered && *omitted < 0 {
		return 2
	}
	if *omitted >= 0 {
		in.Private = &scanreport.PrivateFilter{Filtered: *filtered, Omitted: *omitted}
	}
	if *previous != "" {
		prev.FallbackDate = strings.TrimSuffix(filepath.Base(*previous), "-scan.json")
		in.Previous = &prev
	}
	for _, file := range files {
		if *file.path == "" {
			if file.path == source || file.path == previous || file.path == oldSBOM {
				continue
			}
			return 2
		}
		raw, err := readReportFile(*file.path)
		if err != nil {
			return 3
		}
		*file.data = raw
	}
	r, err := scanreport.Build(m, in)
	if err != nil {
		fmt.Fprintln(stderr, "safe-core: scan-report:", err)
		return 3
	}
	summary, err := r.Render(*display)
	if err != nil {
		return 3
	}
	if writeReportFile(*out, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}) != nil {
		return 3
	}
	if writeReportFile(*summaryPath, func(w io.Writer) error {
		_, err := io.WriteString(w, summary)
		return err
	}) != nil {
		return 3
	}
	if _, err := io.WriteString(stdout, r.Tools.DegradedSummary()); err != nil {
		return 3
	}
	return 0
}
