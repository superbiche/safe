package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/scanreport"
)

func auditHistory(args []string, out io.Writer) int {
	if len(args) == 2 && args[0] == "since" {
		expr, err := scanreport.SinceExpression(args[1])
		if err != nil || expr == "" {
			return 2
		}
		return writeToolFields(out, []string{"date", expr})
	}
	if len(args) != 4 || !filepath.IsAbs(args[1]) {
		return 2
	}
	data := args[1]
	var text string
	switch args[0] {
	case "status":
		if !filepath.IsAbs(args[2]) || args[3] == "" {
			return 2
		}
		config, version := args[2], args[3]
		machines, _ := auditmachine.Load(filepath.Join(config, "machines.json"))
		n, local, ssh := machines.Counts()
		cache, _ := auditmachine.ReadCache(filepath.Join(config, "tools.json"))
		names := strings.Join(cache.Names(), ", ")
		if names == "" {
			names = "none detected"
		}
		text = fmt.Sprintf("safe audit %s\nconfig: %s\ndata:   %s\n\nmachines:       %d (%d local, %d ssh)\nscanners:       %s\nlast scan:      %s\n",
			version, config, data, n, local, ssh, names, scanreport.LastScan(filepath.Join(data, "results")))
	case "diff":
		if args[2] == "" || strings.ContainsAny(args[2], "\r\n") {
			return 2
		}
		var cutoff *int64
		if args[3] != "" {
			epoch, err := strconv.ParseInt(args[3], 10, 64)
			if err != nil {
				return 2
			}
			cutoff = &epoch
		}
		var rc int
		text, rc = historyDiff(data, args[2], cutoff)
		if rc != 0 {
			return rc
		}
	default:
		return 2
	}
	if _, err := io.WriteString(out, text); err != nil {
		return 3
	}
	return 0
}

// Only an explicit "empty" on a successful read requests a first scan.
// Neither a silent core nor an exit status alone can trigger one.
func historyDiff(data, machine string, cutoff *int64) (string, int) {
	dir := filepath.Join(data, "sbom", machine)
	latest, previous, err := scanreport.Pair(dir, cutoff)
	if err != nil {
		return "", 3
	}
	if latest == "" {
		return "empty", 0
	}
	if previous == "" {
		return "no-previous", 0
	}
	info, err := os.Lstat(previous)
	if err != nil || !info.Mode().IsRegular() {
		return "", 3
	}
	old, now := scanreport.Snapshot{Path: previous}, scanreport.Snapshot{Path: latest}
	for _, s := range []*scanreport.Snapshot{&old, &now} {
		s.SBOM, err = readReportFile(s.Path)
		if err != nil {
			return "", 3
		}
		stamp := strings.TrimSuffix(filepath.Base(s.Path), scanreport.SBOMSuffix)
		s.Report, err = readReportFile(filepath.Join(data, "results", machine, stamp+scanreport.ReportSuffix))
		if err != nil && !os.IsNotExist(err) {
			return "", 3
		}
	}
	log, err := readReportFile(filepath.Join(data, "host-allow-log.jsonl"))
	if err != nil {
		log = nil // The supplemental log is optional.
	}
	text, err := scanreport.Diff(machine, old, now, log, info.ModTime().Unix())
	if err != nil {
		return "", 3
	}
	return text, 0
}
