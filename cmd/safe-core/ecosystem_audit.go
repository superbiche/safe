package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"

	"github.com/superbiche/safe/internal/ecoaudit"
	"github.com/superbiche/safe/internal/strictjson"
)

func readAuditOutput(stem, suffix, status string) (ecoaudit.Output, bool) {
	rc, err := strconv.ParseUint(status, 10, 8)
	if err != nil {
		return ecoaudit.Output{}, false
	}
	raw, err := readReportFile(stem + ".raw" + suffix)
	if err != nil {
		return ecoaudit.Output{}, false
	}
	detail, err := readReportFile(stem + ".stderr" + suffix)
	return ecoaudit.Output{Raw: raw, Stderr: detail, Exit: int(rc)}, err == nil
}

func normalizeAudit(args []string, stdin io.Reader) (ecoaudit.Row, bool) {
	var zero ecoaudit.Row
	if len(args) < 2 {
		return zero, false
	}
	scanner, stem := args[0], args[1]
	var evidence, note string
	switch scanner {
	case "pip-audit":
		// Each completed invocation has its own files. Only path/exit pairs
		// cross the pipe, so filenames containing whitespace stay unambiguous.
		raw, err := io.ReadAll(stdin)
		if len(args) != 2 || err != nil || len(raw) == 0 || raw[len(raw)-1] != 0 {
			return zero, false
		}
		fields := bytes.Split(raw[:len(raw)-1], []byte{0})
		if len(fields)%2 != 0 {
			return zero, false
		}
		var targets []ecoaudit.PipTarget
		for i := 0; i < len(fields); i += 2 {
			o, ok := readAuditOutput(stem, "."+strconv.Itoa(i/2+1), string(fields[i+1]))
			if !ok || len(fields[i]) == 0 {
				return zero, false
			}
			targets = append(targets, ecoaudit.PipTarget{Name: filepath.Base(string(fields[i])), Output: o})
		}
		return ecoaudit.NormalizePip(targets), true
	case "composer-audit":
		if len(args) != 5 || (args[3] != "installed" && args[3] != "lock") {
			return zero, false
		}
		evidence, note = args[3], args[4]
	case "npm-audit", "cargo-audit", "govulncheck":
		if len(args) != 3 {
			return zero, false
		}
	default:
		return zero, false
	}
	o, ok := readAuditOutput(stem, "", args[2])
	if !ok {
		return zero, false
	}
	return ecoaudit.Normalize(scanner, o, evidence, note), true
}

// Read exactly one record per scheduled runner, even when a runner wrote
// nothing. A missing record must never look like an empty set of findings.
func auditRows(root string, files []string) ([]ecoaudit.Row, bool) {
	rows := make([]ecoaudit.Row, len(files))
	for i, file := range files {
		raw, err := readReportFile(file)
		var fields map[string]json.RawMessage
		if err != nil || strictjson.RejectRepeatedMembers(raw) != nil || json.Unmarshal(raw, &fields) != nil || json.Unmarshal(raw, &rows[i]) != nil {
			return nil, false
		}
		for _, key := range []string{"scanner", "status", "total", "critical", "high", "medium", "low", "unknown"} {
			if len(fields[key]) == 0 || string(fields[key]) == "null" {
				return nil, false
			}
		}
		if rows[i].Scanner == "" || rows[i].Status == "" {
			return nil, false
		}
		rows[i].Root = root
	}
	return rows, true
}

func workspaceRows(base string, count int, stdin io.Reader) ([]ecoaudit.Row, bool) {
	dec := json.NewDecoder(stdin)
	rows := []ecoaudit.Row{}
	for range count {
		var group []ecoaudit.Row
		if dec.Decode(&group) != nil || group == nil {
			return nil, false
		}
		for _, r := range group {
			if r.Scanner == "" || r.Status == "" || r.Root == "" {
				return nil, false
			}
		}
		rows = append(rows, group...)
	}
	if dec.Decode(new(json.RawMessage)) != io.EOF {
		return nil, false
	}
	ecoaudit.CoverWorkspaces(base, rows)
	return rows, true
}

func ecosystemAudit(args []string, stdin io.Reader, stdout io.Writer) int {
	var value any
	var ok bool
	switch args[0] {
	case "audit-normalize":
		value, ok = normalizeAudit(args[1:], stdin)
	case "audit-rows":
		if len(args) < 2 {
			return 2
		}
		value, ok = auditRows(args[1], args[2:])
	case "audit-workspaces":
		if len(args) != 3 || !filepath.IsAbs(args[1]) {
			return 2
		}
		n, err := strconv.Atoi(args[2])
		if err != nil || n < 0 {
			return 2
		}
		value, ok = workspaceRows(args[1], n, stdin)
	default:
		return 2
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if !ok || enc.Encode(value) != nil {
		return 3
	}
	return 0
}
