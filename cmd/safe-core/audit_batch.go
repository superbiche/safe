package main

import (
	"encoding/json"
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/auditcli"
)

// The input lives in the auditor's private scratch directory. Keep both
// the request and its projection off argv, the environment and the reply.
func auditBatch(dir string, argv []string, out io.Writer) int {
	mode := auditcli.BatchMode(argv)
	raw, err := readReportFile(filepath.Join(dir, "input.json"))
	if err != nil {
		return 3
	}
	batch, status := auditcli.ParseBatch(raw, mode != "verdict")
	if status == "ok" {
		err = writeReportFile(filepath.Join(dir, "pkgs.json"), func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetEscapeHTML(false)
			return enc.Encode(batch.Packages)
		})
		if err != nil {
			return 3
		}
	}
	return writeToolFields(out, []string{"scanner-batch", mode, status})
}
