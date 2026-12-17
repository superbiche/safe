package main

import (
	"encoding/json"
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/runstore"
)

// Compatibility protocol for an older safe-run during an upgrade. Only
// stage the proposal in its scratch directory. Never publish from here.
func runScripts(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || (args[0] != "add" && args[0] != "remove") || !filepath.IsAbs(args[1]) {
		return 2
	}
	op, dir := args[0], args[1]
	fields, ok := toolFields(in)
	if !ok || (op == "add" && len(fields) != 4) || (op == "remove" && len(fields) != 1) {
		return 3
	}
	store, err := readReportFile(filepath.Join(dir, "store"))
	if err != nil {
		return 3
	}
	var grant *runstore.ScriptGrant
	if op == "add" {
		scripts, err := readReportFile(filepath.Join(dir, "scripts"))
		if err != nil {
			return 3
		}
		grant = &runstore.ScriptGrant{Version: fields[1], SHA: fields[2], Ecosystem: "npm", Added: fields[3], Scripts: scripts}
	}
	edit, err := runstore.PrepareScripts(store, fields[0], grant)
	if err != nil || writeStoreCandidate(dir, edit) != nil {
		return 3
	}
	return writeToolFields(out, []string{"scripts-allow", op, edit.Key})
}

func writeStoreCandidate(dir string, edit runstore.Edit) error {
	return writeReportFile(filepath.Join(dir, "candidate"), func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(edit.Document)
	})
}
