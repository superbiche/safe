package main

import (
	"io"
	"path/filepath"
	"strconv"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runstore"
)

// The shell owns the lock and the final rename. Only a snapshot and the
// optional downloaded body enter this private directory.
func runBlock(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || !filepath.IsAbs(args[1]) {
		return 2
	}
	op, dir := args[0], args[1]
	if op != "add" && op != "remove" && op != "import" {
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || len(fields) != 2 || (fields[0] == "") != (op == "import") {
		return 3
	}
	if _, err := time.Parse(time.DateOnly, fields[1]); err != nil {
		return 3
	}
	store, err := readReportFile(filepath.Join(dir, "store"))
	if err != nil {
		return 3
	}
	var input []byte
	if op == "import" {
		input, err = readReportFile(filepath.Join(dir, "input"))
		if err != nil {
			return 3
		}
	}
	edit, err := runstore.PrepareBlock(store, op, fields[0], fields[1], input)
	if err != nil || jsonfile.WriteAtomic(filepath.Join(dir, "candidate"), edit.Document) != nil {
		return 3
	}
	return writeToolFields(out, append([]string{op, edit.Key, strconv.Itoa(edit.Count)}, edit.Skipped...))
}
