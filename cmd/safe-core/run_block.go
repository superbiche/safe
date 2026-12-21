package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/runstore"
)

// Older shells own the lock and the final rename. Only a snapshot and the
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

var blockURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// Only a missing local name can select a download. In particular a dangling
// symlink is a local read error, even if its name looks like a URL.
func blockInput(config, source string) ([]byte, error) {
	if blockURL.MatchString(source) {
		if _, err := os.Lstat(source); os.IsNotExist(err) {
			body, err := runprobe.Blocklist(config+"/config.json", source)
			if err != nil {
				return nil, errors.New("blocklist download failed; check the URL and retry")
			}
			return body, nil
		}
	}
	body, err := jsonfile.ReadRegular(source)
	if err != nil {
		return nil, errors.New("cannot read blocklist input; supply a regular local file")
	}
	return body, nil
}

func nativeBlock(config, op, operand string, stderr io.Writer) int {
	file := config + "/blocked.json"
	var input []byte
	var err error
	name := operand
	if op == "import" {
		name = ""
		input, err = blockInput(config, operand)
		if err != nil {
			fmt.Fprintln(stderr, runError+err.Error())
			return 1
		}
	}
	var edit runstore.Edit
	err = jsonfile.EditSnapshot(file, func(previous []byte) (any, error) {
		loc, err := systemZone()
		if err != nil {
			return nil, err
		}
		edit, err = runstore.PrepareBlock(previous, op, name, time.Now().In(loc).Format(time.DateOnly), input)
		return edit.Document, err
	})
	switch {
	case errors.Is(err, jsonfile.ErrBusy):
		fmt.Fprintf(stderr, runError+"cannot lock %s; retry\n", file)
		return 1
	case errors.Is(err, runstore.ErrBlockName):
		fmt.Fprintln(stderr, runError+"REJECTED: invalid package name: "+operand)
		return 1
	case err != nil:
		fmt.Fprintf(stderr, runError+"cannot update blocklist; check %s and the input\n", file)
		return 1
	}
	for _, entry := range edit.Skipped {
		fmt.Fprintln(stderr, "\033[33msafe run:\033[0m skipping invalid package entry: "+entry)
	}
	const info = "\033[36msafe run:\033[0m "
	switch op {
	case "add":
		fmt.Fprintln(stderr, info+"blocked "+edit.Key)
	case "remove":
		fmt.Fprintln(stderr, info+"unblocked "+edit.Key)
	case "import":
		fmt.Fprintf(stderr, info+"blocklist now has %d entries\n", edit.Count)
	}
	return 0
}
