package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/runstore"
)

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
