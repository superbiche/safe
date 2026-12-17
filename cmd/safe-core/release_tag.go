package main

import (
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/releasetag"
)

// A complete empty result means no candidate or no usable signature.
// Keep raw Git bytes on stdin and return only the tag or line number.
func releaseTag(args []string, in io.Reader, out io.Writer) int {
	if !(len(args) == 2 && args[0] == "select" || len(args) == 3 && args[0] == "metadata") {
		return 2
	}
	raw, err := io.ReadAll(in)
	if err != nil {
		return 3
	}
	var answer string
	if args[0] == "select" {
		var ok bool
		answer, ok = releasetag.Newest(args[1], string(raw))
		if !ok {
			return 3
		}
	} else if line := releasetag.SignatureLine(args[1], args[2], string(raw)); line != 0 {
		answer = strconv.Itoa(line)
	}
	return writeToolFields(out, []string{"release-tag", args[0], answer})
}
