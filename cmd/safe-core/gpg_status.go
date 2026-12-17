package main

import (
	"io"

	"github.com/superbiche/safe/internal/gpgstatus"
)

// Empty primary is a complete negative result. An incomplete frame must
// never look like an ordinary skipped key or signature.
func gpgStatus(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	switch args[0] {
	case "export", "subkey", "follow", "release":
	default:
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || len(fields) != 2 || (args[0] == "subkey") != (fields[0] != "") {
		return 3
	}
	var primary string
	switch args[0] {
	case "export":
		primary = gpgstatus.ExportedPrimary(fields[1])
	case "subkey":
		primary = gpgstatus.SubkeyPrimary(fields[1], fields[0])
	default:
		primary = gpgstatus.VerifiedPrimary(fields[1], args[0] == "release")
	}
	return writeToolFields(out, []string{"gpg-status", args[0], primary})
}
