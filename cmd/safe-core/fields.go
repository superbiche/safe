package main

import (
	"io"
	"strings"
)

// The Bash programs hand words to a command, and read its answer, as fields
// that each end with a NUL. The last field is "end", so a cut stream is never
// taken for a whole one.
func toolFields(in io.Reader) ([]string, bool) {
	data, err := io.ReadAll(in)
	f := strings.Split(string(data), "\x00")
	if err != nil || len(f) < 2 || f[len(f)-1] != "" || f[len(f)-2] != "end" {
		return nil, false
	}
	return f[:len(f)-2], true
}

func writeToolFields(out io.Writer, fields []string) int {
	for _, value := range append(fields[:len(fields):len(fields)], "end") {
		if _, err := io.WriteString(out, value+"\x00"); err != nil {
			return 3
		}
	}
	return 0
}
