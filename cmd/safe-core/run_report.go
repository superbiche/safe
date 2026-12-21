package main

import (
	"bytes"
	"io"
	"strconv"
	"time"
)

// runReport is the checked transport for a shell that already handled
// startup. Keep the vocabulary closed even as nativeRun gains mutations.
func runReport(args []string, out, stderr io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	kind := args[0]
	words := []string{"--no-init"}
	var timeout time.Duration
	switch kind {
	case "audit-stream":
		return runAuditStream(args[1:], 3, out, stderr)
	case "audit":
		// Older shells consume a header followed by the raw log on stdout.
		if _, err := io.WriteString(out, "audit\x00"); err != nil {
			return 3
		}
		return nativeRunWithTimeout(append(words, args...), nil, out, stderr, 0)
	case "private-registry", "private-json":
		if len(args) != 1 {
			return 2
		}
		words = append(words, "private-registry", "list")
		if kind == "private-json" {
			words = append(words, "--json")
		}
	case "review":
		if len(args) < 2 {
			return 2
		}
		seconds, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil || seconds == 0 || seconds > 99999 {
			return 2
		}
		timeout = time.Duration(seconds) * time.Second
		words = append(words, "host-allow", "review")
		words = append(words, args[2:]...)
	case "host-allow", "scripts-allow", "one-shot-project", "block", "status":
		if len(args) != 1 {
			return 2
		}
		words = append(words, kind)
	default:
		return 2
	}
	var body, diagnostic bytes.Buffer
	rc := nativeRunWithTimeout(words, nil, &body, &diagnostic, timeout)
	return writeToolFields(out, []string{"run-report/1", kind, strconv.Itoa(rc), body.String(), diagnostic.String()})
}
