package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"strconv"
	"time"
)

// Run the same command as the static CLI. Keep export bytes inside the
// receipt until the shell has both the complete response and the exit code.
func runTransfer(args []string, stdin io.Reader, out, stderr io.Writer) int {
	if len(args) < 2 || (args[0] != "init" && args[0] != "skip") {
		return 2
	}
	verb := args[1]
	switch verb {
	case "export":
		if len(args) != 2 {
			return 2
		}
	case "import":
		if len(args) < 3 {
			return 2
		}
	default:
		return 2
	}
	argv := append([]string{"host-allow"}, args[1:]...)
	if args[0] == "skip" {
		argv = append([]string{"--no-init"}, argv...)
	}
	var body bytes.Buffer
	rc := nativeRunWithTimeout(argv, stdin, &body, stderr, 90*time.Second)
	if rc != 0 && rc != 1 && rc != 102 {
		return rc
	}
	return writeToolFields(out, []string{"run-transfer/1", verb, strconv.Itoa(rc), body.String(), fmt.Sprintf("%x", sha256.Sum256(body.Bytes()))})
}
