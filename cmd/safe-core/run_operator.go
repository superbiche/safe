package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/superbiche/safe/internal/gpgstatus"
)

// The command names the denied action. Only the handoff needs the package,
// fingerprint or quoted import path. Registry edits name the id on both lines.
func writeOperatorRefusal(stderr io.Writer, command, operand string) error {
	hint := command
	if operand != "" {
		hint += " " + operand
	}
	_, err := fmt.Fprint(stderr, runError+"BLOCKED: "+command+" requires an interactive operator terminal\n"+
		runError+"  ask the operator to run: safe run "+hint+"\n"+
		runError+"  agent contract: safe explain\n")
	return err
}

func privateCommand(verb, id string) string {
	command := "private-registry " + verb + " " + id
	if verb == "add" {
		command += " ..."
	}
	return command
}

// The shell already refused. The pipe carries just the leading operand (empty
// for signing), never the remaining options or a caller-provided command line.
func reportOperatorRefusal(stderr io.Writer, kind, key string, operands []string) bool {
	if kind != "npm" || len(operands) != 1 {
		return false
	}
	arg := operands[0]
	family, action, _ := strings.Cut(key, ":")
	command := family + " " + action
	switch key {
	case "host-allow:add", "host-allow:update", "scripts-allow:add":
		if arg == "" {
			return false
		}
	case "host-allow:follow-signer add", "host-allow:follow-signer remove":
		if !gpgstatus.ValidFingerprint(arg) {
			return false
		}
		arg = strings.ToUpper(arg)
	case "private-registry:add", "private-registry:remove", "private-registry:forget-origin":
		if arg == "" || (action == "add" && strings.HasPrefix(arg, "-")) {
			return false
		}
		command, arg = privateCommand(action, arg), ""
	case "host-allow:export --sign", "private-registry:export --sign":
		if arg != "" {
			return false
		}
	default:
		return false
	}
	return writeOperatorRefusal(stderr, command, arg) == nil
}
