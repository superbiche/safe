package main

import (
	"fmt"
	"io"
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
