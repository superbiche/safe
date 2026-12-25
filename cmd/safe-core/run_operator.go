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

// gateReply reads one answer and leaves the next question's input alone. It
// keeps one byte beyond "always", the longest answer there is, so that a longer
// line is never taken for one.
func gateReply(in io.Reader) (string, bool) {
	var line [7]byte
	var b [1]byte
	n := 0
	for {
		if count, err := in.Read(b[:]); err != nil || count != 1 || b[0] == 0 {
			return "", false
		}
		if b[0] == '\n' {
			return string(line[:n]), true
		}
		if n < len(line) {
			line[n] = b[0]
			n++
		}
	}
}
