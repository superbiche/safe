package main

import (
	"fmt"
	"io"
	"os"
)

// stdin proves operator presence. The package arrives on fd 3, never on
// the command line. Only the controlling terminal supplies an answer.
func gateConfirm(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	if !operatorTerminal(stdin, os.Getenv) {
		return 102
	}
	request := os.NewFile(3, "gate question")
	if request == nil {
		return 3
	}
	fields, ok := toolFields(request)
	request.Close()
	if !ok || len(fields) != 1 {
		return 3
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return 102
	}
	defer tty.Close()
	var prompt io.Writer = tty
	if file, ok := stderr.(*os.File); ok && isTerminal(file) {
		prompt = file
	}
	return askGate(args[0], fields[0], tty, prompt, stdout)
}

func askGate(kind, pkg string, answer io.Reader, prompt, out io.Writer) int {
	var question string
	switch kind {
	case "socket":
		question = "safe: " + pkg + " resolves to a fresh (or unknown-age) release inside the Socket window — no behavioral evidence yet.\nsafe: run the Socket behavioral check now? [Y/n] "
	case "rate-limit":
		if pkg != "" {
			return 2
		}
		question = "safe: Socket is rate-limited. Approval covers missing Socket scores for this install command only; other security checks remain active.\nsafe: continue this install without Socket scores? [y/N] "
	case "pending":
		question = "safe: " + pkg + " resolves to a fresh release whose Socket score is still pending — this install is not all-green.\nsafe: install now anyway? [y/N] "
	case "tolerated":
		question = "safe: " + pkg + "'s WARN passes via host-allow/tolerate — a deliberate grant, not an all-green check.\nsafe: install now anyway? [y/N] "
	default:
		return 2
	}
	if n, err := fmt.Fprint(prompt, question); err != nil || n != len(question) {
		return 102
	}
	reply, ok := gateReply(answer)
	if !ok {
		return 102
	}
	yes := reply == "y" || reply == "Y" || reply == "yes" || reply == "YES"
	if kind == "socket" {
		yes = reply != "n" && reply != "N" && reply != "no" && reply != "NO"
	}
	choice := "no"
	if yes {
		choice = "yes"
	}
	return writeToolFields(out, []string{"gate-confirm/1", kind, pkg, choice})
}

// Never consume the next prompt's input. Four bytes suffice to distinguish
// every recognized answer from a longer line. A partial "n" is no decision.
func gateReply(in io.Reader) (string, bool) {
	var line [4]byte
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
