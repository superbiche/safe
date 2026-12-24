package host

import (
	"fmt"
	"os"
	"strings"
)

// OperatorTerminal reports whether the operator is at this terminal: stdin
// is a terminal and no agent marker has a value. stdout and stderr may be
// captured by a parent.
func (h *Host) OperatorTerminal() bool {
	return IsTerminal(h.Stdin) && !h.Caller.Agent()
}

// Printf writes the operator-facing text of a decision (a question and the
// finding it is about): to stderr when that is a terminal, else to the
// controlling terminal, so that a parent that captured stderr cannot hide
// the question.
func (h *Host) Printf(format string, args ...any) {
	if !IsTerminal(h.Stderr) {
		if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
			defer tty.Close()
			fmt.Fprintf(tty, format, args...)
			return
		}
	}
	fmt.Fprintf(h.Stderr, format, args...)
}

// Answer reads one line from the controlling terminal, never from stdin: an
// option or a pipe cannot answer a question. ok is false without a complete
// line.
func (h *Host) Answer() (line string, ok bool) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDONLY, 0)
	if err != nil {
		return "", false
	}
	defer tty.Close()
	// One byte at a time: what follows the line belongs to the next question.
	var text strings.Builder
	for b := make([]byte, 1); ; {
		n, err := tty.Read(b)
		if n == 1 && b[0] == '\n' {
			return text.String(), true
		}
		if n == 1 {
			text.WriteByte(b[0])
		}
		if err != nil || n == 0 {
			return text.String(), false
		}
	}
}

// Confirm asks a yes/no question at the operator's terminal. Anything but a
// complete y or yes is no. The caller checks OperatorTerminal first: Confirm
// without one is no.
func (h *Host) Confirm(format string, args ...any) bool {
	if !h.OperatorTerminal() {
		return false
	}
	h.Printf(format, args...)
	line, ok := h.Answer()
	if !ok {
		return false
	}
	switch strings.TrimSpace(line) {
	case "y", "Y", "yes", "YES", "Yes":
		return true
	}
	return false
}
