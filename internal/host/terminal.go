package host

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/seam"
)

// AnswerLimit is how long a question waits. A tool that gives its children a
// terminal and drops the agent markers looks like an operator, and nobody is
// there to answer: the command must end, not hang.
const AnswerLimit = 5 * time.Minute

// Why a question has no answer.
var (
	ErrNoAnswer = errors.New("the terminal gave no complete answer")
	ErrExpired  = errors.New("nobody answered in time")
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
	args = laneredact.Args(args)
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
	line, err := h.Reply()
	return line, err == nil
}

// Reply is Answer with the reason when there is no answer: ErrNoAnswer or
// ErrExpired.
func (h *Host) Reply() (string, error) {
	// Non-blocking, so that the read can have a deadline. The flag stays with
	// this opening of the terminal: the other holders keep theirs.
	tty, err := os.OpenFile("/dev/tty", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", ErrNoAnswer
	}
	defer tty.Close()
	if err := tty.SetReadDeadline(time.Now().Add(answerWait())); err != nil {
		return "", ErrNoAnswer
	}
	asked.Store(tty)
	defer asked.Store(nil)
	if stopping.Load() {
		return "", ErrExpired
	}
	// One byte at a time: what follows the line belongs to the next question.
	var text strings.Builder
	for b := make([]byte, 1); ; {
		n, err := tty.Read(b)
		if n == 1 && b[0] == '\n' {
			return text.String(), nil
		}
		if n == 1 {
			text.WriteByte(b[0])
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return "", ErrExpired
		}
		if err != nil || n == 0 {
			return "", ErrNoAnswer
		}
	}
}

var answerLimit = AnswerLimit

func answerWait() time.Duration {
	if value, ok := seam.Value("answer_seconds"); ok {
		if seconds, err := strconv.Atoi(value); err == nil {
			return time.Duration(seconds) * time.Second
		}
	}
	return answerLimit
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
