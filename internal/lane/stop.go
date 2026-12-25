//go:build linux

package lane

import (
	"fmt"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
)

// Kind is why the lane cannot judge a command, when all that the operator gives
// up by running it on the one-shot route is that judgement. A failed check of
// the lane's own, a file a package manager loads at start-up, an unsafe
// lockfile and a package manager's own error have no kind.
type Kind string

// The kinds of a refusal the operator can answer.
const (
	CommandForm       Kind = "command_form"
	ProjectShape      Kind = "project_shape"
	ManagerCapability Kind = "npm_capability"
	BaselineHistory   Kind = "baseline_history"
	ManagerSetting    Kind = "npm_setting"
)

// Route says where a stopped command goes.
type Route int

const (
	// Refused: the command ends here.
	Refused Route = iota
	// HandOver: the ordinary gate takes the command.
	HandOver
	// Unresolved: the package manager knows no such command and says so itself.
	Unresolved
)

// Stop is why a command does not go on in the lane. Nothing is printed where a
// Stop is made: Finish prints the one last line, after the lock and the scratch
// directory are free.
type Stop struct {
	Code        int
	Stake, Todo string
	Kind        Kind
	Route       Route
	// Args are the words the ordinary gate gets on a HandOver, nil for the
	// command's own.
	Args []string
	// Line replaces the lane's form of the last line.
	Line string
}

// Refuse stops with an exit code, what is at stake and what to do about it.
func Refuse(code int, stake, todo string) *Stop {
	return &Stop{Code: code, Stake: laneredact.Text(stake), Todo: laneredact.Text(todo)}
}

// Refusef is Refuse with a formatted stake.
func Refusef(code int, todo, stake string, args ...any) *Stop {
	return Refuse(code, fmt.Sprintf(stake, args...), todo)
}

// Broken stops on a failure of safe's own parts, which says nothing about a
// package.
func Broken(what, todo string) *Stop { return Refuse(host.Policy, asBreakage(what), todo) }

// Missing stops on evidence that could not be read.
func Missing(what, todo string) *Stop { return Refuse(host.Operator, asBreakage(what), todo) }

// asBreakage says that a failure is no finding, inside the parenthesis the
// text ends with when it has one.
func asBreakage(what string) string {
	if cause, ok := strings.CutSuffix(what, ")"); ok {
		return cause + "; " + breakage + ")"
	}
	return what + " (" + breakage + ")"
}

const breakage = "audit-infrastructure breakage, not a package finding"

// As gives a refusal a kind.
func (s *Stop) As(kind Kind) *Stop {
	s.Kind = kind
	return s
}

// Unsupported stops on a form the lane does not cover.
func (r *Run) Unsupported(what string) *Stop {
	return Refuse(host.Policy, what+notCovered, r.Manager.Covered())
}

const notCovered = " is not covered by the project lane"
