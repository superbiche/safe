// Package callerenv holds the environment a program of safe was started with.
//
// A program of safe takes a short list of names from its caller
// (share/env.list). Everything else is kept aside here so that no tool the
// program runs for itself sees it, and given back to exactly two kinds of
// process: the delegate, which gets the environment as it came, and another
// program of safe, which gets it without the SAFE_* names and does the same
// again.
package callerenv

import (
	"slices"
	"strings"
)

// Deadlines are the numeric names a caller may set to lengthen a deadline,
// with the one output switch. safe reads them itself.
var Deadlines = []string{
	"SAFE_AUDIT_VERBOSE", "SAFE_AUDIT_SOCKET_TIMEOUT", "SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT",
	"SAFE_AUDIT_SSH_CONNECT_TIMEOUT", "SAFE_INSTALL_TIMEOUT_SECONDS",
	"SAFE_HOST_ALLOW_REVIEW_TIMEOUT", "SAFE_RUN_PREFLIGHT_TIMEOUT",
}

// AgentMarkers name an agent session. Any of them with a value means that the
// terminal is not the operator's.
var AgentMarkers = []string{"CODEX_THREAD_ID", "CODEX_CI", "CLAUDECODE", "OPENCODE"}

// The names a tool safe runs for itself keeps from the caller.
var toolNames = append([]string{"TERM", "NO_COLOR"}, AgentMarkers...)

// Env is the caller's environment in its original order. It is not safe for
// concurrent writes.
type Env struct {
	entries   []string // NAME=value
	index     map[string]int
	overrides []string
}

// Capture copies an environment. The first of two entries with one name wins,
// as it does for getenv(3). An entry without "=" is dropped.
func Capture(environ []string) *Env {
	e := &Env{index: make(map[string]int, len(environ))}
	for _, entry := range environ {
		name, _, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			continue
		}
		if _, seen := e.index[name]; seen {
			continue
		}
		e.index[name] = len(e.entries)
		e.entries = append(e.entries, entry)
	}
	return e
}

// Lookup returns a variable of the caller. Only what the delegate resolves
// for itself (its registry, its home, its PATH) may be read this way.
func (e *Env) Lookup(name string) (string, bool) {
	i, ok := e.index[name]
	if !ok {
		return "", false
	}
	return e.entries[i][len(name)+1:], true
}

// Get returns a variable of the caller, empty when it is not set.
func (e *Env) Get(name string) string {
	value, _ := e.Lookup(name)
	return value
}

// Names lists the caller's names in order.
func (e *Env) Names() []string {
	names := make([]string, 0, len(e.entries))
	for _, entry := range e.entries {
		name, _, _ := strings.Cut(entry, "=")
		names = append(names, name)
	}
	return names
}

// Set changes a variable on purpose for the delegate, such as the script
// policy the gate decided.
func (e *Env) Set(name, value string) {
	if i, ok := e.index[name]; ok {
		e.entries[i] = name + "=" + value
		return
	}
	e.index[name] = len(e.entries)
	e.entries = append(e.entries, name+"="+value)
}

// Unset removes variables from what the delegate gets back.
func (e *Env) Unset(names ...string) {
	for _, name := range names {
		i, ok := e.index[name]
		if !ok {
			continue
		}
		e.entries = slices.Delete(e.entries, i, i+1)
		delete(e.index, name)
		for other, at := range e.index {
			if at > i {
				e.index[other] = at - 1
			}
		}
	}
}

// Override sets a value only the delegate sees, whatever the caller exported
// under that name (the scanner adapter).
func (e *Env) Override(name, value string) {
	e.overrides = append(e.overrides, name+"="+value)
}

// Clone returns an independent copy.
func (e *Env) Clone() *Env {
	c := Capture(e.entries)
	c.overrides = slices.Clone(e.overrides)
	return c
}

// ForDelegate returns the environment of the package manager itself: the
// caller's as it came, without the gate's own per-command names, then what
// the gate sets on purpose.
func (e *Env) ForDelegate() []string {
	out := make([]string, 0, len(e.entries)+len(e.overrides))
	for _, entry := range e.entries {
		name, _, _ := strings.Cut(entry, "=")
		if !slices.Contains(Deadlines, name) && gateState(name) {
			continue
		}
		out = append(out, entry)
	}
	return apply(out, e.overrides)
}

// The names that carried the gate's own state between its processes. Never
// given back, not even to the delegate.
func gateState(name string) bool {
	return strings.HasPrefix(name, "SAFE_GATE_") || strings.HasPrefix(name, "SAFE_INSTALL_") || strings.HasPrefix(name, "SAFE_REUSE_")
}

// ForProgram returns the environment of another program of safe: the
// caller's without any SAFE_* name, plus the deadlines this program accepted.
func (e *Env) ForProgram(accepted []string) []string {
	out := make([]string, 0, len(e.entries)+len(accepted))
	for _, entry := range e.entries {
		if strings.HasPrefix(entry, "SAFE_") {
			continue
		}
		out = append(out, entry)
	}
	return apply(out, accepted)
}

// ForTools returns what the caller contributes to a tool safe runs for
// itself: how output looks and the agent markers, nothing it checks.
func (e *Env) ForTools() []string {
	var out []string
	for _, name := range toolNames {
		if i, ok := e.index[name]; ok {
			out = append(out, e.entries[i])
		}
	}
	return out
}

// Agent reports whether a recognized agent marker has a value.
func (e *Env) Agent() bool {
	return slices.ContainsFunc(AgentMarkers, func(name string) bool { return e.Get(name) != "" })
}

func apply(env, sets []string) []string {
	for _, set := range sets {
		name, _, _ := strings.Cut(set, "=")
		if i := slices.IndexFunc(env, func(entry string) bool { return strings.HasPrefix(entry, name+"=") }); i >= 0 {
			env[i] = set
		} else {
			env = append(env, set)
		}
	}
	return env
}
