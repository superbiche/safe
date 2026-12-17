package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/superbiche/safe/internal/projectlane"
)

// safe-core one-shot-store <check|verify|list|add|remove> …
//
// The one reader and the one writer of the operator's standing decision per project (ticket 1690). `add` and `remove` check the
// operator's terminal THEMSELVES, before they touch the store, then resolve, show, ask and commit in this one invocation: a
// caller with an agent marker or without a terminal on stdin gets 102 and a cold home stays untouched. The shell subcommand only
// delegates and reports.
//
// Exit statuses. check: 0 a directory here or above is pinned, 1 none, 2 a stored path is here but another directory stands on it.
// verify <prefix output> <root output> (what npm printed for `npm prefix` and `npm root`, as arguments): 0 honoured, 1 not.
// The store is the operator's own: <config>/run, the configuration root being the roots record's (no variable and no HOME names it). list: 0, 3 the store cannot be trusted. add/remove: 0
// committed, 1 declined or NOT recorded, 4 committed and visible but durability uncertain, 102 no operator terminal or a failed
// terminal read, 2 usage.

// operatorMarkers are the recognized agent sessions: byte-for-byte the markers of safe_gate_operator_terminal in lib/gate-lib.sh
// and bin/safe-run (tests/contract/drift.sh keeps the three lists together).
var operatorMarkers = []string{"CODEX_THREAD_ID", "CODEX_CI", "CLAUDECODE", "OPENCODE"}

// operatorTerminal: stdin is a terminal and no recognized agent marker is set (the 2026-11-02 predicate).
func operatorTerminal(stdin io.Reader, getenv func(string) string) bool {
	file, ok := stdin.(*os.File)
	if !ok || !isTerminal(file) {
		return false
	}
	for _, name := range operatorMarkers {
		if getenv(name) != "" {
			return false
		}
	}
	return true
}

func oneShotStore(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "safe-core: one-shot-store: a subcommand is needed (check, verify, list, add, remove)")
		return 2
	}
	verb, rest := args[0], args[1:]
	var operands []string
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--":
			operands = append(operands, rest[i+1:]...)
			i = len(rest)
		default:
			operands = append(operands, rest[i])
		}
	}
	// the roots record beside this program names the home and the configuration root (ticket 1682, B2); no environment variable and no HOME does
	rts, rerr := loadRoots()
	if rerr != nil {
		fmt.Fprintln(stderr, rerr)
		return 100
	}
	store := projectlane.OneShotStore{Home: rts.Home, Config: rts.Config}
	switch verb {
	case "check":
		return store.CheckHere()
	case "verify":
		if len(operands) != 2 || len(operands[0]) > 4096 || len(operands[1]) > 4096 {
			return projectlane.OneShotNotPin
		}
		return store.VerifyAnswer([]byte(operands[0]), []byte(operands[1]))
	case "list":
		rows, err := store.List()
		if err != nil {
			fmt.Fprintln(stderr, "safe-core: one-shot-store: the store cannot be trusted:", err)
			return 3
		}
		raw, _ := json.Marshal(rows)
		fmt.Fprintln(stdout, string(raw))
		return 0
	case "add", "remove":
		return oneShotChange(verb, store, operands, stdin, stderr, func(plans []projectlane.OneShotPlan, paths []string) {
			var committed any = paths
			if verb == "add" {
				committed = plans
			}
			raw, _ := json.Marshal(committed)
			fmt.Fprintln(stdout, string(raw))
		})
	}
	fmt.Fprintf(stderr, "safe-core: one-shot-store: unknown subcommand %q\n", verb)
	return 2
}

func oneShotChange(verb string, store projectlane.OneShotStore, operands []string, stdin io.Reader, stderr io.Writer, committed func([]projectlane.OneShotPlan, []string)) int {
	// FIRST, before anything is resolved, read or created: the operator's terminal.
	if !operatorTerminal(stdin, os.Getenv) {
		fmt.Fprintf(stderr, "safe-core: one-shot-store %s requires an interactive operator terminal (stdin a terminal, no agent session)\n", verb)
		return 102
	}
	if len(operands) == 0 {
		operands = []string{"."}
	}
	var out bytes.Buffer
	var shown []string
	var plans []projectlane.OneShotPlan
	var removal []projectlane.OneShotEntry
	if verb == "add" {
		resolved, err := projectlane.Resolve(operands, true)
		if err != nil {
			fmt.Fprintln(stderr, "safe-core: one-shot-store:", err)
			return 1
		}
		plans = resolved
		for _, plan := range plans {
			raw, _ := json.Marshal(plan.Path)
			shown = append(shown, fmt.Sprintf("  %s  (device %d, inode %d)", raw, plan.Dev, plan.Inode))
		}
		fmt.Fprintln(&out, "safe run: these projects will take the one-shot route for their plain npm commands (the lane is off for them; a workspace selection, a global command and a command under `mise exec` are not served):")
	} else {
		entries, err := store.ShowRemoval(operands)
		if err != nil {
			fmt.Fprintln(stderr, "safe-core: one-shot-store:", err)
			return 1
		}
		removal = entries
		for _, entry := range entries {
			raw, _ := json.Marshal(entry.Path)
			shown = append(shown, fmt.Sprintf("  %s  (device %d, inode %d)", raw, entry.Dev, entry.Inode))
		}
		fmt.Fprintln(&out, "safe run: these projects will take the lane again:")
	}
	for _, line := range shown {
		fmt.Fprintln(&out, line)
	}
	if verb == "add" {
		fmt.Fprintln(&out, "safe run: today's gate runs their npm commands and the closure of a project install is NOT judged on that route (dedupe and prune go to the older differential path).")
		fmt.Fprint(&out, "safe run: put them on the one-shot route? [y/N] ")
	} else {
		fmt.Fprint(&out, "safe run: withdraw them? [y/N] ")
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(stderr, "safe-core: one-shot-store: cannot open the operator terminal: nothing was recorded")
		return 102
	}
	defer tty.Close()
	display := stderr
	if !terminalFile(stderr) {
		display = tty
	}
	if n, err := display.Write(out.Bytes()); err != nil || n != out.Len() {
		fmt.Fprintln(stderr, "safe-core: one-shot-store: cannot show the project decision: nothing was recorded")
		return 102
	}
	answer, ok := readAnswerFrom(tty)
	if !ok {
		fmt.Fprintln(stderr, "\nsafe-core: one-shot-store: no answer could be read from your terminal (end of input): nothing was recorded")
		return 102
	}
	if answer != "y" && answer != "Y" {
		fmt.Fprintln(stderr, "safe-core: one-shot-store: cancelled: nothing was recorded")
		return 1
	}
	var paths []string
	var cerr error
	if verb == "add" {
		cerr = store.Add(plans)
		for _, plan := range plans {
			paths = append(paths, plan.Path)
		}
	} else {
		cerr = store.RemoveEntries(removal)
		paths = make([]string, 0, len(removal))
		for _, entry := range removal {
			paths = append(paths, entry.Path)
		}
	}
	if cerr != nil && !errors.Is(cerr, projectlane.ErrDurabilityUncertain) {
		fmt.Fprintln(stderr, "safe-core: one-shot-store:", cerr)
		return 1
	}
	committed(plans, paths)
	if cerr != nil {
		fmt.Fprintln(stderr, "safe-core: one-shot-store:", cerr)
		return 4
	}
	return 0
}

func trimLine(line string) string {
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line
}

// A partial answer at end of input never authorizes a change.
func readAnswerFrom(reader io.Reader) (string, bool) {
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil {
		return "", false
	}
	return trimLine(line), true
}
