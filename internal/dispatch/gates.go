package dispatch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/wrapper"
)

// gateState is the state of one tool's wrapper as this PATH sees it. Only
// "installed" gates: a wrapper no lookup reaches does nothing.
func gateState(h *host.Host, tool string) string {
	path := h.Roots.Bin + "/" + tool
	if _, err := os.Lstat(path); err != nil {
		return "missing"
	}
	switch wrapper.Marked(path, tool) {
	case wrapper.Unreadable:
		return "unreadable"
	case wrapper.Foreign:
		return "foreign"
	}
	found := h.CallerTool(tool)
	if found == "" {
		return "not-on-path"
	}
	if !sameFile(found, path) {
		return "shadowed"
	}
	return "installed"
}

type runnerReport struct {
	State    string  `json:"state"`
	Resolved *string `json:"resolved"`
}

func (r runnerReport) gated() bool { return r.State == "gated" || r.State == "gated-via-mise" }

// runnerState says what this PATH runs for a fetch-and-execute name.
func runnerState(h *host.Host, name string) runnerReport {
	found := h.CallerTool(name)
	if found == "" {
		return runnerReport{State: "missing"}
	}
	r := runnerReport{State: "ungated", Resolved: &found}
	mise := h.Roots.Bin + "/mise"
	switch {
	case leadsToRunner(h.Roots.Bin, found):
		r.State = "gated"
	case sameFile(found, mise):
		marked := wrapper.Marked(mise, "mise")
		if marked == wrapper.Ours {
			marked = wrapper.RoutesRunner(mise, name)
		}
		switch marked {
		case wrapper.Ours:
			r.State = "gated-via-mise"
		case wrapper.Unreadable:
			r.State = "unreadable"
		}
	}
	return r
}

// leadsToRunner reports whether a path leads to safe-run. The programs of safe
// can be links to one file: started under a runner's name, that file is
// safe-run whichever link was followed, so the same file is enough.
func leadsToRunner(bin, path string) bool {
	return sameFile(path, filepath.Join(bin, "safe-run"))
}

func sameFile(a, b string) bool {
	one, err1 := os.Stat(a)
	two, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(one, two)
}

func printGates(h *host.Host) {
	var bad []string
	unreadable := false
	for _, tool := range wrapper.Tools {
		if state := gateState(h, tool); state != "installed" {
			bad = append(bad, tool+":"+state)
			unreadable = unreadable || state == "unreadable"
		}
	}
	out, bin, all := h.Stdout, h.Roots.Bin, len(wrapper.Tools)
	const indent = "                "
	if len(bad) == 0 {
		fmt.Fprintf(out, "wrappers:       ok (%d/%d installed in %s)\n", all, all, bin)
	} else {
		fmt.Fprintf(out, "wrappers:       DEGRADED (%d/%d healthy) — %s\n", all-len(bad), all, strings.Join(bad, " "))
		fmt.Fprintln(out, indent+"foreign/shadowed/missing/not-on-path tools are NOT gated; fix and re-run install.sh")
		fmt.Fprintf(out, indent+"not-on-path means the wrapper exists but %s is not on PATH here\n", bin)
		if unreadable {
			fmt.Fprintf(out, indent+"unreadable means the file in %s could not be read to check for safe's wrapper marker\n", bin)
		}
	}
	bad, all = nil, len(wrapper.Runners)
	for _, name := range wrapper.Runners {
		if r := runnerState(h, name); !r.gated() {
			entry := name + ":" + r.State
			if r.Resolved != nil {
				entry += " (" + shownPath(*r.Resolved) + ")"
			}
			bad = append(bad, entry)
		}
	}
	if len(bad) == 0 {
		fmt.Fprintf(out, "runners:        ok (%d/%d resolve to the gate; pnpx and bun x via the wrappers above)\n", all, all)
		return
	}
	fmt.Fprintf(out, "runners:        DEGRADED (%d/%d resolve to the gate) — %s\n", all-len(bad), all, strings.Join(bad, " "))
	fmt.Fprintln(out, indent+"ungated/missing runners fetch and execute with no audit; fix and re-run install.sh")
}
