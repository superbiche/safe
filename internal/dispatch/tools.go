package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// toolsReport is what "safe audit tools-report --json" says of every tool
// safe runs: the auditor is the one that knows where the scanners are.
type toolsReport struct {
	SystemPath *string    `json:"system_path"`
	Tools      []toolInfo `json:"tools"`
	Caller     []string   `json:"looked_up_on_caller_path"`
	Unrecorded []string   `json:"unrecorded_on_caller_path"`
	Relative   []string   `json:"manager_on_relative_path"`
	Unread     []string   `json:"unclassified_on_caller_path"`
}

type toolInfo struct {
	Name          string  `json:"name"`
	Class         string  `json:"class"`
	Path          *string `json:"path"`
	Present       bool    `json:"present"`
	Package       string  `json:"package"`
	PackageDebian string  `json:"package_debian"`
}

// readTools also returns the document as it came, for the JSON of doctor.
func readTools(ctx context.Context, h *host.Host) (toolsReport, json.RawMessage, error) {
	var report toolsReport
	raw, err := h.Sibling(ctx, "safe-audit", "--no-init", "tools-report", "--json").Output()
	if err != nil {
		return report, nil, err
	}
	if json.Unmarshal(raw, &report) != nil || report.SystemPath == nil {
		return toolsReport{}, nil, errors.New("safe audit tools-report failed")
	}
	return report, raw, nil
}

func (t toolsReport) find(name string) (toolInfo, bool) {
	for _, tool := range t.Tools {
		if tool.Name == name {
			return tool, true
		}
	}
	return toolInfo{}, false
}

func (t toolsReport) summary(out io.Writer) {
	plain := 0
	var missing []string
	for _, tool := range t.Tools {
		if tool.Class != "plain" {
			continue
		}
		plain++
		if !tool.Present {
			missing = append(missing, tool.Name)
		}
	}
	const label, indent = "tools:          ", "\n                "
	if len(missing) == 0 {
		fmt.Fprintf(out, "%sok (%d plain tools in %s)", label, plain, *t.SystemPath)
	} else {
		fmt.Fprintf(out, "%sMISSING from %s: %s — a command that needs one refuses (100) until it is installed", label, *t.SystemPath, strings.Join(missing, " "))
	}
	fmt.Fprint(out, indent, "looked up on the caller's PATH: ", strings.Join(t.Caller, " "))
	for _, row := range []struct {
		text  string
		names []string
	}{
		{"on the caller's PATH and NOT found by a scan: ", t.Unrecorded},
		{"behind a shim and NOT looked up (a version manager found through a relative PATH entry (mise)): ", t.Relative},
		{"NOT classified (candidate could not be read to check for safe's wrapper marker): ", t.Unread},
	} {
		if len(row.names) > 0 {
			fmt.Fprint(out, indent, row.text, strings.Join(row.names, " "))
		}
	}
	fmt.Fprintln(out)
}
