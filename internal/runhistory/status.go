package runhistory

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/runconfig"
)

const malformed = "?(unreadable/malformed)"

// Status distinguishes a missing file from an empty object, a broken
// symlink or an unreadable document. Use the same nonblocking regular-file
// reader and exact JSON keys as the runner's settings.
func stored(path string) (runconfig.Config, bool) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	doc, err := runconfig.Read(path)
	if err != nil {
		return nil, true
	}
	return doc, true
}

func storeCount(path string) string {
	doc, exists := stored(path)
	if !exists {
		return "0"
	}
	packages, ok := doc["packages"].(map[string]any)
	if !ok {
		return malformed
	}
	return strconv.Itoa(len(packages))
}

func count(v any) string {
	var value string
	switch x := v.(type) {
	case json.Number:
		value = x.String()
	case string:
		value = x
	}
	if strings.Trim(value, "0123456789") != "" {
		return ""
	}
	return value
}

func digest(path string) string {
	doc, exists := stored(path)
	if !exists {
		return "review digest:  no review has run yet (safe run host-allow review --digest)\n"
	}
	summary, _ := doc["summary"].(map[string]any)
	removable, urgent := count(summary["removable"]), count(summary["review-urgent"])
	stamp, validStamp := doc["generated"].(string)
	if removable == "" || urgent == "" || (!validStamp && doc["generated"] != nil && doc["generated"] != false) {
		return fmt.Sprintf("review digest:  UNREADABLE at %s — rerun: safe run host-allow review --digest\n", path)
	}
	day, _, _ := strings.Cut(stamp, "T")
	// Match the existing @tsv projection without rendering new rows.
	day = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", "\t", "\\t", "\x00", "").Replace(day)
	if day == "" {
		day = "unknown date"
	}
	if strings.Trim(removable, "0") == "" && strings.Trim(urgent, "0") == "" {
		return fmt.Sprintf("review digest:  nothing actionable (reviewed %s)\n", day)
	}
	return fmt.Sprintf("review digest:  %s removable, %s review-urgent (reviewed %s)\n                details: safe run host-allow review — then: safe run host-allow remove <name>\n", removable, urgent, day)
}

type Image struct {
	Name    string
	Present bool
}
type Runner struct {
	Name, Source, Path string
}

// Probes are observations collected by the shell. The core only formats
// these values and never interprets a path as a command.
type Probes struct {
	Podman  string
	Images  []Image
	Runners []Runner
}

func Status(version, config, log, review string, p Probes) string {
	var b strings.Builder
	fmt.Fprintf(&b, "safe run %s\nconfig: %s\nlog:    %s\n\n", version, config, log)
	fmt.Fprintf(&b, "host-allow:     %s (npm-only; bunx/uvx/pipx ignore these)\n", storeCount(config+"/host-allow.json"))
	fmt.Fprintf(&b, "sandbox-known:  %s\n", storeCount(config+"/sandbox-known.json"))
	fmt.Fprintf(&b, "install-known:  %s (recorded clean install checks)\n", storeCount(config+"/install-known.json"))
	fmt.Fprintf(&b, "blocked:        %s\n", storeCount(config+"/blocked.json"))
	b.WriteString(digest(review))
	b.WriteByte('\n')
	if len(p.Images) > 0 {
		fmt.Fprintf(&b, "podman: %s\nimages:\n", p.Podman)
		for _, image := range p.Images {
			mark := " "
			if image.Present {
				mark = "x"
			}
			fmt.Fprintf(&b, "  [%s] %s\n", mark, image.Name)
		}
	}
	b.WriteString("\nreal runners (host-allow exec):\n")
	for _, runner := range p.Runners {
		k, path := runner.Name, runner.Path
		switch runner.Source {
		case "linked":
			fmt.Fprintf(&b, "  [x] %s -> %s\n", k, path)
		case "mise":
			fmt.Fprintf(&b, "  [x] %s -> %s (mise, resolved at exec time)\n", k, path)
		case "relative":
			fmt.Fprintf(&b, "  [ ] %s (not linked, and not asked of mise: a version manager found through a relative PATH entry; run: safe run link)\n", k)
		case "unreadable":
			fmt.Fprintf(&b, "  [ ] %s (not linked, and not asked of mise: %s could not be read to check for safe's wrapper marker; run: safe run link)\n", k, path)
		case "missing":
			fmt.Fprintf(&b, "  [ ] %s (not linked; run: safe run link)\n", k)
		}
	}
	b.WriteString("  [ ] pipx: use safe-pipx-run (not auto-linked)\n")
	return b.String()
}
