package audittool

import (
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// The only NODE_OPTIONS a step of safe's own keeps. Any other can load code
// or change what node checks.
var nodeOption = regexp.MustCompile(`^(--max-old-space-size=[0-9]+|--max-http-header-size=[0-9]+|--stack-trace-limit=[0-9]+|--no-warnings)$`)

// NodeOptions keeps the admitted words of a NODE_OPTIONS value.
func NodeOptions(value string) string {
	var kept []string
	for _, word := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
		if nodeOption.MatchString(word) {
			kept = append(kept, word)
		}
	}
	return strings.Join(kept, " ")
}

// StepEnv is the caller's environment for a step that safe runs for itself
// with the caller's tools: NODE_OPTIONS holds the admitted words only, and
// npm's own spelling of it is removed in any case and with any separator.
func StepEnv(h *host.Host) []string {
	var out []string
	for _, entry := range h.Caller.ForDelegate() {
		name, value, _ := strings.Cut(entry, "=")
		if strings.ReplaceAll(strings.ToLower(name), "-", "_") == "npm_config_node_options" {
			continue
		}
		if name == "NODE_OPTIONS" {
			if value = NodeOptions(value); value == "" {
				continue
			}
			entry = name + "=" + value
		}
		out = append(out, entry)
	}
	return out
}
