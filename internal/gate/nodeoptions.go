package gate

import (
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/callerenv"
)

var carriedNodeOption = regexp.MustCompile(`^(--max-old-space-size=[0-9]+|--max-http-header-size=[0-9]+|--stack-trace-limit=[0-9]+|--no-warnings)$`)

// NodeOptions keeps the options of a NODE_OPTIONS value that cannot load code.
// dropped reports whether there were others.
func NodeOptions(value string) (kept string, dropped bool) {
	var options []string
	for _, option := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
		if carriedNodeOption.MatchString(option) {
			options = append(options, option)
		} else {
			dropped = true
		}
	}
	return strings.Join(options, " "), dropped
}

// StepEnv is the caller's environment for a step the gate runs with Node: only
// the options NodeOptions keeps, by any spelling npm reads. The command itself
// keeps the caller's value.
func StepEnv(env *callerenv.Env) *callerenv.Env {
	step := env.Clone()
	if kept, _ := NodeOptions(env.Get("NODE_OPTIONS")); kept != "" {
		step.Set("NODE_OPTIONS", kept)
	} else {
		step.Unset("NODE_OPTIONS")
	}
	for _, name := range step.Names() {
		if strings.ReplaceAll(strings.ToLower(name), "-", "_") == "npm_config_node_options" {
			step.Unset(name)
		}
	}
	return step
}
