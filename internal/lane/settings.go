package lane

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
)

// Off reports whether the operator turned the project lane off: the run
// configuration is one object whose install.project_lane is exactly false.
// Anything else, an unreadable configuration included, leaves it on.
func Off(config []byte) bool {
	install, ok := installObject(config)
	if !ok {
		return false
	}
	on, isBool := install["project_lane"].(bool)
	return isBool && !on
}

func installObject(config []byte) (map[string]any, bool) {
	var doc map[string]any
	if json.Unmarshal(config, &doc) != nil {
		return nil, false
	}
	install, ok := doc["install"].(map[string]any)
	return install, ok
}

// ErrCooldown is a cooldown the gate cannot honour. Its text is the configured
// value.
type ErrCooldown struct{ Value string }

func (e *ErrCooldown) Error() string { return e.Value }

// Cooldown reads install.cooldown_days and install.cooldown_security_fix from
// the run configuration. A value that is not a whole number of days reads as
// three days, 0 turns the cooldown off, and a number beyond the longest window
// is an error: capped or wrapped, it would change the policy without a word.
func Cooldown(config []byte) (projectlane.ReleasePolicy, error) {
	policy := projectlane.ReleasePolicy{CooldownDays: 3, SecurityFix: projectlane.SecurityFixExempt}
	install, _ := installObject(config)
	if mode, ok := install["cooldown_security_fix"].(string); ok && mode == projectlane.SecurityFixEnforce {
		policy.SecurityFix = mode
	}
	switch value := install["cooldown_days"].(type) {
	case float64:
		if value < 0 || value != math.Trunc(value) {
			break
		}
		if value > projectlane.MaxCooldownDays {
			return policy, &ErrCooldown{first40(rawMember(config, "install", "cooldown_days"))}
		}
		policy.CooldownDays = int(value)
	case string:
		if value == "" || strings.Trim(value, "0123456789") != "" {
			break
		}
		digits := strings.TrimLeft(value, "0")
		days, err := strconv.Atoi("0" + digits)
		if errors.Is(err, strconv.ErrRange) || days > projectlane.MaxCooldownDays {
			return policy, &ErrCooldown{first40(value)}
		}
		policy.CooldownDays = days
	}
	return policy, nil
}

func rawMember(raw []byte, path ...string) string {
	for _, name := range path {
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil {
			return ""
		}
		raw = object[name]
	}
	return string(raw)
}

func first40(text string) string { return text[:min(len(text), 40)] }

// evidenceWindow is how old, in seconds, the evidence may be when the questions
// to the operator end. The configuration can only shorten it.
func evidenceWindow(config []byte) int {
	const window = 900
	install, _ := installObject(config)
	if value, ok := install["lane_evidence_window_seconds"].(float64); ok && value >= 0 && value == math.Trunc(value) && value < window {
		return int(value)
	}
	return window
}
