package pkgaudit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/runstore"
)

// A value that is right but for a line break after it is not the value: it
// becomes a key of a store, a file name or a line at a terminal.
func TestNoValidatorAcceptsAFinalLineBreak(t *testing.T) {
	fingerprinted := strings.Repeat("A", 40)
	for name, accepts := range map[string]struct {
		value string
		check func(string) bool
	}{
		"an npm version":          {"1.0.0", func(v string) bool { return exactVersion("npm", v) }},
		"a Python version":        {"1.0", func(v string) bool { return exactVersion("python", v) }},
		"a Go version":            {"v1.0.0", func(v string) bool { return exactVersion("go", v) }},
		"a Rust version":          {"1.0.0", func(v string) bool { return exactVersion("rust", v) }},
		"a PHP version":           {"1.0.0", func(v string) bool { return exactVersion("php", v) }},
		"a Java version":          {"1.0", func(v string) bool { return exactVersion("java", v) }},
		"a page token":            {"abc", pageToken},
		"an advisory":             {"GHSA-1", advisoryName.MatchString},
		"a withdrawal":            {"2026-01-01T00:00:00Z", existed},
		"a signer":                {fingerprinted, fingerprint.MatchString},
		"a number of days":        {"7", func(v string) bool { return days(v, -1) == 7 }},
		"a score":                 {"90.5", plainScore.MatchString},
		"the name of an index":    {"own", indexName.MatchString},
		"a dependency's name":     {"@a/b", projectlane.ValidClosureName},
		"a dependency's version":  {"1.0.0", projectlane.ExactClosureVersion},
		"a dependency's advisory": {"GHSA-1", projectlane.ValidClosureAdvisoryID},
		"a confirmed dependency": {"2026-12-24", func(day string) bool {
			raw, _ := json.Marshal(day)
			record, err := decode([]byte(`{"ecosystem":"npm","name":"a","version":"1.0.0","source":"implicit-default","advisories":[],"wait":true,
				"first_allowed":"2026-12-24T12:00:00+00:00","last_used":` + string(raw) + `}`))
			return err == nil && runstore.ValidClosureRecord("npm:a@1.0.0", record)
		}},
	} {
		if !accepts.check(accepts.value) || accepts.check(accepts.value+"\n") {
			t.Errorf("%s: %q %v, with a line break %v", name, accepts.value, accepts.check(accepts.value), accepts.check(accepts.value+"\n"))
		}
	}
}
