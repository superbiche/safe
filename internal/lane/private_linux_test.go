package lane

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
)

// A name the operator registered as private never leaves in a request to a
// public service, whatever put it there.
func TestAPrivateNameNeverReachesAPublicRequest(t *testing.T) {
	r, _ := newRun(t, tool{})
	write(t, filepath.Join(r.Gate.Host.Roots.Config, "run", "private-registries.json"),
		`{"schema":"safe-private-registries/2","registries":{"corp":{"ecosystem":"npm","origin":"https://npm.corp.example/api/npm","namespace":["@corp/*"]}}}`)
	for _, c := range []struct {
		name, says string
		request    decision
	}{
		{"public names pass", "", decision{asked: []identity{{Name: "pub", Version: "1.0.0"}}}},
		{"an identity", "private name @corp/lib reached the public evidence request",
			decision{asked: []identity{{Name: "pub", Version: "1.0.0"}, {Name: "@corp/lib", Version: "1.0.0"}}}},
		{"another case", "private name @CORP/lib reached the public evidence request",
			decision{asked: []identity{{Name: "@CORP/lib", Version: "1.0.0"}}}},
		{"a publish time", "private name @corp/lib reached the public evidence request",
			decision{candidates: []projectlane.CooldownCandidate{{Identity: identity{Name: "@corp/lib", Version: "1.0.0"}}}}},
		{"two lines", "a name that cannot be checked", decision{asked: []identity{{Name: "pub\n@corp/lib", Version: "1.0.0"}}}},
	} {
		stop := r.keepPrivate(&c.request)
		if c.says == "" {
			if stop != nil {
				t.Errorf("%s: refused: %s", c.name, stop.Stake)
			}
			continue
		}
		if stop == nil || stop.Code != host.Policy || !strings.Contains(stop.Stake, c.says) || !strings.Contains(stop.Stake, "audit-infrastructure breakage") {
			t.Errorf("%s: %+v", c.name, stop)
		}
	}
}
