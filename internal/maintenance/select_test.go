package maintenance

import (
	"testing"
	"time"

	"github.com/superbiche/safe/internal/relais"
)

func (e *example) selectCandidates() selection {
	e.t.Helper()
	args := []string{"--policy", e.write("select.json", e.policy), "--project", e.args["project"], "--baseline", e.args["baseline"]}
	if e.args["bundle"] != "" {
		args = append(args, "--bundle", e.args["bundle"], "--trust", e.args["trust"])
	}
	return e.run("relais select", args...).(selection)
}

func TestSignedSelectionBeforeTheResolver(t *testing.T) {
	e := setup(t)
	delete(e.policy, "scripts")
	delete(e.policy, "to")
	delete(e.args, "head")
	d := e.selectCandidates()
	if len(d.Candidates) != 1 || d.Candidates[0].Version != "1.1.0" || d.Candidates[0].Status != relais.NeedsDelta || d.Candidates[0].NormalAgeAt != "2027-01-06T09:45:00Z" ||
		d.Authority != "none" || d.Baseline != "deployment" || d.Candidates[0].SHA256 == "" {
		t.Fatal(d)
	}
	e.write("config/run/config.json", `{"install":{"cooldown_security_fix":"enforce"}}`)
	d = e.selectCandidates()
	if len(d.Candidates) != 1 || d.Candidates[0].Status != relais.StatusWaiting {
		t.Fatal(d)
	}
	// The same evidence has no target on the updated service.
	e.args["project"] = e.project("other", "1.1.0")
	e.args["baseline"] = e.write("other-inventory", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
	d = e.selectCandidates()
	if len(d.Candidates) != 0 || d.Mitigation != relais.MitigationNotApplicable || len(d.Reasons) != 1 || d.Reasons[0] != "target_not_installed" {
		t.Fatal(d)
	}
}

func TestSelectionRemainsOpenOnGaps(t *testing.T) {
	for reason, edit := range map[string]func(*example){
		"missing_sas_observation":               func(e *example) { delete(e.args, "bundle") },
		"unverified_or_expired_sas_observation": func(e *example) { e.now = e.now.Add(7 * time.Hour) },
		"recheck_after_disclosure":              func(e *example) { e.now = e.now.Add(time.Minute); e.policy["disclosed_at"] = "2026-12-30T10:01:00Z" },
		"resident_inventory_mismatch":           func(e *example) { e.write("installed/node_modules/resident/index.js", "drift") },
		"no_fix_candidate":                      func(e *example) { e.policy["to"] = "1.2.0" },
		"local_blocklist":                       func(e *example) { e.runner.Blocked = func(string, string) (bool, error) { return true, nil } },
	} {
		t.Run(reason, func(t *testing.T) {
			e := setup(t)
			edit(e)
			d := e.selectCandidates()
			if len(d.Candidates) != 0 || d.Mitigation != relais.MitigationRecommended || len(d.Reasons) != 1 || d.Reasons[0] != reason {
				t.Fatal(d)
			}
		})
	}
}
