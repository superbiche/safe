package maintenance

import (
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/relais"
)

func TestWaitingForAdvisoryPublicationKeepsMitigationOpen(t *testing.T) {
	e := setup(t)
	e.policy["advisory"] = "DEMO-2026-new"
	sel := e.selectCandidates()
	if len(sel.Candidates) != 1 || sel.Candidates[0].Status != relais.StatusIncomplete ||
		!slices.Contains(sel.Candidates[0].Reasons, "advisory_not_observed") || sel.Mitigation != relais.MitigationRecommended {
		t.Errorf("unknown exposure classified as unaffected: %+v", sel)
	}
	d := e.plan()
	if d.Status != relais.StatusIncomplete || d.State != relais.StateOpen || !slices.Contains(d.Reasons, "advisory_not_observed") ||
		d.Mitigation.Status != relais.MitigationRecommended {
		t.Errorf("missing reason to mitigate: %s %v %+v", d.Status, d.Reasons, d.Mitigation)
	}
}

func TestPolicyDiagnosticsNameFieldsButNeverRepeatUntrustedInput(t *testing.T) {
	e := setup(t)
	for raw, need := range map[string]string{
		`{"ecosystem":"npm","tier":"emergency","name":"fix","from":"1.0.0","advisory":"DEMO","scripts":[]}`: "exposure_at",
		`{"ecosystem":"npm","tier":"immediate","name":"fix","from":"1.0.0","advisory":"DEMO","scripts":[]}`: "disclosed_at",
		`{"ecosystem":"npm","tier":"routine","cooldown_days":-1}`:                                           "cooldown_days",
		`{"ecosystem":"npm","tier":"do_not_echo"}`:                                                          "tier",
		`{"ecosystem":"do_not_echo","tier":"routine"}`:                                                      "ecosystem",
		`{"ecosystem":"npm","tier":"routine","do_not_echo":true}`:                                           "policy",
		`{"Do_not_echo":1,"Do_not_echo":2}`:                                                                 "policy",
		`{"do_not_echo":null}`:                                                                              "policy",
	} {
		_, err := e.runner.responsePolicy(e.write("policy-invalid.json", raw), true)
		if err == nil || !strings.Contains(err.Error(), need) || strings.Contains(strings.ToLower(err.Error()), "do_not_echo") || strings.ContainsAny(err.Error(), "\r\n") {
			t.Errorf("expected a safe message containing %s, got %v", need, err)
		}
	}
}
