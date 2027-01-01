package maintenance

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
)

func TestCampaignRenovateRejectsDifferentSelection(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	before := e.campaignRun(args, e.policy)
	if before.Resolution == nil || len(before.Resolution.Requests) != 1 {
		t.Fatal(before.Holds)
	}
	// The proposal forwarded to the bot can never replace fresh screening.
	before.Resolution.Requests[0].To = "1.9.9"
	got := e.campaignRun(args, e.policy, "--candidate", e.dir+"/candidate",
		"--renovate-selection", e.write("selection.json", before))
	check := got.Targets[0].Recheck
	if !slices.Contains(got.Holds, "renovate_selection_changed") ||
		got.Targets[0].Choice.Selected() != "1.1.0" || check == nil ||
		check.Status != relais.StatusIncomplete || len(check.Exception.Covers) != 0 {
		t.Fatal(got.Holds, check)
	}
}

func TestCampaignRenovateReproducesSelection(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	other := map[string]any{"tier": "routine", "ecosystem": "npm", "name": "resident", "from": "1.0.0", "scripts": []string{}}
	batch := []map[string]any{e.policy, other}
	selection := e.campaignRun(args, batch)
	if selection.Renovate != nil {
		t.Fatal("bot report outside comparison")
	}
	raw, err := json.MarshalIndent(selection, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file := e.write("selection.json", raw)
	recheck := func() campaignReport {
		return e.campaignRun(args, batch, "--candidate", e.dir+"/candidate", "--renovate-selection", file)
	}
	plain := e.campaignRun(args, batch, "--candidate", e.dir+"/candidate")
	got := recheck()
	r := got.Renovate
	if r == nil || r.SelectionSHA256 != sas.Digest(raw) || r.Selection != "reproduced" ||
		r.OtherChanges == nil || *r.OtherChanges != (lockChanges{}) || r.ScriptPackages != 0 ||
		len(r.Targets) != 2 || r.Targets[0].Route != "pin" || r.Targets[0].Result != "selected_version" ||
		r.Targets[0].Selected != "1.1.0" || !slices.Equal(r.Targets[0].Locked, []string{"1.1.0"}) ||
		r.Targets[1].Route != "no_request" || r.Targets[1].Result != "unchanged" {
		t.Fatalf("%+v %v", r, got.Holds)
	}
	got.Renovate = nil
	if !reflect.DeepEqual(got, plain) || got.Targets[0].Recheck.Status != relais.StatusReady {
		t.Fatal("a matching handoff must leave the recheck intact", got.Holds)
	}

	// Script reviews are supplied only after resolution. Preserve them.
	e.policy["scripts"], other["scripts"] = []string{"resident"}, []string{"resident"}
	review := recheck()
	if review.Renovate.Selection != "reproduced" || review.Renovate.ScriptPackages != 1 ||
		review.Targets[0].Recheck.Status != relais.StatusNeedsReview || len(review.Targets[0].Recheck.ScriptReviews) != 1 {
		t.Fatal(review.Renovate, review.Targets[0].Recheck)
	}

	// A lock with the right version but the wrong bytes gets no age credit.
	lock := npmLock("1.1.0")
	lock["packages"].(map[string]any)["node_modules/fix"].(map[string]any)["integrity"] = sri("1.5.0")
	e.write("candidate/package-lock.json", lock)
	mismatch := recheck()
	if mismatch.Renovate.Targets[0].Result != "selected_version" || mismatch.Targets[0].Recheck.Status == relais.StatusReady ||
		len(mismatch.Targets[0].Recheck.Exception.Covers) != 0 {
		t.Fatal(mismatch.Holds, mismatch.Targets[0].Recheck)
	}
}

func TestCampaignRenovateNeedsValidOriginalAndFreshEvidence(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	selection := e.campaignRun(args, e.policy)
	rechecked := e.campaignRun(args, e.policy, "--candidate", e.dir+"/candidate")
	valid := e.write("original.json", selection)
	argv := append(slices.Clone(args), "--policy", e.write("campaign.json", e.policy), "--renovate-selection", valid)
	if _, err := e.runner.execute(t.Context(), "relais campaign", argv); err == nil {
		t.Fatal("comparison without resolved project")
	}
	for _, input := range []any{rechecked, `{"mode":"observer","PRIVATE":true}`, `{"stage":"selection","stage":"selection"}`, "null"} {
		file := e.write("wrong.json", input)
		argv[len(argv)-1] = file
		if _, err := e.runner.execute(t.Context(), "relais campaign", append(argv, "--candidate", e.dir+"/candidate")); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("wrong selection shape", err)
		}
	}
	noTrust := e.campaignRun(args[:4], e.policy, "--candidate", e.dir+"/candidate", "--renovate-selection", valid)
	if !slices.Contains(noTrust.Holds, "missing_sas_observation") || noTrust.Renovate.Selection != "unavailable" ||
		noTrust.Renovate.OtherChanges != nil || len(noTrust.Renovate.Targets) > 0 || noTrust.Targets[0].Recheck != nil {
		t.Fatal(noTrust.Holds, noTrust.Renovate)
	}

	selection.Snapshot = strings.Repeat("0", 64)
	stale := e.campaignRun(args, e.policy, "--candidate", e.dir+"/candidate", "--renovate-selection", e.write("stale.json", selection))
	if stale.Renovate.Selection != "changed" || !slices.Contains(stale.Holds, "renovate_selection_changed") ||
		stale.Targets[0].Recheck.Status != relais.StatusIncomplete || len(stale.Targets[0].Recheck.Exception.Covers) != 0 {
		t.Fatal(stale.Holds, stale.Renovate)
	}
}

func TestCampaignRenovateExplainsLockWithoutPrintingNeighbours(t *testing.T) {
	const secret = "unlisted-package"
	a := campaignRun{campaignReport: campaignReport{Ecosystem: cidelta.EcosystemNPM}}
	a.base.entries = []cidelta.Archive{{Name: secret, Path: "old"}, {Name: secret, Path: "same", Version: "1.0.0"}, {Name: "x", Path: "x", Version: "2.0.0"}}
	a.head.entries = []cidelta.Archive{{Name: secret, Path: "new"}, {Name: secret, Path: "same", Version: "1.0.1"},
		{Name: "x", Path: "x", Version: "1.1.0"}, {Name: "x", Path: "x2", Version: "1.0.0"}, {Name: "x", Path: "x3", Version: "1.1.0"},
		{Name: "y", Path: "y", Version: "file:" + secret}, {Name: "z", Path: "z", Version: "2.0.0"}}
	req := resolutionRequest{Name: "x", To: "1.1.0", Direct: true}
	row := a.renovateTarget("x", req)
	if row.Route != "range" || row.Result != "different_version" || row.Occurrences != 3 || !slices.Equal(row.Locked, []string{"1.0.0", "1.1.0"}) {
		t.Fatal(row)
	}
	unknown := a.renovateTarget("y", resolutionRequest{Name: "y", To: "1.0.0"})
	if unknown.Route != "transitive" || unknown.Result != "version_unknown" || len(unknown.Locked) != 0 {
		t.Fatal(unknown)
	}
	if absent := a.renovateTarget("missing", req); absent.Result != "absent" {
		t.Fatal(absent)
	}
	changed := a.renovateTarget("z", resolutionRequest{})
	if changed.Route != "no_request" || changed.Result != "changed_without_request" {
		t.Fatal(changed)
	}
	other := a.otherChanges(map[string]bool{"x": true, "y": true, "z": true})
	if *other != (lockChanges{Added: 1, Changed: 1, Removed: 1}) {
		t.Fatal(other)
	}
	raw, err := json.Marshal(renovateReport{Targets: []renovateTarget{row, unknown, changed}, OtherChanges: other})
	if err != nil || strings.Contains(string(raw), secret) {
		t.Fatal(err, "unlisted package disclosed")
	}
}
