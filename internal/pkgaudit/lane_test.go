package pkgaudit

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func (d *desk) accepted(t *testing.T, candidate string) []string {
	t.Helper()
	d.give(`{"candidates":[` + candidate + `]}`)
	code, out, errOut := d.run(func([]string) int { return d.Acceptances() })
	var answer struct{ Acceptances []acceptance }
	if err := json.Unmarshal([]byte(out), &answer); err != nil || code != exitGO {
		t.Fatalf("exit %d, %v\n%s%s", code, err, out, errOut)
	}
	var kinds []string
	for _, a := range answer.Acceptances {
		kinds = append(kinds, strings.TrimSpace(a.Kind+" "+strings.Join(append(a.Advisories, a.Causes...), " ")))
	}
	return kinds
}

func candidate(name, version, host, advisories string) string {
	return `{"name":"` + name + `","version":"` + version + `","host":"` + host + `","blocking_advisories":[` + advisories + `]}`
}

func TestTheLaneLearnsWhatWasAccepted(t *testing.T) {
	d := newDesk(t)
	d.follow(`"applied":["pinned@1.0.0"],"granted":["npm:pinned@1.0.0"],"installed":["npm:sent@1.0.0"],
		"block_overrides":{"npm:pinned@1.0.0":["GHSA-1"]},
		"closure_allowances":{"npm:dep@1.0.0":{"advisories":["GHSA-2"],"wait":true},"npm:odd@1.0.0":{"advisories":["GHSA-2"],"wait":true,"note":1}}`)
	d.write("config/run/host-allow.json", `{"packages":{"pinned":{"version":"1.0.0","ecosystem":"npm","followed_from":"rainbow"}}}`)
	d.peers.Decisions = func() []PeerDecision {
		return []PeerDecision{
			{Ecosystem: "npm", Name: "peer", Version: "1.0.0", Advisories: []string{"GHSA-3", "GHSA-4"}},
			{Ecosystem: "npm", Name: "dep", Version: "1.0.0", Closure: true, ClosureBlock: true, Advisories: []string{"GHSA-5"}},
		}
	}
	if err := d.approve(npm("own", "1.0.0"), answer{decision: "WARN_TTY_OVERRIDE"}); err != nil {
		t.Fatal(err)
	}
	const public = "registry.npmjs.org"
	for _, one := range []struct {
		row  string
		want []string
	}{
		{candidate("own", "1.0.0", public, ""), []string{"local_exact_approval"}},
		{candidate("own", "1.0.0", "npm.example", ""), nil},
		{candidate("own", "1.0.1", public, ""), nil},
		{candidate("pinned", "1.0.0", public, `"GHSA-1"`), []string{"followed_grant", "followed_advisory_override GHSA-1"}},
		{candidate("pinned", "1.0.0", public, `"GHSA-1","GHSA-9"`), []string{"followed_grant"}},
		{candidate("sent", "1.0.0", public, ""), []string{"followed_install_allowance"}},
		{candidate("peer", "1.0.0", public, `"GHSA-3"`), []string{"followed_install_allowance", "followed_advisory_override GHSA-3"}},
		{candidate("dep", "1.0.0", public, `"GHSA-2"`), []string{"followed_closure_override GHSA-5", "followed_closure_allowance GHSA-2 release_too_new"}},
		{candidate("odd", "1.0.0", public, ""), nil}, // not exactly what safe writes
	} {
		if got := d.accepted(t, one.row); !slices.Equal(got, one.want) {
			t.Errorf("%s: %q", one.row, got)
		}
	}
	d.give(`{"candidates":7}`)
	if code, out, _ := d.run(func([]string) int { return d.Acceptances() }); code == exitGO || out != "" {
		t.Errorf("a malformed request: exit %d, %q", code, out)
	}
}

func TestAnAdverseJudgmentTakesTheEvidenceAway(t *testing.T) {
	d := newDesk(t)
	fill := func() {
		t.Helper()
		d.write("config/run/install-known.json", `{"packages":{"npm:clean":{"version":"1.0.0","verdict":"GO","source":"implicit-default"},
			"npm:mine":{"version":"1.0.0","verdict":"WARN_TTY_OVERRIDE","source":"implicit-default"}},
			"approvals":{"npm:mine":[{"version":"1.0.0","source":"implicit-default","decision":"WARN_TTY_OVERRIDE","allowed":"x"}]}}`)
		if _, err := d.confirmClosure("mine", "1.0.0", closureAnswer{wait: true}); err != nil {
			t.Fatal(err)
		}
	}
	revoke := func(cleared string) string {
		t.Helper()
		row := func(name, host, cleared string) string {
			return `{"name":"` + name + `","version":"1.0.0","host":"` + host + `"` + cleared + `}`
		}
		d.give(`{"identities":[` + row("clean", "registry.npmjs.org", "") + `,` + row("mine", "registry.npmjs.org", cleared) + `,` +
			row("absent", "registry.npmjs.org", "") + `]}`)
		code, out, errOut := d.run(func([]string) int { return d.Revoke() })
		if code != exitGO {
			t.Fatalf("exit %d\n%s", code, errOut)
		}
		return out
	}
	fill()
	if out := revoke(`,"own_cleared":true`); !strings.Contains(out, "clean") || strings.Contains(out, "mine") || d.verdictOf("npm:mine") == "" ||
		d.row("npm:mine")["allowed"] == nil || len(closureRecords(d.store())) != 1 {
		t.Errorf("a decision the operator already made: %s\n%v", out, d.store())
	}
	fill()
	if out := revoke(""); !strings.Contains(out, "mine") || d.verdictOf("npm:mine") != "" || len(closureRecords(d.store())) != 0 {
		t.Errorf("an adverse judgment: %s\n%v", out, d.store())
	}
	if row := d.row("npm:mine"); row == nil || row["allowed"] != nil {
		t.Errorf("the approval is the operator's, and is not stated: %v", row)
	}
	before := d.published
	if revoke(""); d.published != before {
		t.Error("a request that changes nothing was published")
	}
}

func TestAnAcceptanceIsOfItsEcosystem(t *testing.T) {
	d := newDesk(t)
	if err := d.approve(artifact{"php", "a/b", "1.0.0", implicitDefault}, answer{decision: "WARN_TTY_OVERRIDE"}); err != nil {
		t.Fatal(err)
	}
	for _, one := range []struct {
		request string
		want    bool
	}{
		{`{"ecosystem":"composer","candidates":[` + candidate("a/b", "1.0.0", "repo.packagist.org", "") + `]}`, true},
		{`{"ecosystem":"composer","candidates":[` + candidate("a/b", "1.0.0", "registry.npmjs.org", "") + `]}`, false},
		{`{"candidates":[` + candidate("a/b", "1.0.0", "registry.npmjs.org", "") + `]}`, false},
	} {
		d.give(one.request)
		if code, out, errOut := d.run(func([]string) int { return d.Acceptances() }); code != exitGO || strings.Contains(out, "local_exact_approval") != one.want {
			t.Errorf("%s: exit %d, %s%s", one.request, code, out, errOut)
		}
	}
	for _, malformed := range []string{`{"ecosystem":7,"candidates":[]}`, `{"ecosystem":null,"candidates":[]}`, `{"ecosystem":"","candidates":[]}`} {
		d.give(malformed)
		if code, out, _ := d.run(func([]string) int { return d.Acceptances() }); code == exitGO || out != "" {
			t.Errorf("%s: exit %d, %q", malformed, code, out)
		}
	}
}
