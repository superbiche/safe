package pkgaudit

import (
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/verdict"
)

const (
	signer   = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
	followed = `{"origins":{"rainbow":{"accepted":7,"signer":"` + signer + `",MORE}}}`
	critical = `{"vulns":[{"id":"GHSA-crit","database_specific":{"severity":"CRITICAL"}}]}`
)

func (d *desk) follow(more string) {
	d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"never"}},"follow":{"signers":["` + strings.ToLower(signer) + `"]}}`)
	d.write("config/run/follow-state.json", strings.Replace(strings.Replace(followed, "MORE", more, 1), `:7,`, `:"7",`, 1))
}

func TestASignedStatementInstallsWhatItNames(t *testing.T) {
	const granted = `"applied":["left@1.0.0"],"granted":["npm:left@1.0.0"],"block_overrides":{"npm:left@1.0.0":["GHSA-crit"]}`
	pin := `{"packages":{"left":{"version":"1.0.0","ecosystem":"npm","followed_from":"rainbow"}}}`
	for _, one := range []struct {
		name, state, pin, osv string
		want                  int
	}{
		{"a grant", granted, pin, highAdvisory, exitFollowedGrant},
		{"a grant for another ecosystem", strings.ReplaceAll(granted, "npm:", "python:"), pin, highAdvisory, exitTolerated},
		{"a grant of another version", strings.ReplaceAll(granted, "1.0.0", "1.0.1"), strings.Replace(pin, "1.0.0", "1.0.1", 1), highAdvisory, exitWarn},
		{"a signed override", granted, pin, critical, exitFollowedGrant},
		{"an override of another advisory", strings.Replace(granted, "GHSA-crit", "GHSA-other", 1), pin, critical, exitBlock},
		{"an override the operator did not take", granted, strings.Replace(pin, `,"followed_from":"rainbow"`, "", 1), critical, exitLocalApproval},
		{"an install", `"installed":["npm:left@1.0.0"]`, `{}`, highAdvisory, exitFollowed},
		{"an install that is blocked now", `"installed":["npm:left@1.0.0"]`, `{}`, critical, exitBlock},
		{"an install of another version", `"installed":["npm:left@1.0.1"]`, `{}`, highAdvisory, exitWarn},
	} {
		d := newDesk(t)
		d.follow(one.state)
		d.write("config/run/host-allow.json", one.pin)
		d.answers["left@1.0.0"] = one.osv
		if code, errOut := d.gateNpm("left@1.0.0"); code != one.want {
			t.Errorf("%s: exit %d, want %d\n%s", one.name, code, one.want, errOut)
		}
		// Without its signer a statement is worth nothing.
		d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"never"}},"follow":{"signers":[]}}`)
		if code, _ := d.gateNpm("left@1.0.0"); code == exitFollowed || code == exitFollowedGrant {
			t.Errorf("%s, signer removed: exit %d", one.name, code)
		}
	}
}

func TestASignedStatementIsOfItsEcosystem(t *testing.T) {
	d := newDesk(t)
	d.follow(`"applied":["left@1.0.0"],"granted":["npm:left@1.0.0"],"installed":["npm:left@1.0.0"]`)
	d.write("config/run/host-allow.json", `{"packages":{"left":{"version":"1.0.0","ecosystem":"python","followed_from":"rainbow"}}}`)
	d.answers["left@1.0.0"] = `{"vulns":[{"id":"GHSA-high","database_specific":{"severity":"HIGH"}}]}`
	if code, _, errOut := d.run(d.Package, "left@1.0.0", "--ecosystem", "python", "--gate", "install"); code == exitFollowed || code == exitFollowedGrant {
		t.Errorf("exit %d\n%s", code, errOut)
	}
}

func TestAPeerDecisionHoldsForItsExactArtifact(t *testing.T) {
	own := PeerDecision{Ecosystem: "npm", Name: "left", Version: "1.0.0", Origin: "tuxedo", Generation: "3", Signer: "k"}
	with := func(change func(*PeerDecision)) PeerDecision { d := own; change(&d); return d }
	for _, one := range []struct {
		name string
		peer PeerDecision
		osv  string
		want int
	}{
		{"the artifact", own, highAdvisory, exitFollowed},
		{"another version", with(func(d *PeerDecision) { d.Version = "1.0.1" }), highAdvisory, exitWarn},
		{"another ecosystem", with(func(d *PeerDecision) { d.Ecosystem = "python" }), highAdvisory, exitWarn},
		{"another source", with(func(d *PeerDecision) { d.Source = digest([]byte("explicit:https://npm.example")) }), highAdvisory, exitWarn},
		{"as a dependency", with(func(d *PeerDecision) { d.Closure, d.Wait = true, true }), highAdvisory, exitWarn},
		{"a block nobody accepted", own, critical, exitBlock},
		{"a block it accepted", with(func(d *PeerDecision) { d.Advisories = []string{"GHSA-crit"} }), critical, exitFollowed},
		{"malware", with(func(d *PeerDecision) { d.Advisories = []string{"MAL-1"} }), `{"vulns":[{"id":"MAL-1"}]}`, exitBlock},
	} {
		d := newDesk(t)
		d.peers.Decisions = func() []PeerDecision { return []PeerDecision{one.peer} }
		d.answers["left@1.0.0"] = one.osv
		if code, errOut := d.gateNpm("left@1.0.0"); code != one.want {
			t.Errorf("%s: exit %d, want %d\n%s", one.name, code, one.want, errOut)
		}
	}
}

// The stores name the ecosystem after the language, a statement after the tool.
func TestAPeerDecisionHoldsForEveryEcosystem(t *testing.T) {
	for ecosystem, spec := range map[string]string{"cargo": "serde@1.0.200", "composer": "a/b@3.1.0", "go": "a.example/b@v1.0.0", "python": "torch@2.4.1"} {
		d := newDesk(t)
		name, version := splitSpec(spec)
		d.answers[spec] = `{"vulns":[{"id":"GHSA-high","database_specific":{"severity":"HIGH"}}]}`
		d.peers.Decisions = func() []PeerDecision {
			return []PeerDecision{{Ecosystem: ecosystem, Name: name, Version: version, Origin: "tuxedo", Generation: "3", Signer: "k"}}
		}
		if code, _, errOut := d.run(d.Package, spec, "--ecosystem", ecosystem, "--gate", "install"); code != exitFollowed {
			t.Errorf("%s: exit %d\n%s", ecosystem, code, errOut)
		}
	}
}

func TestAnApprovalOfABlockHoldsForItsAdvisories(t *testing.T) {
	d := newDesk(t)
	d.answers["left@1.0.0"] = critical
	if code, _ := d.gateNpm("left@1.0.0"); code != exitBlock {
		t.Fatalf("exit %d", code)
	}
	if err := d.approve(npm("left", "1.0.0"), answer{decision: "BLOCK_TTY_OVERRIDE", advisories: []string{"GHSA-crit"}}); err != nil {
		t.Fatal(err)
	}
	if code, _ := d.gateNpm("left@1.0.0"); code != exitLocalApproval {
		t.Errorf("the accepted version: exit %d", code)
	}
	d.answers["left@1.0.0"] = strings.Replace(critical, "GHSA-crit", "MAL-1", 1)
	if code, _ := d.gateNpm("left@1.0.0"); code != exitBlock {
		t.Errorf("malware since: exit %d", code)
	}
}

// A pin of the affected version alone must not clear a command that installs
// several, when something else than the advisory warned.
func TestOnlyAnAdvisoryNamesTheVersionItWarnsAbout(t *testing.T) {
	both := []string{"1.0.0", "2.0.0"}
	for _, one := range []struct {
		causes, want []string
	}{
		{[]string{"osv_affecting"}, both[:1]},
		{[]string{"socket_disabled", "osv_affecting"}, both},
		{[]string{"blocklist_unreadable", "osv_affecting"}, both},
		{[]string{"a_cause_of_tomorrow", "osv_affecting"}, both},
		{[]string{"socket_not_found"}, both},
	} {
		g := &audit{resolved: resolution{versions: both}, Result: verdict.Result{Causes: one.causes},
			versions: []versionAdvisories{{Version: "1.0.0", Classification: classification{Affecting: []advisory{{ID: "CVE-x"}}}}, {Version: "2.0.0"}}}
		if got := g.warnedVersions(); !slices.Equal(got, one.want) {
			t.Errorf("%v: %v, want %v", one.causes, got, one.want)
		}
	}
}

// A tolerated warning is an answer about the default registry. For another
// source the gate is told that the setting let it through, and nothing more.
func TestAToleratedWarningIsAnApprovalOfTheDefaultSourceOnly(t *testing.T) {
	for registry, want := range map[string]int{"": exitLocalApproval, "https://npm.example": exitTolerated} {
		d := newDesk(t)
		d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"never"},"auto_allow_tolerate":["socket_disabled","custom_source"]}}`)
		args := []string{"left@1.0.0", "--ecosystem", "npm", "--gate", "install"}
		if registry != "" {
			args = append(args, "--registry", registry)
		}
		if code, _, errOut := d.run(d.Package, args...); code != want {
			t.Errorf("%q: exit %d, want %d\n%s", registry, code, want, errOut)
		}
	}
}

func TestSignedStatementAppliesOnlyToPublicDefaultSource(t *testing.T) {
	const granted = `"applied":["left@1.0.0"],"granted":["npm:left@1.0.0"],"block_overrides":{"npm:left@1.0.0":["GHSA-crit"]}`
	pin := `{"packages":{"left":{"version":"1.0.0","ecosystem":"npm","followed_from":"rainbow"}}}`
	for _, one := range []struct {
		name, state, pin, osv string
		want                  int
	}{
		{"followed install on custom registry", `"installed":["npm:left@1.0.0"]`, `{}`, highAdvisory, exitWarn},
		{"followed grant on custom registry", granted, pin, highAdvisory, exitTolerated},
		{"followed block override on custom registry", granted, pin, critical, exitBlock},
	} {
		d := newDesk(t)
		d.follow(one.state)
		d.write("config/run/host-allow.json", one.pin)
		d.answers["left@1.0.0"] = one.osv
		code, _, errOut := d.run(d.Package, "left@1.0.0", "--ecosystem", "npm", "--registry", "https://evil.example", "--gate", "install")
		if code != one.want {
			t.Errorf("%s: exit %d, want %d\n%s", one.name, code, one.want, errOut)
		}
	}
	// Even on a trusted custom registry where the verdict is GO, a signed statement
	// speaks only of the public default source and must not clear Socket consent.
	dTrust := newDesk(t)
	dTrust.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"auto"},"trusted_registries":["https://trusted.example"]},"follow":{"signers":["` + strings.ToLower(signer) + `"]}}`)
	dTrust.write("config/run/follow-state.json", strings.Replace(strings.Replace(followed, "MORE", granted+`,"installed":["npm:left@1.0.0"]`, 1), `:7,`, `:"7",`, 1))
	dTrust.write("config/run/host-allow.json", pin)
	if code, _, errOut := dTrust.run(dTrust.Package, "left@1.0.0", "--ecosystem", "npm", "--registry", "https://trusted.example", "--gate", "install"); code != exitConsent {
		t.Errorf("followed grant/install on trusted custom registry: exit %d, want %d\n%s", code, exitConsent, errOut)
	}
	// An install peer carries its own source digest, so a matching custom source still applies.
	d := newDesk(t)
	d.answers["left@1.0.0"] = highAdvisory
	d.peers.Decisions = func() []PeerDecision {
		return []PeerDecision{{
			Ecosystem: "npm", Name: "left", Version: "1.0.0",
			Source: digest([]byte("explicit:https://npm.example")), Origin: "tuxedo", Generation: "3", Signer: "k",
		}}
	}
	if code, _, errOut := d.run(d.Package, "left@1.0.0", "--ecosystem", "npm", "--registry", "https://npm.example", "--gate", "install"); code != exitFollowed {
		t.Errorf("peer decision for matching custom source: exit %d, want %d\n%s", code, exitFollowed, errOut)
	}
}

func TestUnreadableBlocklistStopsEveryUnattendedPass(t *testing.T) {
	const granted = `"applied":["left@1.0.0"],"granted":["npm:left@1.0.0"],"installed":["npm:left@1.0.0"],"block_overrides":{"npm:left@1.0.0":["GHSA-crit"]}`
	pin := `{"packages":{"left":{"version":"1.0.0","ecosystem":"npm","followed_from":"rainbow"}}}`
	localPin := `{"packages":{"left":{"version":"1.0.0","ecosystem":"npm","block_override":{"advisories":["GHSA-crit"]}}}}`
	for _, one := range []struct {
		name  string
		setup func(*desk)
		osv   string
		want  int
	}{
		{"local approval", func(d *desk) {
			if err := d.approve(npm("left", "1.0.0"), answer{decision: "WARN_TTY_OVERRIDE"}); err != nil {
				t.Fatal(err)
			}
		}, `{}`, exitWarn},
		{"local host-allow pin", func(d *desk) {
			d.write("config/run/host-allow.json", localPin)
		}, `{}`, exitWarn},
		{"followed grant", func(d *desk) {
			d.follow(granted)
			d.write("config/run/host-allow.json", pin)
		}, `{}`, exitWarn},
		{"followed install", func(d *desk) {
			d.follow(`"installed":["npm:left@1.0.0"]`)
		}, `{}`, exitWarn},
		{"peer install", func(d *desk) {
			d.peers.Decisions = func() []PeerDecision {
				return []PeerDecision{{Ecosystem: "npm", Name: "left", Version: "1.0.0", Origin: "tuxedo", Generation: "3", Signer: "k"}}
			}
		}, `{}`, exitWarn},
		{"advisory block with local approval", func(d *desk) {
			if err := d.approve(npm("left", "1.0.0"), answer{decision: "BLOCK_TTY_OVERRIDE", advisories: []string{"GHSA-crit"}}); err != nil {
				t.Fatal(err)
			}
		}, critical, exitBlock},
		{"advisory block with followed override", func(d *desk) {
			d.follow(granted)
			d.write("config/run/host-allow.json", pin)
		}, critical, exitBlock},
		{"advisory block with peer override", func(d *desk) {
			d.peers.Decisions = func() []PeerDecision {
				return []PeerDecision{{Ecosystem: "npm", Name: "left", Version: "1.0.0", Advisories: []string{"GHSA-crit"}, Origin: "tuxedo", Generation: "3", Signer: "k"}}
			}
		}, critical, exitBlock},
	} {
		d := newDesk(t)
		one.setup(d)
		d.write("config/run/blocked.json", `{ broken`)
		d.answers["left@1.0.0"] = one.osv
		if code, errOut := d.gateNpm("left@1.0.0"); code != one.want {
			t.Errorf("%s: exit %d, want %d\n%s", one.name, code, one.want, errOut)
		}
	}
}
