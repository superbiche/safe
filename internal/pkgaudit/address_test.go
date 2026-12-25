package pkgaudit

import (
	"io"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/auditcli"
)

// A package can be named by the address it is fetched from. That address can
// hold a credential, and no public service scores or knows an address.
func TestAnAddressIsAskedOfNobody(t *testing.T) {
	for _, spec := range []string{
		"https://alice:synthetic-word@npm.corp.example/left.tgz",
		"https://npm.corp.example/left.tgz?token=synthetic-word",
		"left@https://alice:synthetic-word@npm.corp.example/left.tgz",
		"git+https://synthetic-word@git.corp.example/left.git",
	} {
		for ecosystem, lead := range map[string]bool{"npm": false, "python": true} {
			d := newDesk(t)
			d.lead.SocketConsent = lead
			ask := d.request
			d.request = func(stderr io.Writer, args ...string) ([]byte, error) {
				if strings.Contains(strings.Join(args, " "), "synthetic-word") {
					t.Errorf("%s: an argument of curl holds the credential", spec)
				}
				return ask(stderr, args...)
			}
			code, out, errOut := d.run(d.Package, spec, "--ecosystem", ecosystem, "--gate", "install")
			if code != exitWarn {
				t.Errorf("%s: %d\n%s%s", spec, code, out, errOut)
			}
			if asked := strings.Join(d.asked, "\n"); strings.Contains(asked, "corp.example") {
				t.Errorf("%s: asked %s", spec, asked)
			}
			if d.socketQuestions() != 0 {
				t.Errorf("%s: Socket was asked", spec)
			}
			if strings.Contains(out+errOut, "synthetic-word") {
				t.Errorf("%s: the credential is shown", spec)
			}
		}
	}
}

// The name beside an address is the one the operator blocked.
func TestTheNameBesideAnAddressIsBlocked(t *testing.T) {
	for _, spec := range []string{"left @ https://alice:word@files.example/left.whl", "left@https://files.example/left.whl", "Left @ https://files.example/left.whl"} {
		d := newDesk(t)
		d.write("config/run/blocked.json", `{"packages":{"left":{"reason":"operator"}}}`)
		if code, out, errOut := d.run(d.Package, spec, "--ecosystem", "python", "--gate", "install"); code != exitBlock {
			t.Errorf("%s: %d\n%s%s", spec, code, out, errOut)
		}
	}
}

// Only GitHub's record of a Go or Rust advisory can say which CVE it is.
func TestTheKEVFloorHoldsForTheRecordOfAnAlias(t *testing.T) {
	const github = `{"id":"GHSA-1","aliases":["CVE-2020-0001"],"database_specific":{"severity":"LOW"}}`
	d := newDesk(t)
	d.answers["querybatch"] = `{"results":[{"vulns":[{"id":"GO-1","modified":"m"}]}]}`
	d.answers[osvAPI+"vulns/GO-1"] = `{"id":"GO-1","aliases":["GHSA-1"]}`
	d.answers[osvAPI+"vulns/GHSA-1"] = github
	if _, doc, _ := d.evidence(t, packages("left"), "--ecosystem", "go"); doc.Identities[0].Advisories[0].Severity != "high" {
		t.Errorf("a batch: %+v", doc.Identities[0])
	}
	d = newDesk(t)
	d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"auto","ecosystems":["npm","python"]}}}`)
	d.answers["corp.example/mod@v1.0.0"] = `{"vulns":[{"id":"GO-1","aliases":["GHSA-1"]}]}`
	d.answers[osvAPI+"vulns/GHSA-1"] = github
	if code, out, errOut := d.run(d.Package, "corp.example/mod@v1.0.0", "--ecosystem", "go", "--gate", "install"); code != exitWarn {
		t.Errorf("one package: %d\n%s%s", code, out, errOut)
	}
}

func TestUnreadableSignersStopAnAuditWithoutAnyRegistry(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"never"},"auto_allow_tolerate":["socket_disabled"]},"follow":{"signers":"broken"}}`)
	if code, _, errOut := d.run(d.Package, "left@1.0.0", "--ecosystem", "npm", "--gate", "install"); code != exitInfrastructure || !strings.Contains(errOut, "signers") {
		t.Errorf("%d %s", code, errOut)
	}
	if len(d.asked) > 0 {
		t.Errorf("asked %q", d.asked)
	}
}

// Whoever keeps go from the public proxy does not want it told a module path.
func TestTheLatestVersionIsAskedOfTheProxyThatGoAsks(t *testing.T) {
	for proxy, want := range map[string]bool{
		"": true, "https://proxy.golang.org,direct": true, "https://proxy.golang.org/|direct": true,
		"direct": false, "off": false, "direct,https://proxy.golang.org": false, "https://goproxy.corp.example,https://proxy.golang.org": false,
	} {
		d := newDesk(t, "GOPROXY="+proxy)
		d.answers["https://proxy.golang.org/corp.example/mod/@latest"] = `{"Version":"v1.0.0"}`
		got := d.resolve(d.question(t, auditcli.PackageArgs{Spec: "corp.example/mod", Ecosystem: "go"}))
		if got.ok != want || len(d.asked) > 0 != want {
			t.Errorf("GOPROXY=%q: resolved %v, asked %q", proxy, got.ok, d.asked)
		}
	}
}
