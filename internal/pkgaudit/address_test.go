package pkgaudit

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/auditcli"
)

// A package can be named by the address it is fetched from. That address can
// hold a credential, and no public service scores or knows an address.
func TestAnAddressIsAskedOfNobody(t *testing.T) {
	const word = "synthetic-word"
	for _, spec := range []string{
		"https://alice:" + word + "@npm.corp.example/left.tgz",
		"https://npm.corp.example/left.tgz?token=" + word,
		"left@https://alice:" + word + "@npm.corp.example/left.tgz",
		"left@https://npm.corp.example/left.tgz?token=" + word,
		"@own/left@https://npm.corp.example/left.tgz?token=" + word,
		"left @ https://npm.corp.example/left.whl#token=" + word,
		"git+https://" + word + "@git.corp.example/left.git",
		"left@git+ssh://git.corp.example/left.git",
		"git@git.corp.example:own/left.git", "left@git@git.corp.example:own/left.git",
		"./corp.example", "left@file:../corp.example", "file:../corp.example", "corp.example-1.0.0.tgz",
	} {
		for ecosystem, lead := range map[string]bool{"npm": false, "python": true} {
			d := newDesk(t)
			mode := map[bool]string{false: "always", true: "auto"}[lead]
			d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"` + mode + `","ecosystems":["npm","python"]}}}`)
			d.lead.SocketConsent = lead
			code, out, errOut := d.run(d.Package, spec, "--ecosystem", ecosystem, "--gate", "install")
			if code != exitWarn {
				t.Errorf("%s: %d\n%s%s", spec, code, out, errOut)
			}
			if len(d.asked) > 0 || d.socketQuestions() != 0 {
				t.Errorf("%s: asked %q, and Socket %d times", spec, d.asked, d.socketQuestions())
			}
			if strings.Contains(out+errOut, word) {
				t.Errorf("%s: the credential is shown\n%s%s", spec, out, errOut)
			}
			filepath.WalkDir(d.path(""), func(path string, entry fs.DirEntry, err error) error {
				if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), word) {
					t.Errorf("%s: %s keeps the credential", spec, path)
				}
				return nil
			})
		}
	}
}

func TestWhatIsAnAddress(t *testing.T) {
	for spec, want := range map[string]string{
		"npm left@owner/repository": "left", "npm owner/repository": "", "npm left@github:owner/repository": "left", "npm left@workspace:*": "left",
		"npm @own/x@link:../x": "@own/x", "npm @own/x@1.2.3-x.tgz": "@own/x", "npm ~/left": "", "python left[extra] @ file:///srv/left": "left[extra]",
		"python .": "", "go ./tool": "", "php ../own": "", "rust left@https://git.corp.example/left": "left",
	} {
		ecosystem, word, _ := strings.Cut(spec, " ")
		if name, ok := addressed(ecosystem, word); !ok || name != want {
			t.Errorf("%s: %v %q", spec, ok, name)
		}
	}
	for _, spec := range []string{
		"npm ", "npm left", "npm @own/x", "npm @own/x@^1.0.0", "npm left@~1.2 || >=3 <4", "npm left@1.x - 2", "npm left@npm:@own/x@1.0.0", "npm left@catalog:", "npm left@latest",
		"python left==1.0", "python left[extra]>=1,<2", "python left; python_version < '3.9'", "python left@1.0", "go corp.example/own/mod@v1.0.0", "go corp.example/mod/v2@feature/x",
		"php own/left:^1.0", "php own/left@dev-feature/x", "php ext-json:*", "java org.own:left:1.0", "java org.own:left@1.0", "rust left@1.0.0",
	} {
		ecosystem, word, _ := strings.Cut(spec, " ")
		if name, ok := addressed(ecosystem, word); ok {
			t.Errorf("%s is an address of %q", spec, name)
		}
	}
}

// Whatever stands beside a name, it is the one the operator blocked.
func TestTheNameInASpecIsBlocked(t *testing.T) {
	for _, spec := range []string{
		"left @ https://alice:word@files.example/left.whl", "left@https://files.example/left.whl", "Left @ https://files.example/left.whl",
		"left[extra] @ https://files.example/left.whl", "left[extra]==1.0", "left[one, two]@1.0", "left [extra] == 1.0", "left[extra]", "left>=1,<2", "left[extra]~=1.0", "Left; python_version < '3.9'",
	} {
		d := newDesk(t)
		d.write("config/run/blocked.json", `{"packages":{"left":{"reason":"operator"}}}`)
		if code, out, errOut := d.run(d.Package, spec, "--ecosystem", "python", "--gate", "install"); code != exitBlock {
			t.Errorf("%s: %d\n%s%s", spec, code, out, errOut)
		}
	}
	for _, spec := range []string{"@own/left@https://files.example/left.tgz", "@own/left@^1.0.0", "@own/left"} {
		for _, private := range []bool{false, true} {
			d := newDesk(t)
			if private {
				d.private("npm", "@own/*")
			}
			d.write("config/run/blocked.json", `{"packages":{"@own/left":{"reason":"operator"}}}`)
			if code, errOut := d.gateNpm(spec); code != exitBlock {
				t.Errorf("%s, private %v: %d\n%s", spec, private, code, errOut)
			}
		}
	}
}

func TestARequirementOfPip(t *testing.T) {
	for spec, want := range map[string]string{
		"left": "left latest", "left==1.0": "left 1.0", "left == 1.0": "left 1.0", "left===1.0": "left 1.0", "left@1.0": "left 1.0", "left@": "left ",
		"left[a,b]==1": "left 1", "left[a]@1": "left 1", "left [a] == 1 ; python_version < '3.9'": "left 1", "Left_Pad.x[a]": "Left_Pad.x latest",
		"left; python_version == '3.9'": "left latest", "left[a]>=1,<2": "left >=1,<2", "left>=1,==1.5": "left >=1,==1.5", "left==1.5,<2": "left 1.5,<2",
		"left~=1.4": "left ~=1.4", "left!=1": "left !=1", "left (>=1)": "left (>=1)", "left==1.*": "left 1.*", "[a]==1": "[a]==1 latest",
	} {
		if name, version := splitRequirement(spec); name+" "+version != want {
			t.Errorf("%s: %q %q", spec, name, version)
		}
	}
}

// pip takes a version of the range, and nobody but pip knows which.
func TestARangeOfPipHasNoVersion(t *testing.T) {
	for _, spec := range []string{"left[extra]>=1,<2", "left~=1.0", "left==1.*", "left>=1 ; python_version < '3.9'"} {
		d := newDesk(t)
		d.answers["https://pypi.org/pypi/left/json"] = `{"info":{"version":"9.0.0"}}`
		code, out, errOut := d.run(d.Package, spec, "--ecosystem", "python", "--gate", "install")
		if asked := strings.Join(d.asked, " "); code != exitWarn || !strings.Contains(asked, `"name":"left"}}`) || strings.Contains(asked, "9.0.0") {
			t.Errorf("%s: %d, asked %q\n%s%s", spec, code, d.asked, out, errOut)
		}
	}
}

// OSV knows left, not left[extra].
func TestTheExtrasOfAPythonPackageAreNotItsName(t *testing.T) {
	for _, spec := range []string{"left[extra]==1.0.0", "left[one,two]@1.0.0", "left [extra] == 1.0.0", "left===1.0.0", "left[extra]==1.0.0; python_version < '3.9'"} {
		d := newDesk(t)
		d.answers["left@1.0.0"] = highAdvisory
		if code, out, errOut := d.run(d.Package, spec, "--ecosystem", "python", "--gate", "install"); code != exitWarn {
			t.Errorf("%s: %d, asked %q\n%s%s", spec, code, d.asked, out, errOut)
		}
	}
	d := newDesk(t)
	d.private("python", "own-lib")
	if code, _, errOut := d.run(d.Package, "Own_Lib[extra]>=1", "--ecosystem", "python", "--gate", "install"); code != exitPrivateAsk || len(d.asked) > 0 {
		t.Errorf("a private name: %d, asked %q\n%s", code, d.asked, errOut)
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
