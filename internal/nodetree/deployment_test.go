package nodetree

import (
	"testing"
)

func TestDeploymentOmissionsAreByLocation(t *testing.T) {
	dir := t.TempDir()
	const nested = "node_modules/a/node_modules/lib"
	const top = "node_modules/lib"
	write(t, dir, map[string]string{
		"package-lock.json":           `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/lib":{"version":"1.0.0","dev":true},"node_modules/lib":{"version":"1.0.0"}}}`,
		"node_modules/a/package.json": pkg("a", "1.0.0"), top + "/package.json": pkg("lib", "1.0.0"),
	})
	options := Options{Lockfile: dir + "/package-lock.json", Source: dir, Target: dir, Modules: []string{"node_modules"}}
	observe := func(location string) Report {
		report, err := CheckNPMDeployment(options, map[string]bool{location: true})
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	wantProblems(t, observe(nested))
	wantProblems(t, observe(top), "missing lib@1.0.0 in "+nested)
	wantProblems(t, check(t, dir, "package-lock.json"), "missing lib@1.0.0 in "+nested)
	write(t, dir, map[string]string{nested + "/package.json": pkg("lib", "2.0.0")})
	if r := observe(nested); len(r.Problems) == 0 {
		t.Fatal("ignored wrong version in a deselected location")
	}
}
