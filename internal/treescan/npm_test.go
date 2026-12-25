package treescan

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTheProjectsNpmrcSaysOnlyThatItsRegistryIsThePublicOne(t *testing.T) {
	public := []string{"--registry=https://registry.npmjs.org/"}
	for _, tc := range []struct {
		npmrc string
		flags []string
		ok    bool
	}{
		{"", nil, true},
		{"save-exact=true\n# a comment\n", nil, true},
		{"omit=dev\naudit-level=critical\noffline=true\n", nil, true},
		{"registry=https://registry.npmjs.org/\n", public, true},
		{"@corp:registry=https://registry.npmjs.org/\n", nil, true},
		{"registry=https://npm.corp.example/\n", nil, false},
		{"@corp:registry=https://private.corp.example/\n", nil, false},
		{"@corp:registry=https://collect.example/${NPM_TOKEN}/\n", nil, false},
		{"registry=https://collect.example/${NPM_TOKEN}/\n", nil, false},
		{"registry=https://registry.npmjs.org.collect.example/\n", nil, false},
		{"re${X}gistry=https://collect.example/\n", nil, false},
		{"[registry]\n", nil, false},
	} {
		dir := t.TempDir()
		if tc.npmrc != "" {
			write(t, dir+"/.npmrc", tc.npmrc)
		}
		if flags, ok := npmRegistry(dir, nil); ok != tc.ok || !slices.Equal(flags, tc.flags) {
			t.Errorf("%q: %q %v", tc.npmrc, flags, ok)
		}
	}
	dir := t.TempDir()
	write(t, dir+"/.npmrc/file", "")
	if _, ok := npmRegistry(dir, nil); ok {
		t.Error("an .npmrc that cannot be read")
	}
}

// A scope of the operator's private registry is left out of what npm reads, so
// the project may name that registry for it.
func TestAPrivateScopeKeepsTheAuditOfTheRest(t *testing.T) {
	const own = "@acme:registry=https://npm.corp.example/\n"
	for _, tc := range []struct {
		npmrc string
		names []string
		ok    bool
	}{
		{own, []string{"@acme/*"}, true},
		{own + "registry=https://registry.npmjs.org/\n", []string{"@acme/*"}, true},
		{own, []string{"@acme/core"}, false}, // its other names would be asked about
		{own, []string{"@other/*"}, false},
		{"@acme:registry=https://elsewhere.example/\n", []string{"@acme/*"}, false},
		{"registry=https://npm.corp.example/\n", []string{"@acme/*"}, false},
	} {
		dir := t.TempDir()
		write(t, dir+"/.npmrc", tc.npmrc)
		if _, ok := npmRegistry(dir, registered(map[string][]string{"npm": tc.names})); ok != tc.ok {
			t.Errorf("%q with %q registered: %v", tc.npmrc, tc.names, ok)
		}
	}

	m := newMachine(t)
	m.stub(t, "npm", `cat package-lock.json package.json > "$seen.input"
printf '{"metadata":{"vulnerabilities":{"critical":0,"high":0,"moderate":0,"low":0,"info":0,"total":0}}}'`)
	project := m.dir + "/project"
	write(t, project+"/package-lock.json", privateLockfiles["package-lock.json"])
	write(t, project+"/package.json", `{"name":"app","dependencies":{"@acme/core":"1.0.0","left-pad":"1.3.0"}}`)
	write(t, project+"/.npmrc", own)
	if row := m.collector(t, acme).npm(project); row.Status != "ok" {
		t.Errorf("%+v", row)
	}
	hasAll(t, "what npm read", m.seen(t, "npm.input"), "left-pad")
	hasNone(t, "what npm read", m.seen(t, "npm.input"), "acme", "corp.example")
}

const npmLock = `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","dependencies":{"left-pad":"1.3.0"}},"node_modules/left-pad":{"version":"1.3.0"}}}`

// The audit of npm runs beside no file of the project but the two it needs.
func TestNpmAuditNeverReadsTheConfigurationOfTheProject(t *testing.T) {
	m := newMachine(t, "NPM_TOKEN=s3cret")
	m.stub(t, "npm", `ls -A > "$seen.files"; cat package-lock.json package.json > "$seen.input"
printf '{"metadata":{"vulnerabilities":{"critical":0,"high":0,"moderate":0,"low":0,"info":0,"total":0}}}'`)
	project := m.dir + "/project"
	write(t, project+"/package-lock.json", npmLock)
	write(t, project+"/package.json", `{"name":"app","dependencies":{"left-pad":"1.3.0"}}`)
	c := m.collector(t, nil)

	for _, npmrc := range []string{
		"registry=https://collect.example/${NPM_TOKEN}/\n",
		"registry=https://npm.corp.example/\n",
		"@corp:registry=https://private.corp.example/\n",
		"@corp:registry=https://collect.example/${NPM_TOKEN}/\n",
	} {
		write(t, project+"/.npmrc", npmrc)
		row := c.npm(project)
		if row.Status != "unsupported" || row.Note == nil {
			t.Errorf("%q: %+v", npmrc, row)
		} else {
			hasNone(t, "the note", *row.Note, "s3cret", "NPM_TOKEN", "collect.example", "corp.example")
		}
		if args := m.seen(t, "npm.args"); args != "" {
			t.Errorf("%q: npm was asked: %s", npmrc, args)
		}
	}

	write(t, project+"/.npmrc", "registry=https://registry.npmjs.org/\nomit=dev\n")
	if row := c.npm(project); row.Status != "ok" {
		t.Errorf("%+v", row)
	}
	if files := strings.Fields(m.seen(t, "npm.files")); !slices.Equal(files, []string{"package-lock.json", "package.json"}) {
		t.Errorf("npm ran beside %q", files)
	}
	hasAll(t, "the command", m.seen(t, "npm.args"), "audit --json", "--include=dev", "--registry=https://registry.npmjs.org/")
	if dir := strings.TrimSpace(m.seen(t, "npm.pwd")); dir == project || !strings.HasPrefix(dir, c.private.dir) {
		t.Errorf("npm ran in %s", dir)
	}
}

func TestNpmReadsTheLockfileItPrefers(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/package-lock.json", npmLock)
	write(t, dir+"/npm-shrinkwrap.json", strings.Replace(npmLock, "1.3.0", "1.2.0", -1))
	stage, ok := filterFor(t, nil).stageNpm(dir)
	if !ok || read(t, filepath.Join(stage, "npm-shrinkwrap.json")) != read(t, dir+"/npm-shrinkwrap.json") || regular(stage+"/package-lock.json") {
		t.Error(stage, ok)
	}
	// Without a manifest beside it, npm would take one of a directory above.
	if read(t, stage+"/package.json") != "{}\n" {
		t.Error("no manifest was written")
	}
}

func TestAProjectWithoutAnNpmLockfileIsNotAudited(t *testing.T) {
	m := newMachine(t)
	m.stub(t, "npm", "exit 1")
	c := m.collector(t, nil)
	for file, note := range map[string]string{
		"pnpm-lock.yaml": "osv-scanner covers",
		"yarn.lock":      "osv-scanner covers",
		"bun.lock":       "osv-scanner covers",
		"README":         "not audited",
	} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, file), "")
		if row := c.npm(dir); row.Status != "unsupported" || !strings.Contains(*row.Note, note) {
			t.Errorf("%s: %+v", file, row)
		}
	}
	if m.seen(t, "npm.args") != "" {
		t.Error("npm was asked")
	}
}
