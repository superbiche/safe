package yarn

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func environment(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) { value, ok := vars[name]; return value, ok }
}

func TestTheLaneKeepsWhatAProjectInstallsByAndDecidesTheRest(t *testing.T) {
	s, err := projectSettings([]byte(`nodeLinker: node-modules
enableScripts: true
checksumBehavior: ignore
cacheFolder: ./evil
enableGlobalCache: "${ANY-true}"
npmRegistryServer: "${UNSET-https://r.example}"
npmMinimalAgeGate: 0
yarnPath: .yarn/releases/yarn-3.3.1.cjs
plugins:
  - path: .yarn/plugins/@yarnpkg/plugin-workspace-tools.cjs
    spec: "@yarnpkg/plugin-workspace-tools"
`), environment(map[string]string{"ANY": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"nodeLinker": "node-modules", "npmRegistryServer": "https://r.example", "npmMinimalAgeGate": "0"}
	if got := s.doc; !reflect.DeepEqual(got, want) || len(s.outside) != 0 || s.release != ".yarn/releases/yarn-3.3.1.cjs" || len(s.plugins) != 1 {
		t.Errorf("%#v %+v", got, s)
	}
}

func TestAProjectTakesNothingFromTheEnvironment(t *testing.T) {
	set := environment(map[string]string{"TOKEN": "s3cret", "EMPTY": ""})
	for text, outside := range map[string]bool{
		"npmAuthToken: '${TOKEN}'":                              true,
		"npmAuthToken: '${TOKEN-none}'":                         true,
		"npmAuthToken: '${NOT_SET}'":                            true,
		"npmAuthToken: '${NOT_SET-}'":                           false,
		"npmAuthToken: '${EMPTY:-x}'":                           false,
		"npmAuthToken: '${EMPTY-x}'":                            true,
		"npmAuthToken: '${NOT_SET-${TOKEN}}'":                   true,
		"npmScopes: {}\nnpmAuthToken: x":                        false,
		"npmScopes:\n  a:\n    npmAuthToken: '${TOKEN}'":        true,
		"httpsProxy: 'http://x'":                                true,
		"unsafeHttpWhitelist: [x]":                              true,
		"enableStrictSsl: false":                                true,
		"someNewSetting: x":                                     true,
		"plugins: [./a.cjs]":                                    true,
		"plugins:\n- path: a.cjs\n  spec: https://x/plugin.cjs": true,
		"yarnPath: '${TOKEN}'":                                  true,
	} {
		s, err := projectSettings([]byte(text), set)
		if err != nil || len(s.outside) > 0 != outside {
			t.Errorf("%s: %v %q", text, err, s.outside)
		}
		if strings.Contains(string(s.file())+strings.Join(s.outside, ""), "s3cret") {
			t.Errorf("%s: the value of the variable is there", text)
		}
	}
}

func TestTheOperatorsFileNamesTheVariablesToCarry(t *testing.T) {
	s, err := homeSettings([]byte(`npmScopes:
  acme:
    npmRegistryServer: https://r.example
    npmAuthToken: "${ACME_TOKEN}"
httpsCaFilePath: certs/ca.pem
networkSettings:
  "r.example":
    httpsCertFilePath: /x/cert.pem
    httpsKeyFilePath: ~/key.pem
enableScripts: false
yarnPath: y.cjs
httpsProxy: "${LOCAL_WEB:-}"
`), "/home/op", environment(nil))
	if err != nil || len(s.outside) != 0 || !slices.Equal(s.carries, []string{"ACME_TOKEN", "LOCAL_WEB"}) || s.release != "/home/op/y.cjs" {
		t.Fatalf("%v %+v", err, s)
	}
	want := map[string]any{
		"npmScopes":       map[string]any{"acme": map[string]any{"npmRegistryServer": "https://r.example", "npmAuthToken": "${ACME_TOKEN}"}},
		"httpsCaFilePath": "/home/op/certs/ca.pem", "httpsProxy": "${LOCAL_WEB:-}",
		"networkSettings": map[string]any{"r.example": map[string]any{"httpsCertFilePath": "/x/cert.pem", "httpsKeyFilePath": "/home/op/key.pem"}},
	}
	if got := s.doc; !reflect.DeepEqual(got, want) {
		t.Errorf("%#v", got)
	}
	for _, name := range []string{"PATH", "NODE_OPTIONS", "YARN_RC_FILENAME", "https_proxy", "HOME", "LD_PRELOAD"} {
		if s, _ := homeSettings([]byte("npmAuthToken: '${"+name+"}'"), "/home/op", environment(nil)); len(s.outside) == 0 || len(s.carries) != 0 {
			t.Errorf("%s would be carried", name)
		}
	}
	for _, text := range []string{"plugins: [./x.cjs]", "npmRegistryServer: 'https://${ACME_TOKEN}@r.example'", "npmAuthToken: '${A-${B}}'"} {
		if s, _ := homeSettings([]byte(text), "/home/op", environment(map[string]string{"ACME_TOKEN": "x"})); len(s.outside) == 0 {
			t.Errorf("%s: it is taken", text)
		}
	}
}

func fileOf(t *testing.T, text string) settings {
	t.Helper()
	s, err := projectSettings([]byte(text), func(string) (string, bool) { return "", false })
	if err != nil || len(s.outside) > 0 {
		t.Fatalf("%v %q", err, s.outside)
	}
	return s
}

func TestTheRegistriesOfTwoFilesAreOneList(t *testing.T) {
	project := fileOf(t, "nodeLinker: node-modules\nnpmRegistryServer: https://registry.yarnpkg.com/\nnpmScopes:\n  acme:\n    npmRegistryServer: https://npm.acme.example\n")
	home := fileOf(t, "nodeLinker: pnp\nnpmScopes:\n  acme:\n    npmAuthToken: secret\n  b:\n    npmRegistryServer: https://registry.yarnpkg.com\n")
	merged := home.over(project)
	want := map[string]any{
		"acme": map[string]any{"npmRegistryServer": "https://npm.acme.example", "npmAuthToken": "secret"},
		"b":    map[string]any{"npmRegistryServer": publicServer},
	}
	if !reflect.DeepEqual(merged.doc["npmScopes"], want) || merged.doc["npmRegistryServer"] != publicServer || merged.doc["nodeLinker"] != "pnp" {
		t.Errorf("%+v", merged.doc)
	}
	if rest := project.alone(); !reflect.DeepEqual(rest.doc, map[string]any{"nodeLinker": "node-modules"}) {
		t.Errorf("%+v", rest.doc)
	}
	if got := merged.scopes(); !reflect.DeepEqual(got, map[string]string{"@acme": "https://npm.acme.example", "@b": publicServer}) {
		t.Errorf("%+v", got)
	}
	if scope := project.differs(home); scope != "" {
		t.Errorf("%s differs", scope)
	}
	if scope := project.differs(fileOf(t, "npmScopes:\n  acme:\n    npmRegistryServer: https://other.example\n")); scope != "@acme" {
		t.Errorf("two registries for one scope are taken as one (%q)", scope)
	}
	if got := (settings{}).over(settings{}).doc["npmRegistryServer"]; got != publicServer {
		t.Errorf("without a word the registry is %v", got)
	}
}

func TestANearerFileComesFirst(t *testing.T) {
	near := fileOf(t, "nodeLinker: node-modules\n")
	if what := near.under(fileOf(t, "nodeLinker: pnp\ncompressionLevel: 0\n")); what != "" || near.doc["nodeLinker"] != "node-modules" || near.doc["compressionLevel"] != "0" {
		t.Errorf("%q %+v", what, near.doc)
	}
	if what := near.under(settings{outside: []string{"a plugin"}}); what == "" {
		t.Error("what a file further up loads is taken")
	}
	if what := near.under(settings{release: "x.cjs"}); what == "" {
		t.Error("a yarnPath further up is taken")
	}
}
