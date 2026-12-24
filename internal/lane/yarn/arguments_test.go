package yarn

import (
	"reflect"
	"strings"
	"testing"
)

func TestTheWordsOfACommandAreReadAsYarnReadsThem(t *testing.T) {
	for text, want := range map[string]line{
		"":                                    {verb: "install"},
		"install":                             {verb: "install"},
		"--immutable":                         {verb: "install", immutable: true},
		"install --frozen-lockfile":           {verb: "install", immutable: true},
		"install --mode=skip-build":           {verb: "install", skipBuild: true},
		"install --mode update-lockfile":      {verb: "install", lockOnly: true},
		"install --mode=other":                {verb: "install", beyond: "--mode=other"},
		"install --refresh-lockfile --json":   {verb: "install", options: []string{"--refresh-lockfile"}, json: true},
		"install --cache-folder x":            {verb: "install", options: []string{"--cache-folder=x"}},
		"--cwd packages/a add x@1.0.0 -D":     {dir: "packages/a", verb: "add", options: []string{"-D"}, operands: []string{"x@1.0.0"}},
		"--cwd=a":                             {dir: "a", verb: "install"},
		"packages/a up":                       {dir: "packages/a", verb: "up"},
		"add x --cwd a":                       {dir: "a", verb: "add", operands: []string{"x"}},
		"add -DE x":                           {verb: "add", options: []string{"-D", "-E"}, operands: []string{"x"}},
		"add -i x":                            {verb: "add", beyond: "-i"},
		"add -- x":                            {verb: "add", beyond: "--"},
		"workspace a add x":                   {member: "a", verb: "add", operands: []string{"x"}},
		"up -R x":                             {verb: "up", options: []string{"-R"}, operands: []string{"x"}},
		"remove -A x":                         {verb: "remove", options: []string{"-A"}, operands: []string{"x"}},
		"dedupe -s highest x":                 {verb: "dedupe", options: []string{"-s", "highest"}, operands: []string{"x"}},
		"workspaces focus --production a b":   {verb: "focus", production: true, operands: []string{"a", "b"}},
		"workspaces focus -A":                 {verb: "focus", all: true},
		"dedupe --check":                      {},
		"dedupe -c":                           {},
		"run build":                           {},
		"build":                               {},
		"rebuild x":                           {},
		"workspaces foreach -A install":       {},
		"workspace a":                         {},
		"workspace a run x":                   {},
		"focus":                               {},
		"--version":                           {},
		"add --help":                          {},
		"dlx x":                               {},
		"install --production":                {verb: "install", options: []string{"--production"}},
		"install --immutable=false":           {verb: "install", mutable: true},
		"install --immutable --check-cache x": {verb: "install", immutable: true, operands: []string{"x"}},
	} {
		if got := readLine(strings.Fields(text)); !reflect.DeepEqual(got, want) {
			t.Errorf("yarn %s: %+v", text, got)
		}
	}
}

func TestThePlanIsWrittenWithoutALinkStep(t *testing.T) {
	for text, want := range map[string]string{
		"":                              "install --mode=update-lockfile",
		"add -D x@^1 --mode skip-build": "add -D --mode=update-lockfile x@^1",
		"workspaces focus a":            "install --mode=update-lockfile",
		"up":                            "up --mode=update-lockfile",
	} {
		if got := strings.Join(readLine(strings.Fields(text)).arguments(), " "); got != want {
			t.Errorf("yarn %s: %s", text, got)
		}
	}
}

func TestOnlyPackagesOfARegistryAreNamed(t *testing.T) {
	for word, want := range map[string]asked{
		"x": {name: "x"}, "@s/p": {name: "@s/p"}, "x@1.0.0": {name: "x", spec: "1.0.0"}, "@s/p@^1": {name: "@s/p", spec: "^1"}, "x@npm:y@1": {name: "x", spec: "npm:y@1"},
		"x@npm:1.0.0": {name: "x", spec: "npm:1.0.0"}, "x@next": {name: "x", spec: "next"}, "x@workspace:*": {name: "x", spec: "workspace:*"}, "x@catalog:": {name: "x", spec: "catalog:"},
	} {
		named, why := line{verb: "add", operands: []string{word}}.packages()
		if why != "" || len(named) != 1 || named[0] != want {
			t.Errorf("%s: %+v %q", word, named, why)
		}
	}
	for _, word := range []string{"./x", "x@./y", "x@file:y", "https://r.example/x.tgz", "x@https://r.example/x.tgz", "a/b", "x@a/b", "git@github.com:a/b", "x@git+ssh://a/b", "x@patch:x@1#y", "x@portal:y",
		"x@link:y", "x@exec:y", "x@npm:https://a/b", "x*"} {
		if named, why := (line{verb: "add", operands: []string{word}}).packages(); why == "" {
			t.Errorf("%s is taken as %+v", word, named)
		}
	}
	for word, want := range map[string]asked{"x*": {name: "x*", pattern: true}, "@s/*@^2": {name: "@s/*", spec: "^2", pattern: true}, "{a,b}": {name: "{a,b}", pattern: true}} {
		named, why := line{verb: "up", operands: []string{word}}.packages()
		if why != "" || len(named) != 1 || named[0] != want {
			t.Errorf("%s: %+v %q", word, named, why)
		}
	}
}
