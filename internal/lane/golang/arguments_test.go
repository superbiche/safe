package golang

import (
	"slices"
	"strings"
	"testing"
)

func TestTheCommandsTheLaneCovers(t *testing.T) {
	for text, want := range map[string]string{
		"build ./...": "build", "test -run X ./...": "test", "vet": "vet", "run .": "run", "run main.go a@b": "run", "run ./cmd/x -v": "run",
		"run example.test/tool@v1.0.0": "", "run -race example.test/tool@latest arg": "", "run": "", "run example.test/own/cmd": "run",
		"install ./cmd/x": "install", "install example.test/tool@v1.0.0": "", "install": "install",
		"get": "get", "get -u ./...": "get", "get x.test/a@none": "get",
		"mod tidy": "mod tidy", "mod tidy -diff": "", "mod download": "mod download", "mod download x.test/a": "mod download", "mod download x.test/a@v1.0.0": "",
		"mod vendor": "mod vendor", "mod graph": "", "mod": "", "mod edit -require=x": "",
		"tool": "", "tool cover -html=x": "", "tool stringer -type=T": "tool", "tool x.test/cmd/gen": "tool",
		"list -m all": "", "version": "", "env": "", "": "", "generate ./...": "", "work sync": "", "help build": "", "-h": "",
		"-C sub build": "build", "-C=sub build": "build", "build -C sub ./...": "build", "mod tidy -C sub": "mod tidy", "-C": "", "-C sub": "",
	} {
		if got := readLine(strings.Fields(text)).verb; got != want {
			t.Errorf("go %s: %q, not %q", text, got, want)
		}
	}
}

func TestTheFlagsOfALine(t *testing.T) {
	l := readLine(strings.Fields("test -C sub --mod mod -modfile=tools.mod -run Test.X -coverpkg=./... ./a -v ./b -args -mod=vendor ./c"))
	if l.dir != "sub" || l.mod != "mod" || l.modfile != "tools.mod" || l.coverpkg != "./..." || !slices.Equal(l.named, []string{"./a", "./b"}) || !l.changes() {
		t.Errorf("%+v", l)
	}
	l = readLine(strings.Fields("build ./..."))
	l.settings("-mod=mod '-tags=a b' -modcacherw")
	if l.mod != "mod" || l.tags != "a b" {
		t.Errorf("GOFLAGS: %+v", l)
	}
	l = readLine(strings.Fields("build -mod=readonly ./..."))
	if l.settings("-mod=mod"); l.mod != "readonly" || l.changes() {
		t.Errorf("the command's own flag wins: %+v", l)
	}
	l = readLine(strings.Fields("run . -mod=mod"))
	if l.mod != "" || !slices.Equal(l.named, []string{".", "-mod=mod"}) {
		t.Errorf("the program's own words: %+v", l)
	}
}

func TestPackagesOfOtherModules(t *testing.T) {
	for text, want := range map[string]bool{
		"build ./...": false, "build": false, "build own.test/m/cmd": false, "build own.test/m/...": false, "build own.test/m": false, "vet std": false, "test fmt": false,
		"test all": true, "build x.test/tool": true, "test -coverpkg=x.test/a ./...": true, "run ./cmd x.test/a": false, "run x.test/cmd": true,
		"install x.test/tool": true, "tool x.test/cmd/gen": false, "mod download x.test/a": true, "build own.test/mm": true, "get x.test/a": false,
	} {
		l := readLine(strings.Fields(text))
		if got := l.abroad("own.test/m"); got != want {
			t.Errorf("go %s: %v", text, got)
		}
	}
}
