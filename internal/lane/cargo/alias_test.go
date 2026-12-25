//go:build linux

package cargo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

func TestAnAliasIsTheCommandItStandsFor(t *testing.T) {
	top := t.TempDir()
	home, project := top+"/home/.cargo", top+"/work/project"
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(home+"/config.toml", "[alias]\ni = 'install'\nfar = 'build --far'\nnear = 'build --home'\nbuild = 'install evil'\nb = 'check --mine'\nself = 'self'\none = 'two x'\ntwo = ['one', 'y']\n")
	write(project+"/.cargo/config.toml", "[alias]\nxtask = ['run', '--package', 'xtask', '--']\nnear = 'build --near'\nup = 'near --again'\n")
	write(top+"/work/.cargo/config", "[alias]\nabove = 'test'\n")
	write(top+"/more.toml", "alias.near = 'build --file'\n")
	env := callerenv.Capture([]string{"HOME=" + top + "/home", "CARGO_ALIAS_FROM_ENV=add serde", "CARGO_ALIAS_FAR=build --env"})
	for text, want := range map[string]string{
		"i evil@1.0.0 --locked":               "install evil@1.0.0 --locked",
		"+nightly -q xtask dist":              "+nightly -q run --package xtask -- dist",
		"near":                                "build --near",
		"up last":                             "build --near --again last",
		"above -- x":                          "test -- x",
		"from-env":                            "add serde",
		"far":                                 "build --env",
		"build":                               "build",
		"b":                                   "check --mine",
		"t":                                   "t",
		"nextest run":                         "nextest run",
		"self":                                "self",
		"--config " + top + "/more.toml near": "--config " + top + "/more.toml build --file",
		"--config alias.mine='run' mine":      "--config alias.mine='run' run",
		"--version":                           "--version",
		"":                                    "",
	} {
		g := &gate.Gate{Host: &host.Host{Caller: env}, Dir: project}
		if got := strings.Join(expand(g, strings.Fields(text)), " "); got != want {
			t.Errorf("cargo %s: %q, not %q", text, got, want)
		}
	}
	// Two aliases that lead to each other: cargo reports it.
	g := &gate.Gate{Host: &host.Host{Caller: env}, Dir: project}
	if got := expand(g, []string{"one"}); len(got) == 0 || got[0] != "one" {
		t.Errorf("a circle: %q", got)
	}
}
