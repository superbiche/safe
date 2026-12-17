package gate

import (
	"slices"
	"strings"
	"testing"
)

func TestTargets(t *testing.T) {
	for _, tc := range []struct {
		mode string
		args []string
		want string
	}{
		{"go-run", nil, ""},
		{"go-run", []string{"-C", "/tmp", "-mod", "mod", "-race", "--", "example.org/go@v1.0.0", "--flag", "other@v1"}, "option value option value flag flag package rest rest"},
		{"go-run", []string{"-mod=mod", "./cmd@local", "a@v1"}, "flag local rest"},
		{"go-run", []string{"-bogus", "val", "remote@v1"}, "bad rest rest"},
		{"go-run", []string{"-tags", "@data", "-x", "cmd"}, "option value flag local"},
		{"go-run", []string{"-exec", "-race", "tool@v1", ""}, "option value package rest"},
		{"go-install", []string{"-p", "1", "-ldflags=-s", "a@v1", "b@v2"}, "option value flag package package"},
		{"go-install", []string{"-tags", "./foo", "./cmd", "-x"}, "option value local rest"},
		{"go-install", []string{"-modfile", "x", "/path"}, "option value local"},
		{"go-install", []string{"example.org/cmd", "-tags"}, "package option"},
		{"cargo-install", []string{"--features", "a,b", "--index=local", "a", "--vers", "1", "b", "--version=2"}, "option value flag package version-option version package version-inline"},
		{"cargo-install", []string{"--locked", "--bin", "bin", "a", "--registry", "name", "--vers=3", "--version"}, "flag option value package option value version-inline version-option"},
		{"cargo-install", []string{"--root", "--version", "--version", "-v", "end", ""}, "option value version-option version package package"},
	} {
		roles, ok := Targets(tc.mode, tc.args)
		if !ok || !slices.Equal(roles, strings.Fields(tc.want)) {
			t.Errorf("%s %q: %v, %v", tc.mode, tc.args, roles, ok)
		}
	}
	if _, ok := Targets("unknown", nil); ok {
		t.Fatal("unexpected mode")
	}
}
