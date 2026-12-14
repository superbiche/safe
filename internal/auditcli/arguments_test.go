package auditcli

import (
	"slices"
	"testing"
)

func TestIOCBindings(t *testing.T) {
	for _, tc := range []struct {
		args, want []string
	}{
		{nil, nil},
		{[]string{"--update", "--update", "--since", "--machine"}, []string{"--update", "--update", "--since"}},
		{[]string{"--list", "--update", "first", "last", "--machine", "--all", "--root", "dir\n", "--all", "--machine", ""}, []string{"--list", "identifier", "identifier", "--machine", "--root", "--all", "--machine"}},
		{[]string{"--update", "--list", "old", "--list", "", "old", "", "--root", "--update"}, []string{"--update", "--list", "--list", "identifier", "identifier", "--root"}},
		{[]string{"identifier", "end", "a\xff\n", "--since", ""}, []string{"identifier", "identifier", "identifier", "--since"}},
	} {
		got, err := ParseIOC(tc.args)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%q => %q %v", tc.args, got, err)
		}
	}
	const conflict = "ioc --update cannot be combined with an identifier or --list"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--list"}, "--list requires a JSON file"},
		{[]string{"--machine"}, "--machine requires a comma-separated list"},
		{[]string{"--root"}, "--root requires a directory"},
		{[]string{"--update", "id", "--since"}, "--since requires a duration"},
		{[]string{"--"}, "unknown ioc flag: --"},
		{[]string{"id", "--update", "--bad"}, "unknown ioc flag: --bad"},
		{[]string{"id", "--update"}, conflict},
		{[]string{"--update", "--list", "x"}, conflict},
	} {
		got, err := ParseIOC(tc.args)
		if err == nil || err.Error() != tc.want || got != nil {
			t.Errorf("%q => %q %v", tc.args, got, err)
		}
	}
}

func TestToolsScanArgs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want ToolsScan
	}{
		{[]string{"--cache-dir", "x"}, ToolsScan{CacheDir: "x"}},
		{[]string{"-cache-dir=x", "--publish=true", "--publish=false", "--out=", "--"}, ToolsScan{CacheDir: "x"}},
		{[]string{"--cache-dir", "a", "--mise", "m", "--syft", "s", "--grype", "g", "--tool-path", "p", "--publish", "--out", "out\n", "-dir", "d", "--host", "first", "--host=last", "--cache-dir=b"}, ToolsScan{CacheDir: "b", Mise: "m", Syft: "s", Grype: "g", ToolPath: "p", Publish: true, Out: "out\n", Dir: "d", Host: "last"}},
		{[]string{"--cache-dir", "a\xff", "--host", "--publish"}, ToolsScan{CacheDir: "a\xff", Host: "--publish"}},
	} {
		got, ok := ParseToolsScan(tc.args)
		if !ok || got != tc.want {
			t.Errorf("%q => %+v %v", tc.args, got, ok)
		}
	}
	for _, args := range [][]string{nil, {"--cache-dir", ""}, {"--cache-dir=x", "--out=x"}, {"--cache-dir=x", "--publish=false", "--out=a"}, {"--cache-dir=x", "--publish", "true"}, {"--cache-dir=x", "--host"}, {"--cache-dir=x", "bad"}, {"--cache-dir=x", "--", "bad"}, {"--cache-dir=x", "--publish=x"}, {"--cache-dir=x", "--bad"}, {"--cache-dir=x", "--help"}} {
		if got, ok := ParseToolsScan(args); ok || got != (ToolsScan{}) {
			t.Errorf("%q => %+v %v", args, got, ok)
		}
	}
}

func TestLockfileSupportArgs(t *testing.T) {
	for _, args := range [][]string{nil, {"--json"}, {"--json", "--json"}} {
		p, err := ParseEntry(append([]string{"lockfile-support"}, args...), "1")
		if err != nil || p.Command != "lockfile-support" || p.Startup != "probe" || p.Stores != "skip" {
			t.Errorf("%q: %+v %v", args, p, err)
		}
	}
	for _, bad := range []string{"", "--", "--json=true", "a\xff", "--root"} {
		_, err := ParseEntry([]string{"lockfile-support", "--json", bad}, "1")
		if err == nil || err.Error() != "unknown lockfile-support flag: "+bad {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
