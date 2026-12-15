package runcli

import (
	"slices"
	"strings"
	"testing"
)

func TestTrustCommands(t *testing.T) {
	for _, family := range strings.Fields("host-allow private-registry scripts-allow one-shot-project") {
		for _, tc := range []struct{ sub, op string }{
			{"", "list"}, {"ls", "list"}, {"list", "list"}, {"rm", "remove"}, {"remove", "remove"}, {"add", "add"},
			{"list-json", "unknown"}, {"usage", "unknown"}, {"--help", "unknown"}, {"foo:remove", "unknown"},
		} {
			for _, name := range []string{"safe-run", "npx"} {
				p := Dispatch(name, []string{"--no-init", family, tc.sub, "item", "--force"})
				want := tc.op
				if name != "safe-run" {
					want = ""
				}
				if p.Operation != want || p.Startup != "skip" {
					t.Errorf("%s %s %q: %+v", name, family, tc.sub, p)
				}
			}
		}
		if p := Dispatch("safe-run", []string{family}); p.Operation != "list" {
			t.Error(family, p)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"host-allow", "add"}, "usage"},
		{[]string{"host-allow", "add", "--bad", "--unknown"}, "add"},
		{[]string{"host-allow", "update", ""}, "usage"},
		{[]string{"host-allow", "review", "--no-audit"}, "review"},
		{[]string{"host-allow", "import", "--dry-run"}, "import"},
		{[]string{"host-allow", "export", "--out"}, "export"},
		{[]string{"host-allow", "follow-signer", "add", "fingerprint"}, "follow-signer"},
		{[]string{"host-allow", "follow-signer", "rm", "f"}, "usage"},
		{[]string{"host-allow", "follow-signer", "remove", "f", "extra"}, "usage"},
		{[]string{"private-registry", "add", "-bad"}, "usage"},
		{[]string{"private-registry", "forget-origin", ""}, "usage"},
		{[]string{"private-registry", "list", "--json", "extra"}, "list-json"},
		{[]string{"private-registry", "ls", "ignored", "--json"}, "list"},
		{[]string{"private-registry", "follow", "--from", "end"}, "follow"},
		{[]string{"private-registry", "import"}, "unknown"},
		{[]string{"one-shot-project", "rm"}, "remove"},
		{[]string{"one-shot-project", "add", "-x", "", "\xff\n"}, "add"},
		{[]string{"scripts-allow", "rm"}, "usage"},
		{[]string{"scripts-allow", "review"}, "unknown"},
	} {
		if got := Dispatch("safe-run", tc.args); got.Operation != tc.want {
			t.Errorf("%q: %+v want %s", tc.args, got, tc.want)
		}
	}
}

func TestTrustOptions(t *testing.T) {
	for _, tc := range []struct {
		key  string
		args []string
		want string
	}{
		{"host-allow:add", []string{"--ecosystem=py", "--ecosystem", "--accept-block", "--accept-block"}, "--ecosystem= --ecosystem --accept-block"},
		{"host-allow:add", []string{"--ecosystem"}, "invalid"},
		{"host-allow:update", nil, ""},
		{"host-allow:update", []string{"--accept-block"}, "invalid"},
		{"scripts-allow:add", []string{"--ecosystem="}, "--ecosystem="},
		{"scripts-allow:add", []string{"--accept-block"}, "invalid"},
		{"private-registry:add", []string{"--ecosystem", "npm", "--origin", "value", "--namespace", "--owner", "--namespace", "\xff\n", "--owner", ""}, "--ecosystem --origin --namespace --namespace --owner"},
		{"private-registry:add", []string{"--namespace"}, "invalid"},
		{"private-registry:add", []string{"--ecosystem=python"}, "invalid"},
		{"host-allow:review", []string{"--json", "--digest", "--no-audit", "--json"}, "--json --digest --no-audit --json"},
		{"host-allow:review", []string{"--json", "--dry-run"}, "invalid"},
		{"host-allow:export", []string{"--out", "--sign"}, "invalid"},
		{"host-allow:export", []string{"--json", "--out", "--sign", "--sign"}, "--json --out --sign"},
		{"private-registry:export", []string{"--json"}, "invalid"},
		{"private-registry:export", []string{"--out", "dir", "--sign"}, "--out --sign"},
		{"host-allow:import", []string{"", "--dry-run", "end"}, "file --dry-run file"},
		{"host-allow:import", []string{"-f"}, "invalid"},
		{"host-allow:import", []string{"file", "another"}, "invalid"},
		{"host-allow:import", []string{"--dry-run"}, "invalid"},
	} {
		roles, ok := TrustOptions(tc.key, tc.args)
		if tc.want == "invalid" {
			if ok || roles != nil {
				t.Errorf("%s %q: %v %v", tc.key, tc.args, roles, ok)
			}
		} else if !ok || !slices.Equal(roles, strings.Fields(tc.want)) {
			t.Errorf("%s %q: %v %v", tc.key, tc.args, roles, ok)
		}
	}
	for _, key := range []string{"private-registry:follow", "host-allow:follow"} {
		if r, ok := TrustOptions(key, []string{"--from", "--dry-run", "--from", "end"}); !ok || !slices.Equal(r, []string{"--from", "--from"}) {
			t.Error(key, r, ok)
		}
		for _, args := range [][]string{{"--from"}, {"--dry-run", "--from", ""}, {"--sign"}} {
			if r, ok := TrustOptions(key, args); ok || r != nil {
				t.Error(key, args, r, ok)
			}
		}
	}
}
