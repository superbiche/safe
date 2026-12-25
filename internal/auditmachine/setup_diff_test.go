package auditmachine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSetupAndDiffTargets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "machines.json")
	if err := os.WriteFile(file, []byte(`{"machines":{"first":{"type":"ssh","host":"server"},"desk":{"type":"local"},"two,three":{"type":"ssh"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		cmd                              string
		args                             []string
		names                            []string
		bundle, validate, project, since string
	}{
		{"setup", nil, []string{"desk"}, "", "", "", ""},
		{"setup", []string{"--bundle", "latest", "--machine", "first,desk,first", "--validate-path", "a\n"}, []string{"first", "desk", "first"}, "default", "a\n", "", ""},
		{"setup", []string{"one", "--all", "two,three", "--machine", "desk", "--bundle", "a\n"}, []string{"two,three"}, "a\n", "", "", ""},
		{"setup", []string{"--bundle", "--all", "--validate-path", "--machine"}, []string{"desk"}, "--all", "--machine", "", ""},
		{"setup", []string{"--bundle", "x", "--bundle", "", "--all"}, []string{"first", "desk", "two,three"}, "", "", "", ""},
		{"diff", nil, []string{"desk"}, "", "", "", ""},
		{"diff", []string{"--machine", "other", "--all", "--since", "7d", "--project", "a\n"}, []string{"first", "desk", "two,three"}, "", "", "a\n", "7d"},
		{"diff", []string{"--machine", "other", "--machine", "desk,desk", "--project", "a", "--project", "--since", "--since", "1w", "--since", "2 days ago"}, []string{"desk", "desk"}, "", "", "--since", "2 days ago"},
	} {
		plan, err := ParseSetupDiff(test.cmd, test.args, file, "default")
		var names []string
		for _, m := range plan.Targets {
			names = append(names, m.Name)
		}
		if err != nil || plan.Create || !slices.Equal(names, test.names) || plan.Bundle != test.bundle || plan.ValidatePath != test.validate || plan.Project != test.project || plan.Since != test.since {
			t.Errorf("%s %q: %+v %v", test.cmd, test.args, plan, err)
		}
	}
}

func TestCreateWithoutMachineLookup(t *testing.T) {
	broken := t.TempDir() // A directory cannot be read as a machine configuration.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--create-bundle"}, "default"},
		{[]string{"--create-bundle", "latest"}, "default"},
		{[]string{"--create-bundle", "--validate-path", "unused"}, "default"},
		{[]string{"--create-bundle", "old", "--create-bundle", "name\xff\n"}, "name\xff\n"},
	} {
		plan, err := ParseSetupDiff("setup", tc.args, broken, "default")
		if err != nil || !plan.Create || plan.Bundle != tc.want || len(plan.Targets) != 0 {
			t.Errorf("%q: %+v %v", tc.args, plan, err)
		}
	}
}

func TestSetupAndDiffErrors(t *testing.T) {
	const conflict = "--create-bundle cannot be combined with machine targets or --bundle"
	for _, tc := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"setup", []string{"--create-bundle", ""}, "--create-bundle requires a nonempty path when supplied"},
		{"setup", []string{"--create-bundle", "--all"}, conflict},
		{"setup", []string{"desk", "--create-bundle", "out"}, conflict},
		{"setup", []string{"--bundle", "in", "--create-bundle"}, conflict},
		{"setup", []string{"--machine", "desk", "--create-bundle"}, conflict},
		{"setup", []string{"--create-bundle", "-x"}, "unknown setup flag: -x"},
		{"setup", []string{"--bundle"}, "--bundle requires a scanner bundle path"},
		{"setup", []string{"--validate-path"}, "--validate-path requires a path"},
		{"setup", []string{"--machine"}, "--machine requires a comma-separated list"},
		{"setup", []string{"--project"}, "unknown setup flag: --project"},
		{"diff", []string{"--machine"}, "--machine requires a comma-separated list"},
		{"diff", []string{"--project"}, "--project requires a path"},
		{"diff", []string{"--since"}, "--since requires a duration"},
		{"diff", []string{"local"}, "unknown diff flag: local"},
		{"diff", []string{"--bundle"}, "unknown diff flag: --bundle"},
	} {
		if _, err := ParseSetupDiff(tc.cmd, tc.args, t.TempDir(), "default"); err == nil || err.Error() != tc.want {
			t.Errorf("%s %q: %v, want %q", tc.cmd, tc.args, err, tc.want)
		}
	}
}
