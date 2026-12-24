package auditcli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "space\n")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args                     []string
		command, startup, stores string
		options                  []string
	}{
		{nil, "help", "probe", "skip", nil},
		{[]string{"--no-init"}, "help", "probe", "skip", []string{"--no-init"}},
		{[]string{"-v"}, "--version", "normal", "all", nil},
		{[]string{"--result-out", "--no-init", "status"}, "status", "normal", "all", []string{"--result-out"}},
		{[]string{"--result-out", "", "--artifact-lockfile", "--socket-consent", "--scratch", path, "--result-out", "b\xff\n", "check", "--installer", "--evidence-only"}, "package-audit", "scratch", "all", []string{"--result-out", "--artifact-lockfile", "--scratch", "--result-out"}},
		{[]string{"--socket-budget", "1", "--socket-consent", "--fresh-budget", "99999", "--socket-budget", "33", "check", "--evidence-only"}, "package-audit", "evidence", "skip", []string{"--socket-budget", "--socket-consent", "--fresh-budget", "--socket-budget"}},
		{[]string{"--scratch", dir, "scanner-batch", "--evidence"}, "scanner-batch", "batch", "batch", []string{"--scratch"}},
		{[]string{"--no-init", "--no-init", "scanner-batch"}, "scanner-batch", "batch", "skip", []string{"--no-init", "--no-init"}},
		{[]string{"repo-audit", "--scratch", "missing", "--no-init"}, "repo-audit", "scratch", "all", nil},
		{[]string{"--no-init", "diff"}, "diff", "scratch", "skip", []string{"--no-init"}},
		{[]string{"record-installed"}, "record-installed", "probe", "skip", nil},
	} {
		e, err := ParseEntry(tc.args, "1.2")
		if err != nil || e.Command != tc.command || e.Startup != tc.startup || e.Stores != tc.stores || !slices.Equal(e.Options, tc.options) ||
			(e.Body != "") != (tc.command == "help") {
			t.Errorf("%q => %+v %v", tc.args, e, err)
		}
	}
}

func TestEntryInvalid(t *testing.T) {
	check := func(args []string, msg string) {
		t.Helper()
		e, err := ParseEntry(args, "1.2")
		if err == nil || err.Error() != msg || e.Command != "" || e.Stores != "" || len(e.Options) > 0 {
			t.Errorf("%q: %+v %v", args, e, err)
		}
	}
	for _, s := range []string{"--socket-budget", "--fresh-budget"} {
		for _, v := range []string{"", "0", "01", "00001", "-1", "+1", "1.0", "99999\n", "1h", "100000", "1_0", "１２"} {
			check([]string{"--no-init", s, v, "help"}, s+" needs 1..99999 seconds")
		}
		check([]string{s}, s+" needs 1..99999 seconds")
	}
	for _, s := range []string{"--result-out", "--artifact-lockfile"} {
		check([]string{s}, s+" needs a file")
	}
	check([]string{"--scratch"}, "--scratch needs a directory")
	check([]string{"--scratch", "help.txt"}, "--scratch needs a directory")
	check([]string{"--scratch", "missing", "--scratch", t.TempDir()}, "--scratch needs a directory")
	check([]string{"--no-init", "--unknown"}, "unknown command: --unknown")
}

func TestStandaloneCapabilities(t *testing.T) {
	b, err := os.ReadFile("../../bin/safe-audit")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	names := strings.Fields(capabilityNames)
	for _, name := range names {
		cmd, _, _ := strings.Cut(name, ".")
		if seen[name] || commands[cmd] == "" {
			t.Errorf("invalid capability %q", name)
		}
		seen[name] = true
	}
	if !strings.Contains(string(b), "declare -ar SAFE_AUDIT_CAPABILITY_NAMES=(\n  "+strings.Join(names, "\n  ")+"\n)\n") {
		t.Fatal("run scripts/render-audit-help")
	}
}

func TestCapabilities(t *testing.T) {
	const human = "safe audit 1.2\ncommand: safe audit capabilities\n\ntop_level:\n  - package-audit\n  - repo-audit\n  - machine-audit\n  - tools-scan\n  - diff\n  - status\n\nioc:\n  - lookup\n  - list\n  - update\n\nsetup:\n  - machine\n  - create-bundle\n\n"
	p, err := ParseEntry([]string{"capabilities"}, "1.2")
	if err != nil || p.Body != human || p.Stores != "skip" {
		t.Fatalf("%q %v", p.Body, err)
	}
	p, err = ParseEntry([]string{"--no-init", "capabilities", "--json", "--json"}, "1.2")
	var doc struct {
		Command, Version       string
		Capabilities, Versions map[string]bool
		Groups                 map[string]map[string]bool
	}
	if err != nil || json.Unmarshal([]byte(p.Body), &doc) != nil || doc.Command != "safe audit capabilities" || doc.Version != "1.2" || doc.Versions == nil || len(doc.Versions) > 0 || len(doc.Groups) != 3 || len(doc.Capabilities) != 11 {
		t.Fatalf("%s %v", p.Body, err)
	}
	for _, name := range strings.Fields(capabilityNames) {
		group, key, ok := strings.Cut(name, ".")
		if !ok {
			group, key = "top_level", name
		}
		if !doc.Capabilities[name] || !doc.Groups[group][key] {
			t.Error(name)
		}
	}
}

func TestTheLeadIsWhatTheLastOptionSays(t *testing.T) {
	dir := t.TempDir()
	e, err := ParseEntry([]string{"--result-out", "a", "--result-out", "b", "--artifact-lockfile", "l", "--socket-consent", "--scratch", dir,
		"--socket-budget", "20", "--fresh-budget", "120", "check", "left-pad@1", "--result-out"}, "1")
	if err != nil {
		t.Fatal(err)
	}
	if want := (Lead{ResultOut: "b", ArtifactLockfile: "l", SocketConsent: true, Scratch: dir, SocketBudget: 20, FreshBudget: 120}); e.Lead != want {
		t.Errorf("lead = %+v, want %+v", e.Lead, want)
	}
	if want := []string{"left-pad@1", "--result-out"}; !slices.Equal(e.Args, want) {
		t.Errorf("args = %q, want %q", e.Args, want)
	}
}
