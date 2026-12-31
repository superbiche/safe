package maintenance

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/sas"
	"github.com/superbiche/safe/internal/sas/catalog"
)

// An exact request and the moving watch converge. Only the moving parent
// names the alias. Neither the old exact release nor the platform release
// itself should be accepted as the requested launcher.
func toolExample(t *testing.T) (*example, []string) {
	t.Helper()
	e := setup(t)
	w := sas.Watch{SchemaVersion: sas.Schema, Ecosystem: "npm", Platform: runtime.GOOS + "/" + runtime.GOARCH, Public: []sas.Target{
		{Name: "fix", Version: "1.0.0"}, {Name: "fix", Version: "1.1.0"}, {Name: "fix", Priority: true},
		{Name: "fix", NPMOptionalOf: "fix", NPMInstallAs: "payload"},
	}}
	o := &e.runner.Origin
	o.LookupOptionals = func(ctx context.Context, r sas.Target, _ []catalog.NPMOptional, now time.Time) (sas.Artifact, []string, error) {
		a, err := o.Lookup(ctx, "npm", r, now)
		return a, []string{"1.1.0-linux-x64"}, err
	}
	o.AliasBlocked = e.runner.Blocked
	watch := e.write("watch.json", w)
	document := e.write("tool.json", e.run("sas collect", "--watch", watch))
	signed := e.write("tool.signed", e.run("sas sign", "--input", document, "--watch", watch, "--key", e.dir+"/keys/private.pem"))
	return e, []string{"--bundle", signed, "--trust", e.args["trust"], "--tool", "fix@1.1.0", "--node-modules", e.dir + "/prefix/node_modules"}
}

func TestInstalledManifestsAndQualificationAreIndependent(t *testing.T) {
	for _, test := range []struct {
		label, launcher, payload, primary, companion, checks string
		matches                                              bool
	}{
		{"complete", "1.1.0", "1.1.0-linux-x64", "matches", "matches", "complete", true},
		{"blocked", "1.1.0", "1.1.0-linux-x64", "matches", "matches", "blocked", true},
		{"optional omitted", "1.1.0", "", "matches", "missing", "complete", false},
		{"other version", "1.1.0", "9.9.9", "matches", "different_release", "complete", false},
		{"other name", "1.1.0", "1.1.0-linux-x64", "matches", "different_release", "complete", false},
		{"old launcher", "1.0.0", "1.1.0-linux-x64", "different_release", "unresolved", "complete", false},
		{"absent launcher", "", "1.1.0-linux-x64", "missing", "unresolved", "complete", false},
	} {
		t.Run(test.label, func(t *testing.T) {
			e, args := toolExample(t)
			root := args[len(args)-1]
			if test.launcher != "" {
				e.write(root+"/fix/package.json", map[string]string{"name": "fix", "version": test.launcher})
			}
			if test.payload != "" {
				name := "fix"
				if test.label == "other name" {
					name = "private-local-name"
				}
				e.write(root+"/payload/package.json", map[string]string{"name": name, "version": test.payload, "description": "private-local-description"})
			}
			if test.label == "blocked" {
				e.write("config/run/config.json", `{"install":{"cooldown_security_fix":"enforce","cooldown_days":10}}`)
				e.runner.Blocked = func(_, name string) (bool, error) { return name == "payload", nil }
			}
			out := e.run("sas installed", args...).(installedTool)
			if out.AllMatch != test.matches || len(out.Members) != 2 || out.Group.Checks != test.checks || out.Members[0].Manifest != test.primary ||
				out.Members[1].Manifest != test.companion || out.Members[1].Name != "fix" || out.Members[1].InstallAs != "payload" || out.Members[1].Version != "1.1.0-linux-x64" {
				t.Fatal(out)
			}
			raw := string(mustJSON(t, out))
			if test.label == "blocked" && (out.HostPolicy.CooldownDays != 10 || out.HostPolicy.SecurityFix != "enforce" ||
				out.Members[0].LocalBlock == nil || *out.Members[0].LocalBlock ||
				out.Members[1].LocalBlock == nil || !*out.Members[1].LocalBlock) {
				t.Fatal("local decision missing from the installed report")
			}
			if strings.Contains(raw, e.dir) || strings.Contains(raw, "private-local") || out.Authority != "none" || out.Mode != "observer" || out.Bytes != "not_checked" {
				t.Fatal("report copied local data or overstated the check")
			}
		})
	}
}

func TestInstalledRequiresAnExactVerifiedGroup(t *testing.T) {
	e, args := toolExample(t)
	e.write("prefix/node_modules/fix/package.json", `{"name":"fix","version":"1.1.0"}`)
	reject := func(args ...string) {
		t.Helper()
		if _, err := e.runner.execute(t.Context(), "sas installed", args); err == nil {
			t.Fatal("unexpected success", args)
		}
	}
	reject(args[:len(args)-2]...)
	reject(append(args, "--watch", e.dir+"/watch.json")...)
	for _, name := range []string{"fix", "fix@latest", "fix@1.0.0", "fix@1.1.0-linux-x64", "payload@1.1.0-linux-x64", "../fix@1.1.0"} {
		changed := append([]string{}, args...)
		changed[5] = name
		reject(changed...)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.runner.execute(ctx, "sas installed", args); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	e.runner.Blocked = func(_, _ string) (bool, error) { return false, errors.New("unavailable") }
	reject(args...)
	e.runner.Blocked = e.runner.Origin.AliasBlocked
	e.runner.Origin.Public = func(_, name string) bool { return name != "payload" }
	reject(args...)
	e.runner.Origin.Public = func(_, _ string) bool { return true }
	e.now = e.now.Add(sas.Lifetime)
	reject(args...)
}

func TestInstalledRetainsPositionsAcrossGaps(t *testing.T) {
	e := setup(t)
	watch := e.write("group.watch", sas.Watch{SchemaVersion: sas.Schema, Ecosystem: "npm", Platform: runtime.GOOS + "/" + runtime.GOARCH, Public: []sas.Target{
		{Name: "tool", Priority: true},
		{Name: "missing", NPMOptionalOf: "tool"},
		{Name: "unpublished", NPMOptionalOf: "tool"},
		{Name: "engine", NPMOptionalOf: "tool"},
		{Name: "tool", NPMOptionalOf: "tool", NPMInstallAs: "payload"},
	}})
	o := &e.runner.Origin
	o.LookupOptionals = func(ctx context.Context, r sas.Target, _ []catalog.NPMOptional, now time.Time) (sas.Artifact, []string, error) {
		a, err := o.Lookup(ctx, "npm", r, now)
		return a, []string{"2.0.0", "", "1.2.3", "1.1.0-linux-x64"}, err
	}
	o.AliasBlocked = e.runner.Blocked
	document := e.write("group.json", e.run("sas collect", "--watch", watch))
	signed := e.write("group.signed", e.run("sas sign", "--input", document, "--watch", watch, "--key", e.dir+"/keys/private.pem"))
	e.write("node_modules/tool/package.json", `{"name":"tool","version":"1.1.0"}`)
	e.write("node_modules/missing/package.json", `{"name":"missing","version":"2.0.0"}`)
	e.write("node_modules/engine/package.json", `{"name":"engine","version":"1.2.3"}`)
	e.write("node_modules/payload/package.json", `{"name":"tool","version":"1.0.0-linux-x64"}`)
	args := []string{"--bundle", signed, "--trust", e.args["trust"], "--tool", "tool@1.1.0", "--node-modules", e.dir + "/node_modules"}
	out := e.run("sas installed", args...).(installedTool)
	if out.AllMatch || out.Group.Checks != "incomplete" || out.Group.Observed != 3 || out.Group.Requested != 5 || len(out.Members) != 5 {
		t.Fatal(out)
	}
	for i, want := range []string{"matches", "no_archive", "no_archive", "matches", "different_release"} {
		if out.Members[i].Manifest != want {
			t.Fatal(out.Members)
		}
	}
	if out.Members[1].Version != "2.0.0" || out.Members[2].Version != "" || out.Members[3].InstallAs != "engine" || out.Members[4].InstallAs != "payload" {
		t.Fatal(out.Members)
	}
	e.write("node_modules/payload/package.json", `{"name":"tool","version":"1.1.0-linux-x64"}`)
	out = e.run("sas installed", args...).(installedTool)
	if out.AllMatch || out.Members[1].LocalBlock != nil || out.Members[4].Manifest != "matches" {
		t.Fatal("a missing archive by itself prevents a verified match", out)
	}
}

func TestInstalledRetainsConvergingParentReferences(t *testing.T) {
	e, args := toolExample(t)
	w := e.write("both.watch", sas.Watch{SchemaVersion: sas.Schema, Ecosystem: "npm", Platform: runtime.GOOS + "/" + runtime.GOARCH, Public: []sas.Target{
		{Name: "fix"}, {Name: "fix", Version: "1.1.0"},
		{Name: "fix", NPMOptionalOf: "fix", NPMInstallAs: "payload"},
		{Name: "fix", NPMOptionalOf: "fix@1.1.0", NPMInstallAs: "payload"},
	}})
	doc := e.write("both.json", e.run("sas collect", "--watch", w))
	args[1] = e.write("both.signed", e.run("sas sign", "--input", doc, "--watch", w, "--key", e.dir+"/keys/private.pem"))
	e.write("prefix/node_modules/fix/package.json", `{"name":"fix","version":"1.1.0"}`)
	e.write("prefix/node_modules/payload/package.json", `{"name":"fix","version":"1.1.0-linux-x64"}`)
	out := e.run("sas installed", args...).(installedTool)
	if !out.AllMatch || len(out.Members) != 3 || out.Group.Requested != len(out.Members) ||
		out.Members[1].OptionalOf != "fix" || out.Members[2].OptionalOf != "fix@1.1.0" {
		t.Fatal("the two requests for the same key must be distinguishable", out)
	}
}

func TestInstalledRejectsExpiryDuringInspection(t *testing.T) {
	e, args := toolExample(t)
	e.write("prefix/node_modules/fix/package.json", `{"name":"fix","version":"1.1.0"}`)
	e.write("prefix/node_modules/payload/package.json", `{"name":"fix","version":"1.1.0-linux-x64"}`)
	// The local blocklist runs only after signature and freshness verification.
	expires := e.now.Add(sas.Lifetime)
	e.runner.Blocked = func(string, string) (bool, error) { e.now = expires; return false, nil }
	if _, err := e.runner.execute(t.Context(), "sas installed", args); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("report survived expiry during inspection: %v", err)
	}
}
