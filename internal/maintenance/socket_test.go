package maintenance

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/sas"
)

func TestPrefetchRequiresAnExplicitPublicNpmRequest(t *testing.T) {
	e := setup(t)
	stderr, err := os.CreateTemp(e.dir, "summary")
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	e.runner.Host.Stderr = stderr
	calls := 0
	e.runner.Prefetch = func(ctx context.Context, eco string, rows []cidelta.IdentityReading) (string, error) {
		calls++
		if eco != "npm" || len(rows) != 4 || rows[0].Name != "fix" || rows[0].Version != "1.1.0" || rows[1].Name != "tool" {
			t.Fatal("not exact public releases in priority order", rows)
		}
		return "sample quota unavailable", nil
	}
	watch := []string{"--watch", e.dir + "/public.json"}
	e.run("sas collect", watch...)
	if calls != 0 {
		t.Fatal("implicit charge")
	}
	arg := append(watch, "--socket", "prefetch")
	s := e.run("sas collect", arg...).(sas.Snapshot)
	if s.Results[0].Signals.OSV.Status != "complete" || calls != 1 {
		t.Fatal("prefetch suppressed the other readings")
	}
	e.run("sas collect", watch...)
	if calls != 1 {
		t.Fatal("prefetch leaked into later commands")
	}
	e.runner.Origin.Public = func(eco, name string) bool { return name != "resident" }
	if _, err := e.runner.execute(t.Context(), "sas collect", arg); err == nil {
		t.Fatal("accepted protected name")
	}
	e.runner.Origin.Public = func(string, string) bool { return true }
	composer := e.write("composer-watch.json", sas.Watch{SchemaVersion: 1, Platform: "linux/amd64", Ecosystem: "composer", Public: []sas.Target{{Name: "public/example"}}})
	for _, args := range [][]string{{"--watch", composer, "--socket", "prefetch"}, append(watch, "--socket", "unknown")} {
		if _, err := e.runner.execute(t.Context(), "sas collect", args); err == nil {
			t.Error("accepted invalid option")
		}
	}
	b, err := os.ReadFile(stderr.Name())
	if err != nil || calls != 1 || strings.Count(string(b), "sample quota unavailable") != 1 {
		t.Fatal(calls, err, string(b))
	}
}
