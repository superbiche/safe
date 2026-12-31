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

func TestSupplementOnlyPrefetchesMissingPublicIdentitiesOnRequest(t *testing.T) {
	e := setup(t)
	w := e.dir + "/public.json"
	input := e.run("sas collect", "--watch", w).(sas.Snapshot)
	for i := range input.Results {
		s := input.Results[i].Signals
		if s == nil || i == 1 {
			continue
		}
		s.Socket = cidelta.SocketSignal{Status: cidelta.CoverageMissing, Reason: "unscored", Finding: cidelta.SocketFindingNone, Reasons: []string{}}
	}
	in := e.write("handed-off.json", input)
	stderr, err := os.CreateTemp(e.dir, "summary")
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	e.runner.Host.Stderr = stderr
	calls := 0
	e.runner.Origin.Signals = nil
	e.runner.Origin.Lookup = nil
	e.runner.Grype = func(context.Context, []cidelta.IdentityReading) []cidelta.AdvisorySignal {
		t.Fatal("already scanned")
		return nil
	}
	e.runner.CachedSocket = func(_, _, _ string) cidelta.SocketSignal {
		return cidelta.SocketSignal{Status: cidelta.CoverageComplete, Finding: cidelta.SocketFindingClear, Reasons: []string{}}
	}
	e.runner.Prefetch = func(ctx context.Context, eco string, rows []cidelta.IdentityReading) (string, error) {
		calls++
		if eco != "npm" || len(rows) != 3 || rows[0].Name != "fix" || rows[0].Version != "1.1.0" || rows[1].Name != "tool" || rows[2].Name != "resident" {
			t.Fatal(rows)
		}
		return "no extra spend", nil
	}
	args := []string{"--watch", w, "--input", in}
	got := e.run("sas supplement", args...).(sas.Snapshot)
	if got.Results[0].Signals.Socket.Finding != "clear" || calls != 0 {
		t.Fatal("implicit charge or missing result", calls)
	}
	e.run("sas supplement", append(args, "--socket", "prefetch")...)
	if calls != 1 {
		t.Fatal("missing prefetch")
	}
	e.run("sas supplement", args...)
	for _, extra := range [][]string{{"--key", "unused"}, {"--out-dir", "elsewhere"}, {"--socket", "other"}, {"--archives", "unexpected"}, {"--input", in}} {
		if _, err := e.runner.execute(t.Context(), "sas supplement", append(args, extra...)); err == nil {
			t.Fatal(extra)
		}
	}
	e.runner.Origin.Public = func(eco, name string) bool { return name != "resident" }
	if _, err := e.runner.execute(t.Context(), "sas supplement", append(args, "--socket", "prefetch")); err == nil || calls != 1 {
		t.Fatal("sent a protected name", calls)
	}
}
