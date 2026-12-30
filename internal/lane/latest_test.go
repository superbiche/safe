//go:build linux

package lane

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

func TestLatestHelpers(t *testing.T) {
	npmFmt := LatestFormat{Command: "npm install", Sep: "@"}
	cargoFmt := LatestFormat{Command: "cargo add", Sep: "@=", Manifest: "Cargo.toml"}

	t.Run("HTTP 404 refuses with exit 100 while infra failure uses exit 102", func(t *testing.T) {
		s404 := LatestMissingStop(npmFmt, "missing@latest", "missing", "the registry answered HTTP 404")
		if s404.Code != host.Policy {
			t.Fatalf("404 code=%d want %d", s404.Code, host.Policy)
		}
		sNet := LatestMissingStop(npmFmt, "missing@latest", "missing", "connection refused")
		if sNet.Code != host.Operator {
			t.Fatalf("net code=%d want %d", sNet.Code, host.Operator)
		}
	})

	t.Run("rolled-back mature tag downgrade refusal omits fake cooldown or retry date", func(t *testing.T) {
		stop := LatestDowngradeStop(npmFmt, "fresh@latest", "fresh", projectlane.LatestResult{
			TagVersion: "2.0.0", Version: "2.0.0", Has: "3.0.0", Downgrade: true, Translated: false,
		}, 3, 0)
		if stop.Code != host.Policy {
			t.Fatalf("code=%d want %d", stop.Code, host.Policy)
		}
		if strings.Contains(stop.Stake, "cooldown") || strings.Contains(stop.Todo, "retry on or after") {
			t.Fatalf("unexpected cooldown/retry wording in stake=%q todo=%q", stop.Stake, stop.Todo)
		}
		if !strings.Contains(stop.Stake, "fresh@2.0.0") || !strings.Contains(stop.Stake, "fresh@3.0.0") {
			t.Fatalf("missing versions in stake=%q", stop.Stake)
		}
	})

	t.Run("deprecated tag downgrade refusal omits fake retry date", func(t *testing.T) {
		stop := LatestDowngradeStop(npmFmt, "fresh@latest", "fresh", projectlane.LatestResult{
			TagVersion: "2.0.0", TagWithdrawn: true, Version: "1.9.0", Has: "1.9.5", Downgrade: true, Translated: true,
		}, 3, 0)
		if stop.Code != host.Policy || !strings.Contains(stop.Stake, "deprecated/yanked") || strings.Contains(stop.Todo, "retry on or after") {
			t.Fatalf("unexpected stop: %+v", stop)
		}
	})

	t.Run("NoStable and AllWithdrawn refuse with policy exit 100 and exact pin hint", func(t *testing.T) {
		noStable := LatestNonePassStop(cargoFmt, "acme-preview@latest", "acme-preview", projectlane.LatestResult{
			TagVersion: "2.0.0-alpha.1", TagPrerelease: true, NoStable: true,
		}, 3, 0)
		if noStable.Code != host.Policy || !strings.Contains(noStable.Stake, "no stable version") || !strings.Contains(noStable.Todo, "acme-preview@=2.0.0-alpha.1") {
			t.Fatalf("unexpected NoStable stop: %+v", noStable)
		}
		allDep := LatestNonePassStop(npmFmt, "oldpkg@latest", "oldpkg", projectlane.LatestResult{
			TagVersion: "1.0.0", TagWithdrawn: true, AllWithdrawn: true,
		}, 3, 0)
		if allDep.Code != host.Policy || !strings.Contains(allDep.Stake, "deprecated/yanked") {
			t.Fatalf("unexpected AllWithdrawn stop: %+v", allDep)
		}
	})

	t.Run("SayLatest announces selection rather than premature manifest write", func(t *testing.T) {
		errPath := filepath.Join(t.TempDir(), "stderr")
		f, err := os.Create(errPath)
		if err != nil {
			t.Fatal(err)
		}
		r := &Run{
			Gate:   &gate.Gate{Host: &host.Host{Stderr: f}},
			Policy: projectlane.ReleasePolicy{CooldownDays: 3},
		}
		SayLatest(r, cargoFmt, "acme-base", "acme-base", projectlane.LatestResult{
			TagVersion:     "1.1.0",
			TagPublished:   time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
			TagInstallable: "2027-01-01T10:00:00Z",
			Version:        "1.0.0",
			Published:      time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
			AgeDays:        28,
			Translated:     true,
		}, 0)
		f.Close()
		raw, err := os.ReadFile(errPath)
		if err != nil {
			t.Fatal(err)
		}
		said := string(raw)
		if !strings.Contains(said, "exact pin selected for Cargo.toml") || strings.Contains(said, "pin written") {
			t.Fatalf("unexpected SayLatest output: %q", said)
		}
	})
}

func TestWithdrawnAndPrereleaseTagYoungBaselineDiagnostic(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	eco, _ := projectlane.EcosystemOf("npm")
	npmFmt := LatestFormat{Command: "npm install", Sep: "@"}
	wantReady := "2026-12-31T12:00:00Z"

	t.Run("withdrawn tag names waiting baseline-reaching version and ready date", func(t *testing.T) {
		doc := releases.Document{
			Name:      "pkg",
			DistTags:  map[string]string{"latest": "2.0.0"},
			Listed:    map[string]bool{"2.0.0": true, "1.9.0": true, "1.8.0": true},
			Withdrawn: map[string]bool{"2.0.0": true},
			Times: map[string]string{
				"2.0.0": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
				"1.9.0": now.Add(-24 * time.Hour).Format(time.RFC3339),
				"1.8.0": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			},
		}
		res := projectlane.TranslateLatest(doc, eco, now, 3, "1.9.0")
		if res.Version != "1.8.0" || res.NextVersion != "1.9.0" || res.NextNonDowngradeVersion != "1.9.0" || res.NextNonDowngradeInstallable != wantReady || !res.Downgrade {
			t.Fatalf("unexpected result: %+v", res)
		}
		stop := LatestDowngradeStop(npmFmt, "pkg@latest", "pkg", res, 3, 0)
		if stop.Code != host.Policy {
			t.Fatalf("code=%d want %d", stop.Code, host.Policy)
		}
		for _, want := range []string{"deprecated/yanked", "pkg@1.8.0", "pkg@1.9.0", wantReady} {
			if !strings.Contains(stop.Stake, want) {
				t.Fatalf("stake missing %q: %q", want, stop.Stake)
			}
		}
		if !strings.Contains(stop.Todo, "retry on or after "+wantReady) {
			t.Fatalf("todo missing retry date %s: %q", wantReady, stop.Todo)
		}
		later := projectlane.TranslateLatest(doc, eco, now.Add(3*24*time.Hour), 3, "1.9.0")
		if later.Version != "1.9.0" || later.Downgrade {
			t.Fatalf("retry after window should keep baseline: %+v", later)
		}
	})

	t.Run("prerelease tag names waiting baseline-reaching version and ready date", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0-beta.1"},
			Listed:   map[string]bool{"2.0.0-beta.1": true, "1.9.0": true, "1.8.0": true},
			Times: map[string]string{
				"2.0.0-beta.1": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
				"1.9.0":        now.Add(-24 * time.Hour).Format(time.RFC3339),
				"1.8.0":        now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			},
		}
		res := projectlane.TranslateLatest(doc, eco, now, 3, "1.9.0")
		if res.Version != "1.8.0" || res.NextNonDowngradeVersion != "1.9.0" || res.NextNonDowngradeInstallable != wantReady || !res.Downgrade {
			t.Fatalf("unexpected result: %+v", res)
		}
		stop := LatestDowngradeStop(npmFmt, "pkg@latest", "pkg", res, 3, 0)
		for _, want := range []string{"prerelease", "pkg@1.8.0", "pkg@1.9.0", wantReady} {
			if !strings.Contains(stop.Stake, want) {
				t.Fatalf("stake missing %q: %q", want, stop.Stake)
			}
		}
		if !strings.Contains(stop.Todo, "retry on or after "+wantReady) {
			t.Fatalf("todo missing retry date %s: %q", wantReady, stop.Todo)
		}
	})

	t.Run("waiting version older than baseline does not emit a retry date", func(t *testing.T) {
		doc := releases.Document{
			Name:      "pkg",
			DistTags:  map[string]string{"latest": "2.0.0"},
			Listed:    map[string]bool{"2.0.0": true, "1.8.5": true, "1.8.0": true},
			Withdrawn: map[string]bool{"2.0.0": true},
			Times: map[string]string{
				"2.0.0": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
				"1.8.5": now.Add(-24 * time.Hour).Format(time.RFC3339),
				"1.8.0": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			},
		}
		res := projectlane.TranslateLatest(doc, eco, now, 3, "1.9.0")
		if !res.Downgrade || res.Version != "1.8.0" || res.NextVersion != "1.8.5" || res.NextNonDowngradeVersion != "" || res.NextNonDowngradeInstallable != "" {
			t.Fatalf("unexpected result: %+v", res)
		}
		stop := LatestDowngradeStop(npmFmt, "pkg@latest", "pkg", res, 3, 0)
		if strings.Contains(stop.Stake, wantReady) || strings.Contains(stop.Todo, "retry on or after") {
			t.Fatalf("must not emit retry date when waiting version < baseline: stake=%q todo=%q", stop.Stake, stop.Todo)
		}
	})

	t.Run("multiple waiting versions select earliest one reaching baseline, not earlier downgrade", func(t *testing.T) {
		doc := releases.Document{
			Name:      "pkg",
			DistTags:  map[string]string{"latest": "2.0.0"},
			Listed:    map[string]bool{"2.0.0": true, "1.9.5": true, "1.8.5": true, "1.8.0": true},
			Withdrawn: map[string]bool{"2.0.0": true},
			Times: map[string]string{
				"2.0.0": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
				"1.9.5": now.Add(-24 * time.Hour).Format(time.RFC3339), // ready 2026-12-31T12:00:00Z (>= 1.9.0)
				"1.8.5": now.Add(-48 * time.Hour).Format(time.RFC3339), // ready 2026-12-30T12:00:00Z (< 1.9.0)
				"1.8.0": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			},
		}
		res := projectlane.TranslateLatest(doc, eco, now, 3, "1.9.0")
		stop := LatestDowngradeStop(npmFmt, "pkg@latest", "pkg", res, 3, 0)
		if !strings.Contains(stop.Stake, "pkg@1.9.5") || !strings.Contains(stop.Stake, wantReady) || strings.Contains(stop.Stake, "2026-12-30") {
			t.Fatalf("expected 1.9.5 on %s (not 1.8.5 on 2026-12-30): stake=%q", wantReady, stop.Stake)
		}
		if !strings.Contains(stop.Todo, "retry on or after "+wantReady) || !strings.Contains(stop.Todo, "npm install pkg@1.9.5") {
			t.Fatalf("expected retry date and operator pin for 1.9.5: todo=%q", stop.Todo)
		}
	})
}
