package projectlane

import (
	"testing"
	"time"

	"github.com/superbiche/safe/internal/releases"
)

func TestTranslateLatestRules(t *testing.T) {
	eco, ok := EcosystemOf("npm")
	if !ok {
		t.Fatal("npm ecosystem not found")
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339Nano) }

	t.Run("picks newest eligible semver <= latest outside cooldown", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed: map[string]bool{
				"1.6.0": true, "1.7.0": true, "1.8.0": true, "1.9.0-rc.1": true, "2.0.0": true, "3.0.0": true,
			},
			Withdrawn: map[string]bool{"1.8.0": true},
			Times: map[string]string{
				"1.6.0":      ago(4 * 24 * time.Hour),  // newer backport publish time than 1.7.0, lower semver
				"1.7.0":      ago(10 * 24 * time.Hour), // highest eligible semver
				"1.8.0":      ago(10 * 24 * time.Hour), // deprecated
				"1.9.0-rc.1": ago(10 * 24 * time.Hour), // prerelease
				"2.0.0":      ago(10 * time.Hour),      // inside cooldown
				"3.0.0":      ago(10 * 24 * time.Hour), // above dist-tags.latest
			},
			Modified: ago(10 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 3, "")
		if got.Missing != "" || got.Downgrade || !got.Translated || got.Version != "1.7.0" || got.TagVersion != "2.0.0" {
			t.Fatalf("unexpected result: %+v", got)
		}
	})

	t.Run("older major pinned as latest never jumps to higher major", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "1.5.0"},
			Listed:   map[string]bool{"1.4.0": true, "1.5.0": true, "2.0.0": true},
			Times: map[string]string{
				"1.4.0": ago(20 * 24 * time.Hour),
				"1.5.0": ago(5 * time.Hour),
				"2.0.0": ago(10 * 24 * time.Hour),
			},
			Modified: ago(5 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 3, "")
		if got.Version != "1.4.0" || !got.Translated {
			t.Fatalf("expected 1.4.0, got %+v", got)
		}
	})

	t.Run("prerelease latest steps down to newest eligible stable and never picks prerelease", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0-beta.2"},
			Listed:   map[string]bool{"1.9.0": true, "2.0.0-beta.1": true, "2.0.0-beta.2": true},
			Times: map[string]string{
				"1.9.0":        ago(30 * 24 * time.Hour),
				"2.0.0-beta.1": ago(10 * 24 * time.Hour),
				"2.0.0-beta.2": ago(6 * time.Hour),
			},
			Modified: ago(6 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 3, "")
		if got.Version != "1.9.0" || !got.Translated || !got.TagPrerelease {
			t.Fatalf("expected stable 1.9.0, got %+v", got)
		}
		onlyPre := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0-alpha.1"},
			Listed:   map[string]bool{"2.0.0-alpha.1": true},
			Times:    map[string]string{"2.0.0-alpha.1": ago(10 * 24 * time.Hour)},
		}
		for _, days := range []int{0, 3} {
			gotPre := TranslateLatest(onlyPre, eco, now, days, "")
			if !gotPre.NoStable || gotPre.Version != "" || gotPre.Missing != "" || gotPre.TagVersion != "2.0.0-alpha.1" {
				t.Fatalf("cooldown=%d expected NoStable refusal, got %+v", days, gotPre)
			}
		}
	})

	t.Run("deprecated mature latest tag steps down to newest non-deprecated stable", func(t *testing.T) {
		doc := releases.Document{
			Name:      "pkg",
			DistTags:  map[string]string{"latest": "2.0.0"},
			Listed:    map[string]bool{"1.9.0": true, "2.0.0": true},
			Withdrawn: map[string]bool{"2.0.0": true},
			Times: map[string]string{
				"1.9.0": ago(20 * 24 * time.Hour),
				"2.0.0": ago(10 * 24 * time.Hour),
			},
		}
		for _, days := range []int{0, 3} {
			got := TranslateLatest(doc, eco, now, days, "")
			if got.Version != "1.9.0" || !got.Translated || !got.TagWithdrawn || got.Downgrade {
				t.Fatalf("cooldown=%d expected 1.9.0 (TagWithdrawn), got %+v", days, got)
			}
		}
		allDep := releases.Document{
			Name:      "pkg",
			DistTags:  map[string]string{"latest": "1.0.0"},
			Listed:    map[string]bool{"1.0.0": true},
			Withdrawn: map[string]bool{"1.0.0": true},
			Times:     map[string]string{"1.0.0": ago(20 * 24 * time.Hour)},
		}
		for _, days := range []int{0, 3} {
			got := TranslateLatest(allDep, eco, now, days, "")
			if !got.AllWithdrawn || got.Version != "" || got.Missing != "" {
				t.Fatalf("cooldown=%d expected AllWithdrawn, got %+v", days, got)
			}
		}
	})

	t.Run("rolled-back mature tag refuses downgrade under both cooldown 0 and 3", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed:   map[string]bool{"2.0.0": true, "3.0.0": true},
			Times: map[string]string{
				"2.0.0": ago(20 * 24 * time.Hour),
				"3.0.0": ago(10 * 24 * time.Hour),
			},
		}
		for _, days := range []int{0, 3} {
			got := TranslateLatest(doc, eco, now, days, "3.0.0")
			if !got.Downgrade || got.Has != "3.0.0" || got.Version != "2.0.0" || got.Translated {
				t.Fatalf("cooldown=%d expected downgrade on rolled-back mature tag, got %+v", days, got)
			}
		}
	})

	t.Run("NextNonDowngrade tracks earliest waiting eligible version reaching baseline only", func(t *testing.T) {
		doc := releases.Document{
			Name:      "pkg",
			DistTags:  map[string]string{"latest": "2.0.0"},
			Listed:    map[string]bool{"1.8.0": true, "1.8.5": true, "1.9.0": true, "2.0.0": true},
			Withdrawn: map[string]bool{"2.0.0": true},
			Times: map[string]string{
				"2.0.0": ago(10 * 24 * time.Hour),
				"1.9.0": ago(12 * time.Hour), // reaches baseline 1.9.0, ready later than 1.8.5
				"1.8.5": ago(48 * time.Hour), // earliest overall, but older than baseline 1.9.0
				"1.8.0": ago(10 * 24 * time.Hour),
			},
		}
		got := TranslateLatest(doc, eco, now, 3, "1.9.0")
		want190 := installableText(now.Add(-12*time.Hour), 3)
		if !got.Downgrade || got.Version != "1.8.0" || got.NextVersion != "1.8.5" || got.NextNonDowngradeVersion != "1.9.0" || got.NextNonDowngradeInstallable != want190 {
			t.Fatalf("expected NextNonDowngrade 1.9.0 on %s (despite earlier 1.8.5), got %+v", want190, got)
		}
		// When no waiting version reaches baseline 1.9.5, NextNonDowngrade stays empty.
		higher := TranslateLatest(doc, eco, now, 3, "1.9.5")
		if !higher.Downgrade || higher.Version != "1.8.0" || higher.NextVersion != "1.8.5" || higher.NextNonDowngradeVersion != "" || higher.NextNonDowngradeInstallable != "" {
			t.Fatalf("expected empty NextNonDowngrade for baseline 1.9.5, got %+v", higher)
		}
	})

	t.Run("latest already outside cooldown resolves without translating", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed:   map[string]bool{"1.0.0": true, "2.0.0": true},
			Times:    map[string]string{"1.0.0": ago(20 * 24 * time.Hour), "2.0.0": ago(5 * 24 * time.Hour)},
			Modified: ago(5 * 24 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 3, "")
		if got.Version != "2.0.0" || got.Translated || got.Downgrade {
			t.Fatalf("expected direct 2.0.0, got %+v", got)
		}
	})

	t.Run("cooldown 0 resolves directly to dist-tags.latest", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed:   map[string]bool{"1.0.0": true, "2.0.0": true},
			Times:    map[string]string{"1.0.0": ago(20 * 24 * time.Hour), "2.0.0": ago(1 * time.Hour)},
			Modified: ago(1 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 0, "")
		if got.Version != "2.0.0" || got.Translated || got.Missing != "" {
			t.Fatalf("expected direct 2.0.0 for cooldown 0, got %+v", got)
		}
	})

	t.Run("no silent downgrade when project already has newer version", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed:   map[string]bool{"1.7.0": true, "1.9.0": true, "2.0.0": true},
			Times: map[string]string{
				"1.7.0": ago(10 * 24 * time.Hour),
				"1.9.0": ago(12 * time.Hour),
				"2.0.0": ago(2 * time.Hour),
			},
			Modified: ago(2 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 3, "1.9.0")
		if !got.Downgrade || got.Has != "1.9.0" || got.Version != "1.7.0" {
			t.Fatalf("expected downgrade flag, got %+v", got)
		}
		// Equal version is not a downgrade.
		same := TranslateLatest(doc, eco, now, 3, "1.7.0")
		if same.Downgrade || same.Version != "1.7.0" {
			t.Fatalf("equal version must not flag downgrade: %+v", same)
		}
	})

	t.Run("all versions inside window names earliest installable", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "1.1.0"},
			Listed:   map[string]bool{"1.0.0": true, "1.1.0": true},
			Times: map[string]string{
				"1.0.0": ago(30 * time.Hour),
				"1.1.0": ago(10 * time.Hour),
			},
			Modified: ago(10 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 3, "")
		wantDate := installableText(now.Add(-30*time.Hour), 3)
		if got.Version != "" || got.NextVersion != "1.0.0" || got.NextInstallable != wantDate {
			t.Fatalf("expected next 1.0.0 on %s, got %+v", wantDate, got)
		}
	})

	t.Run("bounded version without own time falls back when modified is young and passes when old", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed:   map[string]bool{"1.8.0": true, "1.9.0": true, "2.0.0": true},
			Times:    map[string]string{"1.8.0": ago(10 * 24 * time.Hour), "2.0.0": ago(2 * time.Hour)},
			Modified: ago(2 * time.Hour),
		}
		got := TranslateLatest(doc, eco, now, 3, "")
		if got.Version != "1.8.0" || got.Bounded {
			t.Fatalf("expected fallback past bounded-young 1.9.0 to 1.8.0, got %+v", got)
		}
		oldBounded := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed:   map[string]bool{"2.0.0": true},
			Times:    map[string]string{},
			Modified: ago(10 * 24 * time.Hour),
		}
		gotOld := TranslateLatest(oldBounded, eco, now, 3, "")
		if gotOld.Version != "2.0.0" || !gotOld.Bounded {
			t.Fatalf("expected bounded-old 2.0.0 to pass, got %+v", gotOld)
		}
	})

	t.Run("missing or corrupt metadata fails closed as Missing", func(t *testing.T) {
		cases := []releases.Document{
			{Name: "pkg", Listed: map[string]bool{"1.0.0": true}, Times: map[string]string{"1.0.0": ago(10 * 24 * time.Hour)}},
			{Name: "pkg", DistTags: map[string]string{"latest": "not-a-version"}, Listed: map[string]bool{"not-a-version": true}},
			{Name: "pkg", DistTags: map[string]string{"latest": "1.0.0"}, Listed: map[string]bool{"0.9.0": true}},
			{Name: "pkg", DistTags: map[string]string{"latest": "2.0.0"}, Listed: map[string]bool{"1.9.0": true, "2.0.0": true},
				Times: map[string]string{"1.9.0": "last tuesday", "2.0.0": ago(2 * time.Hour)}, Modified: ago(2 * time.Hour)},
		}
		for i, doc := range cases {
			got := TranslateLatest(doc, eco, now, 3, "")
			if got.Missing == "" || got.Version != "" {
				t.Errorf("case %d: expected Missing, got %+v", i, got)
			}
		}
	})

	t.Run("untagged registry anchors at highest stable non-withdrawn release", func(t *testing.T) {
		doc := releases.Document{
			Name:      "vendor/pkg",
			Listed:    map[string]bool{"1.0.0": true, "1.1.0": true, "2.0.0-alpha.1": true, "1.2.0": true},
			Withdrawn: map[string]bool{"1.2.0": true},
			Times: map[string]string{
				"1.0.0":         ago(10 * 24 * time.Hour),
				"1.1.0":         ago(5 * time.Hour),
				"1.2.0":         ago(20 * 24 * time.Hour),
				"2.0.0-alpha.1": ago(20 * 24 * time.Hour),
			},
		}
		got := TranslateLatestOptions(doc, eco, now, 3, "", LatestOptions{Untagged: true})
		if got.TagVersion != "1.1.0" || got.Version != "1.0.0" || !got.Translated {
			t.Fatalf("unexpected untagged result: %+v", got)
		}
	})

	t.Run("lazy FetchTime inspects only needed versions descending", func(t *testing.T) {
		goEco, _ := EcosystemOf("go")
		doc := releases.Document{
			Name:     "example.test/mod",
			DistTags: map[string]string{"latest": "v1.3.0"},
			Listed:   map[string]bool{"v1.0.0": true, "v1.1.0": true, "v1.2.0": true, "v1.3.0": true},
		}
		fetched := []string{}
		times := map[string]time.Time{
			"v1.3.0": now.Add(-6 * time.Hour),
			"v1.2.0": now.Add(-12 * time.Hour),
			"v1.1.0": now.Add(-10 * 24 * time.Hour),
			"v1.0.0": now.Add(-30 * 24 * time.Hour),
		}
		got := TranslateLatestOptions(doc, goEco, now, 3, "", LatestOptions{
			FetchTime: func(v string) (time.Time, bool, string) {
				fetched = append(fetched, v)
				return times[v], false, ""
			},
		})
		if got.Version != "v1.1.0" || !got.Translated || len(fetched) != 3 {
			t.Fatalf("expected v1.1.0 in 3 fetches, got %+v (fetched=%v)", got, fetched)
		}
	})

	t.Run("project MinAge longer than cooldownDays is honored", func(t *testing.T) {
		doc := releases.Document{
			Name:     "pkg",
			DistTags: map[string]string{"latest": "2.0.0"},
			Listed:   map[string]bool{"1.0.0": true, "2.0.0": true},
			Times: map[string]string{
				"1.0.0": ago(15 * 24 * time.Hour),
				"2.0.0": ago(5 * 24 * time.Hour),
			},
		}
		got := TranslateLatestOptions(doc, eco, now, 3, "", LatestOptions{MinAge: 10 * 24 * time.Hour})
		if got.Version != "1.0.0" || !got.Translated {
			t.Fatalf("expected 1.0.0 under 10-day project MinAge, got %+v", got)
		}
	})

	t.Run("untagged prerelease-only registry returns NoStable instead of picking prerelease", func(t *testing.T) {
		cargoEco, _ := EcosystemOf("cargo")
		doc := releases.Document{
			Name:   "acme-preview",
			Listed: map[string]bool{"2.0.0-alpha.1": true},
			Times:  map[string]string{"2.0.0-alpha.1": ago(10 * 24 * time.Hour)},
		}
		for _, days := range []int{0, 3} {
			got := TranslateLatestOptions(doc, cargoEco, now, days, "", LatestOptions{Untagged: true})
			if !got.NoStable || got.Version != "" || got.Missing != "" || got.TagVersion != "2.0.0-alpha.1" {
				t.Fatalf("cooldown=%d expected NoStable, got %+v", days, got)
			}
		}
	})

	t.Run("composer -stable suffix is classified as stable, not prerelease", func(t *testing.T) {
		compEco, _ := EcosystemOf("composer")
		if compEco.parts("1.2.0-stable").stage != 0 {
			t.Fatalf("expected stage 0 for composer 1.2.0-stable, got %+v", compEco.parts("1.2.0-stable"))
		}
		if compEco.Compare("1.2.0-stable", "1.1.0") <= 0 {
			t.Fatalf("expected composer 1.2.0-stable > 1.1.0")
		}
		if eco.parts("1.2.0-stable").stage >= 0 {
			t.Fatalf("npm 1.2.0-stable must remain a prerelease")
		}
		doc := releases.Document{
			Name:   "acme/base",
			Listed: map[string]bool{"1.1.0": true, "1.2.0-stable": true},
			Times: map[string]string{
				"1.1.0":        ago(20 * 24 * time.Hour),
				"1.2.0-stable": ago(10 * 24 * time.Hour),
			},
		}
		got := TranslateLatestOptions(doc, compEco, now, 3, "", LatestOptions{Untagged: true})
		if got.Version != "1.2.0-stable" || got.Missing != "" {
			t.Fatalf("expected 1.2.0-stable, got %+v", got)
		}
	})

	t.Run("BaselineVersion scopes to target workspace and ignores nested transitive copies", func(t *testing.T) {
		g := Graph{
			Occurrences: []Occurrence{
				{Path: "node_modules/other/node_modules/fresh", Name: "fresh", Version: "2.0.0", Kind: KindRegistry, Public: true},
				{Path: "packages/b/node_modules/fresh", Name: "fresh", Version: "1.9.0", Kind: KindRegistry, Public: true},
				{Path: "node_modules/fresh", Name: "fresh", Version: "1.5.0", Kind: KindRegistry, Public: true},
			},
		}
		if got := g.BaselineVersion(eco, nil, "fresh"); got != "1.5.0" {
			t.Fatalf("root baseline: got %q, want 1.5.0", got)
		}
		if got := g.BaselineVersion(eco, []string{"packages/a"}, "fresh"); got != "1.5.0" {
			t.Fatalf("workspace a (hoisted): got %q, want 1.5.0", got)
		}
		if got := g.BaselineVersion(eco, []string{"packages/b"}, "fresh"); got != "1.9.0" {
			t.Fatalf("workspace b (own): got %q, want 1.9.0", got)
		}
	})
}
