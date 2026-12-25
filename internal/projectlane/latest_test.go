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

	t.Run("prerelease latest allows prerelease fallback", func(t *testing.T) {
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
		if got.Version != "2.0.0-beta.1" || !got.Translated {
			t.Fatalf("expected 2.0.0-beta.1, got %+v", got)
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
}
