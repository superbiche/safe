package sas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

const composerBulletin = `{"advisories":{"acme/lib":[{"advisoryId":"PKSA-demo-test-case","packageName":"acme/lib","affectedVersions":">=1.0.0,<1.1.0","severity":"high","sources":[{"name":"GitHubRepository","remoteId":"GHSA-demo-test-case"}]}]}}`

func composerWatch() Watch {
	return Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "composer", Public: []Target{
		{Name: "acme/lib", Version: "1.0.0"},
		{Name: "acme/lib", Version: "1.1.0", Priority: true},
	}}
}

func TestSignedComposerBulletin(t *testing.T) {
	w := composerWatch()
	o := testOrigin()
	calls := 0
	o.Packagist = func(_ context.Context, names []string) ([]byte, error) {
		calls++
		if !slices.Equal(names, []string{"acme/lib"}) {
			t.Fatal(names)
		}
		return []byte(composerBulletin), nil
	}
	s, err := o.Collect(t.Context(), w)
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	o.Packagist = func(context.Context, []string) ([]byte, error) {
		t.Fatal("supplement changed advisory snapshot")
		return nil, nil
	}
	s, err = o.Supplement(t.Context(), w, s, localChecks())
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := testKey(t)
	raw, err := Sign(s, w, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(raw, pub, platform, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	hits := v.snapshot.Results[0].Signals.Packagist.Advisories
	if len(hits) != 1 || hits[0].ID != "PKSA-demo-test-case" || !slices.Equal(hits[0].Aliases, []string{"GHSA-demo-test-case"}) {
		t.Fatal(hits)
	}
	report, err := v.Report(projectlane.ReleasePolicy{CooldownDays: 7}, noBlock)
	if err != nil || report.Candidates[0].Checks != "findings" || report.Candidates[1].Checks != "complete" {
		t.Fatal(report, err)
	}
	b, err := v.Bind(lock(*s.Results[0].Artifact), lock(*s.Results[1].Artifact), instant, "", noBlock)
	if err != nil || len(b.Delta.Introduced) != 1 || len(b.Delta.Introduced[0].Fixed) != 1 {
		t.Fatal(b.Delta, err)
	}
	s.Results[1].Signals.Packagist = nil
	if _, err := Sign(s, w, priv, instant, allowed); err == nil {
		t.Fatal("one-sided advisory comparison signed")
	}
}

func TestPackagistPublicScopeAndFailures(t *testing.T) {
	w := composerWatch()
	o := testOrigin()
	o.Public = func(eco, name string) bool { return eco == "composer" && name == "acme/lib" }
	calls := 0
	o.Packagist = func(context.Context, []string) ([]byte, error) {
		calls++
		return nil, errors.New("secret upstream message")
	}
	bad := w
	bad.Public = append(slices.Clone(w.Public), Target{Name: "other/private", Version: "1.0.0"})
	if _, err := o.Collect(t.Context(), bad); err == nil || calls != 0 {
		t.Fatal("queried private batch", calls, err)
	}
	wrong := w
	wrong.Ecosystem = "npm"
	wrong.Public = []Target{{Name: "public", Version: "1.0.0"}}
	o.Public = allowed
	if _, err := o.Collect(t.Context(), wrong); err == nil || calls != 0 {
		t.Fatal("queried wrong registry", calls, err)
	}
	s, err := o.Collect(t.Context(), w)
	if err != nil || calls != 1 {
		t.Fatal(calls, err)
	}
	pub, priv := testKey(t)
	signed, err := Sign(s, w, priv, instant, allowed)
	if err != nil || bytes.Contains(signed, []byte("secret")) {
		t.Fatal(err)
	}
	verified, err := Verify(signed, pub, platform, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	report, err := verified.Report(projectlane.ReleasePolicy{}, noBlock)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range report.Candidates {
		signals := verified.snapshot.Results[i].Signals
		if c.Checks != "incomplete" || !slices.Equal(c.CoverageGaps, []string{"packagist:missing"}) || signals.Packagist.Reason != "packagist_unavailable" || signals.OSV.Status != cidelta.CoverageComplete {
			t.Fatal(c, signals)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o.Packagist = func(context.Context, []string) ([]byte, error) { cancel(); return []byte(composerBulletin), nil }
	if _, err := o.Collect(ctx, w); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestPackagistFirstErrorStopsFurtherRequests(t *testing.T) {
	w := composerWatch()
	for i := range 33 {
		w.Public = append(w.Public, Target{Name: fmt.Sprintf("acme/item-%02d", i), Version: "1.0.0"})
	}
	o := testOrigin()
	calls := 0
	o.Packagist = func(_ context.Context, names []string) ([]byte, error) {
		calls++
		if len(names) != 16 {
			t.Fatal(names)
		}
		if calls == 1 {
			if names[0] != "acme/lib" {
				t.Fatal(names)
			}
			return []byte(composerBulletin), nil
		}
		return nil, errors.New("rate limited")
	}
	s, err := o.Collect(t.Context(), w)
	if err != nil || calls != 2 {
		t.Fatal(calls, err)
	}
	if hits := s.Results[0].Signals.Packagist.Advisories; len(hits) != 1 {
		t.Fatal(hits)
	}
	for _, r := range s.Results[2:] {
		if r.Signals.Packagist.Status != cidelta.CoverageMissing || r.Signals.OSV.Status != cidelta.CoverageComplete {
			t.Fatal(r)
		}
	}
}
