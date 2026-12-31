package sas

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas/catalog"
)

const (
	launcher  = "@openai/codex"
	nativeKey = "@openai/codex-linux-x64"
	nativePin = "0.180.0-linux-x64"
)

func launcherWatch() Watch {
	return Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{
		{Name: launcher, Priority: true},
		{Name: launcher, NPMOptionalOf: launcher, NPMInstallAs: nativeKey},
	}}
}

func launcherOrigin() Origin {
	o := testOrigin()
	o.AliasBlocked = noBlock
	fetch := o.Lookup
	o.LookupOptionals = func(ctx context.Context, r Target, deps []catalog.NPMOptional, now time.Time) (Artifact, []string, error) {
		if r.Name != launcher || len(deps) == 0 || deps[0] != (catalog.NPMOptional{Name: launcher, As: nativeKey}) {
			return Artifact{}, nil, errors.New("wrong optional request")
		}
		r.Version = "0.180.0"
		a, err := fetch(ctx, "npm", r, now)
		versions := make([]string, len(deps))
		versions[0] = nativePin
		return a, versions, err
	}
	o.Lookup = func(ctx context.Context, eco string, r Target, now time.Time) (Artifact, error) {
		if r.NPMOptionalOf != "" && (r.Name != launcher || r.Version != nativePin || r.NPMInstallAs != nativeKey) {
			return Artifact{}, errors.New("wrong payload")
		}
		a, err := fetch(ctx, eco, r, now)
		a.PublishedAt = timestamp(now.Add(-time.Minute))
		return a, err
	}
	return o
}

func signedGroup(t *testing.T, o Origin, w Watch, blocked LocalBlock) (Snapshot, Report) {
	t.Helper()
	s, err := o.Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := testKey(t)
	bundle, err := Sign(s, w, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(bundle, pub, platform, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Report(projectlane.ReleasePolicy{CooldownDays: 7}, blocked)
	if err != nil {
		t.Fatal(err)
	}
	return s, r
}

func TestOptionalLauncherAndBinaryShareOneAudit(t *testing.T) {
	o, w := launcherOrigin(), launcherWatch()
	w.Public = append(w.Public, Target{Name: "ordinary"})
	// An ordinary package in the original order cannot demote the binary.
	w.Public[1], w.Public[2] = w.Public[2], w.Public[1]
	read := o.Signals
	calls := 0
	o.Signals = func(ctx context.Context, eco string, batch []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
		calls++
		if len(batch) != 3 || batch[0].Name != launcher || batch[0].Version != "0.180.0" || batch[1].Name != launcher || batch[1].Version != nativePin || batch[2].Name != "ordinary" {
			t.Fatal("wrong public scope or priority", batch)
		}
		return read(ctx, eco, batch)
	}
	s, r := signedGroup(t, o, w, noBlock)
	g := r.Candidates[0].NPMGroup
	if calls != 1 || r.Mode != "observer" || g == nil || g.Requested != 2 || g.Observed != 2 || g.Checks != "complete" || g.HasFindings || !g.CoverageComplete ||
		g.NormalAgeAt != timestamp(instant.Add(7*24*time.Hour-time.Minute)) || g.NormalAgeAt != r.Candidates[2].EligibleAt || r.Candidates[1].NPMGroup != nil {
		t.Fatalf("group=%+v report=%+v calls=%d", g, r, calls)
	}
	child := r.Candidates[2]
	if child.NPMOptionalOf != launcher || child.NPMInstallAs != nativeKey || child.Version != nativePin ||
		s.Results[2].NPMOptionalVersion != nativePin || s.Results[2].Artifact.SHA256 == s.Results[0].Artifact.SHA256 {
		t.Fatal(child)
	}
	raw, err := json.Marshal(w)
	if parsed, parseErr := ParseWatch(raw); err != nil || parseErr != nil || !reflect.DeepEqual(parsed, w) {
		t.Fatal(parsed, parseErr, err)
	}
	if got, err := o.Supplement(t.Context(), w, s, localChecks()); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatal("supplement changed complete linked evidence", err)
	}
}

func TestOptionalWatchScopeBeforeLookup(t *testing.T) {
	for label, edit := range map[string]func(*Watch){
		"no parent":       func(w *Watch) { w.Public = w.Public[1:] },
		"ambiguous":       func(w *Watch) { w.Public = append(w.Public, Target{Name: launcher}) },
		"wrong pin":       func(w *Watch) { w.Public[0].Version = "1.2.3" },
		"unknown parent":  func(w *Watch) { w.Public[1].NPMOptionalOf = launcher + "@0.180.0" },
		"orphan alias":    func(w *Watch) { w.Public[1].NPMOptionalOf = "" },
		"duplicate key":   func(w *Watch) { w.Public = append(w.Public, Target{Name: nativeKey, NPMOptionalOf: launcher}) },
		"version":         func(w *Watch) { w.Public[1].Version = "1.0.0" },
		"malformed alias": func(w *Watch) { w.Public[1].NPMInstallAs = "../bin" },
		"case":            func(w *Watch) { w.Public[1].NPMInstallAs = "Native" },
		"redundant alias": func(w *Watch) { w.Public[1].NPMInstallAs = launcher },
		"private alias":   func(w *Watch) { w.Public[1].NPMInstallAs = "private" },
		"private package": func(w *Watch) { w.Public[1].Name = "private" },
		"chain": func(w *Watch) {
			w.Public[1].Name = "binary"
			w.Public = append(w.Public, Target{Name: "other", NPMOptionalOf: "binary"})
		},
		"composer": func(w *Watch) {
			w.Ecosystem = "composer"
			w.Public = []Target{{Name: "aa/aa"}, {Name: "aa/bb", NPMOptionalOf: "aa/aa"}}
		},
	} {
		t.Run(label, func(t *testing.T) {
			w, o := launcherWatch(), launcherOrigin()
			edit(&w)
			var calls atomic.Int32
			o.Public = func(eco, name string) bool { return name != "private" }
			o.Lookup = func(context.Context, string, Target, time.Time) (Artifact, error) {
				calls.Add(1)
				return Artifact{}, nil
			}
			o.LookupOptionals = func(context.Context, Target, []catalog.NPMOptional, time.Time) (Artifact, []string, error) {
				calls.Add(1)
				return Artifact{}, nil, nil
			}
			if _, err := o.Collect(t.Context(), w); err == nil || calls.Load() != 0 {
				t.Fatal("queried without public authorization", err, calls.Load())
			}
		})
	}
}

func TestOptionalOutageNeverResolvesIndependently(t *testing.T) {
	for _, test := range []struct{ label, wantPin, wantGap string }{
		{"withdrawn root", "", noParent}, {"unsupported spec", "", noOptionalPin}, {"publication late", nativePin, "release_not_listed"},
		{"archive mismatch", nativePin, "archive_integrity_mismatch"}, {"rate limited", nativePin, "registry_or_archive_rate_limited"},
		{"wrong platform", nativePin, "npm_platform_unverified"},
	} {
		t.Run(test.label, func(t *testing.T) {
			o, w := launcherOrigin(), launcherWatch()
			orig := o.LookupOptionals
			o.LookupOptionals = func(ctx context.Context, r Target, deps []catalog.NPMOptional, at time.Time) (Artifact, []string, error) {
				if test.label == "withdrawn root" {
					return Artifact{}, []string{nativePin}, catalog.ErrUnsupported
				}
				a, versions, err := orig(ctx, r, deps, at)
				if test.label == "unsupported spec" {
					versions[0] = "^0.180.0"
				}
				return a, versions, err
			}
			var calls atomic.Int32
			o.Lookup = func(_ context.Context, _ string, r Target, _ time.Time) (Artifact, error) {
				calls.Add(1)
				if r.Version != nativePin {
					t.Error("resolved a moving target", r)
				}
				switch test.label {
				case "archive mismatch":
					return Artifact{}, catalog.ErrIntegrity
				case "wrong platform":
					return Artifact{}, catalog.ErrPlatform
				case "rate limited":
					return Artifact{}, catalog.ErrRateLimited
				}
				return Artifact{}, catalog.ErrUnlisted
			}
			s, r := signedGroup(t, o, w, noBlock)
			g := r.Candidates[0].NPMGroup
			dep := s.Results[1]
			if (calls.Load() == 0) != (test.wantPin == "") || dep.Artifact != nil || dep.Gap != test.wantGap || dep.NPMOptionalVersion != test.wantPin ||
				g == nil || g.CoverageComplete || g.Checks != "incomplete" || g.NormalAgeAt != "" || r.Candidates[1].Version != test.wantPin {
				t.Fatal(g, dep, calls.Load())
			}
		})
	}
}

func TestOptionalFindingsReachTheTool(t *testing.T) {
	deny := func(eco, name string) (bool, error) { return name == nativeKey, nil }
	for _, label := range []string{"origin", "consumer", "supplement", "unreadable", "malware", "advisory"} {
		t.Run(label, func(t *testing.T) {
			w, o := launcherWatch(), launcherOrigin()
			consumer := noBlock
			want := "blocked"
			switch label {
			case "origin":
				o.AliasBlocked = deny
			case "consumer":
				consumer = deny
			case "unreadable":
				o.AliasBlocked = nil
				want = "incomplete"
			case "advisory", "malware":
				if label == "advisory" {
					want = "findings"
				}
				read := o.Signals
				o.Signals = func(ctx context.Context, eco string, b []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
					got, err := read(ctx, eco, b)
					got[1].OSV.Advisories = []cidelta.AdvisoryHit{{ID: "CVE-2025-1234", Severity: "high", Malware: label == "malware", Aliases: []string{}}}
					return got, err
				}
			}
			s, r := signedGroup(t, o, w, consumer)
			if label == "supplement" {
				x := localChecks()
				x.Blocked = deny
				got, err := o.Supplement(t.Context(), w, s, x)
				if err != nil || !got.Results[1].Signals.Blocklist.Matched || s.Results[1].Signals.Blocklist.Matched {
					t.Fatal(got, err)
				}
				return
			}
			if r.Candidates[0].Checks != "complete" || r.Candidates[1].Checks != want || r.Candidates[0].NPMGroup.Checks != want {
				t.Fatal(label, r.Candidates, r.Candidates[0].NPMGroup)
			}
		})
	}
}

func TestOptionalDeclarationCannotDrift(t *testing.T) {
	w, o := launcherWatch(), launcherOrigin()
	s, err := o.Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	_, priv := testKey(t)
	for label, edit := range map[string]func([]Result){
		"payload mismatch":    func(rr []Result) { rr[1].NPMOptionalVersion = "1.0.0" },
		"missing declaration": func(rr []Result) { rr[1].NPMOptionalVersion = "" },
		"failed launcher":     func(rr []Result) { rr[0] = Result{Request: rr[0].Request, Gap: "release_not_listed"} },
		"wrong alias":         func(rr []Result) { rr[1].Request.NPMInstallAs = "other" },
		"stray pin":           func(rr []Result) { rr[0].NPMOptionalVersion = "0.180.0" },
		"misleading gap":      func(rr []Result) { rr[1] = Result{Request: rr[1].Request, Gap: noParent} },
	} {
		t.Run(label, func(t *testing.T) {
			changed := s
			changed.Results = slices.Clone(s.Results)
			edit(changed.Results)
			if _, err := Sign(changed, w, priv, instant, allowed); err == nil {
				t.Fatal("signed invalid pair")
			}
		})
	}
}

func TestOptionalParentReferencesAndRepeatedIdentity(t *testing.T) {
	for _, ref := range []string{launcher, launcher + "@0.180.0"} {
		t.Run(ref, func(t *testing.T) {
			o, w := launcherOrigin(), launcherWatch()
			w.Public[1].NPMOptionalOf = ref
			if ref != launcher {
				w.Public[0].Version = "0.180.0"
			}
			// A maintenance watch can have both an old launcher and a
			// direct request for the same payload. Only one parent applies.
			w.Public = append(w.Public, Target{Name: launcher, Version: "0.179.0"}, Target{Name: launcher, Version: nativePin})
			w.Public[0], w.Public[1] = w.Public[1], w.Public[0]
			watch, report := signedGroup(t, o, w, noBlock)
			if report.Candidates[1].NPMGroup == nil || report.Candidates[2].NPMGroup != nil || report.Candidates[3].NPMGroup != nil {
				t.Fatal("attached checks to the wrong parent")
			}
			for _, r := range watch.Results {
				r.Signals.Grype = missingSignals("unavailable").Grype
			}
			x := localChecks()
			x.Blocked = func(_, name string) (bool, error) { return name == nativeKey, nil }
			scan := x.Grype
			x.Grype = func(ctx context.Context, b []cidelta.IdentityReading) []cidelta.AdvisorySignal {
				if len(b) != 3 {
					t.Fatal("duplicate releases", b)
				}
				return scan(ctx, b)
			}
			next, err := o.Supplement(t.Context(), w, watch, x)
			if err != nil {
				t.Fatal(err)
			}
			for i, r := range next.Results {
				if r.Signals.Blocklist.Matched != (i == 0 || i == 3) || r.Signals.Grype.Status != cidelta.CoverageComplete || watch.Results[i].Signals.Blocklist.Matched {
					t.Fatal("lost the exact alias block or changed input", i, r)
				}
			}
		})
	}
}

func TestOptionalSiblingQueueAndCancellation(t *testing.T) {
	for _, cancelParent := range []bool{false, true} {
		w, o := launcherWatch(), launcherOrigin()
		w.Public = append(w.Public, Target{Name: "second", NPMOptionalOf: launcher})
		parent := o.LookupOptionals
		o.LookupOptionals = func(ctx context.Context, r Target, deps []catalog.NPMOptional, now time.Time) (Artifact, []string, error) {
			a, pins, err := parent(ctx, r, deps, now)
			pins[1] = "1.0.0"
			return a, pins, err
		}
		ctx, cancel := context.WithCancel(t.Context())
		var n atomic.Int32
		o.Lookup = func(_ context.Context, _ string, r Target, _ time.Time) (Artifact, error) {
			n.Add(1)
			if cancelParent {
				cancel()
				return Artifact{}, context.Canceled
			}
			return Artifact{}, catalog.ErrRateLimited
		}
		got, err := o.Collect(ctx, w)
		cancel()
		if n.Load() != 1 {
			t.Fatal("started a sibling after stop", n.Load())
		}
		if cancelParent {
			if !errors.Is(err, context.Canceled) || len(got.Results) != 0 {
				t.Fatal(got, err)
			}
		} else if err != nil || got.Results[2].NPMOptionalVersion != "1.0.0" || got.Results[2].Gap != "registry_or_archive_rate_limited" {
			t.Fatal("lost a pending pin or advertised coverage after a rate limit", got, err)
		}
	}
}

func TestOptionalCannotStandInForItself(t *testing.T) {
	w, o := launcherWatch(), launcherOrigin()
	read := o.LookupOptionals
	o.LookupOptionals = func(ctx context.Context, r Target, deps []catalog.NPMOptional, now time.Time) (Artifact, []string, error) {
		a, versions, err := read(ctx, r, deps, now)
		versions[0] = a.Version
		return a, versions, err
	}
	var called atomic.Bool
	o.Lookup = func(context.Context, string, Target, time.Time) (Artifact, error) {
		called.Store(true)
		return Artifact{}, catalog.ErrUnlisted
	}
	s, r := signedGroup(t, o, w, noBlock)
	if called.Load() || s.Results[1].Gap != noOptionalPin || r.Candidates[0].NPMGroup.Checks != "incomplete" {
		t.Fatal(called.Load(), s.Results[1])
	}
	_, priv := testKey(t)
	s.Results[1] = Result{Request: w.Public[1], NPMOptionalVersion: s.Results[0].Artifact.Version, Artifact: s.Results[0].Artifact, Signals: s.Results[0].Signals}
	if _, err := Sign(s, w, priv, instant, allowed); err == nil {
		t.Fatal("signed launcher as its own executable")
	}
}

func TestOptionalCannotGiveOneKeyTwoVersions(t *testing.T) {
	w, o := launcherWatch(), launcherOrigin()
	w.Public = append(w.Public, Target{Name: launcher, Version: "0.180.0"}, Target{Name: launcher, NPMInstallAs: nativeKey, NPMOptionalOf: launcher + "@0.180.0"})
	s, _ := signedGroup(t, o, w, noBlock)
	_, priv := testKey(t)
	s.Results[3] = Result{Request: w.Public[3], NPMOptionalVersion: "0.181.0-linux-x64", Gap: "release_not_listed"}
	if _, err := Sign(s, w, priv, instant, allowed); err == nil {
		t.Fatal("signed conflicting pins on the same launcher and install key")
	}
}
