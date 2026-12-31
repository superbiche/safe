package sas

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/sas/catalog"
)

func TestProbeWatchChangeAndPrivacy(t *testing.T) {
	w := launcherWatch()
	w.Public = append(w.Public, Target{Name: launcher, Version: "0.180.0"})
	o := launcherOrigin()
	var calls int
	var marker byte
	read := func(ctx context.Context, eco, name string) (catalog.Hint, error) {
		if _, ok := ctx.Deadline(); !ok || eco != "npm" || name != launcher {
			t.Fatal("queried alias or unbounded probe")
		}
		calls++
		return catalog.Hint{Validator: [32]byte{marker}}, nil
	}
	observe := func() Change {
		t.Helper()
		calls = 0
		change, err := o.probe(t.Context(), w, probeBudget, read)
		if err != nil || change.Status != "observed" || !sha256Hex.MatchString(change.Fingerprint) || calls != 1 {
			t.Fatalf("got %v, %d calls, %v", change, calls, err)
		}
		return change
	}
	initial := observe()
	if initial != observe() {
		t.Fatal("unstable fingerprint")
	}
	marker++
	newTag := observe()
	w.Public[0].AnnouncedFor = timestamp(instant.Add(time.Hour))
	announced := observe()
	w.Public[0].AnnouncedFor = timestamp(instant.Add(2 * time.Hour))
	postponed := observe()
	w.Public[0].DisclosedAt = timestamp(instant)
	early := observe()
	if initial == newTag || newTag == announced || announced == postponed || postponed == early {
		t.Error("registry, notice or actual disclosure ignored")
	}
	calls = 0
	o.Public = func(_, name string) bool { return name != nativeKey }
	if _, err := o.probe(t.Context(), w, probeBudget, read); err == nil || calls != 0 {
		t.Error("queried registry before checking a protected install key")
	}
	if _, err := o.Unavailable(w); err == nil {
		t.Error("permitted protected watch on the failure path")
	}
	o.Public = allowed
	w.Public[2].DisclosedAt = timestamp(instant.Add(time.Second))
	if _, err := o.probe(t.Context(), w, probeBudget, read); err == nil || calls != 0 {
		t.Error("queried registry before checking a later entry")
	}
}

func TestProbeStopsWithoutPartialFingerprint(t *testing.T) {
	w, _ := feedExample(t)
	for _, tc := range []struct {
		err    error
		status string
	}{
		{catalog.ErrRateLimited, "rate_limited"},
		{errors.New("upstream body"), "unavailable"},
	} {
		calls := 0
		read := func(context.Context, string, string) (catalog.Hint, error) {
			calls++
			return catalog.Hint{RetryAfter: 120}, tc.err
		}
		res, err := testOrigin().probe(t.Context(), w, probeBudget, read)
		if err != nil || calls != 1 || res != (Change{SchemaVersion: Schema, Status: tc.status, RetryAfter: 120}) {
			t.Errorf("bad failure report %v %v, %d requests", res, err, calls)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err = testOrigin().probe(ctx, w, probeBudget, read); !errors.Is(err, context.Canceled) || calls != 1 {
			t.Error("ignored caller cancellation")
		}
	}
}

func TestAbsentNameDoesNotHideAnotherPublication(t *testing.T) {
	w, _ := feedExample(t)
	missing := true
	var tag byte
	get := func() Change {
		t.Helper()
		calls := 0
		got, err := testOrigin().probe(t.Context(), w, probeBudget, func(_ context.Context, _, name string) (catalog.Hint, error) {
			calls++
			if name == launcher && missing {
				return catalog.Hint{}, catalog.ErrUnlisted
			}
			return catalog.Hint{Validator: [32]byte{tag}}, nil
		})
		if err != nil || calls != 2 || got.Status != "observed" || !sha256Hex.MatchString(got.Fingerprint) {
			t.Fatalf("absent name stopped detection %v %d %v", got, calls, err)
		}
		if missing && got.NotListed != 1 || !missing && got.NotListed != 0 {
			t.Fatal("incorrect missing name count")
		}
		return got
	}
	first := get()
	tag++
	second := get()
	missing = false
	if first.Fingerprint == second.Fingerprint || get().Fingerprint == second.Fingerprint {
		t.Fatal("missed a publication or reappearance")
	}
}

func TestProbeBatchBudgetIsNotAPartialResult(t *testing.T) {
	w, _ := feedExample(t)
	res, err := testOrigin().probe(t.Context(), w, 0, func(ctx context.Context, _, _ string) (catalog.Hint, error) {
		return catalog.Hint{}, ctx.Err()
	})
	if err != nil || res != (Change{SchemaVersion: Schema, Status: "unavailable", Reason: "batch_timeout"}) {
		t.Fatal(res, err)
	}
}

func TestOfflineFailureSupersedesSuccess(t *testing.T) {
	o, w := launcherOrigin(), launcherWatch()
	previous, err := o.Collect(t.Context(), w)
	if err != nil || previous.Counts().Observed != 2 {
		t.Fatal("missing initial success", err)
	}
	o.Lookup, o.LookupOptionals, o.Signals = nil, nil, nil
	w.Public[0].DisclosedAt = timestamp(instant)
	down, err := o.Unavailable(w)
	if err != nil || !down.Matches(w) || down.Counts().Observed != 0 || down.Results[1].Gap != noParent ||
		down.Results[0].Gap != "release_unavailable_or_unverified" || down.Validate(instant.Add(Lifetime), allowed) == nil {
		t.Fatalf("failure report not scoped, empty and expiring %v %v", down, err)
	}
	pub, priv := testKey(t)
	signed, err := Sign(down, w, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	old := seal(t, at(previous, instant.Add(-time.Hour), time.Minute), priv)
	body, err := canonical(down)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Newest(feed(signed, old), launcherWatch(), pub, platform, instant, allowed)
	if err != nil || v.Digest() != Digest(body) || v.snapshot.Counts().Observed != 0 {
		t.Fatal("outage masked by older success", err)
	}
}

// The same registry validator can stand for distinct package names. Keep
// both the position and the distinction between presence and absence.
func TestProbeAbsenceIsBoundToTheName(t *testing.T) {
	w, _ := feedExample(t)
	fingerprint := func(absent string) string {
		t.Helper()
		change, err := testOrigin().probe(t.Context(), w, probeBudget, func(_ context.Context, _, name string) (catalog.Hint, error) {
			if name == absent {
				return catalog.Hint{}, catalog.ErrUnlisted
			}
			return catalog.Hint{}, nil
		})
		if err != nil || change.NotListed != 1 || change.Status != "observed" {
			t.Fatalf("probe = %#v, %v", change, err)
		}
		return change.Fingerprint
	}
	if fingerprint(w.Public[0].Name) == fingerprint(w.Public[1].Name) {
		t.Error("moving an absence between names did not trigger a new collection")
	}
}
