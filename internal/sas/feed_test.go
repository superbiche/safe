package sas

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"iter"
	"slices"
	"strings"
	"testing"
	"time"
)

// seal signs any canonical payload, including history and future or unknown
// policies that Sign rightly refuses at the test's clock.
func seal(t *testing.T, s Snapshot, privatePEM []byte) []byte {
	t.Helper()
	body, err := canonical(s)
	if err != nil {
		t.Fatal(err)
	}
	return sealBytes(t, body, privatePEM)
}

func sealBytes(t *testing.T, body, privatePEM []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(privatePEM)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv := key.(ed25519.PrivateKey)
	raw, err := json.Marshal(envelope{Type: payloadType, Payload: base64.StdEncoding.EncodeToString(body), Signatures: []signature{{
		ID: Digest(priv.Public().(ed25519.PublicKey)), Value: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pae(payloadType, body)))}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// feed yields every record from one reused buffer, as a bounded reader can.
func feed(records ...[]byte) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		var buffer []byte
		for _, raw := range records {
			clear(buffer)
			buffer = append(buffer[:0], raw...)
			if !yield(buffer, nil) {
				return
			}
		}
		clear(buffer)
	}
}

// at moves a whole batch. Its evaluation ends after the given duration.
func at(s Snapshot, started time.Time, took time.Duration) Snapshot {
	s.StartedAt, s.EvaluatedAt, s.ExpiresAt = timestamp(started), timestamp(started.Add(took)), timestamp(started.Add(Lifetime))
	s.Results = slices.Clone(s.Results)
	for i, r := range s.Results {
		if r.Artifact != nil {
			a := *r.Artifact
			a.PublishedAt = timestamp(started.Add(-time.Hour))
			s.Results[i].Artifact = &a
		}
	}
	return s
}

// outage is the same request list with no observed release.
func outage(s Snapshot) Snapshot {
	s.Results = slices.Clone(s.Results)
	for i, r := range s.Results {
		s.Results[i] = Result{Request: r.Request, Gap: "registry_or_archive_unavailable"}
	}
	return s
}

// feedExample has no disclosure time, which would bound how far a batch moves.
func feedExample(t *testing.T) (Watch, Snapshot) {
	t.Helper()
	w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{{Name: "@openai/codex", Priority: true}, {Name: "ordinary", Version: "1.0.0"}}}
	s, err := testOrigin().Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	return w, s
}

func permutations(records [][]byte) [][][]byte {
	if len(records) < 2 {
		return [][][]byte{slices.Clone(records)}
	}
	var all [][][]byte
	for i, first := range records {
		rest := slices.Delete(slices.Clone(records), i, i+1)
		for _, tail := range permutations(rest) {
			all = append(all, append([][]byte{first}, tail...))
		}
	}
	return all
}

func TestNewestSelection(t *testing.T) {
	pub, priv := testKey(t)
	w, s := feedExample(t)
	hour := func(n int) time.Time { return instant.Add(time.Duration(n) * time.Hour) }

	full := at(s, hour(-2), time.Minute)
	down := outage(at(s, hour(-1), time.Minute))
	longer := at(s, hour(-1), 2*time.Minute)
	expired := at(s, hour(-48), time.Minute)
	oldPolicy := expired
	oldPolicy.PolicyVersion = "public-archive-v0"
	future := at(s, hour(1), time.Minute)
	unfinished := at(s, instant.Add(-time.Minute), time.Hour)
	unknown := at(s, hour(-1), time.Minute)
	unknown.PolicyVersion = "public-archive-v2"

	// Authentic, and newer than everything else, but about something else.
	otherArch := at(s, instant, 0)
	otherArch.Platform = "linux/arm64"
	otherEco := at(s, instant, 0)
	otherEco.Ecosystem = "composer"
	otherVersion := at(s, instant, 0)
	otherVersion.Results[1].Request.Version = "1.0.1"
	otherPriority := at(s, instant, 0)
	otherPriority.Results[0].Request.Priority = false
	shorter := at(s, instant, 0)
	shorter.Results = shorter.Results[:1]
	reordered := at(s, instant, 0)
	slices.Reverse(reordered.Results)
	unreadableTimes := at(s, instant, 0)
	unreadableTimes.Results = shorter.Results
	unreadableTimes.StartedAt = "soon"
	unrelated := []Snapshot{otherArch, otherEco, otherVersion, otherPriority, shorter, reordered, unreadableTimes}

	const stale = "expired or inconsistent Sas observation times"
	for _, tc := range []struct {
		name    string
		records []Snapshot
		want    Snapshot
		err     string
	}{
		{name: "single", records: []Snapshot{full}, want: full},
		{name: "newer outage wins", records: []Snapshot{full, down}, want: down},
		{name: "later evaluation wins", records: []Snapshot{down, longer}, want: longer},
		{name: "start precedes evaluation", records: []Snapshot{at(s, hour(-3), 170*time.Minute), down}, want: down},
		{name: "identical retry", records: []Snapshot{full, down, down}, want: down},
		{name: "conflict", records: []Snapshot{full, down, at(s, hour(-1), time.Minute)}, err: ErrFeedConflict.Error()},
		{name: "conflict and retry", records: []Snapshot{down, at(s, hour(-1), time.Minute), down}, err: ErrFeedConflict.Error()},
		{name: "older conflict", records: []Snapshot{full, outage(full), down}, want: down},
		{name: "expired history", records: []Snapshot{expired, oldPolicy, full}, want: full},
		{name: "only expired", records: []Snapshot{expired}, err: stale},
		{name: "future", records: []Snapshot{full, future}, err: stale},
		{name: "evaluated in the future", records: []Snapshot{full, unfinished}, err: stale},
		{name: "unknown policy", records: []Snapshot{full, unknown}, err: "unsupported Sas policy"},
		{name: "no match", records: unrelated[:4], err: ErrFeedNoMatch.Error()},
		{name: "empty", err: ErrFeedNoMatch.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var records [][]byte
			for _, s := range tc.records {
				records = append(records, seal(t, s, priv))
			}
			for _, order := range permutations(records) {
				v, err := Newest(feed(order...), w, pub, platform, instant, allowed)
				if tc.err != "" {
					if err == nil || err.Error() != tc.err || v.digest != "" {
						t.Fatalf("got %v, want %q and no evidence", err, tc.err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				alone, err := Verify(seal(t, tc.want, priv), pub, platform, instant, allowed)
				if err != nil {
					t.Fatal(err)
				}
				started, evaluated := v.CollectionTimes()
				if v.Digest() != alone.Digest() || v.KeyID() != alone.KeyID() || started != tc.want.StartedAt || evaluated != tc.want.EvaluatedAt {
					t.Fatal("selected another observation than its standalone verification")
				}
				// The retained snapshot must survive the reused read buffer.
				if body, _ := canonical(v.snapshot); Digest(body) != v.Digest() {
					t.Fatal("the selected observation changed after its verification")
				}
			}
		})
	}
	for i, s := range unrelated {
		for _, order := range permutations([][]byte{seal(t, full, priv), seal(t, s, priv)}) {
			v, err := Newest(feed(order...), w, pub, platform, instant, allowed)
			if started, _ := v.CollectionTimes(); err != nil || started != full.StartedAt {
				t.Fatalf("unrelated observation %d took part: %v", i, err)
			}
		}
	}
	// The platform is an independent argument, not only a field of the watch.
	if _, err := Newest(feed(seal(t, full, priv)), w, pub, "linux/arm64", instant, allowed); !errors.Is(err, ErrFeedNoMatch) {
		t.Fatal(err)
	}
}

func TestNewestExpiresExactly(t *testing.T) {
	pub, priv := testKey(t)
	w, s := feedExample(t)
	records := feed(seal(t, s, priv))
	if _, err := Newest(records, w, pub, platform, instant.Add(Lifetime-time.Second), allowed); err != nil {
		t.Fatal(err)
	}
	if _, err := Newest(records, w, pub, platform, instant.Add(Lifetime), allowed); err == nil {
		t.Fatal("used an expired observation")
	}
}

func TestNewestRejectsWholeFeed(t *testing.T) {
	pub, priv := testKey(t)
	otherPub, otherPriv := testKey(t)
	w, s := feedExample(t)
	good := seal(t, s, priv)
	old := at(s, instant.Add(-48*time.Hour), time.Minute)
	unrelated := s
	unrelated.Platform = "linux/arm64"
	badTimes := old
	badTimes.EvaluatedAt = "2026-12-28T10:00:00+00:00"

	var forged envelope
	if err := json.Unmarshal(good, &forged); err != nil {
		t.Fatal(err)
	}
	body, _ := canonical(old)
	forged.Payload = base64.StdEncoding.EncodeToString(body)
	tampered, _ := json.Marshal(forged)
	noncanonical := append([]byte(" "), body...)

	for name, tc := range map[string]struct {
		raw  []byte
		want error
	}{
		"empty":                {nil, errFeedRecord},
		"truncated":            {good[:len(good)-1], errFeedRecord},
		"tampered":             {tampered, errFeedRecord},
		"foreign signer":       {seal(t, old, otherPriv), errFeedRecord},
		"foreign, unrelated":   {seal(t, unrelated, otherPriv), errFeedRecord},
		"noncanonical":         {sealBytes(t, noncanonical, priv), errFeedRecord},
		"unknown schema":       {sealBytes(t, []byte(`{"private":"name"}`), priv), errFeedRecord},
		"invalid time, signed": {seal(t, badTimes, priv), errFeedTimes},
	} {
		t.Run(name, func(t *testing.T) {
			for _, order := range [][][]byte{{good, tc.raw}, {tc.raw, good}, {good, tc.raw, good}} {
				v, err := Newest(feed(order...), w, pub, platform, instant, allowed)
				if !errors.Is(err, tc.want) || v.digest != "" {
					t.Fatalf("got %v, want %v and no evidence", err, tc.want)
				}
			}
		})
	}
	for _, key := range []ed25519.PublicKey{nil, otherPub} {
		if _, err := Newest(feed(good), w, key, platform, instant, allowed); !errors.Is(err, errFeedRecord) {
			t.Fatal("accepted another key", err)
		}
	}
}

func TestNewestReadFailure(t *testing.T) {
	pub, priv := testKey(t)
	w, s := feedExample(t)
	good := seal(t, s, priv)
	for _, before := range []bool{true, false} {
		resumed := false
		records := func(yield func([]byte, error) bool) {
			if before && !yield(good, nil) {
				return
			}
			// Bytes that come with an error are not a record.
			if !yield(good, errors.New("open /private/path: denied")) {
				return
			}
			resumed = true
			yield(good, nil)
		}
		v, err := Newest(records, w, pub, platform, instant, allowed)
		if !errors.Is(err, errFeedRead) || strings.Contains(err.Error(), "private") || v.digest != "" || resumed {
			t.Fatal("read failure hidden, disclosed or ignored", err)
		}
	}
	if _, err := Newest(nil, w, pub, platform, instant, allowed); !errors.Is(err, errFeedRead) {
		t.Fatal("accepted a missing source", err)
	}
}

func TestNewestCurrentPrivatePolicy(t *testing.T) {
	pub, priv := testKey(t)
	w, s := feedExample(t)
	records := feed(seal(t, at(s, instant.Add(-time.Hour), time.Minute), priv), seal(t, s, priv))
	// The name was public at collection and has been protected since.
	protected := func(_, name string) bool { return name != "ordinary" }
	for _, public := range []Public{protected, nil} {
		v, err := Newest(records, w, pub, platform, instant, public)
		if err == nil || strings.Contains(err.Error(), "ordinary") || v.digest != "" {
			t.Fatal("protected name accepted or disclosed", err)
		}
	}
	// A protected name in another watch is history, not evidence in use.
	other := at(s, instant, 0)
	other.Results = other.Results[1:]
	only := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: w.Public[:1]}
	mine := at(s, instant, 0)
	mine.Results = mine.Results[:1]
	if _, err := Newest(feed(seal(t, other, priv), seal(t, mine, priv)), only, pub, platform, instant, protected); err != nil {
		t.Fatal(err)
	}
}

func TestNewestExposesOnlyAuthenticatedPositionsOnClockFailure(t *testing.T) {
	pub, priv := testKey(t)
	w, s := feedExample(t)
	future := at(s, instant.Add(time.Minute), time.Second)
	body := seal(t, future, priv)
	v, err := Newest(feed(body), w, pub, platform, instant, allowed)
	var declined *FeedTimeError
	if v.Digest() != "" || !errors.As(err, &declined) || !declined.Future || declined.StartedAt != future.StartedAt || declined.EvaluatedAt != future.EvaluatedAt {
		t.Fatal("clock error lacks a position or exposes evidence", err)
	}
	accepted, err := Verify(body, pub, platform, instant.Add(2*time.Minute), allowed)
	if err != nil || accepted.Digest() != declined.Digest {
		t.Fatal("wrong position", err)
	}
	badPolicy := future
	badPolicy.PolicyVersion = "unsupported"
	invalid := future
	invalid.ExpiresAt = timestamp(instant.Add(7 * time.Hour))
	for _, other := range []Snapshot{badPolicy, invalid} {
		if _, err := Newest(feed(seal(t, other, priv)), w, pub, platform, instant, allowed); err == nil || errors.As(err, &declined) {
			t.Fatal("invalid contents advanced the position", err)
		}
	}
	for _, records := range [][][]byte{{body, []byte("malformed")}, {body, seal(t, outage(future), priv)}} {
		if _, err := Newest(feed(records...), w, pub, platform, instant, allowed); err == nil || errors.As(err, &declined) {
			t.Fatal("invalid or conflicting feed advanced the position", err)
		}
	}
	if _, err := Newest(feed(body), w, pub, platform, instant, func(string, string) bool { return false }); err == nil || errors.As(err, &declined) {
		t.Fatal("protected name advanced the position", err)
	}
}

func TestNewestAuthenticatesButDoesNotPinTheNotice(t *testing.T) {
	pub, priv := testKey(t)
	w, s := feedExample(t)
	old := at(s, instant.Add(-time.Hour), 0)
	newer := at(s, instant, 0)
	newer.Results[1].Request.DisclosedAt = newer.StartedAt
	newer.Results[1].Request.AnnouncedFor = timestamp(instant.Add(time.Hour))
	// The signer must still attest to both times on this exact request.
	if _, err := Sign(newer, w, priv, instant, allowed); err == nil {
		t.Fatal("origin accepted a different notice")
	}
	correct := w
	correct.Public = slices.Clone(w.Public)
	correct.Public[1] = newer.Results[1].Request
	body, err := Sign(newer, correct, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	for _, local := range []Watch{w, correct} {
		got, err := Newest(feed(body, seal(t, old, priv)), local, pub, platform, instant, allowed)
		if err != nil || got.snapshot.Results[1].Request != newer.Results[1].Request {
			t.Fatal("dropped or rewrote signed dates", err)
		}
	}
	// A local disclosure constrains the collection start, even if the
	// origin finished evaluating the earlier observation after disclosure.
	spanning := at(s, instant.Add(-time.Second), time.Second)
	var position *FeedTimeError
	got, err := Newest(feed(seal(t, spanning, priv)), correct, pub, platform, instant, allowed)
	if got.Digest() != "" || !errors.Is(err, ErrFeedBeforeDisclosure) || !errors.As(err, &position) || position.StartedAt != spanning.StartedAt {
		t.Fatal("lost the position of a pre-disclosure observation or returned its evidence", err)
	}
	if _, err := Newest(feed(body, seal(t, at(s, instant, 0), priv)), w, pub, platform, instant, allowed); !errors.Is(err, ErrFeedConflict) {
		t.Fatal("different notices at identical signed times were not a conflict", err)
	}
	for _, bad := range []string{"soon", timestamp(instant.Add(time.Second))} {
		broken := at(s, instant, 0)
		broken.Results[1].Request.DisclosedAt = bad
		got, err := Newest(feed(seal(t, old, priv), seal(t, broken, priv)), w, pub, platform, instant, allowed)
		if err == nil || got.Digest() != "" || errors.As(err, &position) {
			t.Fatal("invalid origin date admitted evidence or advanced history", err)
		}
	}
	if correct.Public[1] != newer.Results[1].Request || w.Public[1].DisclosedAt != "" {
		t.Fatal("changed the caller's watch")
	}
}
