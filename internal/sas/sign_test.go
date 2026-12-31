package sas

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

var instant = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

const platform = "linux/amd64"

func allowed(eco, name string) bool { return name != "private" && eco != "private" }

func testKey(t *testing.T) (ed25519.PublicKey, []byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sas")
	if err := Generate(dir); err != nil {
		t.Fatal(err)
	}
	if err := Generate(dir); err == nil {
		t.Fatal("overwrote a key directory")
	}
	read := func(name string) []byte {
		path := filepath.Join(dir, name)
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm()&0077 != 0 {
			t.Fatal("unprotected key")
		}
		key, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	pub, err := PublicKey(read("public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return pub, read("private.pem")
}

func clearSignals() cidelta.SignalReadings {
	a := cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: []cidelta.AdvisoryHit{}}
	return cidelta.SignalReadings{OSV: a, Grype: a, Socket: cidelta.SocketSignal{Status: cidelta.CoverageComplete, Finding: cidelta.SocketFindingClear, Reasons: []string{}}, Blocklist: cidelta.BlocklistSignal{Status: cidelta.CoverageComplete, Reasons: []string{}}}
}

func testOrigin() Origin {
	return Origin{
		Clock:  func() time.Time { return instant },
		Public: allowed,
		Lookup: func(_ context.Context, eco string, r Target, now time.Time) (Artifact, error) {
			if r.Name == "missing" {
				return Artifact{}, errors.New("do not disclose upstream errors")
			}
			if r.Version == "" {
				r.Version = "1.1.0"
			}
			name := r.Name[strings.LastIndex(r.Name, "/")+1:]
			url := "https://registry.npmjs.org/" + r.Name + "/-/" + name + "-" + r.Version + ".tgz"
			sri := "sha512-" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(r.Version[2])}, 64))
			if eco == "composer" {
				url = "https://api.github.com/repos/" + r.Name + "/zipball/" + strings.Repeat("a", 40)
				hash := sha1.Sum([]byte(url))
				sri = "shasum:" + hex.EncodeToString(hash[:])
			}
			return Artifact{Ecosystem: eco, Name: r.Name, Version: r.Version, Source: url, Integrity: sri, SHA256: Digest([]byte(url)), PublishedAt: timestamp(now.Add(-time.Hour))}, nil
		},
		Signals: func(_ context.Context, _ string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
			readings := make([]cidelta.SignalReadings, len(items))
			for i := range readings {
				readings[i] = clearSignals()
			}
			return readings, nil
		},
	}
}

func example(t *testing.T) (Watch, Snapshot) {
	t.Helper()
	w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{{Name: "@openai/codex", Priority: true}, {Name: "ordinary", Version: "1.0.0"}, {Name: "missing", DisclosedAt: timestamp(instant)}}}
	s, err := testOrigin().Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	return w, s
}

func TestDSSE(t *testing.T) {
	if got := string(pae("http://example.com/HelloWorld", []byte("hello world"))); got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatal(got)
	}
	pub, priv := testKey(t)
	w, s := example(t)
	raw, err := Sign(s, w, priv, instant, allowed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(raw, pub, platform, instant.Add(Lifetime-time.Second), allowed)
	if err != nil || v.KeyID() != Digest(pub) || v.snapshot.Results[2].Gap == "" {
		t.Fatal("valid signed document rejected or gap lost", err)
	}
	wrong, _ := testKey(t)
	bad := func(raw []byte, pub ed25519.PublicKey, arch string, now time.Time, public Public) {
		t.Helper()
		if _, err := Verify(raw, pub, arch, now, public); err == nil {
			t.Fatal("accepted unusable evidence")
		}
	}
	bad(raw, wrong, platform, instant, allowed)
	bad(raw, pub, "linux/arm64", instant, allowed)
	bad(raw, pub, platform, instant.Add(Lifetime), allowed)
	bad(raw, pub, platform, instant.Add(-time.Second), allowed)
	bad(raw, pub, platform, instant, func(string, string) bool { return false })
	bad(raw, nil, platform, instant, allowed)
	for _, change := range []func(*envelope){
		func(e *envelope) { e.Type = "application/json" },
		func(e *envelope) { e.Signatures[0].ID = Digest(wrong) },
		func(e *envelope) { e.Signatures = nil },
		func(e *envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) },
		func(e *envelope) { e.Signatures[0].Value = "" },
		func(e *envelope) { e.Payload = base64.StdEncoding.EncodeToString([]byte("{}")) },
		func(e *envelope) {
			s.Results[0].Artifact.SHA256 = Digest([]byte("other"))
			other, _ := canonical(s)
			e.Payload = base64.StdEncoding.EncodeToString(other)
		},
	} {
		var e envelope
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		change(&e)
		modified, _ := json.Marshal(e)
		bad(modified, pub, platform, instant, allowed)
	}
	for _, modified := range [][]byte{
		append([]byte(`{"payload":"","Payload":"",`), raw[1:]...),
		append([]byte(`{"install":true,`), raw[1:]...),
		append(bytes.Clone(raw), []byte(" {}")...),
		bytes.Replace(raw, []byte("payloadType"), []byte("PayloadType"), 1),
	} {
		bad(modified, pub, platform, instant, allowed)
	}
}

func TestSignerRejectsMismatchedData(t *testing.T) {
	_, priv := testKey(t)
	for why, change := range map[string]func(*Snapshot){
		"substitution":    func(s *Snapshot) { s.Results[0].Artifact.Name = "different" },
		"different watch": func(s *Snapshot) { s.Results[1].Request.Name = "different" },
		"digest":          func(s *Snapshot) { s.Results[0].Artifact.SHA256 = "missing" },
		"SRI":             func(s *Snapshot) { s.Results[0].Artifact.Integrity = "sha512-broken" },
		"origin":          func(s *Snapshot) { s.Results[1].Artifact.Source = "https://registry.example.org/foo" },
		"null findings":   func(s *Snapshot) { s.Results[1].Signals.OSV.Advisories = nil },
		"malware": func(s *Snapshot) {
			s.Results[1].Signals.Grype.Advisories = []cidelta.AdvisoryHit{{ID: "MAL-1", Severity: "high", Aliases: []string{}}}
		},
		"mixed gap":      func(s *Snapshot) { s.Results[1].Gap = "release_unavailable_or_unverified" },
		"unknown policy": func(s *Snapshot) { s.PolicyVersion = "other" },
		"extended age":   func(s *Snapshot) { s.ExpiresAt = timestamp(instant.Add(24 * time.Hour)) },
		"unpublished":    func(s *Snapshot) { s.Results[0].Artifact.PublishedAt = timestamp(instant.Add(time.Second)) },
	} {
		t.Run(why, func(t *testing.T) {
			w, s := example(t)
			change(&s)
			if _, err := Sign(s, w, priv, instant, allowed); err == nil {
				t.Fatal("signed invalid data")
			}
		})
	}
}

func TestNoLookupUntilEntireBatchPublic(t *testing.T) {
	var network atomic.Int32
	o := testOrigin()
	o.Lookup = func(context.Context, string, Target, time.Time) (Artifact, error) {
		network.Add(1)
		return Artifact{}, errors.New("unexpected lookup")
	}
	for _, target := range []Target{{Name: "private"}, {Name: "../escape"}, {Name: "a", Version: "latest"}, {Name: "a", DisclosedAt: timestamp(instant.Add(time.Hour))}, {Name: "normal"}} {
		w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "npm", Public: []Target{{Name: "normal"}, target}}
		if _, err := o.Collect(t.Context(), w); err == nil {
			t.Fatal("invalid batch collected")
		}
	}
	if network.Load() != 0 {
		t.Fatal("a request left the machine")
	}
}

func TestObserveBeforeAgeAndReportOutage(t *testing.T) {
	o := testOrigin()
	w, s := example(t)
	if s.Results[0].Artifact == nil || s.Results[0].Artifact.Version != "1.1.0" {
		t.Fatal("priority release lost")
	}
	w.Public = append(w.Public, Target{Name: "@openai/codex", Version: "1.1.0"}, Target{Name: "fix", AnnouncedFor: timestamp(instant.Add(time.Hour)), DisclosedAt: timestamp(instant)})
	o.Signals = func(_ context.Context, _ string, rows []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
		if len(rows) != 3 || rows[0].Name != "fix" || rows[1].Name != "@openai/codex" {
			t.Fatal("priority or deduplication lost")
		}
		return nil, errors.New("private upstream diagnostic")
	}
	s, err := o.Collect(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	if s.Results[1].Signals.OSV.Status != cidelta.CoverageMissing || s.Results[1].Signals.Socket.Finding != cidelta.SocketFindingNone {
		t.Fatal("empty score treated as clean")
	}
	raw, _ := canonical(s)
	if bytes.Contains(raw, []byte("upstream")) {
		t.Fatal("raw error leaked")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := o.Collect(ctx, w); !errors.Is(err, context.Canceled) {
		t.Fatal("interruption lost")
	}
}
