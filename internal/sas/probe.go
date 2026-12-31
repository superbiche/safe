package sas

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/superbiche/safe/internal/sas/catalog"
)

// Change is an unsigned hint to the producer, never an input to a consumer.
// A probe failure must not be interpreted as an unchanged registry.
type Change struct {
	SchemaVersion int    `json:"schema_version"`
	Status        string `json:"status"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	RetryAfter    int    `json:"retry_after_seconds,omitempty"`
}

func (o Origin) Probe(ctx context.Context, w Watch) (Change, error) {
	return o.probe(ctx, w, catalog.Probe)
}

func (o Origin) probe(ctx context.Context, w Watch, read func(context.Context, string, string) (catalog.Hint, error)) (Change, error) {
	// Validate the entire list, including any install aliases, before
	// contacting the first public registry.
	if err := w.Check(o.Clock(), o.Public); err != nil {
		return Change{}, err
	}
	batch, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(w); err != nil {
		return Change{}, err
	}
	seen := map[string]bool{}
	for _, target := range w.Public {
		if seen[target.Name] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return Change{}, err
		}
		seen[target.Name] = true
		hint, err := read(batch, w.Ecosystem, target.Name)
		if ctx.Err() != nil {
			return Change{}, ctx.Err()
		}
		if err != nil || batch.Err() != nil {
			status := "unavailable"
			if errors.Is(err, catalog.ErrRateLimited) {
				status = "rate_limited"
			}
			return Change{SchemaVersion: Schema, Status: status, RetryAfter: hint.RetryAfter}, nil
		}
		h.Write(hint.Validator[:])
	}
	return Change{SchemaVersion: Schema, Status: "observed", Fingerprint: hex.EncodeToString(h.Sum(nil))}, nil
}

// Unavailable records that the producer could not obtain a usable batch,
// e.g. the collector did not start. No previous archive, signal or timestamp
// is copied. The same offline signer and verification rules apply.
func (o Origin) Unavailable(w Watch) (Snapshot, error) {
	start := o.Clock().UTC()
	s := Snapshot{SchemaVersion: w.SchemaVersion, PolicyVersion: Policy, Ecosystem: w.Ecosystem, Platform: w.Platform,
		StartedAt: timestamp(start), EvaluatedAt: timestamp(start), ExpiresAt: timestamp(start.Add(Lifetime))}
	for _, target := range w.Public {
		gap := "release_unavailable_or_unverified"
		if target.NPMOptionalOf != "" {
			gap = noParent
		}
		s.Results = append(s.Results, Result{Request: target, Gap: gap})
	}
	if err := s.Validate(start, o.Public); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}
