package cidelta

import (
	"sort"
	"strings"
)

type aliasUF struct {
	parent map[string]string
}

func newAliasUF() *aliasUF {
	return &aliasUF{parent: map[string]string{}}
}

func (u *aliasUF) add(id string) string {
	key := strings.ToUpper(id)
	if _, ok := u.parent[key]; !ok {
		u.parent[key] = key
	}
	return key
}

func (u *aliasUF) find(key string) string {
	root := key
	for u.parent[root] != root {
		root = u.parent[root]
	}
	for u.parent[key] != root {
		next := u.parent[key]
		u.parent[key] = root
		key = next
	}
	return root
}

func (u *aliasUF) union(a, b string) {
	ra := u.find(u.add(a))
	rb := u.find(u.add(b))
	if ra == rb {
		return
	}
	if ra < rb {
		u.parent[rb] = ra
	} else {
		u.parent[ra] = rb
	}
}

func (u *aliasUF) addHit(hit AdvisoryHit) {
	u.add(hit.ID)
	for _, alias := range hit.Aliases {
		u.union(hit.ID, alias)
	}
}

func allAdvisories(r *IdentityReading) []AdvisoryHit {
	if r == nil {
		return nil
	}
	out := make([]AdvisoryHit, 0, len(r.Signals.OSV.Advisories)+len(r.Signals.Grype.Advisories))
	out = append(out, r.Signals.OSV.Advisories...)
	out = append(out, r.Signals.Grype.Advisories...)
	return out
}

func advisoriesComplete(r *IdentityReading) bool {
	return r != nil && r.Signals.OSV.Status == CoverageComplete && r.Signals.Grype.Status == CoverageComplete
}

func classRepresentatives(hits []AdvisoryHit, uf *aliasUF) map[string]string {
	rep := make(map[string]string, len(hits))
	for _, hit := range hits {
		root := uf.find(strings.ToUpper(hit.ID))
		if cur, ok := rep[root]; !ok || hit.ID < cur {
			rep[root] = hit.ID
		}
	}
	return rep
}

type advisoryDeltaInput struct {
	hasSameNamePred               bool
	versionChanged                bool
	snapshotComparable            bool
	candReading                   *IdentityReading
	predReading                   *IdentityReading
	beforeSameNameCount           int
	beforeSameNameReadings        []*IdentityReading
	beforeSameNameAllComplete     bool
	afterOtherSameNameAllComplete bool
	afterOtherReadings            []*IdentityReading
}

type advisoryDeltaResult struct {
	fixed      []string
	introduced []string
	remaining  []string
	candidate  []string
	reasons    []string
	hasAdverse bool
	hasMalware bool
}

func computeAdvisoryDelta(in advisoryDeltaInput) advisoryDeltaResult {
	res := advisoryDeltaResult{
		fixed:      []string{},
		introduced: []string{},
		remaining:  []string{},
		candidate:  []string{},
		reasons:    []string{},
	}

	uf := newAliasUF()
	candHits := allAdvisories(in.candReading)
	for _, h := range candHits {
		uf.addHit(h)
		if h.Malware {
			res.hasMalware = true
		}
	}

	var predHits []AdvisoryHit
	if in.hasSameNamePred {
		predHits = allAdvisories(in.predReading)
		for _, h := range predHits {
			uf.addHit(h)
		}
	} else {
		for _, r := range in.beforeSameNameReadings {
			for _, h := range allAdvisories(r) {
				uf.addHit(h)
				predHits = append(predHits, h)
			}
		}
	}

	var afterOtherHits []AdvisoryHit
	for _, r := range in.afterOtherReadings {
		for _, h := range allAdvisories(r) {
			uf.addHit(h)
			afterOtherHits = append(afterOtherHits, h)
		}
	}

	candClasses := classRepresentatives(candHits, uf)
	beforeClasses := classRepresentatives(predHits, uf)
	afterOtherClasses := classRepresentatives(afterOtherHits, uf)

	for _, id := range candClasses {
		res.candidate = append(res.candidate, id)
	}
	sort.Strings(res.candidate)

	if len(res.candidate) > 0 {
		res.hasAdverse = true
	}

	candComplete := advisoriesComplete(in.candReading)

	if !in.hasSameNamePred {
		// Newly added occurrence or replaced package name: never credited with fixes.
		if in.beforeSameNameCount == 0 {
			// Package was absent from baseline: every candidate advisory is introduced.
			res.introduced = append(res.introduced, res.candidate...)
			return res
		}
		if in.snapshotComparable && candComplete && in.beforeSameNameAllComplete {
			for root, id := range candClasses {
				if _, existed := beforeClasses[root]; existed {
					res.remaining = append(res.remaining, id)
				} else {
					res.introduced = append(res.introduced, id)
				}
			}
			sort.Strings(res.remaining)
			sort.Strings(res.introduced)
		} else if len(res.candidate) > 0 {
			res.reasons = append(res.reasons, "incomplete_advisory_comparison")
		}
		return res
	}

	// Same-name predecessor exists at this occurrence.
	predComplete := advisoriesComplete(in.predReading)
	comparablePair := in.snapshotComparable && predComplete && candComplete

	if !comparablePair {
		if !in.snapshotComparable {
			res.reasons = append(res.reasons, "advisory_snapshot_mismatch")
		} else {
			res.reasons = append(res.reasons, "incomplete_advisory_comparison")
		}
		return res
	}

	// Comparable pair: classify remaining vs introduced on this occurrence.
	for root, id := range candClasses {
		if _, existed := beforeClasses[root]; existed {
			res.remaining = append(res.remaining, id)
		} else {
			res.introduced = append(res.introduced, id)
		}
	}

	// Fixes require version change + complete comparable coverage on every other
	// occurrence of the same package name in head + disappearance from all
	// occurrences in head.
	if in.versionChanged {
		if !in.afterOtherSameNameAllComplete {
			if len(beforeClasses) > 0 {
				res.reasons = append(res.reasons, "other_occurrence_unmeasured")
			}
		} else {
			otherStillAffected := false
			for root, oldID := range beforeClasses {
				if _, stillOnCand := candClasses[root]; stillOnCand {
					continue
				}
				if _, stillElsewhere := afterOtherClasses[root]; stillElsewhere {
					otherStillAffected = true
					res.remaining = append(res.remaining, oldID)
					continue
				}
				res.fixed = append(res.fixed, oldID)
			}
			if otherStillAffected {
				res.reasons = append(res.reasons, "other_occurrence_still_affected")
			}
		}
	}

	sort.Strings(res.fixed)
	sort.Strings(res.introduced)
	res.remaining = dedupSorted(res.remaining)
	res.reasons = dedupSorted(res.reasons)
	return res
}

func dedupSorted(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	sort.Strings(items)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if len(out) == 0 || out[len(out)-1] != item {
			out = append(out, item)
		}
	}
	return out
}
