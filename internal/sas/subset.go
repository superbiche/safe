package sas

import (
	"errors"
	"os"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

// ComposerSubset is a local observation of a mixed graph. The original
// locks stay intact. Uncovered counts include unchanged dependencies.
// The result cannot stand in for a deployment inventory.
type ComposerSubset struct {
	Binding
	Locked     [2]int
	Uncovered  [2]int
	Base       []Artifact
	LocalBlock bool
}

// CompareComposer checks every staged public identity appearing in either
// lock and retains gaps elsewhere. A caller must separately measure the
// installed copies listed in Base before inferring any resident finding.
func (v Verified) CompareComposer(base, head []byte, now time.Time, disclosedAt string, blocked LocalBlock, root *os.Root) (ComposerSubset, error) {
	var out ComposerSubset
	if v.snapshot.Ecosystem != cidelta.EcosystemComposer || root == nil {
		return out, errors.New("composer_archives_required")
	}
	b, err := v.bind(base, head, now, disclosedAt, blocked, root, cidelta.Deployment{}, &out)
	if err != nil {
		return out, err
	}
	// Keep the limited scope in the delta itself, even when the watch
	// happens to cover every name. This route cannot verify a service.
	b.Delta.Status = cidelta.StatusUnmeasured
	b.Delta.Reasons = append(b.Delta.Reasons, "partial_graph_scope")
	out.Binding = b
	return out, nil
}

// KnownComposerBlock reports a positive match even if binding could not
// start. A false result on this path conveys no evidence of a clean lock.
func KnownComposerBlock(base, head []byte, blocked LocalBlock) bool {
	if blocked == nil {
		return false
	}
	var partial ComposerSubset
	// The caller already has an incomplete result. Only a known block
	// from a readable inventory can change it.
	_, _ = partial.inspect([2][]byte{base, head}, blocked)
	return partial.LocalBlock
}

func (c *ComposerSubset) inspect(locks [2][]byte, blocked LocalBlock) ([2][]cidelta.ComposerOccurrence, error) {
	// Check both inventories before any archive can stop the comparison.
	// Local name blocks also apply to paths and uncovered dependencies.
	var inventories [2][]cidelta.ComposerOccurrence
	var gap error
	for side, raw := range locks {
		entries, err := cidelta.ComposerOccurrences(raw)
		if err != nil {
			if gap == nil {
				gap = err
			}
			continue
		}
		inventories[side] = entries
		c.Locked[side] = len(entries)
		for _, entry := range entries {
			hit, err := blocked(cidelta.EcosystemComposer, entry.Name)
			if err != nil {
				gap = errors.New("local_blocklist_unreadable")
			}
			c.LocalBlock = c.LocalBlock || hit
		}
	}
	return inventories, gap
}

func (c *ComposerSubset) entries(locks [2][]byte, byID map[projectlane.Identity]Result, blocked LocalBlock) ([2][]cidelta.Archive, error) {
	var matched [2][]cidelta.Archive
	inventories, gap := c.inspect(locks, blocked)
	if gap != nil {
		return matched, gap
	}
	for side, entries := range inventories {
		for _, entry := range entries {
			r, ok := byID[projectlane.Identity{Name: entry.Name, Version: entry.Version}]
			if !ok {
				c.Uncovered[side]++
				continue
			}
			// A path or foreign source cannot inherit the public reading.
			if entry.Gap != "" {
				return matched, errors.New(entry.Gap)
			}
			if r.Signals.Packagist == nil {
				return matched, errors.New("packagist_observation_required")
			}
			if side == 0 {
				c.Base = append(c.Base, *r.Artifact)
			}
			matched[side] = append(matched[side], entry.Archive)
		}
	}
	return matched, nil
}
