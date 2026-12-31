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

func (c *ComposerSubset) entries(side int, raw []byte, byID map[projectlane.Identity]Result, blocked LocalBlock) ([]cidelta.Archive, error) {
	entries, err := cidelta.ComposerOccurrences(raw)
	if err != nil {
		return nil, err
	}
	c.Locked[side] = len(entries)
	var matched []cidelta.Archive
	for _, entry := range entries {
		key := projectlane.Identity{Name: entry.Name, Version: entry.Version}
		r, ok := byID[key]
		if !ok {
			local, err := blocked(cidelta.EcosystemComposer, entry.Name)
			if err != nil {
				return nil, errors.New("local_blocklist_unreadable")
			}
			c.LocalBlock = c.LocalBlock || local
			c.Uncovered[side]++
			continue
		}
		// An archive with the same name/version at a path or other
		// unbound origin must never inherit the public advisory reading.
		if entry.Gap != "" {
			return nil, errors.New(entry.Gap)
		}
		if r.Signals.Packagist == nil {
			return nil, errors.New("packagist_observation_required")
		}
		if side == 0 {
			c.Base = append(c.Base, *r.Artifact)
		}
		matched = append(matched, entry.Archive)
	}
	return matched, nil
}
