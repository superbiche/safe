package reuse

import (
	"bytes"
	"encoding/json"
	"errors"
)

// ProjectNPMOmissions predicts optional absences for an offline plan. Only
// a measured absence at the same path with an unchanged optional lock entry
// can carry forward. A real service measurement always replaces this forecast.
// This does not authorize an install or reduce full-lock evidence coverage.
func ProjectNPMOmissions(base, head []byte, profile string, absent map[string]bool) (map[string]bool, error) {
	if profile == "" && len(absent) == 0 {
		return nil, nil
	}
	var previous map[string]json.RawMessage
	if len(absent) != 0 {
		if err := exactMembers(base, map[string]any{"packages": &previous}); err != nil {
			return nil, err
		}
	}
	root, packages, err := lockedNPM(head)
	if err != nil {
		return nil, err
	}
	omitted := map[string]bool{}
	queue := []*npmPackage{root}
	for _, n := range packages {
		if profile != "" && n.dev {
			continue
		}
		if absent[n.key] && (n.optionalOnly || n.devOptional) && unchangedEntry(previous[n.key], n.entry) {
			omitted[n.key] = true
			continue
		}
		n.present = true
		queue = append(queue, n)
	}
	// Inspect every expected package, including installed optional parents.
	// An update can require a previously omitted path without changing the
	// child's own metadata. Follow such edges transitively, even through cycles.
	require := func(to *npmPackage) bool {
		if profile != "" && to.dev {
			return false
		}
		if !to.present {
			delete(omitted, to.key)
			to.present = true
			queue = append(queue, to)
		}
		return true
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if !n.required(profile == ProductionLegacyPeers, require) {
			return nil, errors.New("inconsistent_npm_graph")
		}
	}
	return omitted, nil
}

// Preserve every field, including platform constraints and unknown metadata.
// Reformatting the file alone does not affect a selection.
func unchangedEntry(old, candidate json.RawMessage) bool {
	if bytes.Equal(old, candidate) {
		return true
	}
	var a, b bytes.Buffer
	return json.Compact(&a, old) == nil && json.Compact(&b, candidate) == nil && bytes.Equal(a.Bytes(), b.Bytes())
}
