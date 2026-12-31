package reuse

import (
	"bytes"
	"encoding/json"
	"errors"
)

// ProjectNPMOmissions predicts optional absences for an offline plan. Only
// a measured absence at the same path with an unchanged optional lock entry
// or a still-omitted physical parent can carry forward. A service measurement
// always replaces this forecast.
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
	legacy := profile == ProductionLegacyPeers
	var devGraph map[*npmPackage]bool
	if profile != "" {
		var roots []*npmPackage
		for name := range root.development {
			if dep := root.find(name); dep != nil {
				roots = append(roots, dep)
			}
		}
		devGraph = npmReachable(legacy, roots...)
	}
	omitted := map[string]bool{}
	underOmittedParent := map[*npmPackage]bool{}
	queue := []*npmPackage{root}
	for _, n := range packages {
		if profile != "" && n.dev {
			if !devGraph[n] {
				return nil, errors.New("unreachable_development_package")
			}
			continue
		}
		if absent[n.key] && (n.optionalOnly || n.devOptional) {
			switch {
			case unchangedEntry(previous[n.key], n.entry):
				omitted[n.key] = true
				continue
			case omitted[n.parent.key]:
				// A lock update may bump a nested copy even though its
				// optional parent remains absent from this installation.
				underOmittedParent[n] = true
				omitted[n.key] = true
				continue
			}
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
		if !n.required(legacy, require) {
			return nil, errors.New("inconsistent_npm_graph")
		}
		for _, child := range n.held {
			if underOmittedParent[child] {
				// This parent became required. Include changed children,
				// even those reached only through optional edges.
				require(child)
			}
		}
		if profile != "" {
			for name := range n.optional {
				if dep := n.find(name); dep != nil && dep.dev {
					return nil, errors.New("optional_runtime_package_marked_dev")
				}
			}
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
