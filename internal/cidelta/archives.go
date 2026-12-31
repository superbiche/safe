package cidelta

import (
	"errors"
	"slices"
	"strings"
)

// Archive is a physical occurrence, including resident and removed entries.
// Its key is the location, never just the package name.
type Archive struct {
	Path, Name, Version, Source, Integrity string
}

// Archives exposes the inventory of the same strict parser used by Observe.
// Refuse layouts where the archive cannot account for all the package bytes.
// A missing integrity field stays missing for callers to report explicitly.
func Archives(raw []byte, ecosystem string) ([]Archive, error) {
	parsed, _, why := parseLockfile(raw, "project", ecosystem, nil)
	if why != "" {
		return nil, errors.New(why)
	}
	if len(parsed.Locals) != 0 {
		return nil, errors.New("unsupported_workspace_layout")
	}
	result := make([]Archive, 0, len(parsed.Occurrences))
	for _, o := range parsed.Occurrences {
		if reason := o.structuralGap(); reason != "" && reason != "missing_integrity" {
			return nil, errors.New(reason)
		}
		if ecosystem == EcosystemComposer && !sameRevision(o) {
			return nil, errors.New("unbound_composer_source")
		}
		result = append(result, Archive{Path: o.Path, Name: o.Name, Version: o.Version, Source: o.SafeSource, Integrity: o.Integrity})
	}
	slices.SortFunc(result, func(a, b Archive) int { return strings.Compare(a.Path, b.Path) })
	return result, nil
}

// A secondary source must not silently change where a Composer fallback
// would come from. Sas v1 covers pinned public GitHub zip distributions.
func sameRevision(o lockOccurrence) bool {
	path, ok := strings.CutPrefix(o.dist.URL, "https://api.github.com/repos/")
	repo, ref, found := strings.Cut(path, "/zipball/")
	if !ok || !found || o.dist.Type != "zip" || ref == "" || o.dist.Reference != "" && o.dist.Reference != ref {
		return false
	}
	if o.source == (composerRef{}) {
		return true
	}
	return o.source.Type == "git" && strings.TrimSuffix(o.source.URL, ".git") == "https://github.com/"+repo && o.source.Reference == ref
}
