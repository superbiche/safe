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
	// Alias is npm's local install name. Keep it out of watch drafts.
	Alias string `json:"-"`
	// Dev is the lockfile's own development-only flag for this location.
	Dev bool
	// Optional is npm's optional flag for this physical occurrence.
	Optional bool
}

func (o lockOccurrence) archive() Archive {
	return Archive{Path: o.Path, Name: o.Name, Alias: o.Alias, Version: o.Version, Source: o.SafeSource, Integrity: o.Integrity, Dev: o.Dev, Optional: o.Optional}
}

func (p parsedLockfile) attachDigests(measured map[Archive]string) {
	for path, o := range p.Occurrences {
		hash, ok := measured[o.archive()]
		if !ok || !sha256HexPattern.MatchString(hash) || o.structuralGap() != "missing_integrity" || !sameRevision(o) {
			continue
		}
		o.Integrity, o.HasIntegrity = "sha256:"+hash, true
		p.Occurrences[path] = o
		for i, other := range p.ByName[o.Name] {
			if other.Path == path {
				p.ByName[o.Name][i] = o
			}
		}
	}
}

// Archives exposes the inventory of the same strict parser used by Observe.
// Refuse layouts where the archive cannot account for all the package bytes.
// A missing integrity field stays missing for callers to report explicitly.
func Archives(raw []byte, ecosystem string) ([]Archive, error) {
	return archives(raw, ecosystem, false)
}

// DraftArchives also checks the Packagist marker. A GitHub distribution
// alone says nothing about whether a Composer name may be disclosed.
func DraftArchives(raw []byte, ecosystem string) ([]Archive, error) {
	return archives(raw, ecosystem, true)
}

// ComposerOccurrence keeps unsupported entries in a local comparison. A
// nonempty Gap forbids binding this occurrence to a public observation.
// Never derive a public watch from these names.
type ComposerOccurrence struct {
	Archive
	Gap string
}

func ComposerOccurrences(raw []byte) ([]ComposerOccurrence, error) {
	parsed, _, why := parseLockfile(raw, "project", EcosystemComposer, nil)
	if why != "" {
		return nil, errors.New(why)
	}
	result := make([]ComposerOccurrence, 0, len(parsed.Occurrences))
	for _, o := range parsed.Occurrences {
		result = append(result, ComposerOccurrence{o.archive(), archiveGap(o, EcosystemComposer)})
	}
	slices.SortFunc(result, func(a, b ComposerOccurrence) int { return strings.Compare(a.Path, b.Path) })
	return result, nil
}

func archiveGap(o lockOccurrence, ecosystem string) string {
	if reason := o.structuralGap(); reason != "" && reason != "missing_integrity" {
		return reason
	}
	if ecosystem == EcosystemComposer && !sameRevision(o) {
		return "unbound_composer_source"
	}
	return ""
}

func archives(raw []byte, ecosystem string, draft bool) ([]Archive, error) {
	parsed, _, why := parseLockfile(raw, "project", ecosystem, nil)
	if why != "" {
		return nil, errors.New(why)
	}
	if len(parsed.Locals) != 0 {
		return nil, errors.New("unsupported_workspace_layout")
	}
	result := make([]Archive, 0, len(parsed.Occurrences))
	for _, o := range parsed.Occurrences {
		if reason := archiveGap(o, ecosystem); reason != "" {
			return nil, errors.New(reason)
		}
		if draft && ecosystem == EcosystemComposer && !o.packagist {
			return nil, errors.New("unconfirmed_composer_registry")
		}
		result = append(result, o.archive())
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
