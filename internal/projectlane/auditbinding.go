package projectlane

import "github.com/superbiche/safe/internal/lockdiff"

// ReasonRegistryMoved: the entry names a registry the public audit does not read, and a hash the lockfile the command starts
// from does not record for the same name and version.
const ReasonRegistryMoved = "registry_moved"

// unaudited says why the audit of a registry entry's name and version does not speak for what npm would fetch for it, ""
// when it does (ticket 2563). The audit reads the public registry's package of that name and version; the entry says where
// npm goes and which hash it accepts. It is the rule of the older routes (npm dedupe and prune, lockfile-only commands
// with the lane off), on one entry the command introduces or would fetch:
//
//   - the entry carries a hash npm can compare: with none, or one npm drops as unreadable, any bytes are accepted;
//   - on the public registry it names the canonical tarball of that name and version, as everywhere in this package;
//   - on another registry of npm's configuration, whose layout is its own (a mirror under a path, a forge), a name and
//     version the project's lockfile already records keeps the hash recorded for it: the same bytes from another host are
//     what was judged, other bytes under the same name are not. recorded holds those hashes; it is nil when the lockfile
//     does not hold that name and version, and empty when it holds it with no hash, which vouches for none.
func unaudited(name, version, resolved, integrity string, recorded map[string]bool) string {
	switch {
	case !validPackageName(name) || !validVersion(version):
		return ReasonIdentityInvalid
	case integrity == "":
		return ReasonIntegrityMissing
	case !validIntegrity(integrity):
		return ReasonIntegrityMalformed
	case hostOf(resolved) == DefaultRegistryHost:
		if !canonicalTarball(resolved, name, version, map[string]struct{}{DefaultRegistryHost: {}}) {
			return ReasonOriginNotCanonical
		}
	case recorded != nil && !recorded[integrity]:
		return ReasonRegistryMoved
	}
	return ""
}

// MarkUnaudited fills Unbound on every registry artifact a difference introduces. before is what the lockfile the command
// starts from holds.
func MarkUnaudited(diff *lockdiff.Diff, before []lockdiff.Package) {
	recorded := map[Identity]map[string]bool{}
	for _, pkg := range before {
		identity := Identity{Name: pkg.Name, Version: pkg.Version}
		if recorded[identity] == nil {
			recorded[identity] = map[string]bool{}
		}
		if pkg.Integrity != "" {
			recorded[identity][pkg.Integrity] = true
		}
	}
	for i := range diff.Added {
		if pkg := &diff.Added[i]; pkg.Source == KindRegistry {
			pkg.Unbound = unaudited(pkg.Name, pkg.Version, pkg.Resolved, pkg.Integrity, recorded[Identity{Name: pkg.Name, Version: pkg.Version}])
		}
	}
	for i := range diff.Changed {
		if pkg := &diff.Changed[i]; pkg.Source == KindRegistry {
			pkg.Unbound = unaudited(pkg.Name, pkg.To, pkg.Resolved, pkg.Integrity, recorded[Identity{Name: pkg.Name, Version: pkg.To}])
		}
	}
}

// MarkUnauditedCandidates is MarkUnaudited for what a command would fetch into a tree that lacks it. A candidate the command
// moves is in the difference as well, which holds it to the hash the lockfile recorded.
func MarkUnauditedCandidates(set *lockdiff.Candidates) {
	for i := range set.Candidates {
		if candidate := &set.Candidates[i]; candidate.Source == KindRegistry {
			candidate.Unbound = unaudited(candidate.Name, candidate.Version, candidate.Resolved, candidate.Integrity, nil)
		}
	}
}
