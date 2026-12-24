package projectlane

import (
	"testing"

	"github.com/superbiche/safe/internal/lockdiff"
)

// Ticket 2563: what the older routes audit is a name and a version; what npm fetches is a location and a hash.

const mirrorTarball = "https://registry.example.test/npm/p/-/p-1.0.0.tgz"

func registryPackage(version, resolved, integrity string) lockdiff.Package {
	return lockdiff.Package{Name: "p", Version: version, Source: KindRegistry, Integrity: integrity, Host: lockdiff.HostOf(resolved), Resolved: resolved}
}

func TestMarkUnauditedSaysWhenTheAuditDoesNotSpeakForTheEntry(t *testing.T) {
	public, known, other := tarball("p", "1.0.0"), integrityOf("p@1.0.0"), integrityOf("other bytes")
	recorded := []lockdiff.Package{registryPackage("1.0.0", public, known)}
	for name, tc := range map[string]struct {
		before []lockdiff.Package
		after  lockdiff.Package
		want   string
	}{
		"a new artifact at the public registry":                      {nil, registryPackage("1.0.0", public, known), ""},
		"another hash at the public registry, which npm holds it to": {recorded, registryPackage("1.0.0", public, other), ""},
		"the public registry's tarball of another package":           {recorded, registryPackage("1.0.0", tarball("evil", "1.0.0"), known), ReasonOriginNotCanonical},
		"the public registry's tarball of another version":           {recorded, registryPackage("1.0.0", tarball("p", "0.9.0"), other), ReasonOriginNotCanonical},
		"credentials in the public location":                         {recorded, registryPackage("1.0.0", "https://u:p@registry.npmjs.org/p/-/p-1.0.0.tgz", known), ReasonOriginNotCanonical},
		"moved to a mirror with the recorded hash":                   {recorded, registryPackage("1.0.0", mirrorTarball, known), ""},
		"moved to a mirror with another hash":                        {recorded, registryPackage("1.0.0", mirrorTarball, other), ReasonRegistryMoved},
		"moved to a mirror, no hash recorded for the version":        {[]lockdiff.Package{registryPackage("1.0.0", public, "")}, registryPackage("1.0.0", mirrorTarball, other), ReasonRegistryMoved},
		"another hash on the same mirror":                            {[]lockdiff.Package{registryPackage("1.0.0", mirrorTarball, known)}, registryPackage("1.0.0", mirrorTarball, other), ReasonRegistryMoved},
		"moved back to the public registry":                          {[]lockdiff.Package{registryPackage("1.0.0", mirrorTarball, other)}, registryPackage("1.0.0", public, known), ""},
		"a version the project did not have, on its registry":        {recorded, registryPackage("2.0.0", "https://registry.example.test/npm/p/-/p-2.0.0.tgz", other), ""},
		"no hash":                           {recorded, registryPackage("1.0.0", public, ""), ReasonIntegrityMissing},
		"no hash on a mirror":               {recorded, registryPackage("1.0.0", mirrorTarball, ""), ReasonIntegrityMissing},
		"a hash npm drops as unreadable":    {recorded, registryPackage("1.0.0", public, "md5000-AAAA"), ReasonIntegrityMalformed},
		"a version no registry serves":      {nil, registryPackage("1.0", public, known), ReasonIdentityInvalid},
		"an entry that is not a registry's": {nil, lockdiff.Package{Name: "p", Version: "1.0.0", Source: KindGit, Resolved: "git+https://h/p.git#1"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			diff := lockdiff.Compare(tc.before, []lockdiff.Package{tc.after})
			MarkUnaudited(&diff, tc.before)
			var got []string
			for _, pkg := range diff.Added {
				got = append(got, pkg.Unbound)
			}
			for _, change := range diff.Changed {
				got = append(got, change.Unbound)
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("unbound = %q, want %q (%+v)", got, tc.want, diff)
			}
		})
	}
}

func TestMarkUnauditedCandidatesHoldsWhatNpmWouldFetchToItsOwnEntry(t *testing.T) {
	candidate := func(resolved, integrity string) lockdiff.Candidate {
		return lockdiff.Candidate{Path: "node_modules/p", Name: "p", Version: "1.0.0", Source: KindRegistry, Integrity: integrity, Resolved: resolved}
	}
	set := lockdiff.Candidates{Candidates: []lockdiff.Candidate{
		candidate(tarball("p", "1.0.0"), integrityOf("p")),
		candidate(mirrorTarball, integrityOf("p")),
		candidate(tarball("evil", "1.0.0"), integrityOf("p")),
		candidate(mirrorTarball, ""),
	}}
	MarkUnauditedCandidates(&set)
	for i, want := range []string{"", "", ReasonOriginNotCanonical, ReasonIntegrityMissing} {
		if got := set.Candidates[i].Unbound; got != want {
			t.Errorf("candidate %d: unbound = %q, want %q", i, got, want)
		}
	}
}
