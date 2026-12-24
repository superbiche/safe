package lockdiff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadFixtures(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		want    []Package
		wantErr string
	}{
		{
			name:    "v2 extracts nested and scoped registry packages",
			fixture: "v2.json",
			want: []Package{
				{Name: "@scope/nested", Version: "2.0.0", Source: "unknown"},
				{Name: "left-pad", Version: "1.3.0", Source: "unknown"},
			},
		},
		{
			name:    "v3 skips workspace locals and links",
			fixture: "v3-workspaces.json",
			want: []Package{
				{Name: "@scope/registry", Version: "3.0.0", Source: "unknown"},
				{Name: "plain", Version: "4.0.0", Source: "unknown"},
			},
		},
		{
			// npm aliases ("foo": "npm:real-pkg@1") record the real registry
			// identity in .name; the audit must vouch for that identity,
			// never the alias path segment.
			name:    "aliased entry reports the real registry identity",
			fixture: "v3-alias.json",
			want: []Package{
				{Name: "plain", Version: "4.0.0", Source: "unknown"},
				{Name: "real-registry-pkg", Version: "1.2.3", Source: "registry", Integrity: "sha512-alias"},
			},
		},
		{
			name:    "source classes retain only registry aliases",
			fixture: "v3-sources.json",
			want: []Package{
				{Name: "file-alias", Version: "1.0.0", Source: "file", Integrity: "sha512-file"},
				{Name: "git-alias", Version: "1.0.0", Source: "git", Integrity: "sha512-git"},
				{Name: "real-registry", Version: "1.0.0", Source: "registry", Integrity: "sha512-registry"},
				{Name: "remote-alias", Version: "1.0.0", Source: "remote", Integrity: "sha512-remote"},
				{Name: "unknown", Version: "1.0.0", Source: "unknown"},
			},
		},
		{
			name:    "non-registry aliases keep their install-path name",
			fixture: "v3-nonregistry-alias.json",
			want: []Package{
				{Name: "alias", Version: "1.3.0", Source: "git", Integrity: "sha512-git"},
			},
		},
		{
			name:    "v1 is an exit-3 parse class",
			fixture: "malformed-v1.json",
			wantErr: "lockfileVersion 1",
		},
		{
			name:    "registry package missing version is an exit-3 parse class",
			fixture: "malformed-missing-version.json",
			wantErr: "missing a string version",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Load(filepath.Join("testdata", tt.fixture))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load() error = %v, want substring %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if got = withoutLocations(got); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Load() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

// withoutLocations leaves the identity and the class of what was loaded: where it comes from has its own test below.
func withoutLocations(packages []Package) []Package {
	out := append([]Package(nil), packages...)
	for i := range out {
		out[i].Host, out[i].Resolved = "", ""
	}
	return out
}

func TestLoadKeepsTheLocationAndPrintsItsHostAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	const lock = `{"lockfileVersion":3,"packages":{
	  "node_modules/a":{"version":"1.0.0","resolved":"https://user:s3cret@Registry.Example.Test/a/-/a-1.0.0.tgz?token=s3cret","integrity":"sha512-a"},
	  "node_modules/b":{"version":"1.0.0","resolved":"registry.npmjs.org/b/-/b-1.0.0.tgz","integrity":"sha512-b"},
	  "node_modules/c":{"version":"1.0.0"}
	}}`
	if err := os.WriteFile(path, []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadWithRegistryHosts(path, []string{"registry.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Name: "a", Version: "1.0.0", Source: "registry", Integrity: "sha512-a", Host: "registry.example.test", Resolved: "https://user:s3cret@Registry.Example.Test/a/-/a-1.0.0.tgz?token=s3cret"},
		{Name: "b", Version: "1.0.0", Source: "registry", Integrity: "sha512-b", Host: "registry.npmjs.org", Resolved: "registry.npmjs.org/b/-/b-1.0.0.tgz"},
		{Name: "c", Version: "1.0.0", Source: "unknown"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadWithRegistryHosts() = %#v, want %#v", got, want)
	}
	printed, err := json.Marshal(Compare(nil, got))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(printed), "s3cret") {
		t.Fatalf("the difference prints a credential of the lockfile: %s", printed)
	}
}

// Ticket 2563: an entry kept at one name and version is the same artifact only when npm would fetch the same bytes for it.
func TestCompareIsOnWhatNpmWouldFetchNotOnTheVersionAlone(t *testing.T) {
	at := func(resolved, integrity string) Package {
		return Package{Name: "p", Version: "1.0.0", Source: "registry", Integrity: integrity, Host: HostOf(resolved), Resolved: resolved}
	}
	const public, mirror = "https://registry.npmjs.org/p/-/p-1.0.0.tgz", "https://registry.example.test/p/-/p-1.0.0.tgz"
	kept := func(to Package) Diff {
		return Diff{Schema: 1, Added: []Package{}, Removed: []Package{}, Changed: []Change{{
			Name: "p", From: "1.0.0", To: "1.0.0", Source: "registry", Integrity: to.Integrity, Host: to.Host, Resolved: to.Resolved,
		}}}
	}
	same := Diff{Schema: 1, Added: []Package{}, Removed: []Package{}, Changed: []Change{}}
	for name, tc := range map[string]struct {
		before, after []Package
		want          Diff
	}{
		"the same location and hash":               {[]Package{at(public, "sha512-a")}, []Package{at(public, "sha512-a")}, same},
		"another registry with the same hash":      {[]Package{at(public, "sha512-a")}, []Package{at(mirror, "sha512-a")}, kept(at(mirror, "sha512-a"))},
		"another path on the same registry":        {[]Package{at(public, "sha512-a")}, []Package{at("https://registry.npmjs.org/q/-/q-1.0.0.tgz", "sha512-a")}, kept(at("https://registry.npmjs.org/q/-/q-1.0.0.tgz", "sha512-a"))},
		"another hash at the same location":        {[]Package{at(public, "sha512-a")}, []Package{at(public, "sha512-b")}, kept(at(public, "sha512-b"))},
		"the hash is gone":                         {[]Package{at(public, "sha512-a")}, []Package{at(public, "")}, kept(at(public, ""))},
		"no hash on either side":                   {[]Package{at(public, "")}, []Package{at(public, "")}, kept(at(public, ""))},
		"no hash on either side, another location": {[]Package{at(public, "")}, []Package{at(mirror, "")}, kept(at(mirror, ""))},
		"one of two occurrences moves": {[]Package{at(public, "sha512-a"), at(public, "sha512-a")}, []Package{at(public, "sha512-a"), at(mirror, "sha512-a")},
			kept(at(mirror, "sha512-a"))},
		"an occurrence is added elsewhere": {[]Package{at(public, "sha512-a")}, []Package{at(public, "sha512-a"), at(mirror, "sha512-b")},
			Diff{Schema: 1, Added: []Package{at(mirror, "sha512-b")}, Removed: []Package{}, Changed: []Change{}}},
		"entries that are not a registry's keep their own comparison": {
			[]Package{{Name: "g", Version: "1.0.0", Source: "git", Resolved: "git+ssh://git@h/g.git#1"}, {Name: "u", Version: "1.0.0", Source: "unknown"}},
			[]Package{{Name: "g", Version: "1.0.0", Source: "git", Resolved: "git+ssh://git@h/g.git#1"}, {Name: "u", Version: "1.0.0", Source: "unknown"}}, same},
		"a git entry at another commit": {
			[]Package{{Name: "g", Version: "1.0.0", Source: "git", Resolved: "git+ssh://git@h/g.git#1"}},
			[]Package{{Name: "g", Version: "1.0.0", Source: "git", Resolved: "git+ssh://git@h/g.git#2"}},
			Diff{Schema: 1, Added: []Package{}, Removed: []Package{}, Changed: []Change{{Name: "g", From: "1.0.0", To: "1.0.0", Source: "git", Resolved: "git+ssh://git@h/g.git#2"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Compare(tc.before, tc.after); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Compare() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestCompareFixtures(t *testing.T) {
	oldPackages, err := Load(filepath.Join("testdata", "diff-old.json"))
	if err != nil {
		t.Fatal(err)
	}
	newPackages, err := Load(filepath.Join("testdata", "diff-new.json"))
	if err != nil {
		t.Fatal(err)
	}

	want := Diff{
		Schema: 1,
		Added: []Package{
			{Name: "added", Version: "1.0.0", Source: "unknown"},
		},
		Removed: []Package{
			{Name: "removed", Version: "1.0.0", Source: "unknown"},
		},
		Changed: []Change{
			{Name: "changed", From: "1.0.0", To: "2.0.0", Source: "unknown"},
		},
	}
	if got := Compare(oldPackages, newPackages); !reflect.DeepEqual(got, want) {
		t.Fatalf("Compare() = %#v, want %#v", got, want)
	}
}

func TestComparePreservesAmbiguousMultiplicityAsAddedAndRemoved(t *testing.T) {
	got := Compare(
		[]Package{{Name: "duplicate", Version: "1.0.0", Source: "unknown"}, {Name: "duplicate", Version: "1.0.0", Source: "unknown"}},
		[]Package{{Name: "duplicate", Version: "2.0.0", Source: "unknown"}, {Name: "duplicate", Version: "2.0.0", Source: "unknown"}},
	)
	want := Diff{
		Schema: 1,
		Added: []Package{
			{Name: "duplicate", Version: "2.0.0", Source: "unknown"},
			{Name: "duplicate", Version: "2.0.0", Source: "unknown"},
		},
		Removed: []Package{
			{Name: "duplicate", Version: "1.0.0", Source: "unknown"},
			{Name: "duplicate", Version: "1.0.0", Source: "unknown"},
		},
		Changed: []Change{},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Compare() = %#v, want %#v", got, want)
	}
}

func TestCompareSourceAndIntegrityChangesAreVisible(t *testing.T) {
	oldPackages, err := Load(filepath.Join("testdata", "source-change-old.json"))
	if err != nil {
		t.Fatal(err)
	}
	newPackages, err := Load(filepath.Join("testdata", "source-change-new.json"))
	if err != nil {
		t.Fatal(err)
	}

	want := Diff{
		Schema:  1,
		Added:   []Package{},
		Removed: []Package{},
		Changed: []Change{{
			Name: "left-pad", From: "1.3.0", To: "1.3.0", Source: "git", Integrity: "sha512-git",
			Host: "example.invalid", Resolved: "git+https://example.invalid/left-pad.git#deadbeef",
		}},
	}
	if got := Compare(oldPackages, newPackages); !reflect.DeepEqual(got, want) {
		t.Fatalf("Compare() = %#v, want %#v", got, want)
	}
}

func TestLoadRegistryHostProvenance(t *testing.T) {
	path := filepath.Join("testdata", "v3-registry-hosts.json")
	tests := []struct {
		name  string
		hosts []string
		want  []Package
	}{
		{
			name:  "configured private registry matches case-insensitively",
			hosts: []string{"REGISTRY.EXAMPLE.TEST"},
			want: []Package{
				{Name: "evil-alias", Version: "1.3.0", Source: "remote", Integrity: "sha512-evil"},
				{Name: "real-npmjs", Version: "2.0.0", Source: "registry", Integrity: "sha512-npmjs"},
				{Name: "real-private", Version: "1.0.0", Source: "registry", Integrity: "sha512-private"},
			},
		},
		{
			name: "non-matching HTTP source remains remote while npmjs magic stays registry",
			want: []Package{
				{Name: "evil-alias", Version: "1.3.0", Source: "remote", Integrity: "sha512-evil"},
				{Name: "private-alias", Version: "1.0.0", Source: "remote", Integrity: "sha512-private"},
				{Name: "real-npmjs", Version: "2.0.0", Source: "registry", Integrity: "sha512-npmjs"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := LoadWithRegistryHosts(path, tt.hosts)
			if err != nil {
				t.Fatal(err)
			}
			if got = withoutLocations(got); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("LoadWithRegistryHosts() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestLoadRecordsKeepsTheFactsLoadEntriesDrops(t *testing.T) {
	file := writeLockfile(t, t.TempDir(), `{
	  "lockfileVersion": 3,
	  "packages": {
	    "": {"name": "root", "version": "1.0.0"},
	    "node_modules/alias": {"name": "real", "version": "2.0.0", "resolved": "https://registry.npmjs.org/real/-/real-2.0.0.tgz", "integrity": "sha512-x", "hasShrinkwrap": true},
	    "node_modules/p/node_modules/inner": {"version": "1.0.0", "inBundle": true},
	    "node_modules/linked": {"resolved": "packages/local", "link": true}
	  }
	}`)
	records, err := LoadRecords(file, nil)
	if err != nil {
		t.Fatalf("LoadRecords() error = %v", err)
	}
	want := []Record{
		{Path: "node_modules/alias", Name: "real", Alias: "alias", DeclaredName: "real", Version: "2.0.0",
			Resolved: "https://registry.npmjs.org/real/-/real-2.0.0.tgz", Integrity: "sha512-x", Source: "registry", HasShrinkwrap: true},
		{Path: "node_modules/linked", Link: true, LinkTarget: "packages/local"},
		{Path: "node_modules/p/node_modules/inner", Name: "inner", Version: "1.0.0", Source: "unknown", InBundle: true},
	}
	if !reflect.DeepEqual(records, want) {
		t.Fatalf("LoadRecords() = %#v, want %#v", records, want)
	}
}

func TestLoadEntriesIgnoresALinkResolvedThatIsNotAString(t *testing.T) {
	// The reify lane never reads a link's target. A reader it shares with the
	// project lane must keep accepting what it always accepted.
	file := writeLockfile(t, t.TempDir(), `{
	  "lockfileVersion": 3,
	  "packages": {
	    "": {"name": "root"},
	    "node_modules/linked": {"link": true, "resolved": 7},
	    "node_modules/plain": {"version": "1.0.0"}
	  }
	}`)
	entries, err := LoadEntries(file, nil)
	if err != nil {
		t.Fatalf("LoadEntries() error = %v, want the link accepted as before", err)
	}
	if len(entries) != 2 || !entries[0].Link || entries[0].Path != "node_modules/linked" {
		t.Fatalf("entries = %#v", entries)
	}
	records, err := LoadRecords(file, nil)
	if err != nil || !records[0].Link || records[0].LinkTarget != "" {
		t.Fatalf("LoadRecords() = %#v, %v", records, err)
	}
}

func TestLoadLocalPackagesReadsOnlyWhatALinkPointsAt(t *testing.T) {
	file := writeLockfile(t, t.TempDir(), `{
	  "lockfileVersion": 3,
	  "packages": {
	    "": {"name": "root", "version": "9.9.9"},
	    "node_modules/ws": {"link": true, "resolved": "packages/ws"},
	    "node_modules/noname": {"link": true, "resolved": "packages/noname"},
	    "node_modules/gone": {"link": true, "resolved": "packages/gone"},
	    "packages/ws": {"name": "ws", "version": "1.2.3"},
	    "packages/noname": {"version": "0.1.0"},
	    "packages/unlinked": {"name": "unlinked", "version": "5.0.0"}
	  }
	}`)
	got, err := LoadLocalPackages(file)
	if err != nil {
		t.Fatal(err)
	}
	want := []LocalPackage{{Path: "packages/noname", Name: "noname", Version: "0.1.0"}, {Path: "packages/ws", Name: "ws", Version: "1.2.3"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadLocalPackages() = %#v, want %#v", got, want)
	}
}

func TestLoadRecordsKeepsTheDeclaredNameOfADescriptorlessEntryWhileLoadEntriesDoesNot(t *testing.T) {
	file := writeLockfile(t, t.TempDir(), `{
	  "lockfileVersion": 3,
	  "packages": {
	    "": {"name": "root"},
	    "node_modules/p/node_modules/alias": {"name": "real", "version": "1.0.0", "inBundle": true}
	  }
	}`)
	records, err := LoadRecords(file, nil)
	if err != nil || len(records) != 1 || records[0].Name != "alias" || records[0].DeclaredName != "real" {
		t.Fatalf("LoadRecords() = %#v, %v", records, err)
	}
	entries, err := LoadEntries(file, nil)
	if err != nil || len(entries) != 1 || entries[0].Package.Name != "alias" {
		t.Fatalf("LoadEntries() = %#v, %v; want the mount name, as before", entries, err)
	}
}

// A lockfile entry is read by exact, case-sensitive member names, as npm reads
// it: a second spelling of a field that matters, a repeated member and content
// after the document are refused, in every member order; unrelated npm members
// stay allowed.
func TestLoadRefusesAmbiguousLockfiles(t *testing.T) {
	const canonical = "https://registry.npmjs.org/p/-/p-1.0.0.tgz"
	const elsewhere = "https://evil.example/p-1.0.0.tgz"
	doc := func(entry string) string {
		return `{"lockfileVersion":3,"packages":{"":{"name":"root"},"node_modules/p":` + entry + `}}`
	}
	refused := map[string]string{
		"a differently cased resolved after the real one":                          doc(`{"version":"1.0.0","resolved":"` + elsewhere + `","Resolved":"` + canonical + `"}`),
		"a differently cased resolved before the real one":                         doc(`{"version":"1.0.0","Resolved":"` + canonical + `","resolved":"` + elsewhere + `"}`),
		"an upper case integrity":                                                  doc(`{"version":"1.0.0","resolved":"` + canonical + `","INTEGRITY":"sha512-x"}`),
		"a Unicode fold of link (Kelvin sign is not in it, long s is in inBundle)": doc(`{"version":"1.0.0","inBundle":true,"inBundle":false}`),
		"a repeated resolved":                                                      doc(`{"version":"1.0.0","resolved":"` + canonical + `","resolved":"` + elsewhere + `"}`),
		"a repeated packages":                                                      `{"lockfileVersion":3,"packages":{},"packages":{}}`,
		"a second spelling of packages":                                            `{"lockfileVersion":3,"packages":{},"Packages":{}}`,
		"a second spelling of lockfileVersion":                                     `{"lockfileVersion":3,"LockfileVersion":2,"packages":{}}`,
		"a stray closing brace":                                                    doc(`{"version":"1.0.0"}`) + `}`,
		"a second document":                                                        doc(`{"version":"1.0.0"}`) + doc(`{"version":"1.0.0"}`),
	}
	for name, content := range refused {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "package-lock.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadRecords(path, nil); err == nil {
				t.Fatal("LoadRecords() error = nil")
			}
			if _, err := LoadEntries(path, nil); err == nil {
				t.Fatal("LoadEntries() error = nil")
			}
		})
	}
	allowed := doc(`{"version":"1.0.0","resolved":"` + canonical + `","Funding":{"url":"x"},"funding":{"url":"y"},"engines":{"node":">=1"}}`)
	path := filepath.Join(t.TempDir(), "package-lock.json")
	if err := os.WriteFile(path, []byte(allowed), 0o600); err != nil {
		t.Fatal(err)
	}
	if records, err := LoadRecords(path, nil); err != nil || len(records) != 1 || records[0].Resolved != canonical {
		t.Fatalf("LoadRecords() = %+v, %v", records, err)
	}
}

// Every entry goes through the exact-name check, the root and the entries a
// loader skips included, and a null identity member is not an absent one.
func TestLoadHoldsEveryEntryToTheExactNameRules(t *testing.T) {
	const entry = `"node_modules/p":{"version":"1.0.0"}`
	for name, doc := range map[string]string{
		"a root entry with a second spelling": `{"lockfileVersion":3,"packages":{"":{"name":"root","Name":"x"},` + entry + `}}`,
		"a workspace entry the loader skips":  `{"lockfileVersion":3,"packages":{"":{},"packages/w":{"version":"1.0.0","Version":"2.0.0"},` + entry + `}}`,
		"a null resolved":                     `{"lockfileVersion":3,"packages":{"":{},"node_modules/p":{"version":"1.0.0","resolved":null}}}`,
		"a null integrity":                    `{"lockfileVersion":3,"packages":{"":{},"node_modules/p":{"version":"1.0.0","integrity":null}}}`,
		"a null inBundle":                     `{"lockfileVersion":3,"packages":{"":{},"node_modules/p":{"version":"1.0.0","inBundle":null}}}`,
		"a null root name":                    `{"lockfileVersion":3,"packages":{"":{"name":null},` + entry + `}}`,
		"a byte-order mark":                   "\xef\xbb\xbf" + `{"lockfileVersion":3,"packages":{"":{},` + entry + `}}`,
		"merge-conflict markers in a string":  `{"lockfileVersion":3,"packages":{"":{"description":"<<<<<<< ======= >>>>>>>"},` + entry + `}}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "package-lock.json")
			if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadRecords(path, nil); err == nil {
				t.Fatal("LoadRecords() error = nil")
			}
			if _, err := LoadLocalPackages(path); err == nil {
				t.Fatal("LoadLocalPackages() error = nil")
			}
		})
	}
	// An absent member is fine, and unrelated members stay free.
	ok := `{"lockfileVersion":3,"packages":{"":{"name":"root","Funding":1},` + entry + `}}`
	path := filepath.Join(t.TempDir(), "package-lock.json")
	_ = os.WriteFile(path, []byte(ok), 0o600)
	if _, err := LoadRecords(path, nil); err != nil {
		t.Fatalf("LoadRecords() error = %v", err)
	}
}

// Ticket 2601: a bundled entry says nothing of the bytes it stands for; the artifact whose tarball carries it does.
func TestCompareABundledEntryByTheTarballThatCarriesIt(t *testing.T) {
	const child = `"node_modules/p/node_modules/in": {"version": "1.0.0", "inBundle": true}`
	parent := func(version, host, hash string) string {
		return `"node_modules/p": {"version": "` + version + `", "resolved": "https://` + host + `/p/-/p-` + version + `.tgz", "integrity": "` + hash + `"}`
	}
	base := parent("1.0.0", "registry.npmjs.org", "sha512-one") + "," + child
	load := func(t *testing.T, entries string) []Package {
		t.Helper()
		packages, err := LoadWithRegistryHosts(writeLockfile(t, t.TempDir(), `{"lockfileVersion": 3, "packages": {"": {"name": "root"},`+entries+`}}`), []string{"npm.example"})
		if err != nil {
			t.Fatal(err)
		}
		return packages
	}
	for name, tc := range map[string]struct {
		before, after string
		want          string // what the difference says of the child: its version and what carries it now
	}{
		"nothing changed":                  {before: base, after: base},
		"the parent takes another version": {before: base, after: parent("2.0.0", "registry.npmjs.org", "sha512-two") + "," + child, want: "in 1.0.0 -> 1.0.0 in p@2.0.0"},
		"the parent takes another hash":    {before: base, after: parent("1.0.0", "registry.npmjs.org", "sha512-two") + "," + child, want: "in 1.0.0 -> 1.0.0 in p@1.0.0"},
		"the parent moves":                 {before: base, after: parent("1.0.0", "npm.example", "sha512-one") + "," + child, want: "in 1.0.0 -> 1.0.0 in p@1.0.0"},
		"the parent is hoisted elsewhere, the same tarball": {
			before: base,
			after:  strings.ReplaceAll(base, `"node_modules/p`, `"node_modules/q/node_modules/p`),
		},
		"the same child at another place of the same tarball": {
			before: base + `,"node_modules/p/node_modules/x": {"version": "1.0.0", "inBundle": true}`,
			after: parent("1.0.0", "registry.npmjs.org", "sha512-one") + `,"node_modules/p/node_modules/x": {"version": "1.0.0", "inBundle": true}` +
				`,"node_modules/p/node_modules/x/node_modules/in": {"version": "1.0.0", "inBundle": true}`,
			want: "in 1.0.0 -> 1.0.0 in p@1.0.0",
		},
		"a child of a child follows the tarball": {
			before: base + `,"node_modules/p/node_modules/in/node_modules/deep": {"version": "3.0.0", "inBundle": true}`,
			after: parent("2.0.0", "registry.npmjs.org", "sha512-two") + "," + child +
				`,"node_modules/p/node_modules/in/node_modules/deep": {"version": "3.0.0", "inBundle": true}`,
			want: "deep 3.0.0 -> 3.0.0 in p@2.0.0; in 1.0.0 -> 1.0.0 in p@2.0.0",
		},
		"a child under the name it declares": {
			before: base,
			after: parent("1.0.0", "registry.npmjs.org", "sha512-one") +
				`,"node_modules/p/node_modules/in": {"name": "real", "version": "1.0.0", "inBundle": true}`,
			want: "+ real 1.0.0 in p@1.0.0",
		},
	} {
		t.Run(name, func(t *testing.T) {
			diff := Compare(load(t, tc.before), load(t, tc.after))
			var got []string
			for _, added := range diff.Added {
				if added.Source == SourceBundled {
					got = append(got, "+ "+added.Name+" "+added.Version+" in "+added.CoveredBy)
				}
			}
			for _, changed := range diff.Changed {
				if changed.Source == SourceBundled {
					got = append(got, changed.Name+" "+changed.From+" -> "+changed.To+" in "+changed.CoveredBy)
				}
			}
			if strings.Join(got, "; ") != tc.want {
				t.Fatalf("the children in the difference: %q, want %q", strings.Join(got, "; "), tc.want)
			}
		})
	}

	// under an artifact with no hash, nothing says what the child is: it is introduced each time, with its parent
	bare := `"node_modules/p": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/p/-/p-1.0.0.tgz"},` + child
	if diff := Compare(load(t, bare), load(t, bare)); len(diff.Changed) != 2 {
		t.Fatalf("a bundle with no hash is taken as unchanged: %+v", diff)
	}
	// what no registry tarball carries keeps its unknown source: an orphan, and a member of a git package
	for _, entries := range []string{child, `"node_modules/p": {"version": "1.0.0", "resolved": "git+https://h.example/p.git#0123456789"},` + child} {
		for _, pkg := range load(t, entries) {
			if pkg.Name == "in" && (pkg.Source != "unknown" || pkg.CoveredBy != "") {
				t.Fatalf("a member no registry tarball carries: %+v", pkg)
			}
		}
	}
	// the tarball's location can hold credentials: it is compared, never printed
	secret := `"node_modules/p": {"version": "1.0.0", "resolved": "https://user:hunter2@npm.example/p/-/p-1.0.0.tgz", "integrity": "sha512-one"},` + child
	printed, err := json.Marshal(Compare(nil, load(t, secret)))
	if err != nil || strings.Contains(string(printed), "hunter2") || !strings.Contains(string(printed), `"covered_by":"p@1.0.0"`) {
		t.Fatalf("printed = %s, %v", printed, err)
	}
}
