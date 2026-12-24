package projectlane

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/privtrust"
)

// Ticket 2601: what the lockfile says a package carries in its bundle is held to the package's tarball. Every tarball is built
// here; nothing is fetched.

// tarFile is one entry of a tarball, as written.
type tarFile struct {
	name string
	body string
	kind byte
	link string
}

func manifestFile(dir, name, version string) tarFile {
	return tarFile{name: dir + "/package.json", body: fmt.Sprintf(`{"name":%q,"version":%q}`, name, version)}
}

func tarBytes(t *testing.T, files ...tarFile) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := tar.NewWriter(&out)
	for _, file := range files {
		if file.kind == 0 {
			file.kind = tar.TypeReg
		}
		header := &tar.Header{Name: file.name, Typeflag: file.kind, Linkname: file.link, Mode: 0o644, Size: int64(len(file.body))}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(file.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func tgz(t *testing.T, files ...tarFile) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	if _, err := writer.Write(tarBytes(t, files...)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// member is a bundled entry as npm writes one: no location and no integrity.
func member(version string, more map[string]any) map[string]any {
	return with(map[string]any{"version": version, "inBundle": true}, more)
}

// watcher is the shape of a real package of the public registry, @parcel/watcher-wasm, which bundles napi-wasm.
func watcher(raw []byte, members map[string]map[string]any) map[string]map[string]any {
	const parent = "node_modules/@parcel/watcher-wasm"
	packages := map[string]map[string]any{
		parent: with(entry("@parcel/watcher-wasm", "2.5.1"), map[string]any{"integrity": integrityOf(string(raw))}),
	}
	for path, e := range members {
		packages[parent+"/"+path] = e
	}
	return packages
}

// fetched puts the tarballs where npm puts them, one directory per covering artifact, for the covers the graph asks for.
func fetched(t *testing.T, graph Graph, tarballs map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for _, cover := range ListBundleCovers(graph).Covers {
		raw, ok := tarballs[cover.Name+"@"+cover.Version]
		if !ok {
			continue
		}
		if err := os.Mkdir(filepath.Join(dir, cover.ID), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, cover.ID, "x.tgz"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// said is the reading of each entry, one line per path.
func said(bundles Bundles) map[string]string {
	out := map[string]string{}
	for _, m := range bundles.Members {
		switch {
		case m.Gap != "":
			out[m.Path] = "gap: " + m.Gap
		case m.Reason != "":
			out[m.Path] = strings.TrimSuffix(m.Reason+": "+m.Detail, ": ")
		default:
			out[m.Path] = "ok"
		}
	}
	return out
}

func TestReadBundles(t *testing.T) {
	const parent = "node_modules/@parcel/watcher-wasm"
	own := manifestFile("package", "@parcel/watcher-wasm", "2.5.1")
	napi := manifestFile("package/node_modules/napi-wasm", "napi-wasm", "1.1.0")
	one := map[string]map[string]any{"node_modules/napi-wasm": member("1.1.0", nil)}
	for name, tc := range map[string]struct {
		files   []tarFile
		members map[string]map[string]any
		want    map[string]string
	}{
		"an honest member": {files: []tarFile{own, napi}, members: one, want: map[string]string{"node_modules/napi-wasm": "ok"}},
		"the package's directory has any name in the tarball": {
			files:   []tarFile{manifestFile("watcher-wasm", "@parcel/watcher-wasm", "2.5.1"), manifestFile("watcher-wasm/node_modules/napi-wasm", "napi-wasm", "1.1.0")},
			members: one, want: map[string]string{"node_modules/napi-wasm": "ok"},
		},
		"a scoped member": {
			files:   []tarFile{own, manifestFile("package/node_modules/@s/m", "@s/m", "3.0.0-rc.1")},
			members: map[string]map[string]any{"node_modules/@s/m": member("3.0.0-rc.1", nil)}, want: map[string]string{"node_modules/@s/m": "ok"},
		},
		"a member of a member": {
			files:   []tarFile{own, manifestFile("package/node_modules/a", "a", "1.0.0"), manifestFile("package/node_modules/a/node_modules/b", "b", "2.0.0")},
			members: map[string]map[string]any{"node_modules/a": member("1.0.0", nil), "node_modules/a/node_modules/b": member("2.0.0", nil)},
			want:    map[string]string{"node_modules/a": "ok", "node_modules/a/node_modules/b": "ok"},
		},
		"a member of a member, under another version than the tarball's": {
			files:   []tarFile{own, manifestFile("package/node_modules/a", "a", "1.0.0"), manifestFile("package/node_modules/a/node_modules/b", "b", "2.0.0")},
			members: map[string]map[string]any{"node_modules/a": member("1.0.0", nil), "node_modules/a/node_modules/b": member("2.0.1", nil)},
			want: map[string]string{"node_modules/a": "ok",
				"node_modules/a/node_modules/b": "bundled_identity_mismatch: @parcel/watcher-wasm@2.5.1 holds b@2.0.0 there"},
		},
		"a member in a directory with another name (npm's own string-width-cjs)": {
			files:   []tarFile{own, manifestFile("package/node_modules/string-width-cjs", "string-width", "4.2.3")},
			members: map[string]map[string]any{"node_modules/string-width-cjs": member("4.2.3", map[string]any{"name": "string-width"})},
			want:    map[string]string{"node_modules/string-width-cjs": "ok"},
		},
		"a member in a directory with another name, which the entry does not say": {
			files:   []tarFile{own, manifestFile("package/node_modules/string-width-cjs", "string-width", "4.2.3")},
			members: map[string]map[string]any{"node_modules/string-width-cjs": member("4.2.3", nil)},
			want:    map[string]string{"node_modules/string-width-cjs": "bundled_identity_mismatch: @parcel/watcher-wasm@2.5.1 holds string-width@4.2.3 there"},
		},
		"another version": {
			files: []tarFile{own, manifestFile("package/node_modules/napi-wasm", "napi-wasm", "1.0.1")}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_identity_mismatch: @parcel/watcher-wasm@2.5.1 holds napi-wasm@1.0.1 there"},
		},
		"another name": {
			files: []tarFile{own, manifestFile("package/node_modules/napi-wasm", "left-pad", "1.1.0")}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_identity_mismatch: @parcel/watcher-wasm@2.5.1 holds left-pad@1.1.0 there"},
		},
		"a manifest that names nothing": {
			files: []tarFile{own, {name: "package/node_modules/napi-wasm/package.json", body: `{}`}}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_identity_mismatch: @parcel/watcher-wasm@2.5.1 holds a package.json with no name and version a registry serves there"},
		},
		"no package.json at the place": {
			files: []tarFile{own, {name: "package/node_modules/napi-wasm/index.js", body: "x"}}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_manifest_missing: @parcel/watcher-wasm@2.5.1 holds no package.json there"},
		},
		"the member is somewhere else in the tarball": {
			files: []tarFile{own, manifestFile("package/vendor/node_modules/napi-wasm", "napi-wasm", "1.1.0")}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_manifest_missing: @parcel/watcher-wasm@2.5.1 holds no package.json there"},
		},
		"a link is not unpacked": {
			files:   []tarFile{own, {name: "package/node_modules/napi-wasm/package.json", kind: tar.TypeSymlink, link: "../../package.json"}},
			members: one, want: map[string]string{"node_modules/napi-wasm": "bundled_manifest_missing: @parcel/watcher-wasm@2.5.1 holds no package.json there"},
		},
		"a path that climbs is not the member's": {
			files:   []tarFile{own, manifestFile("package/x/../node_modules/napi-wasm", "napi-wasm", "1.1.0")},
			members: one, want: map[string]string{"node_modules/napi-wasm": "bundled_manifest_missing: @parcel/watcher-wasm@2.5.1 holds no package.json there"},
		},
		"the same path twice, the honest one first": {
			files: []tarFile{own, napi, manifestFile("package/node_modules/napi-wasm", "napi-wasm", "1.0.1")}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_identity_mismatch: @parcel/watcher-wasm@2.5.1 holds napi-wasm@1.0.1 there"},
		},
		"the same path twice in two spellings, the honest one last": {
			files: []tarFile{own, manifestFile("package/node_modules/./napi-wasm", "napi-wasm", "1.0.1"), napi}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_identity_mismatch: @parcel/watcher-wasm@2.5.1 holds napi-wasm@1.0.1 there"},
		},
		"a manifest that says its version twice": {
			files: []tarFile{own, {name: "package/node_modules/napi-wasm/package.json", body: `{"name":"napi-wasm","version":"1.1.0","version":"1.0.1"}`}}, members: one,
			want: map[string]string{"node_modules/napi-wasm": "bundled_manifest_unusable: @parcel/watcher-wasm@2.5.1 holds a package.json there that cannot be read"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw := tgz(t, tc.files...)
			graph := graphOf(t, watcher(raw, tc.members))
			want := map[string]string{}
			for path, reading := range tc.want {
				want[parent+"/"+path] = reading
			}
			got := ReadBundles(graph, fetched(t, graph, map[string][]byte{"@parcel/watcher-wasm@2.5.1": raw}))
			if !reflect.DeepEqual(said(got), want) {
				t.Fatalf("readings = %v, want %v", said(got), want)
			}
			// the document the gate hands to the decision is read back whole
			printed, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if again, err := ReadBundlesDocument(printed); err != nil || !reflect.DeepEqual(again, got) {
				t.Fatalf("ReadBundlesDocument() = %+v, %v", again, err)
			}
		})
	}
}

func TestReadBundlesBelievesOnlyTheTarballTheLockfileNames(t *testing.T) {
	const path = "node_modules/@parcel/watcher-wasm/node_modules/napi-wasm"
	honest := []tarFile{manifestFile("package", "@parcel/watcher-wasm", "2.5.1"), manifestFile("package/node_modules/napi-wasm", "napi-wasm", "1.1.0")}
	raw := tgz(t, honest...)
	other := tgz(t, append(honest, tarFile{name: "package/more.js", body: "x"})...)
	plain := tarBytes(t, honest...)
	sum := sha1.Sum(raw)
	weak := "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
	broken := []byte("not a tarball")
	for name, tc := range map[string]struct {
		integrity string
		raw       []byte
		want      string
	}{
		"other bytes than the integrity":         {integrityOf(string(raw)), other, "bundled_parent_mismatch: the registry npm reads serves other bytes for @parcel/watcher-wasm@2.5.1 than the integrity in the lockfile"},
		"not fetched":                            {integrityOf(string(raw)), nil, "gap: npm did not fetch its tarball"},
		"the bytes of the integrity, unreadable": {integrityOf(string(broken)), broken, "gap: its tarball cannot be unpacked"},
		"an old integrity":                       {weak, raw, "ok"},
		"a tarball that is not compressed":       {integrityOf(string(plain)), plain, "ok"},
	} {
		t.Run(name, func(t *testing.T) {
			packages := watcher(raw, map[string]map[string]any{"node_modules/napi-wasm": member("1.1.0", nil)})
			packages["node_modules/@parcel/watcher-wasm"]["integrity"] = tc.integrity
			graph := graphOf(t, packages)
			tarballs := map[string][]byte{}
			if tc.raw != nil {
				tarballs["@parcel/watcher-wasm@2.5.1"] = tc.raw
			}
			if got := said(ReadBundles(graph, fetched(t, graph, tarballs))); got[path] != tc.want {
				t.Fatalf("reading = %q, want %q", got[path], tc.want)
			}
		})
	}
	// a link where the tarball should be is not followed, and two tarballs are not one
	graph := graphOf(t, watcher(raw, map[string]map[string]any{"node_modules/napi-wasm": member("1.1.0", nil)}))
	dir := fetched(t, graph, map[string][]byte{"@parcel/watcher-wasm@2.5.1": raw})
	place := filepath.Join(dir, ListBundleCovers(graph).Covers[0].ID)
	if err := os.Rename(filepath.Join(place, "x.tgz"), filepath.Join(dir, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(place, "x.tgz")); err != nil {
		t.Fatal(err)
	}
	if got := said(ReadBundles(graph, dir)); got[path] != "gap: its tarball cannot be read" {
		t.Fatalf("through a link: %q", got[path])
	}
	if err := os.WriteFile(filepath.Join(place, "y.tgz"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := said(ReadBundles(graph, dir)); got[path] != "gap: npm wrote more than one tarball for it" {
		t.Fatalf("two tarballs: %q", got[path])
	}
}

// The rule of npm for an integrity of several hashes (the lockfile reader takes one alone today).
func TestMatchesIntegrityTakesTheStrongestAlgorithm(t *testing.T) {
	raw := []byte("bytes")
	sum := sha1.Sum(raw)
	weak := "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
	for integrity, want := range map[string]bool{
		weak:                              true,
		weak + " " + integrityOf("other"): false,
		integrityOf("other") + " " + integrityOf("bytes"): true,
		integrityOf("other"):                              false,
	} {
		if got, err := matchesIntegrity(bytes.NewReader(raw), integrity); err != nil || got != want {
			t.Errorf("matchesIntegrity(%q) = %v, %v; want %v", integrity, got, err, want)
		}
	}
}

func TestATarballThatUnpacksPastTheBoundIsNotRead(t *testing.T) {
	files := []tarFile{manifestFile("package", "p", "1.0.0"), {name: "package/big", body: strings.Repeat("0", 1<<20)}, manifestFile("package/node_modules/m", "m", "1.0.0")}
	raw := tgz(t, files...)
	for limit, want := range map[int64]bool{1 << 19: false, 2 << 20: true} {
		read := &bundleTarball{manifests: map[string][][]byte{}, oversized: map[string]bool{}}
		err := read.unpack(bytes.NewReader(raw), []string{"node_modules/m"}, limit)
		if (err == nil) != want {
			t.Fatalf("bound %d: error = %v", limit, err)
		}
	}
}

func TestListBundleCoversNamesEachTarballOnce(t *testing.T) {
	packages := pkgs("a", "1.0.0", "b", "1.0.0", "plain", "1.0.0", "nohash", "1.0.0")
	delete(packages["node_modules/nohash"], "integrity")
	packages["node_modules/plain/node_modules/a"] = entry("a", "1.0.0")
	for _, path := range []string{"a/node_modules/x", "a/node_modules/y", "a/node_modules/x/node_modules/z", "plain/node_modules/a/node_modules/x", "b/node_modules/x", "nohash/node_modules/x"} {
		packages["node_modules/"+path] = member("1.0.0", nil)
	}
	// an entry with a location of its own is fetched on its own, and an orphan has no tarball
	packages["node_modules/plain/node_modules/own"] = with(entry("own", "1.0.0"), map[string]any{"inBundle": true})
	packages["node_modules/gone/node_modules/x"] = member("1.0.0", nil)
	graph := graphOf(t, packages)
	got := []string{}
	for _, cover := range ListBundleCovers(graph).Covers {
		got = append(got, cover.Name+"@"+cover.Version)
	}
	if !reflect.DeepEqual(got, []string{"a@1.0.0", "b@1.0.0"}) {
		t.Fatalf("covers = %v", got)
	}
	if reading := said(ReadBundles(graph, t.TempDir()))["node_modules/nohash/node_modules/x"]; reading != ReasonParentUnbound {
		t.Fatalf("a member of an artifact with no hash reads %q", reading)
	}
}

// A private name is asked of a registry only when its entry is on the origin the operator registered for it.
func TestListBundleCoversAsksNoRegistryForAPrivateNameElsewhere(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp": {Ecosystem: "npm", Origin: "https://npm.corp.example/api", Namespace: []string{"@corp/*"}},
	}, nil, nil)
	home := with(entry("@corp/a", "1.0.0"), map[string]any{"resolved": "https://npm.corp.example/api/@corp/a/-/a-1.0.0.tgz"})
	graph := graphWithHosts(t, map[string]map[string]any{
		"node_modules/@corp/a":                home,
		"node_modules/@corp/a/node_modules/x": member("1.0.0", nil),
		"node_modules/@corp/b":                entry("@corp/b", "1.0.0"),
		"node_modules/@corp/b/node_modules/x": member("1.0.0", nil),
	}, Hosts{Private: view})
	covers := ListBundleCovers(graph).Covers
	if len(covers) != 1 || covers[0].Name != "@corp/a" {
		t.Fatalf("covers = %+v", covers)
	}
	if got := said(ReadBundles(graph, t.TempDir()))["node_modules/@corp/b/node_modules/x"]; !strings.HasPrefix(got, "gap: its private name is not on its registered origin") {
		t.Fatalf("reading = %q", got)
	}
}

func TestTheDecisionHoldsABundledEntryToItsTarball(t *testing.T) {
	const parent, path = "node_modules/@parcel/watcher-wasm", "node_modules/@parcel/watcher-wasm/node_modules/napi-wasm"
	own := manifestFile("package", "@parcel/watcher-wasm", "2.5.1")
	raw := tgz(t, own, manifestFile("package/node_modules/napi-wasm", "napi-wasm", "1.1.0"))
	spoofed := tgz(t, own, manifestFile("package/node_modules/napi-wasm", "napi-wasm", "1.0.1"))
	evidence := evidenceOf(read("@parcel/watcher-wasm", "2.5.1"), read("napi-wasm", "1.1.0"))
	decide := func(t *testing.T, raw []byte, tarball []byte, change func(*Bundles), confirm bool) Report {
		t.Helper()
		graph := graphOf(t, watcher(raw, map[string]map[string]any{"node_modules/napi-wasm": member("1.1.0", nil)}))
		tarballs := map[string][]byte{}
		if tarball != nil {
			tarballs["@parcel/watcher-wasm@2.5.1"] = tarball
		}
		bundles := ReadBundles(graph, fetched(t, graph, tarballs))
		if change != nil {
			change(&bundles)
		}
		return Decide(Input{Target: graph, Evidence: evidence, Bundles: &bundles, Confirmations: Confirmations{EvidenceGap: confirm}})
	}

	if report := decide(t, raw, raw, nil, false); report.Outcome.Status != "clear" || *report.Bundles != (BundleReport{Verified: 1}) {
		t.Fatalf("honest: %+v, %+v", report.Outcome, report.Bundles)
	}

	report := decide(t, spoofed, spoofed, nil, true)
	want := Unbound{Path: path, Name: "napi-wasm", Version: "1.1.0", Reason: ReasonBundledIdentityMismatch, Detail: "@parcel/watcher-wasm@2.5.1 holds napi-wasm@1.0.1 there"}
	if report.Outcome != (Outcome{Status: "unbound", Exit: ExitOperator}) || !reflect.DeepEqual(report.Bindability.Unbound, []Unbound{want}) || report.Bundles.Refused != 1 {
		t.Fatalf("spoofed: %+v, %+v", report.Outcome, report.Bindability)
	}

	report = decide(t, raw, spoofed, nil, true)
	if report.Outcome.Status != "unbound" || len(report.Bindability.Unbound) != 1 || report.Bindability.Unbound[0].Path != parent || report.Bindability.Unbound[0].Reason != ReasonBundledParentMismatch {
		t.Fatalf("another tarball: %+v, %+v", report.Outcome, report.Bindability)
	}

	// a tarball that was not read is missing evidence: the operator can go on without it, and the lockfile is then not judged
	report = decide(t, raw, nil, nil, false)
	if report.Outcome != (Outcome{Status: "stopped", Class: ClassMissingEvidence, Exit: ExitOperator}) || !report.Bindability.Bound || len(report.Coverage) != 1 ||
		report.Coverage[0].Cause != GapBundle || report.Coverage[0].Name != "@parcel/watcher-wasm" || report.Coverage[0].Gap != "bundle not read: npm did not fetch its tarball" {
		t.Fatalf("not fetched: %+v, %+v", report.Outcome, report.Coverage)
	}
	if report = decide(t, raw, nil, nil, true); report.Outcome.Status != "clear" || !report.Unjudged {
		t.Fatalf("not fetched, confirmed: %+v, unjudged %v", report.Outcome, report.Unjudged)
	}

	// the document is not taken on its word for what it covers
	for name, change := range map[string]func(*Bundles){
		"no reading of the entry":     func(b *Bundles) { b.Members = nil },
		"a reading of other bytes":    func(b *Bundles) { b.Members[0].Cover = "other" },
		"a reading of another entry":  func(b *Bundles) { b.Members[0].Version = "1.0.0" },
		"a cover the graph has bound": func(b *Bundles) { b.Members[0].Reason = ReasonParentUnbound },
	} {
		if report = decide(t, raw, raw, change, false); report.Outcome.Class != ClassMissingEvidence || report.Bundles.Unread != 1 {
			t.Errorf("%s: %+v, %+v", name, report.Outcome, report.Bundles)
		}
	}

	// a reading set aside is counted, so that the gate can refuse a clear decision that rests on it; without members there is none
	skipped := Bundles{SchemaVersion: BundlesSchema, Skipped: true, Members: []BundledMember{}}
	graph := graphOf(t, watcher(raw, map[string]map[string]any{"node_modules/napi-wasm": member("1.1.0", nil)}))
	if report = Decide(Input{Target: graph, Evidence: evidence, Bundles: &skipped}); *report.Bundles != (BundleReport{Skipped: 1}) || len(report.Coverage) != 0 {
		t.Fatalf("skipped: %+v, %+v", report.Bundles, report.Coverage)
	}
	if report = Decide(Input{Target: graphOf(t, pkgs("p", "1.0.0")), Evidence: evidenceOf(read("p", "1.0.0")), Bundles: &skipped}); *report.Bundles != (BundleReport{}) || report.Outcome.Status != "clear" {
		t.Fatalf("no member: %+v, %+v", report.Bundles, report.Outcome)
	}

	// an entry its unbound parent already refuses is refused once, for that
	packages := watcher(raw, map[string]map[string]any{"node_modules/napi-wasm": member("1.1.0", nil)})
	delete(packages[parent], "integrity")
	graph = graphOf(t, packages)
	bundles := ReadBundles(graph, t.TempDir())
	report = Decide(Input{Target: graph, Evidence: evidence, Bundles: &bundles})
	if got := len(report.Bindability.Unbound); got != 2 || len(report.Coverage) != 0 {
		t.Fatalf("unbound parent: %+v, %+v", report.Bindability.Unbound, report.Coverage)
	}
}

func TestReadBundlesDocumentRefusesWhatIsNotOne(t *testing.T) {
	good := `{"path":"a","name":"a","version":"1.0.0","cover":"c","covered_by":"p@1.0.0","reason":"","detail":"","gap":""}`
	if _, err := ReadBundlesDocument([]byte(`{"schema_version":1,"skipped":false,"members":[` + good + `]}`)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"nothing":              ``,
		"another schema":       `{"schema_version":2,"skipped":false,"members":[]}`,
		"no members":           `{"schema_version":1,"skipped":false}`,
		"null members":         `{"schema_version":1,"skipped":false,"members":null}`,
		"an unknown member":    `{"schema_version":1,"skipped":false,"members":[],"x":1}`,
		"two documents":        `{"schema_version":1,"skipped":false,"members":[]}{}`,
		"a repeated name":      `{"schema_version":1,"skipped":true,"skipped":false,"members":[]}`,
		"an entry twice":       `{"schema_version":1,"skipped":false,"members":[` + good + `,` + good + `]}`,
		"an unknown reason":    `{"schema_version":1,"skipped":false,"members":[` + strings.Replace(good, `"reason":""`, `"reason":"fine"`, 1) + `]}`,
		"a member with no gap": `{"schema_version":1,"skipped":false,"members":[` + strings.Replace(good, `,"gap":""`, ``, 1) + `]}`,
		"skipped with members": `{"schema_version":1,"skipped":true,"members":[` + good + `]}`,
	} {
		if _, err := ReadBundlesDocument([]byte(raw)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}
