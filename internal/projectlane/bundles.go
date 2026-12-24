package projectlane

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The members of a bundle (ticket 2601). A lockfile entry marked `inBundle` with no location of its own says what a package
// carries in its tarball; npm unpacks the tarball and never compares the two. Every reader of the lockfile (the advisory
// readings, osv-scanner, npm audit, the blocklist) reads the entry, so an entry that names another version than the one in the
// tarball hides what is installed. What the lane judges is therefore held to the tarball: the covering artifact's, whose bytes
// its integrity ties to the lockfile, and in it the package.json at the member's place.

// Reasons a member of a bundle is not what the lockfile says it is. They are reasons of Unbound.
const (
	ReasonBundledIdentityMismatch = "bundled_identity_mismatch"
	ReasonBundledManifestMissing  = "bundled_manifest_missing"
	ReasonBundledManifestUnusable = "bundled_manifest_unusable"
	ReasonBundledParentMismatch   = "bundled_parent_mismatch"
)

const (
	// BundlesSchema versions the two documents of the reading.
	BundlesSchema = 1
	// maxBundleTarball bounds the tarball read, and maxBundleUnpacked what it unpacks to: a tarball past one is not read, which is
	// missing evidence. The largest package on the public registry is a few hundred MiB unpacked.
	maxBundleTarball  = 1 << 30
	maxBundleUnpacked = 4 << 30
)

// BundleCover is a registry artifact whose tarball has to be read.
type BundleCover struct {
	// ID names the artifact by its bytes (name, version, location, integrity), and the directory its tarball is put in.
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// BundleCovers is the document that says which tarballs to fetch.
type BundleCovers struct {
	SchemaVersion int           `json:"schema_version"`
	Covers        []BundleCover `json:"covers"`
}

// BundledMember is the reading of one entry. Reason says why the entry is not what the tarball holds, Gap why it could not be
// compared; both empty means that the tarball holds, at that place, the name and version the entry states.
type BundledMember struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Cover     string `json:"cover"`
	CoveredBy string `json:"covered_by"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail"`
	Gap       string `json:"gap"`
}

// Bundles is the reading of every member of a bundle a lockfile holds. Skipped is a reading that was not made because nothing
// needed it yet: a decision that is clear on it is refused by the gate.
type Bundles struct {
	SchemaVersion int             `json:"schema_version"`
	Skipped       bool            `json:"skipped"`
	Members       []BundledMember `json:"members"`
}

// BundleReport is what the decision says of the reading.
type BundleReport struct {
	Verified int `json:"verified"`
	Refused  int `json:"refused"`
	Unread   int `json:"unread"`
	Skipped  int `json:"skipped"`
}

// bundledMember is a covered occurrence with the artifact that covers it.
type bundledMember struct {
	occurrence, cover Occurrence
}

// bundledMembers lists the members a registry artifact's tarball carries. A member whose covering artifact is missing, or is of
// another source, is not among them: it is never bound, and its bytes are not a tarball's of the registry.
func bundledMembers(graph Graph) []bundledMember {
	byPath := indexByPath(graph)
	out := []bundledMember{}
	for _, occurrence := range graph.Occurrences {
		if !occurrence.covered() {
			continue
		}
		if root, ok := coveringRoot(graph.Occurrences, byPath, occurrence.Path); ok && graph.Occurrences[root].Kind == KindRegistry {
			out = append(out, bundledMember{occurrence: occurrence, cover: graph.Occurrences[root]})
		}
	}
	return out
}

func coverID(cover Occurrence) string {
	sum := sha256.Sum256([]byte(keyText(cover.Key())))
	return hex.EncodeToString(sum[:])
}

func coverText(cover Occurrence) string { return cover.Name + "@" + cover.Version }

// coverUnfit says why the tarball of a covering artifact cannot be read at all, "" when it can. Without an identity a registry
// serves and a hash to compare there is nothing to read; a private name is asked of no registry unless its entry is on the
// origin the operator registered for it.
func coverUnfit(cover Occurrence) (reason, gap string) {
	if !validPackageName(cover.Name) || !validVersion(cover.Version) || !validIntegrity(cover.Integrity) {
		return ReasonParentUnbound, ""
	}
	switch cover.PrivateLane {
	case "":
		return "", ""
	case PrivateLaneTrusted:
		if privateTarball(cover.descriptor, cover.PrivateOrigin) {
			return "", ""
		}
	case PrivateLaneConflict:
		if privateTarballAny(cover.descriptor, cover.PrivateOrigins) {
			return "", ""
		}
	}
	return "", "its private name is not on its registered origin, so its tarball is not asked for"
}

// ListBundleCovers names the artifacts whose tarballs ReadBundles needs, each once.
func ListBundleCovers(graph Graph) BundleCovers {
	out := BundleCovers{SchemaVersion: BundlesSchema, Covers: []BundleCover{}}
	seen := map[string]bool{}
	for _, member := range bundledMembers(graph) {
		id := coverID(member.cover)
		if seen[id] {
			continue
		}
		seen[id] = true
		if reason, gap := coverUnfit(member.cover); reason != "" || gap != "" {
			continue
		}
		out.Covers = append(out.Covers, BundleCover{ID: id, Name: member.cover.Name, Version: member.cover.Version})
	}
	return out
}

// ReadBundles compares every member of a bundle with the tarball of its covering artifact, read from <dir>/<cover id>/, where
// the caller had npm put it. Nothing is fetched and nothing is written.
func ReadBundles(graph Graph, dir string) Bundles {
	out := Bundles{SchemaVersion: BundlesSchema, Members: []BundledMember{}}
	members := bundledMembers(graph)
	wanted := map[string][]string{}
	for _, member := range members {
		id := coverID(member.cover)
		wanted[id] = append(wanted[id], member.occurrence.Member)
	}
	read := map[string]*bundleTarball{}
	for _, member := range members {
		occurrence, cover := member.occurrence, member.cover
		reading := BundledMember{Path: occurrence.Path, Name: occurrence.Name, Version: occurrence.Version, Cover: coverID(cover), CoveredBy: coverText(cover)}
		reading.Reason, reading.Gap = coverUnfit(cover)
		if reading.Reason == "" && reading.Gap == "" {
			tarball := read[reading.Cover]
			if tarball == nil {
				tarball = readBundleTarball(filepath.Join(dir, reading.Cover), cover.Integrity, wanted[reading.Cover])
				read[reading.Cover] = tarball
			}
			tarball.judge(&reading, occurrence)
		}
		out.Members = append(out.Members, reading)
	}
	return out
}

// bundleTarball is one tarball read once: the manifests found at the wanted places, or why it gives none.
type bundleTarball struct {
	reason, gap string
	manifests   map[string][][]byte
	oversized   map[string]bool
}

func (t *bundleTarball) judge(reading *BundledMember, occurrence Occurrence) {
	if t.reason != "" || t.gap != "" {
		reading.Reason, reading.Gap = t.reason, t.gap
		if t.reason != "" {
			reading.Detail = "the registry npm reads serves other bytes for " + reading.CoveredBy + " than the integrity in the lockfile"
		}
		return
	}
	copies := t.manifests[occurrence.Member]
	if t.oversized[occurrence.Member] {
		reading.Reason, reading.Detail = ReasonBundledManifestUnusable, fmt.Sprintf("%s holds a package.json of more than %d bytes there", reading.CoveredBy, maxManifestBytes)
		return
	}
	if len(copies) == 0 {
		reading.Reason, reading.Detail = ReasonBundledManifestMissing, reading.CoveredBy+" holds no package.json there"
		return
	}
	// A path written more than once is unpacked in order and the last one stays; every one of them has to agree.
	for _, raw := range copies {
		name, version, err := manifestIdentity(raw)
		if err != nil {
			reading.Reason, reading.Detail = ReasonBundledManifestUnusable, reading.CoveredBy+" holds a package.json there that cannot be read"
			return
		}
		if name != occurrence.Name || version != occurrence.Version {
			reading.Reason, reading.Detail = ReasonBundledIdentityMismatch, reading.CoveredBy+" holds "+foundIdentity(name, version)+" there"
			return
		}
	}
}

// foundIdentity is what a tarball states, for the operator to read: an identity a registry could serve, or that it is not one.
func foundIdentity(name, version string) string {
	if !validPackageName(name) || !validVersion(version) || len(version) > 256 {
		return "a package.json with no name and version a registry serves"
	}
	return name + "@" + version
}

func unreadTarball(format string, args ...any) *bundleTarball {
	return &bundleTarball{gap: fmt.Sprintf(format, args...)}
}

// readBundleTarball reads the one tarball npm put in dir. Its bytes are compared with the integrity of the lockfile before
// anything in it is believed.
func readBundleTarball(dir, integrity string, members []string) *bundleTarball {
	items, err := os.ReadDir(dir)
	if err != nil {
		return unreadTarball("npm did not fetch its tarball")
	}
	name := ""
	for _, item := range items {
		if !strings.HasSuffix(item.Name(), ".tgz") {
			continue
		}
		if name != "" {
			return unreadTarball("npm wrote more than one tarball for it")
		}
		name = item.Name()
	}
	if name == "" {
		return unreadTarball("npm did not fetch its tarball")
	}
	file, err := openRegularNoFollow(filepath.Join(dir, name), maxBundleTarball)
	if err != nil {
		return unreadTarball("its tarball cannot be read")
	}
	defer file.Close()
	matches, err := matchesIntegrity(file, integrity)
	if err != nil {
		return unreadTarball("its tarball cannot be read")
	}
	if !matches {
		return &bundleTarball{reason: ReasonBundledParentMismatch}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return unreadTarball("its tarball cannot be read")
	}
	out := &bundleTarball{manifests: map[string][][]byte{}, oversized: map[string]bool{}}
	if err := out.unpack(file, members, maxBundleUnpacked); err != nil {
		return unreadTarball("its tarball cannot be unpacked")
	}
	return out
}

var errTooLarge = errors.New("the tarball unpacks to more than the bound")

// unpack reads the manifests at the wanted places as npm's unpacking would leave them: the first component of each path is
// dropped whatever its name, links are not written, and only a regular file is a package.json.
func (t *bundleTarball) unpack(source io.Reader, members []string, limit int64) error {
	wanted := make(map[string]string, len(members))
	for _, member := range members {
		wanted[member+"/package.json"] = member
	}
	buffered := bufio.NewReader(source)
	var stream io.Reader = buffered
	// npm takes a tarball that is not compressed as well
	if magic, err := buffered.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		unzipped, err := gzip.NewReader(buffered)
		if err != nil {
			return err
		}
		defer unzipped.Close()
		stream = unzipped
	}
	bounded := &io.LimitedReader{R: stream, N: limit}
	reader := tar.NewReader(bounded)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			if bounded.N <= 0 {
				return errTooLarge
			}
			return nil
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeCont {
			continue
		}
		member, ok := wanted[unpackedPath(header.Name)]
		if !ok {
			continue
		}
		if header.Size > maxManifestBytes {
			t.oversized[member] = true
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(reader, maxManifestBytes+1))
		if err != nil {
			return err
		}
		t.manifests[member] = append(t.manifests[member], raw)
	}
}

// unpackedPath is the place of a tar entry below the package's directory: its first component dropped, then resolved as a
// path. A path that climbs out names nothing in the package.
func unpackedPath(name string) string {
	_, rest, ok := strings.Cut(name, "/")
	if !ok {
		return ""
	}
	for _, segment := range strings.Split(rest, "/") {
		if segment == ".." {
			return ""
		}
	}
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean("/"+rest)), "/")
}

// matchesIntegrity compares a stream with an integrity validIntegrity accepted, as npm does: the strongest algorithm it names
// decides, and one matching hash of that algorithm is enough.
func matchesIntegrity(source io.Reader, integrity string) (bool, error) {
	algorithms := []struct {
		name string
		make func() hash.Hash
	}{{"sha512", sha512.New}, {"sha384", sha512.New384}, {"sha256", sha256.New}, {"sha1", sha1.New}}
	for _, algorithm := range algorithms {
		digests := []string{}
		for _, token := range strings.Fields(integrity) {
			if name, digest, ok := strings.Cut(token, "-"); ok && name == algorithm.name {
				digests = append(digests, digest)
			}
		}
		if len(digests) == 0 {
			continue
		}
		sum := algorithm.make()
		if _, err := io.Copy(sum, source); err != nil {
			return false, err
		}
		got := base64.StdEncoding.EncodeToString(sum.Sum(nil))
		for _, digest := range digests {
			if digest == got {
				return true, nil
			}
		}
		return false, nil
	}
	return false, nil
}

// ReadBundlesDocument reads the document ReadBundles was printed to: one JSON object, every member present, nothing else.
func ReadBundlesDocument(raw []byte) (Bundles, error) {
	var bundles Bundles
	if err := strictObject(raw, &bundles, "schema_version", "skipped", "members"); err != nil {
		return Bundles{}, fmt.Errorf("bundles: %w", err)
	}
	if bundles.SchemaVersion != BundlesSchema {
		return Bundles{}, fmt.Errorf("bundles: schema_version %d is not %d", bundles.SchemaVersion, BundlesSchema)
	}
	var shape struct {
		Members []json.RawMessage `json:"members"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return Bundles{}, fmt.Errorf("bundles: %w", err)
	}
	seen := map[string]bool{}
	for i, item := range shape.Members {
		var member BundledMember
		if err := strictObject(item, &member, "path", "name", "version", "cover", "covered_by", "reason", "detail", "gap"); err != nil {
			return Bundles{}, fmt.Errorf("bundles: members[%d]: %w", i, err)
		}
		switch member.Reason {
		case "", ReasonParentUnbound, ReasonBundledIdentityMismatch, ReasonBundledManifestMissing, ReasonBundledManifestUnusable, ReasonBundledParentMismatch:
		default:
			return Bundles{}, fmt.Errorf("bundles: members[%d]: unknown reason", i)
		}
		if member.Path == "" || seen[member.Path] || (member.Reason != "" && member.Gap != "") {
			return Bundles{}, fmt.Errorf("bundles: members[%d] is not one reading of one entry", i)
		}
		seen[member.Path] = true
	}
	if bundles.Skipped && len(bundles.Members) > 0 {
		return Bundles{}, errors.New("bundles: a reading that was skipped has no members")
	}
	return bundles, nil
}

// judgeBundles adds to a decision what the reading establishes: an entry that is not what the tarball holds is not bound, and
// a tarball that was not read is missing evidence, one gap per covering artifact. The reading is never taken on its word for
// which entries it covers: they are the target graph's, and one the document does not answer for is unread.
func judgeBundles(in Input, report *Report) {
	if in.Bundles == nil {
		return
	}
	out := BundleReport{}
	refused := map[string]bool{}
	for _, unbound := range report.Bindability.Unbound {
		if unbound.Reason == ReasonParentUnbound {
			refused[unbound.Path] = true
		}
	}
	readings := make(map[string]BundledMember, len(in.Bundles.Members))
	for _, member := range in.Bundles.Members {
		readings[member.Path] = member
	}
	gaps, mismatched := map[string]bool{}, map[string]bool{}
	for _, member := range bundledMembers(in.Target) {
		occurrence, cover := member.occurrence, member.cover
		if refused[occurrence.Path] {
			continue // its covering artifact is not bound: the entry is refused already
		}
		if in.Bundles.Skipped {
			out.Skipped++
			continue
		}
		id := coverID(cover)
		reading, ok := readings[occurrence.Path]
		if !ok || reading.Cover != id || reading.Name != occurrence.Name || reading.Version != occurrence.Version || reading.Reason == ReasonParentUnbound {
			reading = BundledMember{Gap: "no reading of its tarball answers for " + occurrence.Path}
		}
		switch {
		case reading.Gap != "":
			out.Unread++
			if !gaps[id] {
				gaps[id] = true
				report.Coverage = append(report.Coverage, CoverageGap{
					Name: cover.Name, Version: cover.Version, Sides: []string{"target"}, Gap: "bundle not read: " + reading.Gap, Cause: GapBundle,
				})
			}
		case reading.Reason == ReasonBundledParentMismatch:
			out.Refused++
			if !mismatched[id] {
				mismatched[id] = true
				report.Bindability.add(cover, reading.Reason, reading.Detail)
			}
		case reading.Reason != "":
			out.Refused++
			report.Bindability.add(occurrence, reading.Reason, reading.Detail)
		default:
			out.Verified++
		}
	}
	sort.SliceStable(report.Bindability.Unbound, func(i, j int) bool {
		return report.Bindability.Unbound[i].Path < report.Bindability.Unbound[j].Path
	})
	report.Bundles = &out
}

func (b *Bindability) add(occurrence Occurrence, reason, detail string) {
	b.Bound = false
	b.Unbound = append(b.Unbound, Unbound{
		Path: occurrence.Path, Name: occurrence.Name, Alias: occurrence.Alias, Version: occurrence.Version,
		Origin: occurrence.Origin, Reason: reason, Detail: detail,
	})
}
