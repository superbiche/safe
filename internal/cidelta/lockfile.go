package cidelta

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"

	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/lockdiff"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

type parsedLockfile struct {
	Ecosystem   string
	Format      string
	Occurrences map[string]lockOccurrence
	ByName      map[string][]lockOccurrence
	Locals      map[string]lockdiff.LocalPackage
}

type lockOccurrence struct {
	dist, source      composerRef
	packagist         bool
	Path              string
	Name              string
	Alias             string
	Section           string
	Dev               bool
	Optional          bool
	Version           string
	SafeSource        string
	SourceStatus      string
	Integrity         string
	SourceKey         string
	IntegrityKey      string
	UnsupportedReason string
	ChangeKindHint    string
	HasIntegrity      bool
	Bundled           bool
	Shrinkwrap        bool
}

func (o lockOccurrence) structuralGap() string {
	switch {
	case o.UnsupportedReason != "":
		return o.UnsupportedReason
	case o.SourceStatus == SourceMissing:
		return "missing_source"
	case o.SourceStatus == SourceUnsafe:
		return "unsafe_source_url"
	case !o.HasIntegrity:
		return "missing_integrity"
	}
	return ""
}

func (o lockOccurrence) identity() projectlane.Identity {
	return projectlane.Identity{Name: o.Name, Version: o.Version}
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func parseLockfile(raw []byte, label, requestedFormat string, registryHosts []string) (parsedLockfile, string, string) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return parsedLockfile{}, FormatUnsupported, label + "_lockfile_empty"
	}
	if err := strictjson.RejectConflictMarkers(raw); err != nil {
		return parsedLockfile{}, FormatUnsupported, label + "_lockfile_conflict_markers"
	}
	root, err := strictjson.ParseObject(raw)
	if err != nil {
		return parsedLockfile{}, FormatUnsupported, label + "_lockfile_invalid_json"
	}

	_, hasLockfileVersion := root["lockfileVersion"]
	hasLockfileVersionVariant := hasFoldedKey(root, "lockfileVersion")
	_, hasPackagesDev := root["packages-dev"]
	hasPackagesDevVariant := hasFoldedKey(root, "packages-dev")
	_, hasContentHash := root["content-hash"]
	packagesRaw, hasPackages := root["packages"]

	isComposerShape := hasPackagesDev || hasPackagesDevVariant || hasContentHash || (hasPackages && jsonStartsWith(packagesRaw, '['))
	isNPMShape := hasLockfileVersion || hasLockfileVersionVariant || (hasPackages && jsonStartsWith(packagesRaw, '{'))

	if isNPMShape && !isComposerShape {
		if requestedFormat != "" && requestedFormat != FormatAuto && requestedFormat != EcosystemNPM {
			return parsedLockfile{}, FormatUnsupported, label + "_format_mismatch"
		}
		return parseNPMLockfile(raw, root, label, registryHosts)
	}
	if isComposerShape && !isNPMShape {
		if requestedFormat != "" && requestedFormat != FormatAuto && requestedFormat != EcosystemComposer {
			return parsedLockfile{}, FormatUnsupported, label + "_format_mismatch"
		}
		return parseComposerLockfile(root, label)
	}

	return parsedLockfile{}, FormatUnsupported, label + "_unsupported_lockfile_format"
}

func parseNPMLockfile(raw []byte, root map[string]json.RawMessage, label string, registryHosts []string) (parsedLockfile, string, string) {
	if err := strictjson.RejectVariants(root, "lockfileVersion", "packages"); err != nil {
		return parsedLockfile{}, FormatUnsupported, label + "_lockfile_invalid_schema"
	}
	versionRaw, ok := root["lockfileVersion"]
	if !ok {
		return parsedLockfile{}, FormatUnsupported, label + "_unsupported_lockfile_version"
	}
	var lfVersion int64
	if err := json.Unmarshal(versionRaw, &lfVersion); err != nil {
		return parsedLockfile{}, FormatUnsupported, label + "_unsupported_lockfile_version"
	}
	if lfVersion == 1 {
		return parsedLockfile{}, FormatNPMv1, label + "_unsupported_lockfile_version"
	}
	if lfVersion != 2 && lfVersion != 3 {
		return parsedLockfile{}, FormatUnsupported, label + "_unsupported_lockfile_version"
	}
	format := FormatNPMv2
	if lfVersion == 3 {
		format = FormatNPMv3
	}

	records, _, err := lockdiff.ParseRecords(raw, label, registryHosts)
	if err != nil {
		return parsedLockfile{}, format, label + "_lockfile_invalid_schema"
	}
	localsList, err := lockdiff.ParseLocalPackages(raw, label)
	if err != nil {
		return parsedLockfile{}, format, label + "_lockfile_invalid_schema"
	}

	parsed := parsedLockfile{
		Ecosystem:   EcosystemNPM,
		Format:      format,
		Occurrences: make(map[string]lockOccurrence, len(records)),
		ByName:      make(map[string][]lockOccurrence),
		Locals:      make(map[string]lockdiff.LocalPackage, len(localsList)),
	}
	for _, local := range localsList {
		parsed.Locals[local.Path] = local
	}

	for _, rec := range records {
		occ := npmRecordToOccurrence(rec)
		parsed.Occurrences[occ.Path] = occ
		parsed.ByName[occ.Name] = append(parsed.ByName[occ.Name], occ)
	}
	for name := range parsed.ByName {
		sort.Slice(parsed.ByName[name], func(i, j int) bool {
			return parsed.ByName[name][i].Path < parsed.ByName[name][j].Path
		})
	}
	return parsed, format, ""
}

func npmRecordToOccurrence(rec lockdiff.Record) lockOccurrence {
	if rec.Link {
		name := npmPathPackageName(rec.Path)
		return lockOccurrence{
			Path:              rec.Path,
			Name:              name,
			SourceStatus:      SourceMissing,
			SourceKey:         hashKey("link", rec.LinkTarget),
			IntegrityKey:      hashKey("link", ""),
			UnsupportedReason: "unsupported_link_entry",
			ChangeKindHint:    ChangeLink,
		}
	}

	safeURL, sourceStatus, urlReason := checkSourceURL(rec.Resolved)
	unsupported := ""
	changeHint := ""

	switch {
	case rec.InBundle:
		unsupported = "unsupported_bundled_entry"
		changeHint = ChangeBundled
	case rec.HasShrinkwrap:
		unsupported = "unsupported_shrinkwrap_entry"
	case rec.Source == projectlane.KindGit || rec.Source == projectlane.KindFile:
		unsupported = "unsupported_source_scheme"
		safeURL = ""
		sourceStatus = SourceUnsafe
	case rec.Source != projectlane.KindRegistry && rec.DeclaredName != "" && rec.DeclaredName != rec.Name:
		// A non-registry descriptor must not self-declare a registry alias
		// unless its host was explicitly registered via --registry-host.
		unsupported = "unsupported_remote_alias"
	case urlReason != "" && sourceStatus == SourceUnsafe:
		unsupported = urlReason
	}

	if rec.Source != projectlane.KindRegistry && rec.Source != projectlane.KindRemote && sourceStatus == SourceSafe {
		safeURL = ""
		sourceStatus = SourceUnsafe
		if unsupported == "" {
			unsupported = "unsafe_source_url"
		}
	}

	return lockOccurrence{
		Path:              rec.Path,
		Name:              rec.Name,
		Alias:             rec.Alias,
		Dev:               rec.Dev,
		Optional:          rec.Optional,
		Version:           rec.Version,
		SafeSource:        safeURL,
		SourceStatus:      sourceStatus,
		Integrity:         rec.Integrity,
		HasIntegrity:      rec.Integrity != "",
		Bundled:           rec.InBundle,
		Shrinkwrap:        rec.HasShrinkwrap,
		SourceKey:         hashKey("npm-source", rec.Resolved),
		IntegrityKey:      hashKey("npm-integrity", rec.Integrity),
		UnsupportedReason: unsupported,
		ChangeKindHint:    changeHint,
	}
}

func npmPathPackageName(path string) string {
	const marker = "node_modules/"
	if idx := strings.LastIndex(path, marker); idx >= 0 {
		return path[idx+len(marker):]
	}
	return path
}

var composerEntryFields = []string{
	"name", "version", "source", "dist", "type", "time", "require", "require-dev",
}

func parseComposerLockfile(root map[string]json.RawMessage, label string) (parsedLockfile, string, string) {
	if err := strictjson.RejectVariants(root, "packages", "packages-dev", "content-hash"); err != nil {
		return parsedLockfile{}, FormatComposer, label + "_lockfile_invalid_schema"
	}
	prodRaw, okProd := root["packages"]
	devRaw, okDev := root["packages-dev"]
	if !okProd || !okDev {
		return parsedLockfile{}, FormatComposer, label + "_composer_missing_packages_sections"
	}

	var prodEntries []json.RawMessage
	if err := json.Unmarshal(prodRaw, &prodEntries); err != nil || prodEntries == nil {
		return parsedLockfile{}, FormatComposer, label + "_composer_invalid_packages"
	}
	var devEntries []json.RawMessage
	if err := json.Unmarshal(devRaw, &devEntries); err != nil || devEntries == nil {
		return parsedLockfile{}, FormatComposer, label + "_composer_invalid_packages_dev"
	}

	parsed := parsedLockfile{
		Ecosystem:   EcosystemComposer,
		Format:      FormatComposer,
		Occurrences: make(map[string]lockOccurrence, len(prodEntries)+len(devEntries)),
		ByName:      make(map[string][]lockOccurrence, len(prodEntries)+len(devEntries)),
		Locals:      map[string]lockdiff.LocalPackage{},
	}

	seenNames := make(map[string]struct{}, len(prodEntries)+len(devEntries))
	sections := []struct {
		name    string
		dev     bool
		entries []json.RawMessage
	}{
		{name: "packages", dev: false, entries: prodEntries},
		{name: "packages-dev", dev: true, entries: devEntries},
	}

	for _, sec := range sections {
		for _, rawEntry := range sec.entries {
			occ, reason := parseComposerEntry(rawEntry, sec.name, sec.dev)
			if reason != "" {
				return parsedLockfile{}, FormatComposer, label + "_" + reason
			}
			if _, dup := seenNames[occ.Name]; dup {
				return parsedLockfile{}, FormatComposer, label + "_duplicate_composer_package"
			}
			seenNames[occ.Name] = struct{}{}
			parsed.Occurrences[occ.Path] = occ
			parsed.ByName[occ.Name] = append(parsed.ByName[occ.Name], occ)
		}
	}

	return parsed, FormatComposer, ""
}

type composerRef struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Reference string `json:"reference"`
	Shasum    string `json:"shasum"`
}

func parseComposerEntry(raw json.RawMessage, section string, dev bool) (lockOccurrence, string) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return lockOccurrence{}, "composer_invalid_entry"
	}
	if err := strictjson.RejectVariants(members, composerEntryFields...); err != nil {
		return lockOccurrence{}, "composer_invalid_entry"
	}
	for _, key := range []string{"name", "version", "type"} {
		if val, ok := members[key]; ok && bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			return lockOccurrence{}, "composer_invalid_entry"
		}
	}

	var entry struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		Type    string          `json:"type"`
		Dist    json.RawMessage `json:"dist"`
		Source  json.RawMessage `json:"source"`
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		return lockOccurrence{}, "composer_invalid_entry"
	}
	canonicalName, ok := canonicalComposerName(entry.Name)
	if !ok {
		return lockOccurrence{}, "composer_invalid_package_name"
	}
	if !validTokenText(entry.Version, 256) {
		return lockOccurrence{}, "composer_invalid_package_version"
	}

	dist, hasDist, err := parseComposerRef(entry.Dist, true)
	if err != nil {
		return lockOccurrence{}, "composer_invalid_dist"
	}
	src, hasSource, err := parseComposerRef(entry.Source, false)
	if err != nil {
		return lockOccurrence{}, "composer_invalid_source"
	}

	// Pick primary download URL: prefer dist.url, fallback to source.url.
	primaryURL := ""
	if hasDist && dist.URL != "" {
		primaryURL = dist.URL
	} else if hasSource && src.URL != "" {
		primaryURL = src.URL
	}

	safeURL, sourceStatus, urlReason := checkSourceURL(primaryURL)
	// Also inspect secondary source.url if present: never treat an entry with an
	// unsafe source.url as safe even when dist.url looks safe.
	if hasSource && src.URL != "" && src.URL != primaryURL {
		if _, secStatus, _ := checkSourceURL(src.URL); secStatus == SourceUnsafe {
			safeURL = ""
			sourceStatus = SourceUnsafe
			urlReason = "unsafe_source_url"
		}
	}

	// A source or dist reference identifies a revision, not the archive
	// contents. Keep references in the comparison key only.
	integrity := ""
	if hasDist && dist.Shasum != "" {
		if _, err := hex.DecodeString(dist.Shasum); err != nil || len(dist.Shasum) != 40 {
			return lockOccurrence{}, "composer_invalid_dist"
		}
		integrity = "shasum:" + dist.Shasum
	}
	if dist.Reference != "" && !validTokenText(dist.Reference, 256) {
		return lockOccurrence{}, "composer_invalid_dist"
	}
	if src.Reference != "" && !validTokenText(src.Reference, 256) {
		return lockOccurrence{}, "composer_invalid_source"
	}

	unsupported := ""
	switch {
	case strings.EqualFold(entry.Type, "metapackage"):
		unsupported = "unsupported_composer_metapackage"
	case (hasDist && strings.EqualFold(dist.Type, "path")) || (hasSource && strings.EqualFold(src.Type, "path")):
		unsupported = "unsupported_composer_path_source"
		safeURL = ""
		sourceStatus = SourceUnsafe
	case sourceStatus == SourceUnsafe:
		unsupported = urlReason
	}

	// Never trust composer.lock "time" as published_at: it comes from the
	// untrusted candidate checkout. Publication time must come from trusted CI evidence.
	// Match the Composer lane's origin hint for local watch drafts only.
	// It cannot vouch for the archive, or authorize a registry lookup.
	var notify string
	listed := strictjson.RejectVariants(members, "notification-url") == nil &&
		json.Unmarshal(members["notification-url"], &notify) == nil && notify == "https://packagist.org/downloads/"
	return lockOccurrence{
		dist:              dist,
		source:            src,
		packagist:         listed,
		Path:              section + "/" + canonicalName,
		Name:              canonicalName,
		Section:           section,
		Dev:               dev,
		Version:           entry.Version,
		SafeSource:        safeURL,
		SourceStatus:      sourceStatus,
		Integrity:         integrity,
		HasIntegrity:      integrity != "",
		SourceKey:         hashKey("composer-source", dist.Type, dist.URL, src.Type, src.URL),
		IntegrityKey:      hashKey("composer-integrity", dist.Shasum, dist.Reference, src.Reference),
		UnsupportedReason: unsupported,
	}, ""
}

func parseComposerRef(raw json.RawMessage, allowShasum bool) (composerRef, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return composerRef{}, false, nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &members); err != nil || members == nil {
		return composerRef{}, false, fmt.Errorf("not an object")
	}
	if allowShasum {
		if err := strictjson.RejectVariants(members, "type", "url", "reference", "shasum"); err != nil {
			return composerRef{}, false, err
		}
	} else {
		if err := strictjson.RejectVariants(members, "type", "url", "reference"); err != nil {
			return composerRef{}, false, err
		}
	}
	var ref composerRef
	if err := json.Unmarshal(trimmed, &ref); err != nil {
		return composerRef{}, false, err
	}
	return ref, true, nil
}

func canonicalComposerName(name string) (string, bool) {
	if !validTokenText(name, 256) {
		return "", false
	}
	lower := strings.ToLower(name)
	parts := strings.Split(lower, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	for _, p := range parts {
		if p == "." || p == ".." || strings.Contains(p, "..") {
			return "", false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
				return "", false
			}
		}
	}
	return lower, true
}

var secretTokenPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"glpat-", "npm_", "xoxb-", "xoxp-", "xoxa-", "AKIA",
}

// checkSourceURL validates whether a lockfile source descriptor is safe to echo.
// Only clean HTTPS URLs without userinfo, query string, fragment, control bytes,
// backslashes or credential-shaped segments are echoed. Unsafe URLs are never
// returned or interpolated into reasons.
func checkSourceURL(raw string) (safeURL string, status string, reason string) {
	if raw == "" {
		return "", SourceMissing, "missing_source"
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x21 || b >= 0x7f || b == '\\' {
			return "", SourceUnsafe, "unsafe_source_url"
		}
	}
	if !strings.HasPrefix(raw, "https://") {
		return "", SourceUnsafe, "unsafe_source_url"
	}
	if strings.ContainsAny(raw, "?#") {
		return "", SourceUnsafe, "unsafe_source_url"
	}
	rest := raw[len("https://"):]
	authority := rest
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority = rest[:slash]
	}
	if authority == "" || strings.Contains(authority, "@") {
		return "", SourceUnsafe, "unsafe_source_url"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.Host == "" || parsed.Hostname() == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", SourceUnsafe, "unsafe_source_url"
	}
	if !bytes.Equal(laneredact.Redact([]byte(raw)), []byte(raw)) {
		return "", SourceUnsafe, "unsafe_source_url"
	}
	for _, seg := range strings.Split(parsed.Path, "/") {
		for _, prefix := range secretTokenPrefixes {
			if strings.HasPrefix(seg, prefix) && len(seg) > len(prefix)+4 {
				return "", SourceUnsafe, "unsafe_source_url"
			}
		}
	}
	return raw, SourceSafe, ""
}

func hashKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hasFoldedKey(m map[string]json.RawMessage, name string) bool {
	for k := range m {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

func jsonStartsWith(raw json.RawMessage, ch byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == ch
}

func validTokenText(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) < 0
}
