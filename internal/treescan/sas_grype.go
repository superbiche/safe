package treescan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
)

// Bounds of one observation. What does not fit is missing, never cut short.
const (
	sasGrypeTimeout = 5 * time.Minute
	sasGrypeItems   = 10_000
	sasGrypeOutput  = 256 << 20
)

// Grype skips, without failing, a version it cannot order. These are the
// versions its semantic comparison orders as the ecosystem does: a Composer
// stability suffix is not one (1.0-p1 comes after 1.0, not before).
var sasVersions = map[string]*regexp.Regexp{
	cidelta.EcosystemNPM:      regexp.MustCompile(`^\d{1,18}(\.\d{1,18}){2}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`),
	cidelta.EcosystemComposer: regexp.MustCompile(`^v?\d{1,18}(\.\d{1,18}){0,3}$`),
}

var sasNames = map[string]*regexp.Regexp{
	cidelta.EcosystemNPM:      regexp.MustCompile(`^(@[0-9A-Za-z~_-][0-9A-Za-z._~-]*/)?[0-9A-Za-z~_-][0-9A-Za-z._~-]*$`),
	cidelta.EcosystemComposer: regexp.MustCompile(`^[0-9a-z][0-9a-z._-]*/[0-9a-z][0-9a-z._-]*$`),
}

// The package types syft and grype give the two ecosystems.
var sasTypes = map[string]string{cidelta.EcosystemNPM: "npm", cidelta.EcosystemComposer: "php-composer"}

var (
	sasAdvisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	sasTerminal   = regexp.MustCompile("\x1b\\[[0-9;]*m")
	// Grype ends well after a matcher or a database record failed, and says it
	// only in its log, some of it at the debug level.
	sasGrypeTrouble = regexp.MustCompile(`\bWARN\b|\bERROR\b|\berror=|constraint error|(?i:unable to|could not|failed to)`)
	// What these lines report is not part of an observation.
	sasGrypeContext = regexp.MustCompile(`unable to fetch (known exploited|epss|cwes) from vulnerability`)
)

// The line that says that the debug level was on.
const sasGrypeLogged = "gathering packages"

type sasPackage struct{ kind, name, version, purl string }

// SasGrype reads the advisories of the local Grype database for exact public
// packages. It returns one signal per item, in their order. It downloads
// nothing and writes only in a scratch directory. A signal is complete only
// when grype shows that it read that package against a current database.
func SasGrype(ctx context.Context, h *host.Host, items []cidelta.IdentityReading) []cidelta.AdvisorySignal {
	return sasGrype(ctx, h, items, time.Now)
}

func sasGrype(ctx context.Context, h *host.Host, items []cidelta.IdentityReading, now func() time.Time) []cidelta.AdvisorySignal {
	signals := make([]cidelta.AdvisorySignal, len(items))
	packages := make([]sasPackage, len(items))
	var inventory []sasPackage
	seen := map[sasPackage]bool{}
	for i, item := range items {
		p, reason := sasPackageOf(item)
		if reason != "" {
			signals[i] = sasMissing(reason)
			continue
		}
		packages[i] = p
		if !seen[p] {
			seen[p] = true
			inventory = append(inventory, p)
		}
	}
	if len(inventory) == 0 {
		return signals
	}
	ctx, cancel := context.WithTimeout(ctx, sasGrypeTimeout)
	defer cancel()
	found, err := sasMatch(ctx, h, inventory, now)
	if ctx.Err() != nil {
		err = errors.New("grype_interrupted")
	}
	for i, p := range packages {
		switch {
		case p == sasPackage{}:
		case err != nil:
			signals[i] = sasMissing(err.Error())
		default:
			signals[i] = cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: sasHits(found[p])}
		}
	}
	return signals
}

func sasMissing(reason string) cidelta.AdvisorySignal {
	return cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: reason, Advisories: []cidelta.AdvisoryHit{}}
}

func sasPackageOf(item cidelta.IdentityReading) (sasPackage, string) {
	name := item.Name
	if item.Ecosystem == cidelta.EcosystemComposer {
		name = strings.ToLower(name)
	}
	names := sasNames[item.Ecosystem]
	if names == nil || len(name) > projectlane.MaxClosureNameLen || !names.MatchString(name) {
		return sasPackage{}, "grype_identity_unsupported"
	}
	if len(item.Version) > projectlane.MaxClosureVersionLen || !sasVersions[item.Ecosystem].MatchString(item.Version) {
		return sasPackage{}, "grype_version_unsupported"
	}
	purl := "pkg:" + item.Ecosystem + "/" + strings.Replace(name, "@", "%40", 1) + "@" + url.PathEscape(item.Version)
	return sasPackage{sasTypes[item.Ecosystem], name, item.Version, purl}, ""
}

// sasMatch gives the matches of each package. Its errors are the reasons of
// the signals: fixed words, with nothing of what grype printed.
func sasMatch(ctx context.Context, h *host.Host, inventory []sasPackage, now func() time.Time) (map[sasPackage][]sasGrypeMatch, error) {
	if len(inventory) > sasGrypeItems {
		return nil, errors.New("grype_batch_too_large")
	}
	work, err := h.MkdirTemp("sas-grype.")
	if err != nil {
		return nil, errors.New("grype_scratch_unavailable")
	}
	defer os.RemoveAll(work)
	s := sasScan{home: h.Roots.Home, work: work, bom: work + "/inventory.cdx.json", read: work + "/read.cdx.json"}
	// Not the shim of a version manager: it would need the operator's home, and
	// may install what it does not find.
	r := &run{h: h, ctx: ctx, work: work, tools: audittool.New(h)}
	if s.grype, err = r.program("grype"); err != nil {
		return nil, errors.New("grype_unavailable")
	}
	if os.Mkdir(work+"/cwd", 0o700) != nil || os.WriteFile(work+"/grype.yaml", []byte("check-for-app-update: false\n"), 0o600) != nil ||
		os.WriteFile(s.bom, sasInventory(inventory), 0o600) != nil {
		return nil, errors.New("grype_scratch_unavailable")
	}

	out, _, err := s.run(ctx, "db", "status", "-o", "json")
	if err != nil {
		return nil, errors.New("grype_db_status_failed")
	}
	var before sasDatabase
	if json.Unmarshal(out, &before) != nil {
		return nil, errors.New("grype_db_status_failed")
	}
	if err := before.usable(now()); err != nil {
		return nil, err
	}

	out, log, err := s.run(ctx, "sbom:"+s.bom, "-o", "json", "-o", "cyclonedx-json="+s.read)
	if err != nil {
		return nil, errors.New("grype_match_failed")
	}
	if !sasLogClean(log) {
		return nil, errors.New("grype_match_incomplete")
	}
	var doc sasGrypeReport
	if json.Unmarshal(out, &doc) != nil || doc.Matches == nil || doc.Descriptor.Name != "grype" {
		return nil, errors.New("grype_output_invalid")
	}
	if err := doc.Descriptor.DB.Status.usable(now()); err != nil {
		return nil, err
	}
	if doc.Descriptor.DB.Status != before {
		return nil, errors.New("grype_db_changed")
	}
	// The configuration of this scan ignores nothing.
	if len(doc.IgnoredMatches) > 0 {
		return nil, errors.New("grype_matches_ignored")
	}
	if doc.Source.Type != "sbom-file" || doc.Source.Target != s.bom || !sasRead(s.read, inventory) {
		return nil, errors.New("grype_inventory_unproven")
	}
	return doc.byPackage(inventory)
}

type sasScan struct{ grype, home, work, bom, read string }

// run starts grype with nothing of the caller: no variable, no home, no
// configuration but the one of this scan, and no way out to the network.
func (s sasScan) run(ctx context.Context, args ...string) (out, log []byte, err error) {
	cmd := exec.CommandContext(ctx, s.grype, append([]string{"-c", s.work + "/grype.yaml"}, args...)...)
	cmd.Dir = s.work + "/cwd"
	cmd.Env = []string{
		"PATH=" + host.SystemPath(), "HOME=" + s.work, "TMPDIR=" + s.work, "LC_ALL=C", "NO_COLOR=1",
		"HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9",
		"GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_LOG_LEVEL=debug",
		"GRYPE_DB_CACHE_DIR=" + s.home + "/.cache/grype/db", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_REQUIRE_UPDATE_CHECK=false",
		// Grype's own limit is 5 days.
		"GRYPE_DB_VALIDATE_AGE=true", "GRYPE_DB_MAX_ALLOWED_BUILT_AGE=" + grypeDatabaseAge.String(),
	}
	stdout, stderr := &sasBuffer{left: sasGrypeOutput}, &sasBuffer{left: sasGrypeOutput}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = runGroup(cmd)
	return stdout.Bytes(), stderr.Bytes(), err
}

// sasBuffer refuses what is over its limit, which ends the command in error.
type sasBuffer struct {
	bytes.Buffer
	left int
}

func (b *sasBuffer) Write(p []byte) (int, error) {
	if len(p) > b.left {
		return 0, errors.New("output over the limit")
	}
	b.left -= len(p)
	return b.Buffer.Write(p)
}

func sasLogClean(log []byte) bool {
	logged := false
	for line := range lines(sasTerminal.ReplaceAll(log, nil)) {
		if sasGrypeTrouble.MatchString(line) && !sasGrypeContext.MatchString(line) {
			return false
		}
		logged = logged || strings.Contains(line, sasGrypeLogged)
	}
	return logged
}

type sasDatabase struct {
	SchemaVersion string `json:"schemaVersion"`
	Built         string `json:"built"`
	Path          string `json:"path"`
	Valid         bool   `json:"valid"`
	Error         string `json:"error"`
}

func (d sasDatabase) usable(now time.Time) error {
	built, err := time.Parse(time.RFC3339, d.Built)
	switch {
	case !d.Valid || d.Error != "":
		return errors.New("grype_db_invalid")
	case err != nil || built.After(now):
		return errors.New("grype_db_time_invalid")
	case now.Sub(built) > grypeDatabaseAge:
		return errors.New("grype_db_stale")
	}
	return nil
}

type sasProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type sasComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref"`
	Name       string        `json:"name"`
	Version    string        `json:"version"`
	PURL       string        `json:"purl"`
	Properties []sasProperty `json:"properties,omitempty"`
}

type sasBOM struct {
	Format     string         `json:"bomFormat"`
	Spec       string         `json:"specVersion"`
	Version    int            `json:"version"`
	Components []sasComponent `json:"components"`
}

func sasInventory(inventory []sasPackage) []byte {
	bom := sasBOM{Format: "CycloneDX", Spec: "1.6", Version: 1}
	for i, p := range inventory {
		bom.Components = append(bom.Components, sasComponent{Type: "library", BOMRef: fmt.Sprintf("sas-%d", i), Name: p.name, Version: p.version, PURL: p.purl})
	}
	raw, _ := json.Marshal(bom) // strings and an integer
	return raw
}

// sasRead reports whether the inventory that grype read, which it writes back
// with the type it gave each package, is the one it was given.
func sasRead(path string, inventory []sasPackage) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, sasGrypeOutput+1))
	var bom sasBOM
	if err != nil || len(raw) > sasGrypeOutput || json.Unmarshal(raw, &bom) != nil || len(bom.Components) != len(inventory) {
		return false
	}
	read := map[sasPackage]bool{}
	for _, c := range bom.Components {
		for _, property := range c.Properties {
			if property.Name == "syft:package:type" {
				read[sasPackage{property.Value, c.Name, c.Version, c.PURL}] = true
			}
		}
	}
	return !slices.ContainsFunc(inventory, func(p sasPackage) bool { return !read[p] })
}

type sasGrypeReport struct {
	Matches        []sasGrypeMatch   `json:"matches"`
	IgnoredMatches []json.RawMessage `json:"ignoredMatches"`
	Source         struct {
		Type   string `json:"type"`
		Target string `json:"target"`
	} `json:"source"`
	Descriptor struct {
		Name string `json:"name"`
		DB   struct {
			Status sasDatabase `json:"status"`
		} `json:"db"`
	} `json:"descriptor"`
}

type sasGrypeMatch struct {
	Vulnerability struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
	} `json:"vulnerability"`
	Related []struct {
		ID string `json:"id"`
	} `json:"relatedVulnerabilities"`
	Artifact struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"artifact"`
}

// byPackage refuses the whole report for one match that cannot be told: a
// finding that is dropped would read as a clean package.
func (doc sasGrypeReport) byPackage(inventory []sasPackage) (map[sasPackage][]sasGrypeMatch, error) {
	found := map[sasPackage][]sasGrypeMatch{}
	for _, p := range inventory {
		found[p] = nil
	}
	for _, m := range doc.Matches {
		p := sasPackage{m.Artifact.Type, m.Artifact.Name, m.Artifact.Version, m.Artifact.PURL}
		_, asked := found[p]
		valid := asked && sasValidID(m.Vulnerability.ID)
		for _, related := range m.Related {
			valid = valid && sasValidID(related.ID)
		}
		if !valid {
			return nil, errors.New("grype_output_invalid")
		}
		found[p] = append(found[p], m)
	}
	return found, nil
}

func sasValidID(id string) bool {
	return len(id) <= projectlane.MaxClosureAdvisoryIDLen && sasAdvisoryID.MatchString(id)
}

// sasHits is one hit per advisory, with every alias and the most severe of
// the severities its matches have.
func sasHits(matches []sasGrypeMatch) []cidelta.AdvisoryHit {
	hits := []cidelta.AdvisoryHit{}
	for _, m := range matches {
		id := m.Vulnerability.ID
		at := slices.IndexFunc(hits, func(hit cidelta.AdvisoryHit) bool { return strings.EqualFold(hit.ID, id) })
		if at < 0 {
			at = len(hits)
			hits = append(hits, cidelta.AdvisoryHit{ID: id, Aliases: []string{}, Severity: projectlane.SeverityUnknown, Malware: sasMalware(id)})
		}
		hit := &hits[at]
		if severity := sasSeverity(m.Vulnerability.Severity); slices.Index(sasLadder, severity) > slices.Index(sasLadder, hit.Severity) {
			hit.Severity = severity
		}
		for _, related := range m.Related {
			known := func(alias string) bool { return strings.EqualFold(alias, related.ID) }
			if !known(hit.ID) && !slices.ContainsFunc(hit.Aliases, known) {
				hit.Aliases = append(hit.Aliases, related.ID)
				hit.Malware = hit.Malware || sasMalware(related.ID)
			}
		}
	}
	for _, hit := range hits {
		slices.Sort(hit.Aliases)
	}
	slices.SortFunc(hits, func(a, b cidelta.AdvisoryHit) int { return strings.Compare(a.ID, b.ID) })
	return hits
}

func sasMalware(id string) bool { return strings.HasPrefix(strings.ToUpper(id), "MAL-") }

var sasLadder = []string{projectlane.SeverityUnknown, projectlane.SeverityLow, projectlane.SeverityModerate, projectlane.SeverityHigh, projectlane.SeverityCritical}

func sasSeverity(label string) string {
	switch label = strings.ToLower(label); label {
	case "medium":
		return projectlane.SeverityModerate
	case "negligible":
		return projectlane.SeverityLow
	}
	if slices.Contains(sasLadder, label) {
		return label
	}
	return projectlane.SeverityUnknown
}
