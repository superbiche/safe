package pkgaudit

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/verdict"
)

// An audit is one question with all that was read for it, then what it gave.
type audit struct {
	*Auditor
	q        *question
	resolved resolution
	// version is the first one the command installs, or what was asked when
	// that is not known.
	version  string
	ages     releaseAges
	socket   socketReading
	siblings []verdict.SocketSibling
	osv      osvAnswer
	// versions keeps each version's advisories apart, and advisories holds
	// them together.
	versions   []versionAdvisories
	advisories classification
	// Days a release waits, and whether the fix of an advisory waits too.
	cooldown int
	enforce  bool
	fixes    []string // the advisories the young releases fix
	custom   bool     // a source public advisories say nothing about
	listing  verdict.Blocklist

	verdict.Result
}

type versionAdvisories struct {
	Version        string         `json:"version"`
	Classification classification `json:"classification"`
}

// examine reads everything, then has the verdict decided. It reports nothing
// and writes no record. Its errors are failures of the audit itself.
func (a *Auditor) examine(q *question) (*audit, error) {
	t := &audit{Auditor: a, q: q, advisories: newClassification()}
	p := a.install()
	var refused string
	if t.cooldown, t.enforce, refused = p.cooldown(); refused != "" {
		return nil, fmt.Errorf("the configuration key install.cooldown_days is %q, which safe cannot honour "+
			"(a whole number of days from 0 to %d); set it in the operator's run configuration to a whole number of days from 0 to %[2]d "+
			"(0 disables the cooldown), then retry; nothing was decided", refused, projectlane.MaxCooldownDays)
	}
	t.resolved = a.resolve(q)
	t.version = q.version
	if t.resolved.ok {
		t.version = t.resolved.primary()
	}
	// Socket reads the age too: it is asked about fresh releases only.
	t.ages = releaseAges{status: 2}
	if t.resolved.ok && (t.cooldown > 0 || p.asksSocket(q.ecosystem)) {
		publicSource := len(q.sources) == 0 && (q.ecosystem != "go" || q.selection.publicGoProxy())
		if publicSource || q.ecosystem == "npm" || q.ecosystem == "python" {
			t.ages = a.readAges(q.ecosystem, q.name, t.resolved.versions)
		}
	}
	t.readBehaviour(p)
	t.readAdvisories()
	t.custom = slices.ContainsFunc(q.sources, func(source string) bool { return !p.trusts(sourceURL(source), q.ecosystem) })
	list := a.blocklist()
	t.listing = verdict.Blocklist{Readable: list.readable, Reason: list.reason(q.ecosystem, q.listed()), Path: list.path}
	if a.ctx.Err() != nil {
		return nil, errors.New("the audit was interrupted")
	}
	t.Result = verdict.Decide(t.evidence())
	return t, nil
}

// readBehaviour asks Socket about every version the command can install: a
// clean first one must not bring in another nobody looked at.
func (t *audit) readBehaviour(p *policy) {
	q := t.q
	switch {
	case p.socketMode == "never":
		t.socket = socketReading{Status: "skipped", Note: "disabled by install.socket.mode=never"}
		return
	case !p.asksSocket(q.ecosystem):
		t.socket = socketReading{Status: "out_of_scope", Note: "outside Socket scope: " + q.ecosystem + " not in install.socket.ecosystems"}
		if q.ecosystem == "java" {
			t.socket.Note = "Socket has no Maven tier"
		}
		return
	case !t.resolved.ok:
		t.socket = consent(p.window, unknownAgeNote)
		if t.lead.SocketConsent || p.socketMode == "always" {
			if q.addressed {
				t.socket = socketReading{Status: "error", Note: "not asked: an address is no package that Socket scores"}
				return
			}
			t.socket = t.askSocket(q.ecosystem, q.spec, t.socketBudget())
		}
		return
	}
	age := t.ages.age(t.version)
	t.socket = t.readSocket(q.ecosystem, q.name, t.version, age)
	if age != unknownAge && age < t.cooldown && t.socket.Status == "error" && t.socket.Timeout {
		t.socket = t.retryFresh(q.ecosystem, q.name, t.version, age)
	}
	for _, version := range t.resolved.versions[1:] {
		age := t.ages.age(version)
		reading := t.readSocket(q.ecosystem, q.name, version, age)
		t.siblings = append(t.siblings, verdict.SocketSibling{
			Version: version, Status: reading.Status, Class: reading.class(), Score: reading.score(), Reason: reading.Reason, AgeDays: age,
		})
	}
}

func (t *audit) readAdvisories() {
	q := t.q
	if q.addressed {
		t.osv = osvAnswer{Status: notAsked, Note: "an address is no package that OSV knows", Vulns: []any{}}
		return
	}
	if !t.resolved.ok {
		t.osv = t.queryOSV(newQuery(q.ecosystem, q.name, ""))
		return
	}
	catalog, _ := t.kev()
	var alias func(map[string]any) string
	if catalog != nil { // without the catalog nothing may be lowered
		alias = func(record map[string]any) string { return t.aliasBand(t.host.Stderr, record, catalog) }
	}
	failed := false
	for i, version := range t.resolved.versions {
		answer := t.queryOSV(newQuery(q.ecosystem, q.name, version))
		found := classify(answer.Vulns, advisoryEcosystem(q.ecosystem), q.name, catalog, alias)
		t.versions = append(t.versions, versionAdvisories{version, found})
		t.advisories.merge(found)
		failed = failed || !answer.ok()
		if i == 0 {
			t.osv = answer
		}
	}
	if failed && t.osv.ok() {
		t.osv.Status, t.osv.Note = "error", "OSV gave no whole answer for another version of this install"
	}
	if t.cooldown == 0 || t.ages.status != 0 || t.ages.age(t.ages.youngest) >= t.cooldown {
		return
	}
	// A release that is the fix of an advisory must not wait: the wait would
	// keep the vulnerable version in place. The questions above cannot tell,
	// they give only what affects a version.
	var young []string
	for _, version := range t.resolved.versions {
		if t.ages.age(version) < t.cooldown {
			young = append(young, version)
		}
	}
	if history := t.queryOSV(newQuery(q.ecosystem, q.name, "")); history.ok() {
		t.fixes = remediates(history.Vulns, advisoryEcosystem(q.ecosystem), q.name, young)
	}
}

// evidence is what the verdict is made of.
func (t *audit) evidence() verdict.Evidence {
	osv := verdict.OSV{Status: "error", RemediatedCount: len(t.advisories.Remediated), TotalCount: len(t.advisories.Affecting)}
	if t.osv.ok() || t.osv.Status == notAsked {
		osv.Status = t.osv.Status
	}
	for _, found := range t.advisories.Affecting {
		osv.Affecting = append(osv.Affecting, verdict.Advisory{ID: found.ID, Severity: found.Severity, Malware: found.Malware})
	}
	if !t.resolved.ok {
		// No version, so nothing affects it: the history of the package says
		// what it could be.
		var malware []string
		for _, vuln := range t.osv.Vulns {
			osv.HistoricalCritical = osv.HistoricalCritical || strings.EqualFold(text(member(vuln, "database_specific", "severity")), "critical")
			if id := text(member(vuln, "id")); malwareID(id) {
				malware = append(malware, audittool.Clean(id))
			}
		}
		osv.TotalCount, osv.HistoricalMalwareIDs = len(t.osv.Vulns), strings.Join(malware, ", ")
	}
	release := verdict.Release{
		RC: t.ages.status, Version: t.ages.youngest, CooldownDays: t.cooldown,
		SecurityFixIDs: strings.Join(t.fixes, ", "), CooldownSecurityFix: t.fixPolicy(),
	}
	if t.ages.youngest != "" {
		release.Age = t.ages.age(t.ages.youngest)
	}
	if age := t.primaryAge(); age != nil {
		release.PrimaryAge = strconv.Itoa(*age)
	}
	resolved := verdict.Resolution{OK: t.resolved.ok, PrimaryVersion: t.version}
	if t.resolved.ok {
		resolved.Label = strings.Join(t.resolved.versions, ", ")
	}
	return verdict.Evidence{
		Resolution: resolved, Socket: t.socket.evidence(t.install().window), SocketSiblings: t.siblings, OSV: osv, Release: release,
		CustomSource: t.custom, Blocklist: t.listing, BlockSeverities: t.install().blocking,
	}
}

func (t *audit) fixPolicy() string {
	if t.enforce {
		return "enforce"
	}
	return "exempt"
}

func (t *audit) primaryAge() *int {
	if age := t.ages.age(t.version); t.resolved.ok && age != unknownAge {
		return &age
	}
	return nil
}

// blocklistPasses reports whether the blocklist was read and does not name
// the package.
func (t *audit) blocklistPasses() bool { return t.listing.Readable && t.listing.Reason == "" }

// exactSpec is the package at the version that was judged.
func (t *audit) exactSpec() string { return t.q.name + "@" + t.version }

func (t *audit) artifact(version string) artifact {
	return artifact{t.q.ecosystem, t.q.name, version, t.q.source()}
}
