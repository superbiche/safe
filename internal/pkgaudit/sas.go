package pkgaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/projectlane"
)

// Sas qualifies exact public artifacts at a dedicated collection origin
// (docs/maps/safe-lanes.md, "Sas and Relais"). SasSignals is its reading of
// the public signals: it observes and decides nothing, and holds no install,
// grant or signing authority.
//
// What it reads, for one batch of verified public identities:
//
//   - OSV, fresh, as one snapshot: one batch question for every identity, each
//     advisory record fetched once and held to the modification time the batch
//     gave it. A record that changed meanwhile, a page that is missing or an
//     answer not understood is a gap of the identities it concerns, said as
//     one. An advisory that OSV listed stays listed beside its gap.
//   - The operator's local blocklist.
//   - Socket, from this machine's own verified score cache only, and only when
//     the score is recent: no question is asked, no quota is spent.
//   - Grype: not read yet, said as unsupported.
//
// Nothing about a project is sent: only names and versions go to OSV. The KEV
// catalog is the one already on disk, never refreshed here.

// sasSocketMaxAge is how old a cached Socket score may be and still speak for
// an identity: one daily prefetch, with room for its jitter.
const sasSocketMaxAge = 36 * time.Hour

// Reasons of a reading that is not complete. Fixed words: no name, path or
// configuration goes into them.
const (
	sasOSVIncomplete      = "OSV reading incomplete"
	sasOSVInconsistent    = "OSV advisory changed during the reading (inconsistent snapshot)"
	sasOSVNoStamp         = "OSV gave no single modification time for an advisory (snapshot not comparable)"
	sasOSVRecordMalformed = "OSV advisory record malformed"
	sasOSVNoSeverity      = "OSV advisory severity unreadable"
	sasOSVBadID           = "OSV advisory identifier not representable (too long, or repeated in another case)"
	sasBlocklistBroken    = "local blocklist unreadable (audit-infrastructure breakage, not a package finding)"
	sasBlocked            = "blocked by the local operator blocklist"
	sasSocketDisabled     = "Socket disabled by the local configuration"
	sasSocketNotJudged    = "Socket not configured for this ecosystem"
	sasSocketNoScore      = "no verified local Socket score; Sas asks Socket nothing and spends no quota"
	sasSocketStale        = "local Socket score stale"
	sasSocketForeign      = "Socket score written by another machine; it cannot vouch for a clean reading"
	sasGrypeUnsupported   = "Grype not read by Sas: no local per-identity Grype reading is implemented"
)

// ErrSasBatch is the error of a batch SasSignals refuses as a whole.
var ErrSasBatch = errors.New("sas: batch refused")

// SasSignals reads the public signals of exact identities of one ecosystem
// (npm or composer). Readings come in the order of items. A malformed or
// duplicate identity, or a name registered as private, refuses the whole batch
// before any public question; so does an unreadable private-registry store.
// The Signals of items are ignored. Every reading passes cidelta.ParseEvidence.
func (a *Auditor) SasSignals(ctx context.Context, ecosystem string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
	eco, err := sasValidate(ecosystem, items)
	if err != nil {
		return nil, err
	}
	view, err := a.privateView()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSasBatch, err)
	}
	if view != nil {
		for i, item := range items {
			// A private name in another case would still tell that it exists.
			if isPrivate(view.Match(eco.Name, item.Name)) || isPrivate(view.Match(eco.Name, strings.ToLower(item.Name))) {
				return nil, fmt.Errorf("%w: identities[%d] is a registered private name; nothing was asked", ErrSasBatch, i)
			}
		}
	}
	if len(items) == 0 {
		return []cidelta.SignalReadings{}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// The run's own context still ends it; so does the caller's.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopRun := context.AfterFunc(a.ctx, cancel)
	defer stopRun()
	saved, savedBody := a.ctx, a.bodyInFile
	a.ctx, a.bodyInFile = runCtx, true
	defer func() { a.ctx, a.bodyInFile = saved, savedBody }()

	b := &batch{Auditor: a, lane: eco.Name, ecosystem: eco.Receipts, evidence: true, stamps: map[string][]string{}}
	for _, item := range items {
		b.packages = append(b.packages, &batchPackage{BatchPackage: auditcli.BatchPackage{Name: item.Name, Version: item.Version}, bands: map[string]string{}})
	}
	b.read(b.packages)
	records := b.sasRecords()
	if err := runCtx.Err(); err != nil {
		return nil, err
	}

	blocks := a.blocklist()
	out := make([]cidelta.SignalReadings, len(items))
	for i, p := range b.packages {
		out[i] = cidelta.SignalReadings{
			OSV:       sasOSV(p, records),
			Socket:    a.sasSocket(eco.Receipts, p.Name, p.Version),
			Grype:     cidelta.AdvisorySignal{Status: cidelta.CoverageUnsupported, Reason: sasGrypeUnsupported, Advisories: []cidelta.AdvisoryHit{}},
			Blocklist: sasBlocklist(blocks, eco.Receipts, p.Name),
		}
	}
	if err := sasCheck(ecosystem, items, out, a.now()); err != nil {
		return nil, fmt.Errorf("sas: readings fail the evidence contract: %w", err)
	}
	return out, nil
}

// sasValidate holds a batch to exact public identities of one ecosystem.
func sasValidate(ecosystem string, items []cidelta.IdentityReading) (projectlane.Ecosystem, error) {
	refuse := func(format string, args ...any) (projectlane.Ecosystem, error) {
		return projectlane.Ecosystem{}, fmt.Errorf("%w: "+format, append([]any{ErrSasBatch}, args...)...)
	}
	if ecosystem != cidelta.EcosystemNPM && ecosystem != cidelta.EcosystemComposer {
		return refuse("unsupported ecosystem")
	}
	eco, _ := projectlane.EcosystemOf(ecosystem)
	seen := make(map[string]bool, len(items))
	for i, item := range items {
		switch {
		case item.Ecosystem != ecosystem:
			return refuse("identities[%d]: ecosystem mismatch", i)
		case !eco.ValidName(item.Name) || ecosystem == cidelta.EcosystemComposer && strings.ToLower(item.Name) != item.Name:
			return refuse("identities[%d]: malformed name", i)
		case !eco.ValidVersion(item.Version) || ecosystem == cidelta.EcosystemComposer && projectlane.ComposerBranch(item.Version):
			return refuse("identities[%d]: not an exact version", i)
		case item.PublishedAt == nil:
			return refuse("identities[%d]: no publication time", i)
		}
		if _, err := cidelta.ParseUTCInstant(*item.PublishedAt); err != nil {
			return refuse("identities[%d]: publication time: %v", i, err)
		}
		key := item.Name + "@" + item.Version
		if seen[key] {
			return refuse("identities[%d]: duplicate identity", i)
		}
		seen[key] = true
	}
	return eco, nil
}

// sasLocalKEV reads the KEV catalog on disk, and never fetches it: without a
// recent one, every severity is the most severe of its sources.
func (a *Auditor) sasLocalKEV() {
	if !a.kevLoaded {
		a.kevLoaded = true
		a.catalog, a.kevNote = kev.Store{Dir: a.dataDir() + "/ioc/catalogs"}.Read(a.now())
	}
}

// sasRecord is what one advisory record said, for every name that carries it.
type sasRecord struct {
	aliases   []string
	bands     map[string]string
	malware   bool
	withdrawn bool
	gap       string
}

// sasRecords fetches the record of every advisory once, a few at a time.
func (b *batch) sasRecords() map[string]*sasRecord {
	carriers := map[string][]*batchPackage{}
	for _, p := range b.packages {
		for _, id := range p.advisories {
			carriers[id] = append(carriers[id], p)
		}
	}
	b.sasLocalKEV() // before the fetchers, which share it
	ids := sortedKeys(carriers)
	records := make([]*sasRecord, len(ids))
	var next atomic.Int64
	var fetchers sync.WaitGroup
	for range min(recordsAtOnce, len(ids)) {
		fetchers.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= len(ids) {
					return
				}
				records[i] = b.sasRecord(ids[i], names(carriers[ids[i]]))
			}
		})
	}
	fetchers.Wait()
	byID := make(map[string]*sasRecord, len(ids))
	for i, id := range ids {
		byID[id] = records[i]
	}
	return byID
}

// sasRecord reads one record and holds it to the batch's snapshot. A record
// with a gap still says what its identifier says.
func (b *batch) sasRecord(id string, names []string) *sasRecord {
	r := &sasRecord{bands: map[string]string{}, aliases: []string{}, malware: malwareID(strings.ToUpper(id))}
	lost := func(gap string) *sasRecord {
		r.gap = gap
		return r
	}
	stamps := b.stamps[id]
	if len(stamps) == 0 || slices.ContainsFunc(stamps, func(at string) bool { return !sameInstant(at, stamps[0]) }) {
		return lost(sasOSVNoStamp)
	}
	if b.ctx.Err() != nil {
		return lost(recordNotFetched)
	}
	raw, err := b.getSaying(nil, osvAPI+"vulns/"+url.PathEscape(id), 8)
	if err != nil {
		return lost(recordNotFetched)
	}
	record := osvRecord(raw, id)
	if record == nil {
		return lost(sasOSVRecordMalformed)
	}
	if !matchesOSVListing(text(record["modified"]), stamps[0]) {
		return lost(sasOSVInconsistent)
	}
	if at, given := record["withdrawn"]; given {
		if !existed(text(at)) {
			return lost(sasOSVRecordMalformed)
		}
		r.withdrawn = true
		return r
	}
	aliases, isList := record["aliases"].([]any)
	if record["aliases"] != nil && !isList {
		r.gap = sasOSVRecordMalformed
	}
	seen := map[string]bool{strings.ToUpper(id): true}
	for _, value := range aliases {
		alias := text(value)
		if !advisoryName.MatchString(alias) || len(alias) > projectlane.MaxClosureAdvisoryIDLen {
			r.gap = sasOSVRecordMalformed
			continue
		}
		upper := strings.ToUpper(alias)
		if !seen[upper] {
			seen[upper] = true
			r.aliases = append(r.aliases, alias)
			r.malware = r.malware || malwareID(upper)
		}
	}
	slices.Sort(r.aliases)
	if r.malware {
		return r // it needs no severity
	}
	catalog, _ := b.kev()
	alias := ""
	for _, name := range names {
		affected, err := affectedEntries(record, advisoryEcosystem(b.ecosystem), name)
		band := ""
		if err == nil {
			band, err = severity(record, affected, catalog)
		}
		if err != nil {
			r.gap = sasOSVNoSeverity
			continue
		}
		if band == projectlane.SeverityUnknown && catalog != nil {
			if alias == "" {
				alias = b.aliasBand(nil, record, catalog)
			}
			band = alias
		}
		r.bands[name] = band
	}
	return r
}

// querybatch truncates some nine-digit record times to microseconds. Require
// the same instant at that precision for this representation pair only.
// In particular, never round the time or relax comparisons between pages.
func matchesOSVListing(record, listed string) bool {
	if sameInstant(record, listed) {
		return true
	}
	const whole = len("2006-01-02T15:04:05.000000")
	return len(record) == whole+4 && len(listed) == whole+1 &&
		existed(record) && existed(listed) && record[:whole] == listed[:whole]
}

// sameInstant compares two times as OSV writes them: the digits of a fraction
// can differ between two of its answers.
func sameInstant(a, b string) bool {
	if len(a) > 30 || len(b) > 30 || !existed(a) || !existed(b) {
		return false
	}
	x, _ := time.Parse(time.RFC3339, a)
	y, _ := time.Parse(time.RFC3339, b)
	return x.Equal(y)
}

// sasOSV is the OSV reading of one identity. What was read stays, even beside
// a gap.
func sasOSV(p *batchPackage, records map[string]*sasRecord) cidelta.AdvisorySignal {
	signal := cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: []cidelta.AdvisoryHit{}}
	gaps, seen := slices.Clone(p.gaps), map[string]bool{}
	for _, id := range p.advisories {
		record := records[id]
		if record.gap != "" {
			gaps = append(gaps, record.gap)
		}
		if record.withdrawn {
			continue
		}
		if upper := strings.ToUpper(id); len(id) > projectlane.MaxClosureAdvisoryIDLen || seen[upper] {
			gaps = append(gaps, sasOSVBadID)
			continue
		}
		seen[strings.ToUpper(id)] = true
		band := record.bands[p.Name]
		if record.malware {
			band = projectlane.SeverityCritical
		} else if bandRank[band] == 0 {
			band = projectlane.SeverityUnknown
		}
		signal.Advisories = append(signal.Advisories, cidelta.AdvisoryHit{ID: id, Aliases: slices.Clone(record.aliases), Severity: band, Malware: record.malware})
	}
	if len(gaps) > 0 {
		signal.Status, signal.Reason = cidelta.CoverageMissing, sasReason(strings.Join(union(gaps, nil), "; "), sasOSVIncomplete)
	}
	return signal
}

// SocketDisabled reports the scope set in this machine's run configuration.
func (a *Auditor) SocketDisabled(ecosystem string) bool {
	if ecosystem == "composer" {
		ecosystem = "php"
	}
	return !a.install().asksSocket(ecosystem)
}

// sasSocket reads this machine's own cache, and asks nobody.
func (a *Auditor) sasSocket(ecosystem, name, version string) cidelta.SocketSignal {
	signal := cidelta.SocketSignal{Finding: cidelta.SocketFindingNone, Reasons: []string{}}
	missing := func(reason string) cidelta.SocketSignal {
		signal.Status, signal.Reason = cidelta.CoverageMissing, reason
		return signal
	}
	p := a.install()
	switch {
	case p.socketMode == "never":
		signal.Status, signal.Reason = cidelta.CoverageSkipped, sasSocketDisabled
		return signal
	case !p.asksSocket(ecosystem):
		signal.Status, signal.Reason = cidelta.CoverageSkipped, sasSocketNotJudged
		return signal
	}
	// A score that is old, or that another machine wrote, can make a reading
	// worse, never better: what it holds against the package is kept.
	own, foreign := a.cachedScore(ecosystem, name, version)
	reading := own
	if own.Result == nil {
		reading = foreign
	}
	if reading.Result != nil {
		if reasons := sasSocketReasons(reading.Result); len(reasons) > 0 {
			signal.Finding, signal.Reasons = cidelta.SocketFindingAdverse, reasons
		}
	}
	switch {
	case own.staleScore != "" || reading.Result != nil && reading.CacheAge > sasSocketMaxAge:
		return missing(sasSocketStale)
	case reading.Result == nil:
		return missing(sasSocketNoScore)
	case own.Result == nil:
		return missing(sasSocketForeign)
	}
	signal.Status = cidelta.CoverageComplete
	if signal.Finding == cidelta.SocketFindingNone {
		signal.Finding = cidelta.SocketFindingClear
	}
	return signal
}

// sasSocketReasons names what is adverse in a score, nothing when it is
// clean.
func sasSocketReasons(e *envelope) []string {
	class := e.class()
	if class == "clean" && !e.knownMalware() {
		return nil
	}
	var reasons []string
	if e.knownMalware() {
		reasons = append(reasons, cidelta.SocketKnownMalware)
	}
	if class != "clean" {
		reasons = append(reasons, "socket class "+class)
	}
	for _, one := range e.Data.Self.Alerts {
		if one.Severity == "critical" || one.Severity == "high" {
			if line := sasReason("socket alert "+one.Name+" ("+one.Severity+", "+one.Category+")", ""); line != "" && !slices.Contains(reasons, line) {
				reasons = append(reasons, line)
			}
		}
	}
	return reasons
}

func sasBlocklist(blocks *blocklist, ecosystem, name string) cidelta.BlocklistSignal {
	if !blocks.readable {
		return cidelta.BlocklistSignal{Status: cidelta.CoverageMissing, Reason: sasBlocklistBroken, Reasons: []string{}}
	}
	signal := cidelta.BlocklistSignal{Status: cidelta.CoverageComplete, Reasons: []string{}}
	// Legacy blocklists may contain operator notes. Never export their text.
	if blocks.reason(ecosystem, name) != "" {
		signal.Matched, signal.Reasons = true, []string{sasBlocked}
	}
	return signal
}

// sasReason is text the evidence contract accepts, or fallback: a word of an
// operator's file or of an answer can be too long or shaped like a secret.
func sasReason(text, fallback string) string {
	if len(text) <= 256 && sasCheck(cidelta.EcosystemNPM, []cidelta.IdentityReading{sasProbe}, []cidelta.SignalReadings{{
		OSV:       cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: []cidelta.AdvisoryHit{}},
		Socket:    cidelta.SocketSignal{Status: cidelta.CoverageMissing, Reason: "probe", Finding: cidelta.SocketFindingNone, Reasons: []string{}},
		Grype:     cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: []cidelta.AdvisoryHit{}},
		Blocklist: cidelta.BlocklistSignal{Status: cidelta.CoverageMissing, Reason: text, Reasons: []string{}},
	}}, time.Unix(0, 0)) == nil {
		return text
	}
	return fallback
}

var sasProbe = func() cidelta.IdentityReading {
	at := "1970-01-01T00:00:00Z"
	return cidelta.IdentityReading{Ecosystem: cidelta.EcosystemNPM, Name: "probe", Version: "1.0.0", PublishedAt: &at}
}()

// sasCheck holds readings to the evidence contract, in a document whose other
// members are placeholders.
func sasCheck(ecosystem string, items []cidelta.IdentityReading, readings []cidelta.SignalReadings, now time.Time) error {
	at := now.UTC().Format("2006-01-02T15:04:05Z")
	zero := strings.Repeat("0", 64)
	doc := cidelta.Evidence{
		SchemaVersion: cidelta.EvidenceSchemaVersion, Ecosystem: ecosystem, BaseSHA256: zero, HeadSHA256: zero, EvaluatedAt: at,
		Producer:         cidelta.Producer{Name: "safe-sas", RunID: "self-check"},
		AdvisorySnapshot: cidelta.AdvisorySnapshot{BaseID: "osv", HeadID: "osv", CapturedAt: at},
		Identities:       make([]cidelta.IdentityReading, len(items)),
	}
	for i, item := range items {
		item.Signals = readings[i]
		doc.Identities[i] = item
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	_, err = cidelta.ParseEvidence(raw)
	return err
}
