package pkgaudit

import (
	"bytes"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// The batch asks the advisory database about every package of an install at
// once, all of one ecosystem. It has two readers.
//
// The scanner of Bun and mise wants a list of advisories, and stops the
// install when the command fails. It gives an answer thirty seconds, so the
// batch reads only the blocklist and the advisories. A partial reading is of
// no use to it: the first failure ends the run, and nothing is printed.
//
// The project lane decides itself, and wants evidence. What was read is kept
// for each exact package, with what was not: a failure takes nothing away from
// what the other answers said.

// batchBroken is the exit status of a batch that has no answer.
const batchBroken = 4

type batchPackage struct {
	auditcli.BatchPackage
	advisories []string // sorted, each once
	bands      map[string]string
	lowImpact  []string // the advisories of low impact (see lowImpact)
	gaps       []string
}

type batch struct {
	*Auditor
	// lane is the ecosystem by the project lane's name, ecosystem by the
	// auditor's.
	lane, ecosystem string
	evidence        bool
	packages        []*batchPackage
	// stamps are the modification times the database gave each advisory in
	// this run, empty for one it did not give. An advisory with several was
	// changed meanwhile.
	stamps map[string][]string
	// broken is the first thing that could not be read.
	broken string
}

// lose notes what could not be read, and for which packages.
func (b *batch) lose(gap string, packages ...*batchPackage) {
	for _, p := range packages {
		p.gaps = append(p.gaps, gap)
	}
	if b.broken == "" {
		b.broken = gap
	}
}

func (b *batch) stopped() bool { return b.broken != "" && !b.evidence || b.ctx.Err() != nil }

// Batch is the "scanner-batch" command.
func (a *Auditor) Batch(args []string) int {
	name, args := auditcli.BatchEcosystem(args)
	eco, known := projectlane.EcosystemOf(name)
	mode := auditcli.BatchMode(args)
	b := &batch{Auditor: a, lane: eco.Name, ecosystem: eco.Receipts, evidence: mode != "verdict", stamps: map[string][]string{}}
	a.bodyInFile = true
	if !known {
		return a.host.Refuse(2, "safe audit: scanner-batch: unknown ecosystem %q", name)
	}
	fail := func(format string, args ...any) int {
		return a.host.Refuse(batchBroken, "safe audit: scanner-batch: "+format, args...)
	}
	raw, err := io.ReadAll(a.host.Stdin)
	if err != nil {
		return fail("could not read the request: %v", err)
	}
	request, status := auditcli.ParseBatch(raw, b.evidence)
	switch status {
	case "ok":
	case "too-long":
		return a.host.Refuse(2, "safe audit: scanner-batch: malformed input — a package name longer than %d characters or a version longer than %d is not one a registry accepts",
			auditcli.BatchNameLimit, auditcli.BatchVersionLimit)
	default:
		return a.host.Refuse(2, `safe audit: scanner-batch: malformed input — expected {"packages":[{"name":…,"version":…},…]} on stdin`)
	}
	blocks := a.blocklist()
	if !blocks.readable {
		return fail("blocklist file unreadable (%s) — local audit-infrastructure breakage, not a package finding; repair or remove the file", blocks.path)
	}
	view, err := a.privateView()
	if err != nil {
		return fail("%v", err)
	}
	var asked []*batchPackage
	var private []string
	for _, pkg := range request.Packages {
		p := &batchPackage{BatchPackage: pkg, bands: map[string]string{}}
		b.packages = append(b.packages, p)
		if view != nil && isPrivate(view.Match(b.lane, pkg.Name)) {
			// The question alone would tell a public service that the package
			// exists, and its answer would be about another one.
			p.gaps = append(p.gaps, "a private name is not asked of the public advisory database")
			private = append(private, pkg.Name)
			continue
		}
		asked = append(asked, p)
	}
	b.read(asked)
	var state string
	if mode == "evidence-state" {
		state = args[2]
	}
	b.classify(state)
	switch {
	case a.ctx.Err() != nil:
		return fail("interrupted")
	case b.stopped():
		if strings.Contains(b.broken, "failed") {
			return fail("%s — audit-infrastructure breakage, not a package finding; check connectivity or run safe doctor", b.broken)
		}
		return fail("%s — audit-infrastructure breakage, not a package finding", b.broken)
	}
	if b.evidence {
		return b.giveEvidence(blocks, request.BlocklistNames)
	}
	if len(private) > 0 {
		a.host.Errorf("safe audit: scanner-batch: not asked of the public advisory database, as registered private names: %s", strings.Join(slices.Compact(private), ", "))
	}
	return b.giveAdvisories(blocks)
}

// read asks which advisories each package has. The answers come in the order
// of the questions, and that order is all that ties them together.
func (b *batch) read(packages []*batchPackage) {
	// The database takes 1000 questions at a time. The scanner's own time is
	// short, so its calls are too.
	size, seconds := 100, 10
	if b.evidence {
		size, seconds = 1000, 30
	}
	for chunk := range slices.Chunk(packages, size) {
		if b.stopped() {
			return
		}
		queries := make([]osvQuery, len(chunk))
		for i, p := range chunk {
			queries[i] = newQuery(b.ecosystem, p.Name, p.Version)
		}
		raw, err := b.post(osvAPI+"querybatch", seconds, map[string]any{"queries": queries})
		if err != nil {
			b.lose("OSV batch query failed (network/timeout/HTTP error)", chunk...)
			continue
		}
		results, twice, gap := batchResults(raw, len(chunk))
		if gap != "" {
			b.lose(gap, chunk...)
			continue
		}
		for i, result := range results {
			if twice[i] {
				b.lose(repeatedMember, chunk[i])
			} else {
				b.readResult(chunk[i], result)
			}
			if b.stopped() {
				return
			}
		}
	}
}

const repeatedMember = "malformed OSV batch response (repeated member)"

// batchResults separates the answers. A member that is there twice has two
// readings. Inside one answer it costs that answer only: twice says which.
func batchResults(raw []byte, count int) (results []any, twice map[int]bool, gap string) {
	repeated, err := strictjson.RepeatedMemberPaths(raw)
	document, decodeErr := decode(raw)
	if err != nil || decodeErr != nil {
		return nil, nil, "malformed OSV batch response (not valid JSON, or not a single JSON document)"
	}
	results, isList := member(document, "results").([]any)
	if !isList || len(results) != count {
		return nil, nil, "malformed OSV batch response"
	}
	twice = map[int]bool{}
	for _, path := range repeated {
		if len(path) < 2 || path[0] != "results" {
			return nil, nil, repeatedMember
		}
		index, isIndex := path[1].(int)
		if !isIndex {
			return nil, nil, repeatedMember
		}
		twice[index] = true
	}
	return results, twice, ""
}

func (b *batch) readResult(p *batchPackage, value any) {
	result, isObject := value.(map[string]any)
	vulns, isList := result["vulns"].([]any)
	_, given := result["vulns"]
	next, more := result["next_page_token"]
	if !isObject || given && !isList || more && !pageToken(text(next)) || !b.add(p, vulns) {
		b.lose("malformed OSV batch response", p)
		return
	}
	if !more {
		return
	}
	// The batch gives only a first page. The rest is asked for one package,
	// and what every page said is kept.
	answer := b.queryOSV(newQuery(b.ecosystem, p.Name, p.Version))
	if !b.add(p, answer.Vulns) {
		b.lose("malformed paginated OSV response for "+p.Name, p)
	}
	if !answer.ok() {
		b.lose("OSV pagination re-query failed for "+p.Name, p)
	}
}

var advisoryName = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]*\z`)

// add keeps the advisories of one answer. An identifier becomes part of an
// address and of a line: one that is not a plain word makes the answer
// malformed, and only the others are kept.
func (b *batch) add(p *batchPackage, vulns []any) bool {
	whole := true
	for _, vuln := range vulns {
		id := text(member(vuln, "id"))
		if !advisoryName.MatchString(id) {
			whole = false
			continue
		}
		p.advisories = union(p.advisories, []string{id})
		b.stamps[id] = union(b.stamps[id], []string{text(member(vuln, "modified"))})
	}
	return whole
}

// stamp is the one modification time of an advisory, empty when it has none
// that can name a stored reading.
func (b *batch) stamp(id string) string {
	if len(b.stamps[id]) != 1 || strings.ContainsFunc(b.stamps[id][0], unicode.IsControl) {
		return ""
	}
	return b.stamps[id][0]
}

// classifier names the rules a stored reading was made with, so that a reading
// is never used under others: this release of safe, the ecosystem whose part of
// the record was read, and the catalog.
func (b *batch) classifier() string {
	rules := "severity-" + b.host.Version
	if b.ecosystem != "npm" {
		rules += "-" + b.ecosystem
	}
	catalog, _ := b.kev()
	if catalog == nil {
		return rules + "-kev-unread"
	}
	return rules + "-kev-" + catalog.Digest()
}

const withdrawnBand = "withdrawn"

// classify gives each advisory its severity for each package that has it. The
// record behind an advisory is fetched once. Under a state directory, a record
// whose modification time is the one of a stored reading is not fetched again.
// A withdrawn advisory is one of nothing.
func (b *batch) classify(state string) {
	carriers := map[string][]*batchPackage{}
	for _, p := range b.packages {
		for _, id := range p.advisories {
			if malwareID(id) {
				// A known-malware record needs no severity.
				p.bands[id] = "critical"
				continue
			}
			carriers[id] = append(carriers[id], p)
		}
	}
	if len(carriers) == 0 || b.stopped() {
		return
	}
	if catalog, note := b.kev(); catalog == nil {
		b.host.Errorf("safe audit: scanner-batch: %s; advisory severities are the most severe of every source", note)
	}
	cache, classifier := projectlane.AdvisoryCache{StateDir: state}, b.classifier()
	stored := map[projectlane.AdvisoryKey]projectlane.AdvisoryReading{}
	if state != "" {
		var keys []projectlane.AdvisoryKey
		for _, id := range sortedKeys(carriers) {
			if stamp := b.stamp(id); stamp != "" {
				for _, name := range names(carriers[id]) {
					keys = append(keys, projectlane.AdvisoryKey{ID: id, Modified: stamp, Package: name})
				}
			}
		}
		for _, reading := range cache.Get(classifier, keys, b.now()) {
			if reading.Withdrawn {
				reading.Severity = withdrawnBand
			}
			stored[reading.AdvisoryKey] = reading
		}
	}
	read, low, wanted := map[string]map[string]string{}, map[string]bool{}, []string{}
	for _, id := range sortedKeys(carriers) {
		bands, stamp := map[string]string{}, b.stamp(id)
		for _, name := range names(carriers[id]) {
			if reading, ok := stored[projectlane.AdvisoryKey{ID: id, Modified: stamp, Package: name}]; ok {
				bands[name], low[id] = reading.Severity, reading.LowImpact
			}
		}
		if read[id] = bands; len(bands) < len(names(carriers[id])) {
			wanted = append(wanted, id)
		}
	}
	records := b.fetchRecords(wanted, func(id string) []string { return names(carriers[id]) })
	var fresh []projectlane.AdvisoryReading
	for _, id := range sortedKeys(carriers) {
		if b.stopped() {
			return
		}
		bands := read[id]
		if record := records[id]; record != nil {
			b.host.Stderr.Write(record.said.Bytes()) //nolint:errcheck // nobody is left to tell
			if record.gap != "" {
				b.lose(id+": "+record.gap, carriers[id]...)
				continue
			}
			bands, low[id] = record.bands, record.lowImpact
			for name, band := range bands {
				reading := projectlane.AdvisoryReading{
					AdvisoryKey: projectlane.AdvisoryKey{ID: id, Modified: b.stamp(id), Package: name}, Severity: band, LowImpact: record.lowImpact, Fetched: record.at,
				}
				if band == withdrawnBand {
					reading.Severity, reading.Withdrawn = "", true
				}
				fresh = append(fresh, reading)
			}
		}
		for _, p := range carriers[id] {
			if band := bands[p.Name]; band != withdrawnBand {
				p.bands[id] = band
				if low[id] {
					p.lowImpact = append(p.lowImpact, id)
				}
			}
		}
	}
	if state != "" {
		// It skips what cannot be stored, and a failure costs only a fetch.
		cache.Put(classifier, fresh, b.now())
	}
}

func names(packages []*batchPackage) []string {
	var all []string
	for _, p := range packages {
		all = append(all, p.Name)
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// recordsAtOnce is how many records are fetched at the same time.
const recordsAtOnce = 8

const recordNotFetched = "OSV advisory fetch failed"

// advisoryRecord is what one fetch gave.
type advisoryRecord struct {
	bands     map[string]string
	lowImpact bool
	gap       string
	said      bytes.Buffer // by curl, on stderr
	at        int64
}

// fetchRecords fetches the records of these advisories, a few at a time, in
// their order. It decides nothing: the caller reads the results in that order,
// so that the first failure is the same one whichever answer came first. When
// a failure stops the batch, no fetch starts after it, and what was not
// fetched has a gap.
func (b *batch) fetchRecords(ids []string, names func(id string) []string) map[string]*advisoryRecord {
	records := make([]*advisoryRecord, len(ids))
	for i := range records {
		records[i] = &advisoryRecord{gap: recordNotFetched}
	}
	var next atomic.Int64
	var failed atomic.Bool
	var fetchers sync.WaitGroup
	for range min(recordsAtOnce, len(ids)) {
		fetchers.Go(func() {
			for b.ctx.Err() == nil && !failed.Load() {
				i := int(next.Add(1)) - 1
				if i >= len(ids) {
					return
				}
				record := records[i]
				record.at = b.now().Unix()
				record.bands, record.lowImpact, record.gap = b.fetchBands(&record.said, ids[i], names(ids[i]))
				if record.gap != "" && !b.evidence {
					failed.Store(true)
				}
			}
		})
	}
	fetchers.Wait()
	byID := map[string]*advisoryRecord{}
	for i, id := range ids {
		byID[id] = records[i]
	}
	return byID
}

// fetchBands reads the record of an advisory, and gives its band for each
// package. A record that is not the one asked for says nothing.
func (b *batch) fetchBands(stderr io.Writer, id string, names []string) (bands map[string]string, low bool, gap string) {
	raw, err := b.getSaying(stderr, osvAPI+"vulns/"+url.PathEscape(id), 8)
	if err != nil {
		return nil, false, recordNotFetched
	}
	record := osvRecord(raw, id)
	if record == nil {
		return nil, false, "OSV advisory record malformed"
	}
	withdrawn := false
	if at, given := record["withdrawn"]; given && b.evidence {
		if withdrawn = existed(text(at)); !withdrawn {
			return nil, false, "OSV advisory record malformed"
		}
	}
	catalog, _ := b.kev()
	bands, alias := map[string]string{}, ""
	for _, name := range names {
		if withdrawn {
			bands[name] = withdrawnBand
			continue
		}
		affected, err := affectedEntries(record, advisoryEcosystem(b.ecosystem), name)
		if err == nil {
			bands[name], err = severity(record, affected, catalog)
		}
		if err != nil {
			return nil, false, "OSV advisory severity unreadable"
		}
		if bands[name] == "unknown" && catalog != nil {
			if alias == "" {
				alias = b.aliasBand(stderr, record, catalog)
			}
			bands[name] = alias
		}
	}
	return bands, !withdrawn && slices.Contains(presetEcosystems, b.ecosystem) && lowImpact(record, catalog), ""
}

var utcTime = regexp.MustCompile(`\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z\z`)

// existed reports a time as OSV writes them, of a day that exists.
func existed(at string) bool {
	_, err := time.Parse(time.RFC3339, at)
	return err == nil && utcTime.MatchString(at)
}

// An advisoryNotice is one element of the answer to a Bun security scanner.
type advisoryNotice struct {
	Level       string `json:"level"`
	Package     string `json:"package"`
	URL         string `json:"url,omitempty"`
	Description string `json:"description"`
}

func (b *batch) giveAdvisories(blocks *blocklist) int {
	notices := []advisoryNotice{}
	blocking := b.install().blocking
	for _, name := range names(b.packages) {
		if reason := blocks.reason(b.ecosystem, name); reason != "" {
			notices = append(notices, advisoryNotice{Level: "fatal", Package: name, Description: "blocklisted on this host: " + reason})
		}
	}
	for _, p := range b.packages {
		for _, id := range p.advisories {
			notice := advisoryNotice{
				Level: "warn", Package: p.Name, URL: "https://osv.dev/vulnerability/" + id,
				Description: id + " (" + p.bands[id] + ") affects " + p.Name + "@" + p.Version,
			}
			switch {
			case malwareID(id):
				// Never a matter of which severities the operator lets block.
				notice.Level, notice.Description = "fatal", "known-malware record "+id+" — do not install; operator review only"
			case slices.Contains(blocking, p.bands[id]):
				notice.Level = "fatal"
			}
			if !slices.Contains(notices, notice) {
				notices = append(notices, notice)
			}
		}
	}
	return b.give(notices)
}

type evidenceDocument struct {
	SchemaVersion int `json:"schema_version"`
	Policy        struct {
		BlockSeverities []string `json:"block_severities"`
	} `json:"policy"`
	Identities []evidenceIdentity `json:"identities"`
	Blocklist  []blockedName      `json:"blocklist"`
}

type evidenceIdentity struct {
	auditcli.BatchPackage
	Coverage   string             `json:"coverage"`
	Gap        string             `json:"gap"`
	Advisories []evidenceAdvisory `json:"advisories"`
}

type evidenceAdvisory struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Malware  bool   `json:"malware"`
	// LowImpact: every weakness is on GitHub's list for development
	// dependencies (see lowImpact). The lane decides where that counts.
	LowImpact bool `json:"low_impact,omitempty"`
}

type blockedName struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// giveEvidence writes what the lane decides on. It holds no verdict.
func (b *batch) giveEvidence(blocks *blocklist, more []string) int {
	d := evidenceDocument{SchemaVersion: 1, Identities: []evidenceIdentity{}, Blocklist: []blockedName{}}
	d.Policy.BlockSeverities = some(b.install().blocking)
	missing := 0
	for _, p := range b.packages {
		row := evidenceIdentity{BatchPackage: p.BatchPackage, Coverage: "complete", Gap: strings.Join(union(p.gaps, nil), "; "), Advisories: []evidenceAdvisory{}}
		if row.Gap != "" {
			row.Coverage = "missing"
			missing++
		}
		for _, id := range p.advisories {
			if band := p.bands[id]; band != "" {
				row.Advisories = append(row.Advisories, evidenceAdvisory{id, band, malwareID(id), slices.Contains(p.lowImpact, id)})
			}
		}
		d.Identities = append(d.Identities, row)
	}
	for _, name := range union(names(b.packages), more) {
		if reason := blocks.reason(b.ecosystem, name); reason != "" {
			d.Blocklist = append(d.Blocklist, blockedName{name, reason})
		}
	}
	if missing > 0 {
		b.host.Errorf("safe audit: scanner-batch: %d of %d identities not fully read — audit-infrastructure breakage, not a package finding; the evidence document names each gap",
			missing, len(d.Identities))
	}
	return b.give(d)
}

// print writes an answer that a program reads. A part of one is no answer.
func (a *Auditor) give(answer any) int {
	line, err := jsonLine(answer)
	if err == nil {
		_, err = a.host.Stdout.Write(line)
	}
	if err != nil {
		return a.host.Refuse(batchBroken, "safe audit: the answer could not be written: %v", err)
	}
	return exitGO
}
