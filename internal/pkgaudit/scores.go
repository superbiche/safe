package pkgaudit

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/strictjson"
)

// Socket takes up to batchSize packages in one call, for the price of one. A
// project command asks this way about all it introduces, and the daily
// prefetch about what the lockfiles hold. What comes back is an information:
// it asks the operator nothing, and it blocks only what Socket knows is
// malware.

const (
	batchSize  = 1024
	batchUnits = 100 // what a call takes of the operator's quota
)

// purl is the package URL of an identity.
func (id cacheIdentity) purl() string {
	parts := strings.Split(id.Name, "/")
	for i, part := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(part), "@", "%40")
	}
	return "pkg:" + purlType(id.Ecosystem) + "/" + strings.Join(parts, "/") + "@" + url.PathEscape(id.Version)
}

// knownMalware reports whether Socket has established that the package is
// malware. Its other critical alerts are suspicions.
func (e *envelope) knownMalware() bool {
	return slices.ContainsFunc(e.Data.Self.Alerts, func(one alert) bool { return one.Name == "malware" })
}

// askBatch asks one call about at most batchSize packages. A package Socket
// gave no usable answer for is not in read. failed has a status when the call
// itself failed.
func (a *Auditor) askBatch(ids []cacheIdentity, seconds int) (read map[cacheIdentity]*envelope, failed socketReading) {
	asked, words := map[string]cacheIdentity{}, []string{"package", "shallow"}
	for _, id := range ids {
		asked[id.purl()] = id
		words = append(words, id.purl())
	}
	out, failed := a.runSocket(seconds, append(words, "--json")...)
	if failed.Status != "" {
		return nil, failed
	}
	if err := strictjson.ExactDocument(out); err != nil {
		return nil, failedReading("malformed", "socket returned an unrecognized result shape")
	}
	document, err := decode(out)
	rows, isList := member(document, "data").([]any)
	if err != nil || member(document, "ok") != true || !isList {
		return nil, failedReading("malformed", "socket returned an unrecognized result shape")
	}
	read = map[cacheIdentity]*envelope{}
	unusable := map[cacheIdentity]bool{}
	for _, row := range rows {
		// A package Socket does not know has a row of another shape, with no
		// version.
		id, known := asked[text(member(row, "inputPurl"))]
		if !known || text(member(row, "version")) != id.Version {
			continue
		}
		result, err := readRow(row)
		if err != nil {
			unusable[id] = true
			continue
		}
		if size, _ := member(row, "size").(json.Number); (size == "" || size == "0") && result.class() == "clean" {
			// Socket holds nothing of its files, as for a version its registry
			// withdrew: it gives the best score because it saw nothing.
			unusable[id] = true
			continue
		}
		read[id] = join(read[id], result)
	}
	for id := range unusable {
		if other := read[id]; other != nil && other.class() == "clean" {
			delete(read, id)
		}
	}
	return read, socketReading{}
}

// readRow is a row of the batch in the form of the answer about one package,
// where the score is a number of 100.
func readRow(row any) (*envelope, error) {
	overall, _ := member(row, "score", "overall").(json.Number)
	of1, err := overall.Float64()
	alerts, isList := member(row, "alerts").([]any)
	if err != nil || !isList {
		return nil, errShape
	}
	named := []any{}
	for _, one := range alerts {
		named = append(named, map[string]any{"name": member(one, "type"), "severity": member(one, "severity"), "category": member(one, "category")})
	}
	result, err := readEnvelope(map[string]any{"ok": true, "data": map[string]any{"self": map[string]any{
		"score": map[string]any{"overall": json.Number(fmt.Sprint(int(of1*100 + 1e-9)))}, "alerts": named}}})
	if err != nil {
		return nil, err
	}
	return join(nil, result), nil
}

// join adds the reading of a file to those of the other files of its release:
// any of them can be the one that is installed. An alert is kept once.
func join(read, file *envelope) *envelope {
	if read == nil {
		read = &envelope{OK: true}
		read.Data.Self.Alerts = []alert{}
		read.Data.Self.Score = file.Data.Self.Score
	}
	for _, one := range file.Data.Self.Alerts {
		if !slices.Contains(read.Data.Self.Alerts, one) {
			read.Data.Self.Alerts = append(read.Data.Self.Alerts, one)
		}
	}
	was, _ := read.Data.Self.Score.Overall.Float64()
	if of100, _ := file.Data.Self.Score.Overall.Float64(); of100 < was {
		read.Data.Self.Score = file.Data.Self.Score
	}
	return read
}

// scoreAll asks about all the packages and keeps every score. The first call
// that fails ends it: the next one would only cost more.
func (a *Auditor) scoreAll(ids []cacheIdentity, seconds int) (read map[cacheIdentity]*envelope, failed socketReading) {
	read = map[cacheIdentity]*envelope{}
	for some := range slices.Chunk(ids, batchSize) {
		scored, why := a.askBatch(some, seconds)
		if why.Status != "" {
			return read, why
		}
		for id, result := range scored {
			read[id] = result
			a.storeScore(id.Ecosystem, id.Name, id.Version, result)
		}
	}
	return read, socketReading{}
}

// batchFacts is Socket's outcome for each package a project command introduces
// or names.
func (a *Auditor) batchFacts(ecosystem string, wanted []exactPackage) []socketFact {
	p := a.install()
	all := func(outcome string, exit int, line string) []socketFact {
		out := []socketFact{}
		for _, one := range wanted {
			out = append(out, socketFact{Name: one.Name, Version: one.Version, Outcome: outcome, GateExit: exit, Line: line, Causes: []string{}})
		}
		return out
	}
	switch {
	case p.socketMode == "never":
		return all("clear", exitGO, "SKIP (disabled by install.socket.mode=never)")
	case !p.asksSocket(ecosystem):
		return all("clear", exitGO, "SKIP (outside Socket scope: "+ecosystem+" not in install.socket.ecosystems)")
	}
	view, err := a.privateView()
	if err != nil {
		return all("unavailable", exitInfra, "the private registries cannot be read, so no name was sent")
	}
	private := func(one exactPackage) bool {
		return view != nil && isPrivate(view.Match(registeredAs(ecosystem), one.Name))
	}

	var ask []cacheIdentity
	foreign := map[cacheIdentity]socketReading{}
	facts := map[exactPackage]socketFact{}
	for _, one := range wanted {
		id := cacheIdentity{ecosystem, one.Name, one.Version}
		own, other := a.cachedScore(ecosystem, one.Name, one.Version)
		switch {
		case private(one):
			facts[one] = unavailable(one.Name, one.Version, "Socket evidence is not applied to a private-origin artifact")
		case own.Status == "ok":
			facts[one] = scoredFact(one, own.Result, true)
		default:
			ask, foreign[id] = append(ask, id), other
		}
	}
	read, failed := a.scoreAll(ask, batchSeconds)
	out := []socketFact{}
	for _, one := range wanted {
		id := cacheIdentity{ecosystem, one.Name, one.Version}
		fact, known := facts[one]
		switch other := foreign[id]; {
		case known:
		case read[id] != nil:
			fact = scoredFact(one, read[id], false)
		case other.Status == "ok" && other.class() != "clean":
			// A score another machine wrote is a warning, never a clearance.
			fact = scoredFact(one, other.Result, true)
		case failed.Reason == "rate_limited":
			fact = socketFact{Name: one.Name, Version: one.Version, Outcome: "rate_limited", GateExit: exitRateLimit, Line: failed.Note, Causes: []string{"socket_rate_limited"}}
		case failed.Status != "":
			fact = unavailable(one.Name, one.Version, failed.Note)
		default:
			fact = socketFact{Name: one.Name, Version: one.Version, Outcome: "pending", GateExit: exitPending, Line: "PENDING (Socket holds no reading of this version)", Causes: []string{}}
		}
		out = append(out, fact)
	}
	return out
}

// batchSeconds bounds one call. A call about batchSize packages answers well
// within it.
const batchSeconds = 60

var alertName = regexp.MustCompile(`\A[A-Za-z0-9_]{1,40}\z`)

// scoredFact is what a score comes to, with the alerts that made it so.
func scoredFact(one exactPackage, result *envelope, cached bool) socketFact {
	fact := socketFact{Name: one.Name, Version: one.Version, Outcome: "adverse", GateExit: exitWarn, Causes: []string{}, Cached: cached}
	named := func(severity string) string {
		var names []string
		for _, one := range result.Data.Self.Alerts {
			if one.Severity == severity && alertName.MatchString(one.Name) && !slices.Contains(names, one.Name) {
				names = append(names, one.Name)
			}
		}
		slices.Sort(names)
		return cmp.Or(strings.Join(names[:min(len(names), 5)], ", "), "unnamed")
	}
	score := result.Data.Self.Score.Overall.String()
	switch class := result.class(); {
	case result.knownMalware():
		fact.Outcome, fact.GateExit, fact.Line, fact.Causes = "blocked", exitBlock, "BLOCK (known malware)", []string{"socket_malware"}
	case class == "malware":
		fact.Line, fact.Causes = "WARN (critical supply-chain alert: "+named("critical")+")", []string{"socket_supply_chain_risk"}
	case class == "critical_cve":
		fact.Line, fact.Causes = "WARN (critical vulnerability alert: "+named("critical")+")", []string{"socket_critical_cve"}
	case class == "unmapped":
		fact.Line, fact.Causes = "WARN (critical alert of a category safe does not know: "+named("critical")+")", []string{"socket_unmapped"}
	case class == "high":
		fact.Line, fact.Causes = "WARN (high-severity alert: "+named("high")+")", []string{"socket_high_alert"}
	case class == "low_score":
		fact.Line, fact.Causes = "WARN (score="+score+")", []string{"socket_low_score"}
	default:
		fact.Outcome, fact.GateExit, fact.Line = "clear", exitGO, "PASS (score="+score+")"
	}
	return fact
}
