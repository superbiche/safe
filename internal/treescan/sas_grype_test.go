package treescan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

var sasNow = time.Date(2030, 1, 10, 12, 0, 0, 0, time.UTC)

const sasLog = "[0000] DEBUG gathering packages\n[0000]  INFO gathered packages packages=2 time=1ms"

// sasAnswers is what a synthetic grype prints. {bom} is the inventory it was
// given.
type sasAnswers struct {
	status, report, read, log string
	exit                      int
}

func sasBuilt(built string) string {
	return `{"schemaVersion":"v6.1.0","built":"` + built + `","path":"/db/6/vulnerability.db","valid":true}`
}

func sasReport(status, matches string) string {
	return `{"matches":` + matches + `,"source":{"type":"sbom-file","target":"{bom}"},"descriptor":{"name":"grype","version":"0.0.0","db":{"status":` + status + `}}}`
}

func sasFinding(id, severity, related, artifact string) string {
	return `{"vulnerability":{"id":"` + id + `","severity":"` + severity + `"},"relatedVulnerabilities":[` + related + `],"artifact":` + artifact + `}`
}

const (
	sasDemo  = `{"type":"npm","name":"@demo/left","version":"1.2.3-rc.1","purl":"pkg:npm/%40demo/left@1.2.3-rc.1"}`
	sasOther = `{"type":"php-composer","name":"demo/right","version":"v2.0","purl":"pkg:composer/demo/right@v2.0"}`
)

func sasComponents(artifacts ...string) string {
	var out []string
	for _, artifact := range artifacts {
		var c struct{ Type, Name, Version, PURL string }
		if err := json.Unmarshal([]byte(artifact), &c); err != nil {
			panic(err)
		}
		out = append(out, fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":%q,"properties":[{"name":"syft:package:type","value":%q}]}`, c.Name, c.Version, c.PURL, c.Type))
	}
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + strings.Join(out, ",") + `]}`
}

func sasGood(matches string) sasAnswers {
	status := sasBuilt("2030-01-09T00:00:00Z")
	return sasAnswers{status: status, report: sasReport(status, matches), read: sasComponents(sasDemo, sasOther), log: sasLog}
}

func (m *machine) sasStub(t *testing.T, a sasAnswers) {
	t.Helper()
	for name, text := range map[string]string{"status": a.status, "report": a.report, "read": a.read, "log": a.log} {
		write(t, m.dir+"/answers/"+name, text)
	}
	m.stub(t, "grype", fmt.Sprintf(`answers=%s/answers
env > "$seen.env"
if [ "$3" = db ]; then cat "$answers/status"; exit 0; fi
bom=${3#sbom:}
cp "$bom" "$seen.bom"
for last in "$@"; do :; done
cp "$answers/read" "${last#cyclonedx-json=}"
cat "$answers/log" >&2
sed "s|{bom}|$bom|" "$answers/report"
exit %d`, m.dir, a.exit))
}

func sasItems() []cidelta.IdentityReading {
	return []cidelta.IdentityReading{
		{Ecosystem: "npm", Name: "@demo/left", Version: "1.2.3-rc.1"},
		{Ecosystem: "composer", Name: "Demo/Right", Version: "v2.0"},
	}
}

func (m *machine) sas(items []cidelta.IdentityReading) []cidelta.AdvisorySignal {
	return sasGrype(m.ctx, m.h, items, func() time.Time { return sasNow })
}

// sasParses holds each signal against the document that carries it.
func sasParses(t *testing.T, items []cidelta.IdentityReading, signals []cidelta.AdvisorySignal) {
	t.Helper()
	if len(signals) != len(items) {
		t.Fatalf("%d signals for %d items", len(signals), len(items))
	}
	at := "2030-01-10T12:00:00Z"
	for i, item := range items {
		none := cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: "not_read", Advisories: []cidelta.AdvisoryHit{}}
		item.PublishedAt = &at
		item.Signals = cidelta.SignalReadings{
			OSV: none, Grype: signals[i],
			Socket:    cidelta.SocketSignal{Status: cidelta.CoverageMissing, Reason: "not_read", Finding: cidelta.SocketFindingNone, Reasons: []string{}},
			Blocklist: cidelta.BlocklistSignal{Status: cidelta.CoverageMissing, Reason: "not_read", Reasons: []string{}},
		}
		raw, err := json.Marshal(cidelta.Evidence{
			SchemaVersion: cidelta.EvidenceSchemaVersion, Ecosystem: item.Ecosystem,
			BaseSHA256: strings.Repeat("a", 64), HeadSHA256: strings.Repeat("b", 64), EvaluatedAt: at,
			Producer:         cidelta.Producer{Name: "test", RunID: "1"},
			AdvisorySnapshot: cidelta.AdvisorySnapshot{BaseID: "s", HeadID: "s", CapturedAt: at},
			Identities:       []cidelta.IdentityReading{item},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cidelta.ParseEvidence(raw); err != nil {
			t.Errorf("signal %d: %v", i, err)
		}
	}
}

func sasReasons(t *testing.T, signals []cidelta.AdvisorySignal, want ...string) {
	t.Helper()
	for i, signal := range signals {
		status := cidelta.CoverageMissing
		if want[i] == "" {
			status = cidelta.CoverageComplete
		}
		if signal.Status != status || signal.Reason != want[i] || signal.Status != cidelta.CoverageComplete && len(signal.Advisories) > 0 {
			t.Errorf("signal %d: %+v, want reason %q", i, signal, want[i])
		}
	}
}

func TestSasGrypeKeepsWhatGrypeFound(t *testing.T) {
	m := newMachine(t, "GRYPE_IGNORE_STATES=fixed", "HTTPS_PROXY=http://user:hunter2@proxy.example", "SYNTHETIC_TOKEN=hunter2")
	m.sasStub(t, sasGood("["+strings.Join([]string{
		sasFinding("GHSA-zzzz-zzzz-zzzz", "Medium", `{"id":"CVE-2030-1"}`, sasDemo),
		sasFinding("GHSA-zzzz-zzzz-zzzz", "Critical", `{"id":"CVE-2030-1"},{"id":"cve-2030-1"},{"id":"MAL-2030-7"}`, sasDemo),
		sasFinding("GHSA-aaaa-aaaa-aaaa", "Negligible", "", sasDemo),
		sasFinding("MAL-2030-9", "", "", sasOther),
	}, ",")+"]"))
	items := append(sasItems(), sasItems()[0])
	signals := m.sas(items)
	sasParses(t, items, signals)
	left := cidelta.AdvisorySignal{Status: "complete", Advisories: []cidelta.AdvisoryHit{
		{ID: "GHSA-aaaa-aaaa-aaaa", Aliases: []string{}, Severity: "low"},
		{ID: "GHSA-zzzz-zzzz-zzzz", Aliases: []string{"CVE-2030-1", "MAL-2030-7"}, Severity: "critical", Malware: true},
	}}
	right := cidelta.AdvisorySignal{Status: "complete", Advisories: []cidelta.AdvisoryHit{{ID: "MAL-2030-9", Aliases: []string{}, Severity: "unknown", Malware: true}}}
	if want := []cidelta.AdvisorySignal{left, right, left}; !reflect.DeepEqual(signals, want) {
		t.Errorf("got  %+v\nwant %+v", signals, want)
	}

	var bom sasBOM
	if err := json.Unmarshal([]byte(m.seen(t, "grype.bom")), &bom); err != nil || len(bom.Components) != 2 {
		t.Errorf("inventory: %v %+v", err, bom)
	}
	env := m.seen(t, "grype.env")
	hasAll(t, "environment", env, "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_CACHE_DIR="+m.h.Roots.Home+"/.cache/grype/db", "GRYPE_DB_MAX_ALLOWED_BUILT_AGE=168h0m0s")
	hasNone(t, "environment", env, "hunter2", "GRYPE_IGNORE_STATES", "HOME="+m.h.Roots.Home+"\n")
	args := m.seen(t, "grype.args")
	hasNone(t, "arguments", args, "update")
	if n := strings.Count(args, "sbom:"); n != 1 {
		t.Errorf("%d matches started", n)
	}
	for _, dir := range strings.Fields(m.seen(t, "grype.pwd")) {
		if !strings.HasPrefix(dir, m.h.Scratch()+"/sas-grype.") {
			t.Errorf("grype started in %s", dir)
		}
	}
	if left, err := os.ReadDir(m.h.Scratch()); err != nil || len(left) > 0 {
		t.Errorf("scratch left behind: %v %v", left, err)
	}
}

func TestSasGrypeReadsACleanPackage(t *testing.T) {
	m := newMachine(t)
	answers := sasGood("[]")
	answers.log += "\n[0000] DEBUG unable to fetch epss from vulnerability error=none"
	m.sasStub(t, answers)
	signals := m.sas(sasItems())
	sasParses(t, sasItems(), signals)
	sasReasons(t, signals, "", "")
}

func TestSasGrypeIsNeverCleanWithoutProof(t *testing.T) {
	good := sasGood("[]")
	finding := sasFinding("GHSA-aaaa-aaaa-aaaa", "High", "", sasDemo)
	database := func(status string) func(*sasAnswers) {
		return func(a *sasAnswers) { a.status, a.report = status, sasReport(status, "[]") }
	}
	report := func(text string) func(*sasAnswers) { return func(a *sasAnswers) { a.report = text } }
	read := func(text string) func(*sasAnswers) { return func(a *sasAnswers) { a.read = text } }
	logged := func(line string) func(*sasAnswers) { return func(a *sasAnswers) { a.log += "\n" + line } }
	for name, c := range map[string]struct {
		reason string
		change func(*sasAnswers)
	}{
		"no status":              {"grype_db_status_failed", func(a *sasAnswers) { a.status = "" }},
		"null status":            {"grype_db_invalid", database("null")},
		"invalid database":       {"grype_db_invalid", database(`{"valid":false,"built":"2030-01-09T00:00:00Z","error":"bad"}`)},
		"unknown validity":       {"grype_db_invalid", database(`{"built":"2030-01-09T00:00:00Z"}`)},
		"no build time":          {"grype_db_time_invalid", database(`{"valid":true}`)},
		"unreadable build time":  {"grype_db_time_invalid", database(sasBuilt("yesterday"))},
		"future build time":      {"grype_db_time_invalid", database(sasBuilt("2030-01-10T12:00:01Z"))},
		"stale database":         {"grype_db_stale", database(sasBuilt("2030-01-03T11:59:59Z"))},
		"another database":       {"grype_db_changed", report(sasReport(sasBuilt("2030-01-08T00:00:00Z"), "[]"))},
		"match on no database":   {"grype_db_invalid", report(sasReport("null", "[]"))},
		"failure":                {"grype_match_failed", func(a *sasAnswers) { a.exit = 1 }},
		"truncated":              {"grype_output_invalid", report(good.report[:len(good.report)-2])},
		"two documents":          {"grype_output_invalid", report(good.report + good.report)},
		"empty":                  {"grype_output_invalid", report("")},
		"no matches":             {"grype_output_invalid", report(sasReport(good.status, "null"))},
		"malformed advisory":     {"grype_output_invalid", report(sasReport(good.status, "["+sasFinding("not an id", "High", "", sasDemo)+"]"))},
		"malformed alias":        {"grype_output_invalid", report(sasReport(good.status, "["+sasFinding("GHSA-a", "High", `{"id":""}`, sasDemo)+"]"))},
		"finding on another":     {"grype_output_invalid", report(sasReport(good.status, "["+strings.Replace(finding, "1.2.3-rc.1", "9.9.9", 1)+"]"))},
		"ignored match":          {"grype_matches_ignored", report(strings.Replace(good.report, `"source"`, `"ignoredMatches":[`+finding+`],"source"`, 1))},
		"another source":         {"grype_inventory_unproven", report(strings.Replace(good.report, "{bom}", "/elsewhere", 1))},
		"no inventory":           {"grype_inventory_unproven", read("")},
		"package not read":       {"grype_inventory_unproven", read(sasComponents(sasDemo))},
		"package read twice":     {"grype_inventory_unproven", read(sasComponents(sasDemo, sasDemo))},
		"package more":           {"grype_inventory_unproven", read(sasComponents(sasDemo, sasOther, strings.Replace(sasDemo, "left", "more", 2)))},
		"package of no type":     {"grype_inventory_unproven", read(strings.Replace(good.read, `"php-composer"`, `"UnknownPackage"`, 1))},
		"no log":                 {"grype_match_incomplete", func(a *sasAnswers) { a.log = "" }},
		"warning":                {"grype_match_incomplete", logged("[0001]  WARN matcher returned error error=x")},
		"colored warning":        {"grype_match_incomplete", logged("[0001] \x1b[33m WARN\x1b[0m matcher \x1b[1munable\x1b[0m to go on")},
		"silent matcher failure": {"grype_match_incomplete", logged("[0001] DEBUG could not match by package ecosystem (package=x): y")},
		"record not read":        {"grype_match_incomplete", logged("[0001] DEBUG match constraint error constraint=x")},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			answers := good
			c.change(&answers)
			m.sasStub(t, answers)
			signals := m.sas(sasItems())
			sasParses(t, sasItems(), signals)
			sasReasons(t, signals, c.reason, c.reason)
		})
	}
}

func TestSasGrypeTakesADatabaseOfSevenDays(t *testing.T) {
	m := newMachine(t)
	answers := sasGood("[]")
	answers.status = sasBuilt("2030-01-03T12:00:00Z")
	answers.report = sasReport(answers.status, "[]")
	m.sasStub(t, answers)
	sasReasons(t, m.sas(sasItems()), "", "")
}

func TestSasGrypeLeavesOutWhatItCannotOrder(t *testing.T) {
	m := newMachine(t)
	m.sasStub(t, sasGood("[]"))
	items := append(sasItems(),
		cidelta.IdentityReading{Ecosystem: "composer", Name: "demo/right", Version: "2.4.6-p1"},
		cidelta.IdentityReading{Ecosystem: "composer", Name: "demo/right", Version: "1.0.0-RC1"},
		cidelta.IdentityReading{Ecosystem: "composer", Name: "demo/right", Version: "dev-main"},
		cidelta.IdentityReading{Ecosystem: "npm", Name: "demo", Version: "latest"},
		cidelta.IdentityReading{Ecosystem: "npm", Name: "demo?x=y", Version: "1.0.0"},
		cidelta.IdentityReading{Ecosystem: "pypi", Name: "demo", Version: "1.0.0"},
	)
	signals := m.sas(items)
	sasParses(t, items[:7], signals[:7])
	sasReasons(t, signals, "", "", "grype_version_unsupported", "grype_version_unsupported", "grype_version_unsupported", "grype_version_unsupported", "grype_identity_unsupported", "grype_identity_unsupported")
}

func TestSasGrypeWithoutAScanner(t *testing.T) {
	m := newMachine(t)
	// Only the caller has one.
	writeMode(t, m.dir+"/caller/grype", "#!/bin/sh\ntouch "+m.dir+"/seen/started\n", 0o755)
	signals := m.sas(sasItems())
	sasParses(t, sasItems(), signals)
	sasReasons(t, signals, "grype_unavailable", "grype_unavailable")
	if _, err := os.Stat(m.dir + "/seen/started"); err == nil {
		t.Error("the caller's grype was started")
	}
	if got := m.sas(nil); len(got) != 0 {
		t.Errorf("no item: %+v", got)
	}
}

func TestSasGrypeBounds(t *testing.T) {
	m := newMachine(t)
	m.sasStub(t, sasGood("[]"))
	items := make([]cidelta.IdentityReading, sasGrypeItems+1)
	for i := range items {
		items[i] = cidelta.IdentityReading{Ecosystem: "npm", Name: "demo", Version: fmt.Sprintf("1.0.%d", i)}
	}
	for _, signal := range m.sas(items) {
		if signal.Status != cidelta.CoverageMissing || signal.Reason != "grype_batch_too_large" {
			t.Fatalf("%+v", signal)
		}
	}
	ctx, cancel := context.WithCancel(m.ctx)
	cancel()
	m.ctx = ctx
	sasReasons(t, m.sas(sasItems()), "grype_interrupted", "grype_interrupted")

	b := &sasBuffer{left: 3}
	if _, err := b.Write([]byte("abc")); err != nil {
		t.Error(err)
	}
	if _, err := b.Write([]byte("d")); err == nil || b.String() != "abc" {
		t.Errorf("over the limit: %v %q", err, b.String())
	}
}
