package pkgaudit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

const sasAt = "2026-12-20T10:00:00Z"

// sasItems are identities written name@version.
func sasItems(ecosystem string, specs ...string) []cidelta.IdentityReading {
	at := sasAt
	var items []cidelta.IdentityReading
	for _, spec := range specs {
		cut := strings.LastIndexByte(spec, '@')
		items = append(items, cidelta.IdentityReading{Ecosystem: ecosystem, Name: spec[:cut], Version: spec[cut+1:], PublishedAt: &at})
	}
	return items
}

func (d *desk) sas(ecosystem string, specs ...string) []cidelta.SignalReadings {
	d.t.Helper()
	items := sasItems(ecosystem, specs...)
	out, err := d.SasSignals(context.Background(), ecosystem, items)
	if err != nil || len(out) != len(items) {
		d.t.Fatalf("%d readings, %v", len(out), err)
	}
	if err := sasCheck(ecosystem, items, out); err != nil {
		d.t.Fatal(err)
	}
	return out
}

// lists answers the batch: for each package, the advisories OSV lists.
func (d *desk) lists(packages ...string) {
	d.answers["querybatch"] = `{"results":[` + strings.Join(packages, ",") + `]}`
}

func listed(ids ...string) string {
	var out []string
	for _, id := range ids {
		out = append(out, `{"id":"`+id+`","modified":"`+sasAt+`"}`)
	}
	return `{"vulns":[` + strings.Join(out, ",") + `]}`
}

// record answers the fetch of one advisory; more are further members.
func (d *desk) record(id, more string) {
	d.answers[osvAPI+"vulns/"+id] = `{"id":"` + id + `","modified":"` + sasAt + `"` + more + `}`
}

func TestSasReadsOneOSVSnapshotInTheOrderOfTheItems(t *testing.T) {
	for ecosystem, database := range map[string]string{"npm": "npm", "composer": "Packagist"} {
		names := map[string][]string{"npm": {"b@1.0.0", "@own/a@1.0.0", "c@2.0.0"}, "composer": {"own/b@1.0.0", "own/a@1.0.0", "own/c@2.0.0"}}[ecosystem]
		d := newDesk(t)
		d.lists(listed("GHSA-1"), `{}`, listed("GHSA-1", "GHSA-2", "GHSA-3"))
		d.record("GHSA-1", `,"aliases":["CVE-2026-1","CVE-2026-1"],"database_specific":{"severity":"HIGH"}`)
		d.record("GHSA-2", `,"aliases":["MAL-2026-9"]`)
		d.record("GHSA-3", `,"withdrawn":"2026-12-19T00:00:00Z"`)
		out := d.sas(ecosystem, names...)
		one, none, two := out[0].OSV, out[1].OSV, out[2].OSV
		if one.Status != "complete" || len(one.Advisories) != 1 || one.Advisories[0].Severity != "high" || one.Advisories[0].Malware ||
			strings.Join(one.Advisories[0].Aliases, " ") != "CVE-2026-1" {
			t.Errorf("first: %+v", one)
		}
		if none.Status != "complete" || len(none.Advisories) != 0 {
			t.Errorf("second: %+v", none)
		}
		if two.Status != "complete" || len(two.Advisories) != 2 || !two.Advisories[1].Malware || two.Advisories[1].Severity != "critical" {
			t.Errorf("third: %+v", two)
		}
		asked := strings.Join(d.asked, "\n")
		if len(d.asked) != 4 || strings.Contains(asked, sasAt) || !strings.Contains(asked, `"ecosystem":"`+database+`"`) {
			t.Errorf("asked:\n%s", asked)
		}
	}
}

func TestSasSaysEveryGapOfOSV(t *testing.T) {
	ok := listed("GHSA-1")
	for name, c := range map[string]struct {
		batch, record, page string
		reason              string
		hits                int
	}{
		"no batch":              {batch: "-", reason: "OSV batch query failed"},
		"another count":         {batch: `{"results":[]}`, reason: "malformed OSV batch"},
		"a repeated member":     {batch: `{"results":[{"vulns":[],"vulns":[]}]}`, reason: "repeated member"},
		"no record":             {record: "-", reason: recordNotFetched, hits: 1},
		"another record":        {record: `{"id":"GHSA-2"}`, reason: sasOSVRecordMalformed, hits: 1},
		"a changed record":      {record: `{"id":"GHSA-1","modified":"2026-12-21T00:00:00Z"}`, reason: sasOSVInconsistent, hits: 1},
		"a malformed alias":     {record: `{"id":"GHSA-1","modified":"` + sasAt + `","aliases":["a b","MAL-1"]}`, reason: sasOSVRecordMalformed, hits: 1},
		"a malformed severity":  {record: `{"id":"GHSA-1","modified":"` + sasAt + `","severity":"x"}`, reason: sasOSVNoSeverity, hits: 1},
		"a malformed withdrawn": {record: `{"id":"GHSA-1","modified":"` + sasAt + `","withdrawn":null}`, reason: sasOSVRecordMalformed, hits: 1},
		"no time":               {batch: `{"results":[{"vulns":[{"id":"GHSA-1"}]}]}`, reason: sasOSVNoStamp, hits: 1},
		"a long identifier":     {batch: `{"results":[` + listed("GHSA-1", strings.Repeat("A", 129)) + `]}`, reason: sasOSVBadID, hits: 1},
		"another case":          {batch: `{"results":[` + listed("GHSA-1", "ghsa-1") + `]}`, reason: sasOSVBadID, hits: 1},
		"a missing page":        {batch: `{"results":[{"vulns":[{"id":"GHSA-1","modified":"` + sasAt + `"}],"next_page_token":"n"}]}`, page: `{"vulns":{}}`, reason: "OSV pagination re-query failed", hits: 1},
		"two times":             {batch: `{"results":[{"vulns":[{"id":"GHSA-1","modified":"` + sasAt + `"}],"next_page_token":"n"}]}`, page: `{"vulns":[{"id":"GHSA-1","modified":"2026-12-21T00:00:00Z"}]}`, reason: sasOSVNoStamp, hits: 1},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDesk(t)
			d.lists(ok)
			d.record("GHSA-1", `,"database_specific":{"severity":"LOW"}`)
			if c.batch != "" {
				d.answers["querybatch"] = c.batch
			}
			if c.record != "" {
				d.answers[osvAPI+"vulns/GHSA-1"] = c.record
			}
			if c.page != "" {
				d.answers["left@1.0.0"] = c.page
			}
			d.sasTransport = roundTrip(func(request *http.Request) (*http.Response, error) {
				response, err := deskTransport{d}.RoundTrip(request)
				if err == nil && response.ContentLength == 1 { // "-"
					return nil, errors.New("offline")
				}
				return response, err
			})
			osv := d.sas("npm", "left@1.0.0")[0].OSV
			if osv.Status != "missing" || !strings.Contains(osv.Reason, c.reason) || len(osv.Advisories) != c.hits {
				t.Errorf("%+v", osv)
			}
			if name == "a malformed alias" && !osv.Advisories[0].Malware {
				t.Error("the malware alias was lost")
			}
		})
	}
}

func TestSasKeepsAMalwareRecordItCouldNotFetch(t *testing.T) {
	d := newDesk(t)
	d.lists(listed("MAL-2026-1"), listed())
	out := d.sas("npm", "bad@1.0.0", "fine@1.0.0")
	if osv := out[0].OSV; osv.Status != "missing" || len(osv.Advisories) != 1 || !osv.Advisories[0].Malware || osv.Advisories[0].Severity != "critical" {
		t.Errorf("%+v", osv)
	}
	if out[1].OSV.Status != "complete" {
		t.Errorf("the gap of one identity reached another: %+v", out[1].OSV)
	}
}

func TestSasComparesTimesNotTheirDigits(t *testing.T) {
	d := newDesk(t)
	d.lists(`{"vulns":[{"id":"GHSA-1","modified":"2026-12-20T10:00:00.500Z"}]}`)
	d.answers[osvAPI+"vulns/GHSA-1"] = `{"id":"GHSA-1","modified":"2026-12-20T10:00:00.5Z","database_specific":{"severity":"LOW"}}`
	if osv := d.sas("npm", "left@1.0.0")[0].OSV; osv.Status != "complete" || osv.Advisories[0].Severity != "low" {
		t.Errorf("%+v", osv)
	}
}

func TestSasListingPrecision(t *testing.T) {
	const batch = "2026-10-17T02:55:38.085813Z"
	for _, tt := range []struct {
		record string
		ok     bool
	}{
		{"2026-10-17T02:55:38.085813876Z", true},
		{"2026-10-17T02:55:38.085814001Z", false},
		{"2026-10-17T02:55:38.085812999Z", false},
		{"2026-10-17T02:55:38Z", false},
	} {
		d := newDesk(t)
		d.lists(`{"vulns":[{"id":"GHSA-1","modified":"` + batch + `"}]}`)
		d.answers[osvAPI+"vulns/GHSA-1"] = `{"id":"GHSA-1","modified":"` + tt.record + `","database_specific":{"severity":"HIGH"}}`
		osv := d.sas("npm", "left@1.0.0")[0].OSV
		if (osv.Status == "complete") != tt.ok {
			t.Errorf("%s: %+v", tt.record, osv)
		}
	}
}

func TestSasRefusesABatchBeforeAnyQuestion(t *testing.T) {
	bad := func(change func(*cidelta.IdentityReading)) []cidelta.IdentityReading {
		items := sasItems("npm", "fine@1.0.0", "left@1.0.0")
		change(&items[1])
		return items
	}
	never := "yesterday"
	for name, c := range map[string]struct {
		ecosystem string
		items     []cidelta.IdentityReading
	}{
		"another ecosystem":  {"python", sasItems("python", "a@1.0.0")},
		"a mixed batch":      {"npm", bad(func(i *cidelta.IdentityReading) { i.Ecosystem = "composer" })},
		"a malformed name":   {"npm", bad(func(i *cidelta.IdentityReading) { i.Name = "a b" })},
		"a tag":              {"npm", bad(func(i *cidelta.IdentityReading) { i.Version = "latest" })},
		"a range":            {"npm", bad(func(i *cidelta.IdentityReading) { i.Version = "^1.0.0" })},
		"no time":            {"npm", bad(func(i *cidelta.IdentityReading) { i.PublishedAt = nil })},
		"a malformed time":   {"npm", bad(func(i *cidelta.IdentityReading) { i.PublishedAt = &never })},
		"a duplicate":        {"npm", bad(func(i *cidelta.IdentityReading) { i.Name = "fine" })},
		"a private name":     {"npm", sasItems("npm", "fine@1.0.0", "@own/secret@1.0.0")},
		"in another case":    {"npm", sasItems("npm", "@Own/secret@1.0.0")},
		"a composer branch":  {"composer", sasItems("composer", "a/b@dev-main")},
		"a composer capital": {"composer", sasItems("composer", "A/b@1.0.0")},
	} {
		d := newDesk(t)
		d.private("npm", "@own/*")
		out, err := d.SasSignals(context.Background(), c.ecosystem, c.items)
		if !errors.Is(err, ErrSasBatch) || out != nil || len(d.asked) != 0 {
			t.Errorf("%s: %v, %v, asked %q", name, out, err, d.asked)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error names it: %v", name, err)
		}
	}
	d := newDesk(t)
	d.write("config/run/private-registries.json", "{")
	if _, err := d.SasSignals(context.Background(), "npm", sasItems("npm", "fine@1.0.0")); !errors.Is(err, ErrSasBatch) || len(d.asked) != 0 {
		t.Errorf("unreadable registrations: %v, asked %q", err, d.asked)
	}
	d = newDesk(t)
	d.private("composer", "own/*")
	if _, err := d.SasSignals(context.Background(), "composer", sasItems("composer", "own/b@1.0.0")); !errors.Is(err, ErrSasBatch) || len(d.asked) != 0 {
		t.Errorf("a private composer name: %v, asked %q", err, d.asked)
	}
}

func TestSasStopsWithItsCaller(t *testing.T) {
	d := newDesk(t)
	ctx, cancel := context.WithCancel(context.Background())
	d.sasTransport = roundTrip(func(*http.Request) (*http.Response, error) { cancel(); return nil, errors.New("stopped") })
	if out, err := d.SasSignals(ctx, "npm", sasItems("npm", "left@1.0.0")); !errors.Is(err, context.Canceled) || out != nil {
		t.Errorf("%v, %v", out, err)
	}
	if d.ctx.Err() != nil {
		t.Error("the run itself ended")
	}
}

func TestSasReadsTheBlocklist(t *testing.T) {
	d := newDesk(t)
	d.lists(`{}`, `{}`, `{}`)
	d.write("config/run/blocked.json", `{"packages":{"evil":{"reason":"no"},"@bad/*":{"reason":"token ghp_0123456789"}}}`)
	out := d.sas("npm", "evil@1.0.0", "@bad/x@1.0.0", "fine@1.0.0")
	for i, want := range []string{sasBlocked, sasBlocked, ""} {
		if got := out[i].Blocklist; got.Status != "complete" || got.Matched != (want != "") || strings.Join(got.Reasons, "") != want {
			t.Errorf("%d: %+v", i, got)
		}
	}
	d = newDesk(t)
	d.lists(`{}`)
	d.write("config/run/blocked.json", `[]`)
	if got := d.sas("npm", "fine@1.0.0")[0].Blocklist; got.Status != "missing" || got.Matched || got.Reason != sasBlocklistBroken {
		t.Errorf("unreadable: %+v", got)
	}
}

func TestSasReadsOnlyTheSocketScoresOfThisMachine(t *testing.T) {
	malware := `{"name":"malware","severity":"low","category":"other"}`
	for name, c := range map[string]struct {
		score           string // empty: none is stored
		age             time.Duration
		foreign         bool
		mode            string
		status, finding string
		reason          string
	}{
		"clean":            {score: score("90"), status: "complete", finding: "clear"},
		"adverse":          {score: score("90", alertOf("high", "quality")), status: "complete", finding: "adverse"},
		"a low score":      {score: score("10"), status: "complete", finding: "adverse"},
		"known malware":    {score: score("90", malware), status: "complete", finding: "adverse"},
		"old and clean":    {score: score("90"), age: 48 * time.Hour, status: "missing", finding: "none", reason: sasSocketStale},
		"old and adverse":  {score: score("90", malware), age: 48 * time.Hour, status: "missing", finding: "adverse", reason: sasSocketStale},
		"expired":          {score: score("90"), age: 30 * 24 * time.Hour, status: "missing", finding: "none", reason: sasSocketStale},
		"expired malware":  {score: score("90", malware), age: 30 * 24 * time.Hour, status: "missing", finding: "adverse", reason: sasSocketStale},
		"foreign":          {score: score("90"), foreign: true, status: "missing", finding: "none", reason: sasSocketForeign},
		"foreign, adverse": {score: score("10"), foreign: true, status: "missing", finding: "adverse", reason: sasSocketForeign},
		"none":             {status: "missing", finding: "none", reason: sasSocketNoScore},
		"disabled":         {score: score("90"), mode: "never", status: "skipped", finding: "none", reason: sasSocketDisabled},
	} {
		d := newDesk(t)
		d.lists(`{}`)
		d.socket(score("90"))
		mode := "always"
		if c.mode != "" {
			mode = c.mode
		}
		d.configure(`{"install":{"socket":{"mode":"` + mode + `","cache_dir":"` + d.path("shared") + `"}}}`)
		if c.score != "" {
			result, err := parseEnvelope([]byte(c.score))
			if err != nil {
				t.Fatal(err)
			}
			d.now = func() time.Time { return noon.Add(-c.age) }
			d.storeScore("npm", "fine", "1.0.0", result)
			d.now = func() time.Time { return noon }
		}
		if c.foreign {
			if err := os.Remove(d.path("cache/socket-own/" + cacheIdentity{"npm", "fine", "1.0.0"}.key())); err != nil {
				t.Fatal(err)
			}
		}
		got := d.sas("npm", "fine@1.0.0")[0].Socket
		if got.Status != c.status || got.Finding != c.finding || got.Reason != c.reason || (len(got.Reasons) > 0) != (c.finding == "adverse") {
			t.Errorf("%s: %+v", name, got)
		}
		if d.socketQuestions() != 0 {
			t.Errorf("%s: Socket was asked", name)
		}
	}
	d := newDesk(t)
	d.configure(always)
	if got := d.sas("composer", "own/a@1.0.0"); got[0].Socket.Status != "skipped" || got[0].Socket.Reason != sasSocketNotJudged {
		t.Errorf("composer: %+v", got[0].Socket)
	}
}

func TestSasNeverRefreshesACatalogAndSaysItsGaps(t *testing.T) {
	d := newDesk(t)
	d.lists(listed("GHSA-1"))
	d.record("GHSA-1", `,"database_specific":{"severity":"LOW"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`)
	if err := os.Remove(d.path("data/audit/ioc/catalogs/cisa-kev-fetched")); err != nil {
		t.Fatal(err)
	}
	out := d.sas("npm", "left@1.0.0")[0]
	if out.OSV.Advisories[0].Severity != "critical" || len(d.asked) != 2 || out.OSV.Status != "missing" || !strings.Contains(out.OSV.Reason, "KEV") {
		t.Errorf("%+v, asked %q", out.OSV, d.asked)
	}
	if out.Grype.Status != "unsupported" || out.Grype.Reason == "" {
		t.Errorf("grype: %+v", out.Grype)
	}
	if raw, _ := json.Marshal(out); strings.Contains(string(raw), d.host.Dir) {
		t.Errorf("a path of this machine in %s", raw)
	}
	if out, err := d.SasSignals(context.Background(), "npm", nil); err != nil || out == nil || len(out) != 0 {
		t.Errorf("no identity: %v, %v", out, err)
	}
}

func TestSasNamesMissingSeverityContextAndKeepsEveryHit(t *testing.T) {
	const stamp = "data/audit/ioc/catalogs/cisa-kev-fetched"
	for _, initial := range []string{"fresh", "lapsed"} {
		t.Run(initial, func(t *testing.T) {
			d := newDesk(t)
			d.lists(listed("GHSA-1"), listed("MAL-1"), `{}`)
			d.record("GHSA-1", `,"aliases":["CVE-2020-0001"],"database_specific":{"severity":"LOW"}`)
			d.record("MAL-1", "")
			for _, state := range []string{initial, "future", "lapsed", "fresh"} {
				d.write(stamp, map[string]string{"fresh": "1798113600\n", "future": "1798114000\n", "lapsed": "1790000000\n"}[state])
				start := len(d.asked)
				readings := d.sas("npm", "left@1.0.0", "right@1.0.0", "third@1.0.0")
				left, right, third := readings[0].OSV, readings[1].OSV, readings[2].OSV
				if len(d.asked)-start != 3 || len(left.Advisories) != 1 || left.Advisories[0].ID != "GHSA-1" || strings.Join(left.Advisories[0].Aliases, ",") != "CVE-2020-0001" {
					t.Fatalf("%s: lost a finding or fetched the catalog: %+v %v", state, left, d.asked[start:])
				}
				if state == "fresh" {
					if left.Status != "complete" || left.Reason != "" || left.Advisories[0].Severity != "high" {
						t.Errorf("fresh catalog missed its floor: %+v", left)
					}
				} else if left.Status != "missing" || left.Reason != "KEV catalog unavailable for OSV severity" || left.Advisories[0].Severity != "low" {
					t.Errorf("%s: missing context hidden or fallback lost: %+v", state, left)
				}
				if right.Status != "complete" || len(right.Advisories) != 1 || !right.Advisories[0].Malware || third.Status != "complete" || len(third.Advisories) != 0 {
					t.Fatal("catalog outage changed an independent result", right, third)
				}
			}
		})
	}
}
