package pkgaudit

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func packages(names ...string) string {
	var out []string
	for _, name := range names {
		out = append(out, `{"name":"`+name+`","version":"1.0.0"}`)
	}
	return `{"packages":[` + strings.Join(out, ",") + `]}`
}

// private registers names whose registry is npm.example.
func (d *desk) private(ecosystem string, namespace ...string) {
	d.t.Helper()
	names, _ := json.Marshal(namespace)
	d.write("config/run/private-registries.json",
		`{"schema":"safe-private-registries/2","registries":{"own":{"ecosystem":"`+ecosystem+`","origin":"https://npm.example/r","namespace":`+string(names)+`}}}`)
	if view, err := d.privateView(); err != nil || view == nil {
		d.t.Fatalf("the registration was not read: %v, %v", view, err)
	}
}

func (d *desk) evidence(t *testing.T, request string, args ...string) (int, evidenceDocument, string) {
	t.Helper()
	d.give(request)
	code, out, errOut := d.run(d.Batch, append([]string{"--evidence"}, args...)...)
	var document evidenceDocument
	if code == exitGO {
		if err := json.Unmarshal([]byte(out), &document); err != nil {
			t.Fatalf("%v in %s", err, out)
		}
	}
	return code, document, errOut
}

func TestAPrivateNameIsNotAskedOfThePublicDatabase(t *testing.T) {
	d := newDesk(t)
	d.private("npm", "@own/*", "@own2/one")
	d.answers["querybatch"] = `{"results":[{"vulns":[{"id":"GHSA-1","modified":"m"}]}]}`
	d.answers[osvAPI+"vulns/GHSA-1"] = `{"id":"GHSA-1","database_specific":{"severity":"HIGH"}}`
	request := packages("@own/thing", "left", "@own2/one")
	code, document, errOut := d.evidence(t, request)
	if code != exitGO || len(document.Identities) != 3 || document.Identities[0].Coverage != "missing" || document.Identities[2].Coverage != "complete" ||
		len(document.Identities[2].Advisories) != 1 || document.Identities[1].Coverage != "missing" {
		t.Errorf("exit %d, %+v\n%s", code, document, errOut)
	}
	d.give(request)
	code, out, errOut := d.run(d.Batch)
	if code != exitGO || strings.Count(out, `"package"`) != 1 || !strings.Contains(errOut, "@own/thing, @own2/one") {
		t.Errorf("exit %d, %s\n%s", code, out, errOut)
	}
	if asked := strings.Join(d.asked, "\n"); strings.Contains(asked, "own") || !strings.Contains(asked, "left") {
		t.Errorf("asked:\n%s", asked)
	}
	d.write("config/run/private-registries.json", `{`)
	d.asked = nil
	if code, _, _ := d.evidence(t, request); code != batchBroken || len(d.asked) != 0 {
		t.Errorf("a register nobody can read: exit %d, asked %q", code, d.asked)
	}
}

func TestOneBadAnswerCostsItsPackageOnly(t *testing.T) {
	d := newDesk(t)
	d.answers[osvAPI+"vulns/GHSA-1"] = `{"id":"GHSA-1","database_specific":{"severity":"LOW"}}`
	good := `{"vulns":[{"id":"GHSA-1","modified":"m"}]}`
	for name, bad := range map[string]string{
		"a repeated member": `{"vulns":[{"id":"GHSA-1"}],"vulns":[]}`, "another shape": `{"vulns":{}}`, "no object": `[]`, "null": `null`,
		"an identifier that is a path": `{"vulns":[{"id":"../x"}]}`, "an identifier with a line break": `{"vulns":[{"id":"GHSA-1\n"}]}`,
		"a page nobody can ask for": `{"next_page_token":"\n"}`,
	} {
		d.answers["querybatch"] = `{"results":[` + good + `,` + bad + `,` + good + `]}`
		code, document, _ := d.evidence(t, packages("a", "b", "c"))
		if code != exitGO {
			t.Fatalf("%s: exit %d", name, code)
		}
		var coverage []string
		for _, row := range document.Identities {
			coverage = append(coverage, row.Coverage)
		}
		if !slices.Equal(coverage, []string{"complete", "missing", "complete"}) {
			t.Errorf("%s: %v", name, coverage)
		}
		// A scanner gets a whole answer or none.
		d.give(packages("a", "b", "c"))
		if code, out, _ := d.run(d.Batch); code != batchBroken || out != "" {
			t.Errorf("%s: exit %d, %q", name, code, out)
		}
	}
	for name, whole := range map[string]string{
		"an answer missing": `{"results":[{},{}]}`, "one too many": `{"results":[{},{},{},{}]}`, "no JSON": `<html>`, "a repeated list": `{"results":[{},{},{}],"results":[{},{},{}]}`,
	} {
		d.answers["querybatch"] = whole
		_, document, _ := d.evidence(t, packages("a", "b", "c"))
		for _, row := range document.Identities {
			if row.Coverage != "missing" {
				t.Errorf("%s: %+v", name, row)
			}
		}
	}
}

func TestAStoredSeverityHoldsForItsRecordAndItsRules(t *testing.T) {
	d := newDesk(t)
	d.answers["querybatch"] = `{"results":[{"vulns":[{"id":"GHSA-1","modified":"2026-01-01T00:00:00Z"}]}]}`
	record := osvAPI + "vulns/GHSA-1"
	d.answers[record] = `{"id":"GHSA-1","database_specific":{"severity":"LOW"}}`
	state := d.path("state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	read := func(name string, fetched bool) {
		t.Helper()
		d.asked = nil
		code, document, errOut := d.evidence(t, packages("left"), "--state-dir", state)
		if code != exitGO || slices.Contains(d.asked, record) != fetched || len(document.Identities[0].Advisories) != 1 {
			t.Errorf("%s: exit %d, asked %q, %+v\n%s", name, code, d.asked, document.Identities, errOut)
		}
	}
	read("the first time", true)
	read("the second time", false)
	d.answers["querybatch"] = strings.Replace(d.answers["querybatch"], "2026-01", "2026-02", 1)
	read("a record that changed", true)
	d.kevLoaded = false
	d.write("data/audit/ioc/catalogs/cisa-kev.json", `{"count":1,"vulnerabilities":[{"cveID":"CVE-2020-0002"}]}`)
	read("another catalog", true)
	d.host.Version = "10.0.0"
	read("another release of safe", true)
}

func TestAWithdrawnAdvisoryIsEvidenceOfNothing(t *testing.T) {
	d := newDesk(t)
	d.answers["querybatch"] = `{"results":[{"vulns":[{"id":"GHSA-1","modified":"m"}]}]}`
	for at, want := range map[string]int{"2026-01-01T00:00:00Z": 0, "2026-02-30T00:00:00Z": -1, `2026-01-01T00:00:00Z\n`: -1, "": -1} {
		d.answers[osvAPI+"vulns/GHSA-1"] = `{"id":"GHSA-1","withdrawn":"` + at + `","database_specific":{"severity":"HIGH"}}`
		_, document, _ := d.evidence(t, packages("left"))
		row := document.Identities[0]
		if (want == 0) != (row.Coverage == "complete") || len(row.Advisories) != 0 {
			t.Errorf("%q: %+v", at, row)
		}
	}
}

func TestABatchBlocksWhatTheOperatorChose(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"block_severities":["high"]}}`)
	d.write("config/run/blocked.json", `{"packages":{"@evil/*":{"reason":"no"}}}`)
	d.answers["querybatch"] = `{"results":[{},{"vulns":[{"id":"GHSA-high"},{"id":"GHSA-crit"},{"id":"MAL-1"}]}]}`
	d.answers[osvAPI+"vulns/GHSA-high"] = `{"id":"GHSA-high","database_specific":{"severity":"HIGH"}}`
	d.answers[osvAPI+"vulns/GHSA-crit"] = `{"id":"GHSA-crit","database_specific":{"severity":"CRITICAL"}}`
	d.give(packages("left", "@evil/x"))
	code, out, errOut := d.run(d.Batch)
	var notices []advisoryNotice
	if err := json.Unmarshal([]byte(out), &notices); err != nil || code != exitGO {
		t.Fatalf("exit %d, %v\n%s", code, err, errOut)
	}
	var levels []string
	for _, n := range notices {
		levels = append(levels, n.Package+" "+n.Level)
	}
	if !slices.Equal(levels, []string{"@evil/x fatal", "left warn", "left fatal", "left fatal"}) {
		t.Errorf("%q\n%s", levels, out)
	}
	if slices.Contains(d.asked, osvAPI+"vulns/MAL-1") {
		t.Error("a malware record needs no severity")
	}
}

func TestALargeBatchKeepsItsOrder(t *testing.T) {
	d := newDesk(t)
	var all []string
	for i := range 1500 {
		all = append(all, fmt.Sprintf("p%04d", i))
	}
	d.request = answerEach(d)
	code, document, errOut := d.evidence(t, packages(all...))
	if code != exitGO || len(document.Identities) != 1500 {
		t.Fatalf("exit %d, %d identities\n%s", code, len(document.Identities), errOut)
	}
	for i, row := range document.Identities {
		if row.Name != all[i] || len(row.Advisories) != 1 || row.Advisories[0].ID != "MAL-"+all[i] {
			t.Fatalf("%d: %+v", i, row)
		}
	}
	if len(d.asked) != 2 {
		t.Errorf("%d requests", len(d.asked))
	}
}

// The blocklist is read once, before anything is asked: the list that was
// checked is the one that answers, whatever happens to its file meanwhile.
func TestABlocklistTornMeanwhileStillBlocks(t *testing.T) {
	d := newDesk(t)
	d.answers["querybatch"] = `{"results":[{}]}`
	d.request = func(errOut io.Writer, args ...string) ([]byte, error) {
		d.write("config/run/blocked.json", `{ torn`)
		return d.answer(errOut, args...)
	}
	for name, ask := range map[string]func() (int, string){
		"verdict": func() (int, string) { d.give(packages("evil")); code, out, _ := d.run(d.Batch); return code, out },
		"evidence": func() (int, string) {
			d.give(packages("evil"))
			code, out, _ := d.run(d.Batch, "--evidence")
			return code, out
		},
	} {
		d.write("config/run/blocked.json", `{"packages":{"evil":{"reason":"op"}}}`)
		if code, said := ask(); code != exitGO || !strings.Contains(said, "op") || d.read("config/run/blocked.json") != `{ torn` {
			t.Errorf("%s: exit %d, %s", name, code, said)
		}
	}
}

func TestTheEvidenceOfAnotherEcosystem(t *testing.T) {
	d := newDesk(t)
	d.answers["querybatch"] = `{"results":[{"vulns":[{"id":"GHSA-1","modified":"m"}]}]}`
	d.answers[osvAPI+"vulns/GHSA-1"] = `{"id":"GHSA-1","affected":[
		{"package":{"ecosystem":"npm","name":"a/b"},"ecosystem_specific":{"severity":"LOW"}},
		{"package":{"ecosystem":"Packagist","name":"a/b"},"ecosystem_specific":{"severity":"CRITICAL"}}]}`
	d.give(packages("a/b"))
	code, out, errOut := d.run(d.Batch, "--ecosystem", "composer", "--evidence")
	if code != exitGO || !strings.Contains(out, `"severity":"critical"`) || !strings.Contains(out, `"coverage":"complete"`) {
		t.Errorf("exit %d, %s\n%s", code, out, errOut)
	}
	if asked := strings.Join(d.asked, "\n"); !strings.Contains(asked, "Packagist") || strings.Contains(asked, `"npm"`) {
		t.Errorf("asked:\n%s", asked)
	}
	d.asked = nil
	d.give(packages("a/b"))
	if code, out, _ := d.run(d.Batch, "--ecosystem", "nope", "--evidence"); code != 2 || out != "" || len(d.asked) != 0 {
		t.Errorf("an unknown ecosystem: exit %d, %q, asked %q", code, out, d.asked)
	}
}

// recordServer is a slow advisory database of forty records, one for each
// package. The first eight answers wait until eight requests are there, and a
// later request is answered sooner than an earlier one.
type recordServer struct {
	sync.Mutex
	open, most int
	asked      []string
	eight      chan struct{}
	fails      map[string]string // a body that is no record, or empty for an error
}

func (s *recordServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/")
	s.Lock()
	s.asked = append(s.asked, id)
	place := len(s.asked)
	s.open++
	if s.most = max(s.most, s.open); s.open == 8 && place == 8 {
		close(s.eight)
	}
	s.Unlock()
	if place <= 8 {
		select {
		case <-s.eight:
		case <-time.After(10 * time.Second):
		}
	}
	time.Sleep(time.Duration(8-place%8) * 4 * time.Millisecond)
	s.Lock()
	s.open--
	s.Unlock()
	body, bad := s.fails[id]
	switch {
	case bad && body == "":
		http.Error(w, "no", http.StatusInternalServerError)
	case bad:
		io.WriteString(w, body) //nolint:errcheck
	default:
		io.WriteString(w, `{"id":"`+id+`","database_specific":{"severity":"`+recordSeverity(id)+`"}}`) //nolint:errcheck
	}
}

func recordSeverity(id string) string {
	return []string{"LOW", "HIGH", "CRITICAL"}[int(id[len(id)-1]-'0')%3]
}

// recordDesk asks a recordServer for the records.
func recordDesk(t *testing.T, fails map[string]string) (d *desk, server *recordServer, request string) {
	d, server = newDesk(t), &recordServer{eight: make(chan struct{}), fails: fails}
	listener := httptest.NewServer(server)
	t.Cleanup(listener.Close)
	var all, results []string
	for i := range 40 {
		all = append(all, fmt.Sprintf("p%02d", i))
		results = append(results, fmt.Sprintf(`{"vulns":[{"id":"GHSA-%02d","modified":"m"}]}`, i))
	}
	d.answers["querybatch"] = `{"results":[` + strings.Join(results, ",") + `]}`
	d.request = func(stderr io.Writer, args ...string) ([]byte, error) {
		id, isRecord := strings.CutPrefix(args[3], osvAPI+"vulns/")
		if !isRecord {
			return d.answer(stderr, args...)
		}
		answer, err := http.Get(listener.URL + "/" + id)
		if err != nil {
			return nil, err
		}
		defer answer.Body.Close()
		if answer.StatusCode != http.StatusOK {
			fmt.Fprintf(stderr, "curl: %s\n", id)
			return nil, fmt.Errorf("status %d", answer.StatusCode)
		}
		return io.ReadAll(answer.Body)
	}
	return d, server, packages(all...)
}

func TestTheRecordsAreFetchedEightAtATime(t *testing.T) {
	fails := map[string]string{"GHSA-03": "", "GHSA-17": `{"id":"GHSA-18"}`, "GHSA-22": "", "GHSA-39": ""}
	d, server, request := recordDesk(t, fails)
	code, document, errOut := d.evidence(t, request)
	if code != exitGO || len(document.Identities) != 40 {
		t.Fatalf("exit %d, %d identities\n%s", code, len(document.Identities), errOut)
	}
	if server.most != 8 || len(server.asked) != 40 {
		t.Errorf("%d requests at once, %d in all", server.most, len(server.asked))
	}
	for i, row := range document.Identities {
		id := fmt.Sprintf("GHSA-%02d", i)
		body, bad := fails[id]
		gap, coverage, advisories := "", "complete", []evidenceAdvisory{{ID: id, Severity: strings.ToLower(recordSeverity(id))}}
		if bad {
			coverage, advisories = "missing", []evidenceAdvisory{}
			if gap = id + ": OSV advisory fetch failed"; body != "" {
				gap = id + ": OSV advisory record malformed"
			}
		}
		if row.Name != fmt.Sprintf("p%02d", i) || row.Coverage != coverage || row.Gap != gap || !slices.Equal(row.Advisories, advisories) {
			t.Errorf("%+v", row)
		}
	}
	if !strings.HasPrefix(errOut, "curl: GHSA-03\ncurl: GHSA-22\ncurl: GHSA-39\n") {
		t.Errorf("stderr:\n%s", errOut)
	}
}

// A scanner gets no part of an answer: the first failure in the order of the
// advisories is named, though a later one came sooner, and ends the fetching.
func TestAFailedRecordEndsTheBatchOfAScanner(t *testing.T) {
	d, server, request := recordDesk(t, map[string]string{"GHSA-02": "", "GHSA-05": ""})
	d.give(request)
	code, out, errOut := d.run(d.Batch)
	if code != batchBroken || out != "" || !strings.Contains(errOut, "GHSA-02: OSV advisory fetch failed") || strings.Contains(errOut, "GHSA-05") {
		t.Errorf("exit %d, %q\n%s", code, out, errOut)
	}
	if len(server.asked) > 24 {
		t.Errorf("%d records were asked for after a failure", len(server.asked))
	}
}

func TestAnInterruptedReadingHasNoAnswer(t *testing.T) {
	d, server, request := recordDesk(t, nil)
	answer := d.request
	d.request = func(stderr io.Writer, args ...string) ([]byte, error) {
		if strings.HasSuffix(args[3], "GHSA-10") {
			d.stop()
			return nil, d.ctx.Err()
		}
		return answer(stderr, args...)
	}
	d.give(request)
	code, out, errOut := d.run(d.Batch, "--evidence")
	if code != batchBroken || out != "" || !strings.Contains(errOut, "interrupted") || len(server.asked) > 24 {
		t.Errorf("exit %d, %d asked, %q\n%s", code, len(server.asked), out, errOut)
	}
}
