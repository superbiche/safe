package pkgaudit

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// row is one row of the batch's answer, in the shape Socket's tool prints.
func row(name, version, overall string, size int, alerts ...string) string {
	return fmt.Sprintf(`{"type":"npm","name":%q,"version":%q,"inputPurl":%q,"batchIndex":0,"size":%d,"author":["someone"],"score":{"overall":%s,"supplyChain":1},"alerts":[%s]}`,
		name, version, cacheIdentity{"npm", name, version}.purl(), size, overall, strings.Join(alerts, ","))
}

func batchAlert(kind, severity, category string) string {
	return `{"key":"k","type":"` + kind + `","severity":"` + severity + `","category":"` + category + `","action":"warn"}`
}

func unknownRow(name, version string) string {
	return `{"_type":"purlError","value":{"error":"Package not found","inputPurl":"` + cacheIdentity{"npm", name, version}.purl() + `"}}`
}

func rows(all ...string) string { return `{"ok":true,"data":[` + strings.Join(all, ",") + `]}` }

const socketOn = `{"install":{"cooldown_days":0}}`

// introduce sends the request of a project command, and gives its rows by
// package.
func (d *desk) introduce(names ...string) map[string]socketFact {
	d.t.Helper()
	wanted := []map[string]string{}
	for _, spec := range names {
		name, version := splitSpec(spec)
		wanted = append(wanted, map[string]string{"name": name, "version": version})
	}
	raw, _ := json.Marshal(map[string]any{"roots": wanted, "cached": wanted})
	d.give(string(raw))
	code, out, errOut := d.run(d.Package, "--evidence-only")
	d.ownHelper = false
	var answer struct {
		Roots  []socketFact  `json:"roots"`
		Blocks []cachedBlock `json:"cached_blocks"`
	}
	if err := json.Unmarshal([]byte(out), &answer); err != nil || code != 0 || len(answer.Roots) != len(names) {
		d.t.Fatalf("exit %d, %v\n%s%s", code, err, out, errOut)
	}
	facts := map[string]socketFact{}
	for _, fact := range answer.Roots {
		facts[fact.Name+"@"+fact.Version] = fact
	}
	return facts
}

func outcomes(facts map[string]socketFact) string {
	var all []string
	for spec, fact := range facts {
		all = append(all, spec+" "+fact.Outcome)
	}
	slices.Sort(all)
	return strings.Join(all, ", ")
}

func TestOneCallScoresAllThatACommandIntroduces(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.socket(rows(
		row("fine", "1.0.0", "0.9", 10, batchAlert("minified", "low", "quality")),
		row("@scope/evil", "1.0.0", "0", 10, batchAlert("malware", "critical", "supplyChainRisk")),
		row("odd", "1.0.0", "0.9", 10, batchAlert("gptMalware", "critical", "supplyChainRisk")),
		row("weak", "1.0.0", "0.4", 10),
		row("withdrawn", "1.0.0", "1", 0),
		row("wronged", "1.0.0", "1", 0, batchAlert("criticalCVE", "critical", "vulnerability")),
		row("strange", "1.0.0", "0.9", 10, batchAlert("n", "urgent", "x")),
		row("asked-for-nothing", "1.0.0", "0.9", 10),
		unknownRow("unknown", "1.0.0"),
	))
	names := []string{"fine@1.0.0", "@scope/evil@1.0.0", "odd@1.0.0", "weak@1.0.0", "withdrawn@1.0.0", "wronged@1.0.0", "strange@1.0.0", "unknown@1.0.0", "absent@1.0.0"}
	const want = "@scope/evil@1.0.0 blocked, absent@1.0.0 pending, fine@1.0.0 clear, odd@1.0.0 adverse, strange@1.0.0 pending, " +
		"unknown@1.0.0 pending, weak@1.0.0 adverse, withdrawn@1.0.0 pending, wronged@1.0.0 adverse"
	facts := d.introduce(names...)
	if got := outcomes(facts); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if line := facts["odd@1.0.0"].Line; line != "WARN (critical supply-chain alert: gptMalware)" {
		t.Errorf("a suspicion reads %q", line)
	}
	if asked := d.read("socket.log"); strings.Count(asked, "\n") != 1 || !strings.HasPrefix(asked, "package shallow pkg:npm/fine@1.0.0 pkg:npm/%40scope/evil@1.0.0 ") {
		t.Errorf("asked\n%s", asked)
	}
	// What was read is in the cache, for the next command and for the gate.
	d.write("socket.log", "")
	d.socket(rows())
	facts = d.introduce("fine@1.0.0", "@scope/evil@1.0.0", "weak@1.0.0")
	if got := outcomes(facts); got != "@scope/evil@1.0.0 blocked, fine@1.0.0 clear, weak@1.0.0 adverse" || !facts["fine@1.0.0"].Cached || d.socketQuestions() != 0 {
		t.Errorf("from the cache: %s, asked %d times", got, d.socketQuestions())
	}
	// Of those, only known malware is a block for the rest of the graph.
	d.give(`{"roots":[],"cached":[{"name":"fine","version":"1.0.0"},{"name":"odd","version":"1.0.0"},{"name":"weak","version":"1.0.0"},{"name":"@scope/evil","version":"1.0.0"}]}`)
	if code, out, _ := d.run(d.Package, "--evidence-only"); code != 0 || out != `{"schema_version":1,"roots":[],"cached_blocks":[{"name":"@scope/evil","version":"1.0.0","line":"BLOCK (known malware)"}],"cache_gap":""}`+"\n" {
		t.Errorf("exit %d, blocks of the cache: %s", code, out)
	}
	d.ownHelper = false
	if d.readSocket("npm", "fine", "1.0.0", 0).score() != "90" {
		t.Error("the gate does not read the score of the batch")
	}
	if _, stored := d.entry(); strings.Contains(stored, "someone") {
		t.Errorf("the entry is %s", stored)
	}
}

func TestAReleaseIsAsGoodAsItsWorstFile(t *testing.T) {
	d := newDesk(t)
	file := func(overall string, size int, alerts ...string) string {
		return strings.ReplaceAll(row("two", "1.0.0", overall, size, alerts...), "pkg:npm/", "pkg:pypi/")
	}
	id := cacheIdentity{"python", "two", "1.0.0"}
	bad := batchAlert("malware", "critical", "supplyChainRisk")
	for name, one := range map[string]struct {
		rows []string
		want string
	}{
		"both good":           {[]string{file("0.97", 5), file("0.82", 5)}, "clean 82"},
		"the second one bad":  {[]string{file("0.97", 5), file("0.9", 5, bad)}, "malware 90"},
		"the first one bad":   {[]string{file("0.9", 5, bad), file("0.97", 5, bad)}, "malware 90"},
		"one was not read":    {[]string{file("0.97", 5), file("1", 0)}, "none"},
		"bad beside not read": {[]string{file("1", 0), file("0.9", 5, bad)}, "malware 90"},
	} {
		d.socket(rows(one.rows...))
		read, failed := d.askBatch([]cacheIdentity{id}, 5)
		got := "none"
		if e := read[id]; e != nil {
			got = e.class() + " " + e.Data.Self.Score.Overall.String()
		}
		if failed.Status != "" || got != one.want {
			t.Errorf("%s: %s %v, want %s", name, got, failed, one.want)
		}
	}
}

func TestAFailedBatchIsNeverClear(t *testing.T) {
	const failing = `cat "$HOME/../answer.json"; exit 1`
	for name, one := range map[string]struct {
		answer, before, want string
	}{
		"the limit of the plan": {`{"ok":false,"message":"Socket API error","cause":"Rate limit exceeded (429)"}`, failing, "rate_limited"},
		"no login":              {`{"ok":false,"message":"Unauthorized"}`, failing, "unavailable"},
		"not an answer":         {`<html>`, "", "unavailable"},
		"not ok":                {`{"ok":false,"data":[]}`, "", "unavailable"},
		"repeated alerts":       {`{"ok":true,"data":[{"type":"npm","name":"a","version":"1.0.0","inputPurl":"pkg:npm/a@1.0.0","size":10,"score":{"overall":0.9},"alerts":[` + batchAlert("malware", "critical", "supplyChainRisk") + `],"alerts":[]}]}`, "", "unavailable"},
		"repeated data":         {`{"ok":true,"data":[` + row("a", "1.0.0", "0", 10, batchAlert("malware", "critical", "supplyChainRisk")) + `],"data":[]}`, "", "unavailable"},
	} {
		d := newDesk(t)
		d.configure(socketOn)
		d.socket(one.answer, one.before)
		if got := outcomes(d.introduce("a@1.0.0", "b@1.0.0")); got != "a@1.0.0 "+one.want+", b@1.0.0 "+one.want {
			t.Errorf("%s: %s", name, got)
		}
		if d.socketQuestions() != 1 {
			t.Errorf("%s: asked %d times", name, d.socketQuestions())
		}
	}
}

func TestMoreThanOneCallHoldsIsSeveralCalls(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.socket(rows())
	var names []string
	for i := range batchSize + 1 {
		names = append(names, fmt.Sprintf("p%d@1.0.0", i))
	}
	d.introduce(names...)
	calls := strings.Split(strings.TrimSpace(d.read("socket.log")), "\n")
	if len(calls) != 2 || strings.Count(calls[0], "pkg:npm/") != batchSize || strings.Count(calls[1], "pkg:npm/") != 1 {
		t.Errorf("%d calls", len(calls))
	}
}

func TestAPrivateNameIsNeverSent(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.socket(rows(row("fine", "1.0.0", "0.9", 10)))
	d.private("npm", "@acme/*")
	facts := d.introduce("fine@1.0.0", "@acme/tool@1.0.0")
	if got := outcomes(facts); got != "@acme/tool@1.0.0 unavailable, fine@1.0.0 clear" || strings.Contains(d.read("socket.log"), "acme") {
		t.Errorf("%s\n%s", got, d.read("socket.log"))
	}
	d.write("socket.log", "")
	d.write("config/run/private-registries.json", "{")
	if got := outcomes(d.introduce("other@1.0.0")); got != "other@1.0.0 unavailable" || d.socketQuestions() != 0 {
		t.Errorf("with a store that cannot be read: %s, asked %d times", got, d.socketQuestions())
	}
}

func TestAPrivateComposerNameIsNeverSentToSocketBatch(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"cooldown_days":0,"socket":{"mode":"auto","ecosystems":["npm","python","php"]}}}`)
	d.socket(rows())
	d.private("composer", "acme/*")
	d.give(`{"roots":[{"name":"acme/secret","version":"1.0.0"}],"cached":[]}`)
	code, out, errOut := d.run(d.Package, "--ecosystem", "composer", "--evidence-only")
	d.ownHelper = false
	var answer struct {
		Roots []socketFact `json:"roots"`
	}
	if err := json.Unmarshal([]byte(out), &answer); err != nil || code != 0 || len(answer.Roots) != 1 {
		t.Fatalf("exit %d, %v\n%s%s", code, err, out, errOut)
	}
	if answer.Roots[0].Outcome != "unavailable" || d.socketQuestions() != 0 || strings.Contains(d.read("socket.log"), "acme") {
		t.Errorf("private composer package sent to Socket: fact=%+v log=%q", answer.Roots[0], d.read("socket.log"))
	}
}

func TestTheConfigurationCanKeepSocketOut(t *testing.T) {
	for _, config := range []string{`{"install":{"socket":{"mode":"never"}}}`, `{"install":{"socket":{"ecosystems":["python"]}}}`} {
		d := newDesk(t)
		d.configure(config)
		d.socket(rows())
		if got := d.introduce("a@1.0.0")["a@1.0.0"]; got.Outcome != "clear" || !strings.HasPrefix(got.Line, "SKIP (") || d.socketQuestions() != 0 {
			t.Errorf("%s: %+v, asked %d times", config, got, d.socketQuestions())
		}
	}
}

func TestASharedScoreOnlyMakesABatchWorse(t *testing.T) {
	bad := batchAlert("malware", "critical", "supplyChainRisk")
	for name, one := range map[string]struct {
		foreign, answer, want string
	}{
		"a clean one is asked again":             {row("fine", "1.0.0", "0.9", 9), rows(row("fine", "1.0.0", "0.4", 9)), "adverse"},
		"a clean one is no answer":               {row("fine", "1.0.0", "0.9", 9), rows(), "pending"},
		"a bad one counts when Socket is out":    {row("fine", "1.0.0", "0.9", 9, bad), "<html>", "blocked"},
		"this machine's own reading comes first": {row("fine", "1.0.0", "0.4", 9), rows(row("fine", "1.0.0", "0.9", 9)), "clear"},
	} {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"cache_dir":"` + d.path("shared") + `"}}}`)
		d.socket(rows(one.foreign))
		d.introduce("fine@1.0.0")
		// Another machine wrote the entry: this one has no note of it.
		if err := os.RemoveAll(d.path("cache/socket-own")); err != nil {
			t.Fatal(err)
		}
		d.socket(one.answer)
		if got := d.introduce("fine@1.0.0")["fine@1.0.0"].Outcome; got != one.want {
			t.Errorf("%s: %s, want %s", name, got, one.want)
		}
	}
}

func TestABatchThatStallsEndsInTime(t *testing.T) {
	d := newDesk(t)
	d.socket(rows(), "sleep 30")
	started := time.Now()
	_, failed := d.askBatch([]cacheIdentity{{"npm", "a", "1.0.0"}}, 1)
	if failed.Reason != "timeout" || time.Since(started) > 10*time.Second {
		t.Errorf("%+v after %s", failed, time.Since(started))
	}
}
