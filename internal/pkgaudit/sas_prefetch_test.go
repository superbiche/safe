package pkgaudit

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/strictjson"
)

func (d *desk) sasPrefetch(specs ...string) string {
	d.t.Helper()
	d.host.Stdout, d.host.Stderr = d.stream(d.path("out")), d.stream(d.path("err"))
	line, err := d.SasPrefetch(context.Background(), "npm", sasItems("npm", specs...))
	if err != nil {
		d.t.Fatal(err)
	}
	if said := d.read("out") + d.read("err"); said != "" || strings.Contains(line, "\n") || strings.Contains(line, d.host.Dir) {
		d.t.Errorf("printed %q, summary %q", said, line)
	}
	return line
}

// peer is another run on the same machine.
func (d *desk) peer() *Auditor {
	h := *d.host
	a := New(&h, auditcli.Entry{Stores: "all"}, Peers{})
	a.now, a.request = d.now, d.request
	d.t.Cleanup(func() { a.Close(0) })
	return a
}

func (d *desk) unitsUsed() int {
	d.t.Helper()
	return d.prefetchRecord().Units
}

func (d *desk) prefetchRecord() prefetchState {
	d.t.Helper()
	var state prefetchState
	if err := json.Unmarshal([]byte(d.read("cache/socket-prefetch.json")), &state); err != nil {
		d.t.Fatal(err)
	}
	return state
}

func TestSasPrefetchScoresAnUnseenRelease(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.lists(`{}`)
	d.prefetches("500", rows(row("fix", "1.0.1", "0.9", 5), row("@x/evil", "1.0.0", "0", 5, batchAlert("malware", "critical", "supplyChainRisk")), unknownRow("gone", "1.0.0")))
	// SasSignals alone asks nothing.
	if got := d.sas("npm", "fix@1.0.1")[0].Socket; got.Reason != sasSocketNoScore || d.socketQuestions() != 0 {
		t.Fatalf("%+v, %d questions", got, d.socketQuestions())
	}
	specs := []string{"gone@1.0.0", "fix@1.0.1", "@x/evil@1.0.0"}
	const counts = "socket prefetch: 2 of 3 package(s) have a recent score, "
	const deferred = "; 1 unscored deferred by the retry interval, the next is due at 2026-12-24T12:15:00Z"
	if got, want := d.sasPrefetch(specs...), counts+"2 scored now, 1 known malware (100 of today's 300 units used)"+deferred; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	// In the order given, with nothing but names and versions.
	if asked := d.batches(); len(asked) != 1 || asked[0] != "pkg:npm/gone@1.0.0 pkg:npm/fix@1.0.1 pkg:npm/%40x/evil@1.0.0" {
		t.Errorf("asked %q", asked)
	}
	d.lists(`{}`, `{}`, `{}`)
	out := d.sas("npm", specs...)
	if out[0].Socket.Reason != sasSocketNoScore || out[1].Socket.Finding != "clear" || out[2].Socket.Finding != "adverse" {
		t.Errorf("%+v", out)
	}
	// Neither a recent score nor what Socket just did not know is asked again,
	// by this prefetch or by the daily one.
	d.write("socket.log", "")
	if got, want := d.sasPrefetch(specs...), counts+"0 scored now, 1 known malware (100 of today's 300 units used)"+deferred; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	d.write("p/package-lock.json", npmLock(npmjs("fix", "1.0.1"), npmjs("gone", "1.0.0")))
	d.run(d.Prefetch, d.path("p"))
	if d.socketQuestions() != 0 {
		t.Errorf("asked again: %s", d.read("socket.log"))
	}
	// Past what Sas accepts, a score is read again, though the daily run would
	// still keep it. The next day has its own units.
	d.now = func() time.Time { return noon.Add(sasSocketMaxAge) }
	d.sasPrefetch(specs...)
	if asked := d.batches(); len(asked) != 1 || asked[0] != "pkg:npm/gone@1.0.0 pkg:npm/fix@1.0.1 pkg:npm/%40x/evil@1.0.0" || d.unitsUsed() != 100 {
		t.Errorf("after 36 hours: %q, %d units", asked, d.unitsUsed())
	}
}

func TestSasPrefetchRefusesABatchBeforeAnyQuestion(t *testing.T) {
	for name, c := range map[string]struct {
		ecosystem string
		items     []cidelta.IdentityReading
	}{
		"composer":        {"composer", sasItems("composer", "own/a@1.0.0")},
		"another":         {"python", sasItems("python", "a@1.0.0")},
		"a tag":           {"npm", sasItems("npm", "fine@1.0.0", "left@latest")},
		"a duplicate":     {"npm", sasItems("npm", "fine@1.0.0", "fine@1.0.0")},
		"a private name":  {"npm", sasItems("npm", "fine@1.0.0", "@own/secret@1.0.0")},
		"in another case": {"npm", sasItems("npm", "@Own/secret@1.0.0")},
		"broken policy":   {"npm", sasItems("npm", "fine@1.0.0")},
	} {
		// With Socket off as well: a refusal does not depend on the settings.
		for _, config := range []string{socketOn, `{"install":{"socket":{"mode":"never"}}}`} {
			d := newDesk(t)
			d.configure(config)
			d.prefetches("500", rows())
			d.private("npm", "@own/*")
			if name == "broken policy" {
				d.write("config/run/private-registries.json", "{")
			}
			line, err := d.SasPrefetch(context.Background(), c.ecosystem, c.items)
			if !errors.Is(err, ErrSasBatch) || line != "" || strings.Contains(err.Error(), "secret") || d.socketQuestions() != 0 || d.read("cache/socket-prefetch.json") != "" {
				t.Errorf("%s: %q, %v, asked %q", name, line, err, d.read("socket.log"))
			}
		}
	}
}

func TestSasPrefetchLeavesWhatItCouldNotReadMissing(t *testing.T) {
	const limited = `echo '{"ok":false,"message":"Socket API error","cause":"Too Many Requests (429) for someone"}'; exit 1`
	for name, c := range map[string]struct {
		config, quota, more string
		calls, units        int
		want                string
	}{
		"never":              {`{"install":{"socket":{"mode":"never"}}}`, "500", "", 0, -1, "nothing asked: install.socket.mode is never"},
		"no cache":           {`{"install":{"socket":{"cache_ttl_days":0}}}`, "500", "", 0, -1, "nothing asked: install.socket.cache_ttl_days keeps no score"},
		"another ecosystem":  {`{"install":{"socket":{"ecosystems":["python"]}}}`, "500", "", 0, -1, "nothing asked: npm is not in"},
		"no units":           {`{"install":{"socket":{"prefetch_daily_units":99}}}`, "500", "", 0, -1, "1 not asked: today's units are used"},
		"the reserve":        {socketOn, "299", "", 0, 0, "it stopped: 299 units are left of the Socket quota, and 200 stay"},
		"no quota told":      {socketOn, `"x"`, "", 0, 0, "it stopped: socket did not say how much quota is left"},
		"rate-limited":       {socketOn, "500", limited, 1, 100, "it stopped: socket rate-limited"},
		"an outage":          {socketOn, "500", "echo secret-detail >&2; exit 1", 1, 100, "it stopped: socket command failed"},
		"a malformed answer": {socketOn, "500", "echo '[]'; exit 0", 1, 100, "it stopped: socket returned an unrecognized result shape"},
	} {
		d := newDesk(t)
		d.configure(c.config)
		d.lists(`{}`)
		d.prefetches(c.quota, rows(row("fix", "1.0.1", "0.9", 5)), c.more)
		line := d.sasPrefetch("fix@1.0.1")
		if !strings.Contains(line, c.want) || strings.Contains(line, "secret") || len(d.batches()) != c.calls {
			t.Errorf("%s: %d calls, %q", name, len(d.batches()), line)
		}
		if c.units >= 0 && d.unitsUsed() != c.units {
			t.Errorf("%s: %d units", name, d.unitsUsed())
		}
		out := d.sas("npm", "fix@1.0.1")[0]
		if out.OSV.Status != "complete" || out.Socket.Status == "complete" || out.Socket.Reason == "" {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

func TestNoPrefetchSpendsWhatItCannotRecord(t *testing.T) {
	for name, broken := range map[string]string{"the state": "cache/socket-prefetch.json/x", "the lock": "cache/socket-prefetch.json.lock/x"} {
		d := newDesk(t)
		d.configure(socketOn)
		d.prefetches("500", rows(row("fix", "1.0.1", "0.9", 5)))
		d.write(broken, "a directory in its place")
		if line := d.sasPrefetch("fix@1.0.1"); !strings.Contains(line, "0 of 1 package(s)") || !strings.Contains(line, "it stopped: the units used cannot be recorded") {
			t.Errorf("%s: %q", name, line)
		}
		d.write("p/package-lock.json", npmLock(npmjs("fix", "1.0.1")))
		if code, _, said := d.run(d.Prefetch, d.path("p")); code != 0 || !strings.Contains(said, "the units used cannot be recorded") {
			t.Errorf("%s: exit %d, %s", name, code, said)
		}
		if d.socketQuestions() != 0 {
			t.Errorf("%s: asked %s", name, d.read("socket.log"))
		}
	}
}

func TestSasPrefetchCannotResetADamagedSpendingRecord(t *testing.T) {
	for _, bad := range []string{
		`{"day":`,
		`null`,
		`{"day":"2026-01-01","units":-100}`,
		`{"day":"2026-01-01","units":100,"units":0}`,
		`{"day":"2026-12-24","units":100,"sas_units":-100}`,
		`{"day":"2026-12-24","units":100,"sas_units":200}`,
		`{"day":"2026-12-24","units":100,"sas_units":null}`,
		`{"day":"2026-12-24","units":100,"sas_units":"100"}`,
		`{"day":"2026-12-24","units":100,"sas_units":100,"sas_units":0}`,
		`{"day":"2026-01-01","units":100,"sas_units":200}`,
	} {
		d := newDesk(t)
		d.configure(socketOn)
		d.prefetches("500", rows(row("fix", "1.0.1", "0.9", 5)))
		d.write("cache/socket-prefetch.json", bad)
		line := d.sasPrefetch("fix@1.0.1")
		if d.socketQuestions() != 0 || d.read("cache/socket-prefetch.json") != bad || !strings.Contains(line, "cannot be recorded: check socket-prefetch.json in safe's cache directory, and preserve the day's count") || strings.Contains(line, "deferred") {
			t.Errorf("%s: spent on uncertain state: %q", bad, line)
		}
	}
}

func TestSasPrefetchStopsWithItsCaller(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.prefetches("500", rows(), "echo >'"+d.path("calling")+"'; exec sleep 30")
	items := sasItems("npm", "fix@1.0.1")
	stopped := func(ctx context.Context, what string) {
		t.Helper()
		begun := time.Now()
		if line, err := d.SasPrefetch(ctx, "npm", items); !errors.Is(err, context.Canceled) || line != "" || time.Since(begun) > 10*time.Second {
			t.Errorf("%s: %q, %v after %s", what, line, err, time.Since(begun))
		}
		if d.ctx.Err() != nil {
			t.Fatalf("%s: the run itself ended", what)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stopped(ctx, "before")
	if d.socketQuestions() != 0 {
		t.Error("asked after the end")
	}

	// While another run holds the state.
	ctx, cancel = context.WithCancel(context.Background())
	other := d.peer()
	if err := other.lockPrefetch(func() error {
		time.AfterFunc(200*time.Millisecond, cancel)
		stopped(ctx, "waiting")
		return nil
	}); err != nil || d.socketQuestions() != 0 {
		t.Errorf("%v, asked %q", err, d.read("socket.log"))
	}

	// During the call, whose units stay counted.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(d.path("calling")); err == nil {
				cancel()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	stopped(ctx, "calling")
	if len(d.batches()) != 1 || d.unitsUsed() != 100 {
		t.Errorf("%d calls, %d units", len(d.batches()), d.unitsUsed())
	}
}

func TestPrefetchesAtOnceShareTheirUnits(t *testing.T) {
	// The stand-in says when two calls overlap.
	slow := func(d *desk) string {
		return "mkdir '" + d.path("busy") + "' || echo >'" + d.path("overlap") + "'; sleep 0.2; rmdir '" + d.path("busy") + "'"
	}
	for name, c := range map[string]struct {
		budget       int
		same         bool
		calls, units int
	}{
		"the same release":          {300, true, 1, 100},
		"other releases":            {500, false, 4, 400},
		"more than the units allow": {250, false, 2, 200},
	} {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"prefetch_daily_units":` + strconv.Itoa(c.budget) + `}}}`)
		d.prefetches("900", rows(row("a", "1.0.0", "0.9", 5), row("b", "1.0.0", "0.9", 5), row("c", "1.0.0", "0.9", 5), row("d", "1.0.0", "0.9", 5)), slow(d))
		var runs sync.WaitGroup
		for _, other := range []string{"b", "c", "d"} {
			if c.same {
				other = "a"
			}
			a := d.peer()
			runs.Go(func() {
				if _, err := a.SasPrefetch(context.Background(), "npm", sasItems("npm", other+"@1.0.0")); err != nil {
					t.Error(err)
				}
			})
		}
		d.write("p/package-lock.json", npmLock(npmjs("a", "1.0.0")))
		code, _, said := d.run(d.Prefetch, d.path("p"))
		runs.Wait()
		if code != 0 || len(d.batches()) != c.calls || d.unitsUsed() != c.units {
			t.Errorf("%s: exit %d, %d calls, %d units, %s", name, code, len(d.batches()), d.unitsUsed(), said)
		}
		if _, err := os.Stat(d.path("overlap")); err == nil {
			t.Errorf("%s: two calls at once", name)
		}
	}
}

func TestSasPrefetchAsksTheFirstWhenTheUnitsDoNotReachAll(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":150}}}`)
	d.prefetches("900", rows())
	specs := []string{}
	for i := range batchSize + 2 {
		specs = append(specs, "p"+strconv.Itoa(batchSize+1-i)+"@1.0.0")
	}
	if line := d.sasPrefetch(specs...); !strings.HasSuffix(line, "(100 of today's 150 units used); 2 not asked: today's units are used; 1024 unscored deferred by the retry interval, the next is due at 2026-12-24T12:15:00Z") {
		t.Errorf("%q", line)
	}
	asked := d.batches()
	if len(asked) != 1 {
		t.Fatalf("%d calls", len(asked))
	}
	if words := strings.Fields(asked[0]); len(words) != batchSize || words[0] != "pkg:npm/p1025@1.0.0" || words[batchSize-1] != "pkg:npm/p2@1.0.0" {
		t.Errorf("%d packages, from %s to %s", len(words), words[0], words[len(words)-1])
	}
}

func (d *desk) unscoredKept() map[string]int64 {
	d.t.Helper()
	var state prefetchState
	if err := json.Unmarshal([]byte(d.read("cache/socket-prefetch.json")), &state); err != nil {
		d.t.Fatal(err)
	}
	return state.Unscored
}

func (d *desk) after(age time.Duration) { d.now = func() time.Time { return noon.Add(age) } }

func TestSasPrefetchAsksAgainWhatHadNoScore(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.prefetches("900", rows(unknownRow("fix", "1.0.1")))
	d.write("p/package-lock.json", npmLock(npmjs("fix", "1.0.1")))
	step := func(age time.Duration, calls, units int, want string) {
		t.Helper()
		d.after(age)
		if line := d.sasPrefetch("fix@1.0.1"); len(d.batches()) != calls || d.unitsUsed() != units || !strings.Contains(line, want) {
			t.Errorf("after %s: %d calls, %d units, %q", age, len(d.batches()), d.unitsUsed(), line)
		}
	}
	missing := func() {
		t.Helper()
		d.lists(`{}`)
		if got := d.sas("npm", "fix@1.0.1")[0].Socket; got.Status != cidelta.CoverageMissing || got.Reason != sasSocketNoScore {
			t.Errorf("%+v", got)
		}
	}
	step(0, 1, 100, "0 of 1 package(s) have a recent score, 0 scored now, 0 known malware (100 of today's 300 units used); 1 unscored deferred by the retry interval, the next is due at 2026-12-24T12:15:00Z")
	missing()
	// Held back until then, with no question about the quota either.
	step(sasUnscoredRetry-time.Second, 1, 100, "due at 2026-12-24T12:15:00Z")
	if d.socketQuestions() != 2 {
		t.Errorf("asked %q", d.read("socket.log"))
	}
	// Due: one question, and a new interval from there.
	step(sasUnscoredRetry, 2, 200, "due at 2026-12-24T12:30:00Z")
	missing()
	step(sasUnscoredRetry+time.Minute, 2, 200, "due at 2026-12-24T12:30:00Z")
	// The daily run does not take the short interval.
	d.after(2 * time.Hour)
	if d.run(d.Prefetch, d.path("p")); len(d.batches()) != 2 {
		t.Errorf("the daily run asked %q", d.batches())
	}
	// The score arrives: the mark goes, and nothing is asked while it is fresh.
	d.prefetches("900", rows(row("fix", "1.0.1", "0.9", 5)))
	d.after(2 * time.Hour)
	if line := d.sasPrefetch("fix@1.0.1"); !strings.HasSuffix(line, "1 of 1 package(s) have a recent score, 1 scored now, 0 known malware (300 of today's 300 units used)") {
		t.Errorf("%q", line)
	}
	if kept := d.unscoredKept(); len(kept) != 0 {
		t.Errorf("still marked: %v", kept)
	}
	d.after(3 * time.Hour)
	if line := d.sasPrefetch("fix@1.0.1"); len(d.batches()) != 1 || strings.Contains(line, "deferred") {
		t.Errorf("%d calls, %q", len(d.batches()), line)
	}
}

func TestSasPrefetchDoesNotAskForAFreshScoreThatIsStillMarked(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.prefetches("900", rows(unknownRow("fix", "1.0.1")))
	d.sasPrefetch("fix@1.0.1")
	// An install gate reads the score, and leaves the mark.
	clean, _ := readRow(map[string]any{"score": map[string]any{"overall": json.Number("0.9")}, "alerts": []any{}})
	d.storeScore("npm", "fix", "1.0.1", clean)
	for _, age := range []time.Duration{time.Minute, sasUnscoredRetry, time.Hour} {
		d.after(age)
		if line := d.sasPrefetch("fix@1.0.1"); len(d.batches()) != 1 || !strings.Contains(line, "1 of 1 package(s)") || strings.Contains(line, "deferred") {
			t.Errorf("after %s: %d calls, %q", age, len(d.batches()), line)
		}
	}
}

func TestSasPrefetchSaysWhenTheFirstOfTheDeferredIsDue(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.prefetches("900", rows())
	d.sasPrefetch("a@1.0.0")
	d.after(5 * time.Minute)
	if line := d.sasPrefetch("b@1.0.0", "a@1.0.0"); !strings.HasSuffix(line, "; 2 unscored deferred by the retry interval, the next is due at 2026-12-24T12:15:00Z") {
		t.Errorf("%q", line)
	}
	if asked := d.batches(); len(asked) != 2 || asked[1] != "pkg:npm/b@1.0.0" {
		t.Errorf("asked %q", asked)
	}
}

func TestSasPrefetchRetriesStayWithinTheUnitsAndTheReserve(t *testing.T) {
	for name, c := range map[string]struct {
		config, quota string
		units         int
		want          string
	}{
		"the units":   {`{"install":{"socket":{"prefetch_daily_units":100}}}`, "900", 100, "1 not asked: today's units are used"},
		"the reserve": {socketOn, "299", 100, "it stopped: 299 units are left"},
	} {
		d := newDesk(t)
		d.configure(c.config)
		d.prefetches("900", rows())
		d.sasPrefetch("fix@1.0.1")
		d.prefetches(c.quota, rows(row("fix", "1.0.1", "0.9", 5)))
		d.after(sasUnscoredRetry)
		if line := d.sasPrefetch("fix@1.0.1"); len(d.batches()) != 0 || d.unitsUsed() != c.units || !strings.Contains(line, c.want) || strings.Contains(line, "deferred") {
			t.Errorf("%s: %d calls, %d units, %q", name, len(d.batches()), d.unitsUsed(), line)
		}
	}
}

func TestSasPrefetchesAtOnceRetryOnlyOnce(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.prefetches("900", rows(), "sleep 0.2")
	d.sasPrefetch("fix@1.0.1")
	d.after(sasUnscoredRetry)
	var runs sync.WaitGroup
	for range 3 {
		a := d.peer()
		runs.Go(func() {
			line, err := a.SasPrefetch(context.Background(), "npm", sasItems("npm", "fix@1.0.1"))
			if err != nil || !strings.HasSuffix(line, "due at 2026-12-24T12:30:00Z") {
				t.Errorf("%q, %v", line, err)
			}
		})
	}
	runs.Wait()
	if len(d.batches()) != 2 || d.unitsUsed() != 200 {
		t.Errorf("%d calls, %d units", len(d.batches()), d.unitsUsed())
	}
}

func TestSasPrefetchRetryStopsWithItsCaller(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.prefetches("900", rows())
	d.sasPrefetch("fix@1.0.1")
	marked := d.unscoredKept()
	d.prefetches("900", rows(), "echo >'"+d.path("calling")+"'; exec sleep 30")
	d.after(sasUnscoredRetry)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(d.path("calling")); err == nil {
				cancel()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	begun := time.Now()
	line, err := d.SasPrefetch(ctx, "npm", sasItems("npm", "fix@1.0.1"))
	if !errors.Is(err, context.Canceled) || line != "" || time.Since(begun) > 10*time.Second {
		t.Errorf("%q, %v after %s", line, err, time.Since(begun))
	}
	// One call, whose units stay counted, and no answer to date.
	if kept := d.unscoredKept(); len(d.batches()) != 1 || d.unitsUsed() != 200 || !maps.Equal(kept, marked) {
		t.Errorf("%d calls, %d units, %v", len(d.batches()), d.unitsUsed(), kept)
	}
}

func TestSasPrefetchKeepsStaleMalwareThatHasNoScoreNow(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.prefetches("900", rows(row("evil", "1.0.0", "0", 5, batchAlert("malware", "critical", "supplyChainRisk"))))
	d.sasPrefetch("evil@1.0.0")
	d.prefetches("900", rows(unknownRow("evil", "1.0.0")))
	for i, age := range []time.Duration{sasSocketMaxAge + time.Minute, sasSocketMaxAge + time.Minute + sasUnscoredRetry} {
		d.after(age)
		line := d.sasPrefetch("evil@1.0.0")
		if len(d.batches()) != i+1 || !strings.Contains(line, "0 of 1 package(s) have a recent score, 0 scored now, 1 known malware") || !strings.Contains(line, "; 1 unscored deferred") {
			t.Errorf("%d calls, %q", len(d.batches()), line)
		}
		d.lists(`{}`)
		if got := d.sas("npm", "evil@1.0.0")[0].Socket; got.Status != cidelta.CoverageMissing || got.Reason != sasSocketStale || got.Finding != cidelta.SocketFindingAdverse {
			t.Errorf("%+v", got)
		}
	}
}

func TestSasReserveOrdinaryBeforeSas(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
	d.prefetches("900", rows(
		row("a", "1.0.0", "0.9", 5),
		row("b", "1.0.0", "0.9", 5),
		row("c", "1.0.0", "0.9", 5),
		row("codex", "1.0.0", "0.9", 5),
		row("extra", "1.0.0", "0.9", 5),
	))
	for _, pkg := range []string{"a", "b", "c"} {
		d.write(pkg+"/package-lock.json", npmLock(npmjs(pkg, "1.0.0")))
	}
	// Ordinary takes 2 calls (200 units) and stops before the 3rd, holding 100 for Sas.
	for i, pkg := range []string{"a", "b"} {
		code, _, said := d.run(d.Prefetch, d.path(pkg))
		want := "(" + strconv.Itoa((i+1)*100) + " of today's 300 units used, 100 configured as the Sas reserve)"
		if code != 0 || !strings.Contains(said, want) {
			t.Fatalf("ordinary %s: exit %d, %s", pkg, code, said)
		}
	}
	code, _, said := d.run(d.Prefetch, d.path("c"))
	if code != 0 || len(d.batches()) != 2 || !strings.Contains(said, "(200 of today's 300 units used, 100 configured as the Sas reserve); 1 wait for the next runs") {
		t.Fatalf("ordinary 3rd call: exit %d, %d calls, %s", code, len(d.batches()), said)
	}
	if rec := d.prefetchRecord(); rec.Units != 200 || rec.SasUnits != 0 {
		t.Fatalf("after ordinary: %+v", rec)
	}
	// Urgent Sas release uses the reserved 100 units.
	line := d.sasPrefetch("codex@1.0.0")
	if len(d.batches()) != 3 || !strings.Contains(line, "1 of 1 package(s) have a recent score, 1 scored now, 0 known malware (300 of today's 300 units used)") {
		t.Fatalf("sas 1st call: %d calls, %q", len(d.batches()), line)
	}
	if rec := d.prefetchRecord(); rec.Units != 300 || rec.SasUnits != 100 {
		t.Fatalf("after sas: %+v", rec)
	}
	// No extra quota beyond the 300 total.
	line = d.sasPrefetch("extra@1.0.0")
	if len(d.batches()) != 3 || !strings.Contains(line, "0 of 1 package(s) have a recent score, 0 scored now, 0 known malware (300 of today's 300 units used); 1 not asked: today's units are used") {
		t.Fatalf("sas 2nd call: %d calls, %q", len(d.batches()), line)
	}
	// Previously cached checks remain readable.
	d.lists(`{}`, `{}`, `{}`)
	out := d.sas("npm", "a@1.0.0", "b@1.0.0", "codex@1.0.0")
	for _, item := range out {
		if item.Socket.Status != cidelta.CoverageComplete || item.Socket.Finding != "clear" {
			t.Errorf("lost cached score: %+v", item)
		}
	}
}

func TestSasReserveSingleMultiBatchOrdinaryLeavesRoomForSas(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
	d.prefetches("900", rows(row("codex", "1.0.0", "0.9", 5)))
	entries := make([]string, 0, 2*batchSize+1)
	for i := range 2*batchSize + 1 {
		entries = append(entries, npmjs("p"+strconv.Itoa(i), "1.0.0"))
	}
	d.write("p/package-lock.json", npmLock(entries...))
	code, _, said := d.run(d.Prefetch, d.path("p"))
	if code != 0 || len(d.batches()) != 2 ||
		!strings.Contains(said, "(200 of today's 300 units used, 100 configured as the Sas reserve); 1 wait for the next runs") {
		t.Fatalf("multi-batch ordinary: exit %d, %d calls, %s", code, len(d.batches()), said)
	}
	if rec := d.prefetchRecord(); rec.Units != 200 || rec.SasUnits != 0 {
		t.Fatalf("after multi-batch ordinary: %+v", rec)
	}
	if line := d.sasPrefetch("codex@1.0.0"); len(d.batches()) != 3 ||
		!strings.Contains(line, "1 of 1 package(s) have a recent score, 1 scored now, 0 known malware (300 of today's 300 units used)") {
		t.Fatalf("urgent sas: %d calls, %q", len(d.batches()), line)
	}
}

func TestSasReserveSasBeforeOrdinaryHasNoDoubleReservation(t *testing.T) {
	t.Run("sas uses 1 then ordinary gets 2", func(t *testing.T) {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
		d.prefetches("900", rows(
			row("codex", "1.0.0", "0.9", 5),
			row("a", "1.0.0", "0.9", 5),
			row("b", "1.0.0", "0.9", 5),
			row("c", "1.0.0", "0.9", 5),
			row("extra", "1.0.0", "0.9", 5),
		))
		if line := d.sasPrefetch("codex@1.0.0"); !strings.Contains(line, "(100 of today's 300 units used)") {
			t.Fatalf("sas: %q", line)
		}
		if rec := d.prefetchRecord(); rec.Units != 100 || rec.SasUnits != 100 {
			t.Fatalf("after sas: %+v", rec)
		}
		for _, pkg := range []string{"a", "b", "c"} {
			d.write(pkg+"/package-lock.json", npmLock(npmjs(pkg, "1.0.0")))
		}
		// Sas already used its 100 reserve, so ordinary still gets 2 calls (total 300).
		for i, pkg := range []string{"a", "b"} {
			code, _, said := d.run(d.Prefetch, d.path(pkg))
			want := "(" + strconv.Itoa((i+2)*100) + " of today's 300 units used, 100 configured as the Sas reserve)"
			if code != 0 || !strings.Contains(said, want) {
				t.Fatalf("ordinary %s: exit %d, %s", pkg, code, said)
			}
		}
		code, _, said := d.run(d.Prefetch, d.path("c"))
		if code != 0 || len(d.batches()) != 3 || !strings.Contains(said, "(300 of today's 300 units used, 100 configured as the Sas reserve); 1 wait for the next runs") {
			t.Fatalf("ordinary 3rd call: exit %d, %d calls, %s", code, len(d.batches()), said)
		}
		if rec := d.prefetchRecord(); rec.Units != 300 || rec.SasUnits != 100 {
			t.Fatalf("final record: %+v", rec)
		}
		// Total 300 is spent: Sas gets no extra quota.
		if line := d.sasPrefetch("extra@1.0.0"); len(d.batches()) != 3 || !strings.Contains(line, "1 not asked: today's units are used") {
			t.Fatalf("extra sas: %d calls, %q", len(d.batches()), line)
		}
	})

	t.Run("sas takes unused total beyond reserve", func(t *testing.T) {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
		d.prefetches("900", rows(
			row("s1", "1.0.0", "0.9", 5),
			row("s2", "1.0.0", "0.9", 5),
			row("o1", "1.0.0", "0.9", 5),
			row("o2", "1.0.0", "0.9", 5),
		))
		d.sasPrefetch("s1@1.0.0")
		d.sasPrefetch("s2@1.0.0")
		if rec := d.prefetchRecord(); rec.Units != 200 || rec.SasUnits != 200 {
			t.Fatalf("after 2 sas calls: %+v", rec)
		}
		d.write("o1/package-lock.json", npmLock(npmjs("o1", "1.0.0")))
		d.write("o2/package-lock.json", npmLock(npmjs("o2", "1.0.0")))
		d.run(d.Prefetch, d.path("o1"))
		d.run(d.Prefetch, d.path("o2"))
		if len(d.batches()) != 3 {
			t.Fatalf("%d calls, want 3", len(d.batches()))
		}
		if rec := d.prefetchRecord(); rec.Units != 300 || rec.SasUnits != 200 {
			t.Fatalf("after ordinary: %+v", rec)
		}
	})

	t.Run("sas takes entire daily total when unused", func(t *testing.T) {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
		d.prefetches("900", rows(
			row("s1", "1.0.0", "0.9", 5),
			row("s2", "1.0.0", "0.9", 5),
			row("s3", "1.0.0", "0.9", 5),
			row("s4", "1.0.0", "0.9", 5),
			row("o1", "1.0.0", "0.9", 5),
		))
		for _, pkg := range []string{"s1@1.0.0", "s2@1.0.0", "s3@1.0.0"} {
			d.sasPrefetch(pkg)
		}
		if line := d.sasPrefetch("s4@1.0.0"); len(d.batches()) != 3 || !strings.Contains(line, "today's units are used") {
			t.Fatalf("4th sas: %d calls, %q", len(d.batches()), line)
		}
		d.write("o1/package-lock.json", npmLock(npmjs("o1", "1.0.0")))
		d.run(d.Prefetch, d.path("o1"))
		if len(d.batches()) != 3 {
			t.Fatalf("ordinary after full sas: %d calls", len(d.batches()))
		}
		if rec := d.prefetchRecord(); rec.Units != 300 || rec.SasUnits != 300 {
			t.Fatalf("record: %+v", rec)
		}
	})

	t.Run("partial reserve leaves remaining reserve for sas", func(t *testing.T) {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":200}}}`)
		d.prefetches("900", rows(
			row("s1", "1.0.0", "0.9", 5),
			row("s2", "1.0.0", "0.9", 5),
			row("o1", "1.0.0", "0.9", 5),
			row("o2", "1.0.0", "0.9", 5),
		))
		d.sasPrefetch("s1@1.0.0")
		d.write("o1/package-lock.json", npmLock(npmjs("o1", "1.0.0")))
		d.write("o2/package-lock.json", npmLock(npmjs("o2", "1.0.0")))
		// Reserve is 200 and Sas used 100, so 100 remains held: ordinary gets 1 call only.
		d.run(d.Prefetch, d.path("o1"))
		d.run(d.Prefetch, d.path("o2"))
		if rec := d.prefetchRecord(); len(d.batches()) != 2 || rec.Units != 200 || rec.SasUnits != 100 {
			t.Fatalf("after ordinary: %d calls, %+v", len(d.batches()), rec)
		}
		// Sas gets its second reserved call.
		if line := d.sasPrefetch("s2@1.0.0"); len(d.batches()) != 3 || !strings.Contains(line, "(300 of today's 300 units used)") {
			t.Fatalf("sas 2nd: %d calls, %q", len(d.batches()), line)
		}
	})
}

func TestSasReserveOptOutAllowsOrdinaryToSpendAll(t *testing.T) {
	for name, cfg := range map[string]string{
		"default omitted": socketOn,
		"explicit zero":   `{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":0}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			d := newDesk(t)
			d.configure(cfg)
			d.prefetches("900", rows(row("a", "1.0.0", "0.9", 5), row("b", "1.0.0", "0.9", 5), row("c", "1.0.0", "0.9", 5), row("codex", "1.0.0", "0.9", 5)))
			for _, pkg := range []string{"a", "b", "c"} {
				d.write(pkg+"/package-lock.json", npmLock(npmjs(pkg, "1.0.0")))
				code, _, said := d.run(d.Prefetch, d.path(pkg))
				if code != 0 || strings.Contains(said, "configured as the Sas reserve") {
					t.Fatalf("ordinary %s: exit %d, %s", pkg, code, said)
				}
			}
			if line := d.sasPrefetch("codex@1.0.0"); len(d.batches()) != 3 || !strings.Contains(line, "1 not asked: today's units are used") {
				t.Fatalf("sas: %d calls, %q", len(d.batches()), line)
			}
		})
	}
}

func TestSasReserveConcurrencyAcrossOrdinaryAndSas(t *testing.T) {
	slow := func(d *desk) string {
		return "mkdir '" + d.path("busy") + "' || echo >'" + d.path("overlap") + "'; sleep 0.15; rmdir '" + d.path("busy") + "'"
	}
	t.Run("three ordinary and one sas racing", func(t *testing.T) {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
		d.prefetches("900", rows(
			row("o1", "1.0.0", "0.9", 5),
			row("o2", "1.0.0", "0.9", 5),
			row("o3", "1.0.0", "0.9", 5),
			row("codex", "1.0.0", "0.9", 5),
		), slow(d))
		for _, pkg := range []string{"o1", "o2", "o3"} {
			d.write(pkg+"/package-lock.json", npmLock(npmjs(pkg, "1.0.0")))
		}
		var runs sync.WaitGroup
		for _, pkg := range []string{"o1", "o2", "o3"} {
			a := d.peer()
			path := d.path(pkg)
			runs.Go(func() {
				if code := a.Prefetch([]string{path}); code != 0 {
					t.Errorf("ordinary %s exit %d", pkg, code)
				}
			})
		}
		sasPeer := d.peer()
		runs.Go(func() {
			if line, err := sasPeer.SasPrefetch(context.Background(), "npm", sasItems("npm", "codex@1.0.0")); err != nil || !strings.Contains(line, "1 of 1 package(s) have a recent score") {
				t.Errorf("sas: %q, %v", line, err)
			}
		})
		runs.Wait()
		if _, err := os.Stat(d.path("overlap")); err == nil {
			t.Error("two calls overlapped")
		}
		// Regardless of lock order, ordinary gets 2 calls and Sas gets 1.
		if rec := d.prefetchRecord(); len(d.batches()) != 3 || rec.Units != 300 || rec.SasUnits != 100 {
			t.Errorf("%d calls, %+v", len(d.batches()), rec)
		}
		d.lists(`{}`)
		if got := d.sas("npm", "codex@1.0.0")[0].Socket; got.Status != cidelta.CoverageComplete {
			t.Errorf("codex not cached: %+v", got)
		}
	})

	t.Run("two ordinary and two sas racing", func(t *testing.T) {
		d := newDesk(t)
		d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
		d.prefetches("900", rows(
			row("o1", "1.0.0", "0.9", 5),
			row("o2", "1.0.0", "0.9", 5),
			row("s1", "1.0.0", "0.9", 5),
			row("s2", "1.0.0", "0.9", 5),
		), slow(d))
		for _, pkg := range []string{"o1", "o2"} {
			d.write(pkg+"/package-lock.json", npmLock(npmjs(pkg, "1.0.0")))
		}
		var runs sync.WaitGroup
		for _, pkg := range []string{"o1", "o2"} {
			a := d.peer()
			path := d.path(pkg)
			runs.Go(func() {
				if code := a.Prefetch([]string{path}); code != 0 {
					t.Errorf("ordinary %s exit %d", pkg, code)
				}
			})
		}
		for _, pkg := range []string{"s1@1.0.0", "s2@1.0.0"} {
			a := d.peer()
			spec := pkg
			runs.Go(func() {
				if _, err := a.SasPrefetch(context.Background(), "npm", sasItems("npm", spec)); err != nil {
					t.Errorf("sas %s: %v", spec, err)
				}
			})
		}
		runs.Wait()
		if _, err := os.Stat(d.path("overlap")); err == nil {
			t.Error("two calls overlapped")
		}
		rec := d.prefetchRecord()
		if len(d.batches()) != 3 || rec.Units != 300 || rec.SasUnits < 100 || rec.SasUnits > 200 || rec.Units-rec.SasUnits > 200 {
			t.Errorf("%d calls, %+v", len(d.batches()), rec)
		}
	})
}

func TestSasReserveQuotaDenialReleasesBothCounts(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
	d.prefetches("299", rows(row("codex", "1.0.0", "0.9", 5), row("a", "1.0.0", "0.9", 5), row("b", "1.0.0", "0.9", 5), row("c", "1.0.0", "0.9", 5)))
	// Hourly 200-unit reserve denies Sas; both Units and SasUnits must revert to 0.
	if line := d.sasPrefetch("codex@1.0.0"); len(d.batches()) != 0 || !strings.Contains(line, "299 units are left of the Socket quota, and 200 stay") {
		t.Fatalf("denied sas: %d calls, %q", len(d.batches()), line)
	}
	if rec := d.prefetchRecord(); rec.Units != 0 || rec.SasUnits != 0 {
		t.Fatalf("reservation leaked: %+v", rec)
	}
	// Ordinary is also denied under 299 and releases its reservation.
	d.write("a/package-lock.json", npmLock(npmjs("a", "1.0.0")))
	if code, _, said := d.run(d.Prefetch, d.path("a")); code != 0 || len(d.batches()) != 0 || !strings.Contains(said, "299 units are left") {
		t.Fatalf("denied ordinary: exit %d, %d calls, %s", code, len(d.batches()), said)
	}
	if rec := d.prefetchRecord(); rec.Units != 0 || rec.SasUnits != 0 {
		t.Fatalf("ordinary reservation leaked: %+v", rec)
	}
	// Once hourly quota recovers, ordinary still gets only 2 calls because Sas's
	// denied attempt did not count as spent reserve.
	d.prefetches("500", rows(row("codex", "1.0.0", "0.9", 5), row("a", "1.0.0", "0.9", 5), row("b", "1.0.0", "0.9", 5), row("c", "1.0.0", "0.9", 5)))
	for _, pkg := range []string{"a", "b", "c"} {
		d.write(pkg+"/package-lock.json", npmLock(npmjs(pkg, "1.0.0")))
		d.run(d.Prefetch, d.path(pkg))
	}
	if rec := d.prefetchRecord(); len(d.batches()) != 2 || rec.Units != 200 || rec.SasUnits != 0 {
		t.Fatalf("ordinary after recovery: %d calls, %+v", len(d.batches()), rec)
	}
	if line := d.sasPrefetch("codex@1.0.0"); len(d.batches()) != 3 || !strings.Contains(line, "(300 of today's 300 units used)") {
		t.Fatalf("sas after recovery: %d calls, %q", len(d.batches()), line)
	}
}

func TestSasReserveFailuresPreserveReserveAndCachedChecks(t *testing.T) {
	const limited = `echo '{"ok":false,"message":"Socket API error","cause":"Too Many Requests (429)"}'; exit 1`
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
	// First ordinary call succeeds and caches "good@1.0.0".
	d.prefetches("900", rows(row("good", "1.0.0", "0.9", 5)))
	d.write("good/package-lock.json", npmLock(npmjs("good", "1.0.0")))
	if code, _, said := d.run(d.Prefetch, d.path("good")); code != 0 || d.unitsUsed() != 100 {
		t.Fatalf("good ordinary: exit %d, %d units, %s", code, d.unitsUsed(), said)
	}
	// Second ordinary call hits 429: units stay counted, ordinary reaches its 200 cap.
	d.prefetches("900", rows(), limited)
	d.write("fail/package-lock.json", npmLock(npmjs("fail", "1.0.0")))
	d.write("third/package-lock.json", npmLock(npmjs("third", "1.0.0")))
	if code, _, said := d.run(d.Prefetch, d.path("fail")); code != 0 || !strings.Contains(said, "it stopped") {
		t.Fatalf("failed ordinary: exit %d, %s", code, said)
	}
	if rec := d.prefetchRecord(); rec.Units != 200 || rec.SasUnits != 0 {
		t.Fatalf("after failed ordinary: %+v", rec)
	}
	// Third ordinary call is held back even after Socket recovers.
	d.prefetches("900", rows(row("third", "1.0.0", "0.9", 5), row("codex", "1.0.0", "0.9", 5)))
	d.run(d.Prefetch, d.path("third"))
	if len(d.batches()) != 0 {
		t.Fatalf("3rd ordinary ran: %q", d.batches())
	}
	// Sas still gets its reserved 100 units and caches codex@1.0.0.
	if line := d.sasPrefetch("codex@1.0.0"); len(d.batches()) != 1 || !strings.Contains(line, "1 of 1 package(s) have a recent score, 1 scored now") {
		t.Fatalf("sas after ordinary failure: %d calls, %q", len(d.batches()), line)
	}
	// Both cached checks remain intact.
	d.lists(`{}`, `{}`)
	for _, item := range d.sas("npm", "good@1.0.0", "codex@1.0.0") {
		if item.Socket.Status != cidelta.CoverageComplete || item.Socket.Finding != "clear" {
			t.Errorf("lost cached check: %+v", item)
		}
	}
}

func TestSasReserveSasFailureAndStaleMalwarePreserved(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
	// Seed a malware score on day 1 and let it become stale for Sas.
	d.prefetches("900", rows(row("evil", "1.0.0", "0", 5, batchAlert("malware", "critical", "supplyChainRisk"))))
	d.sasPrefetch("evil@1.0.0")
	d.after(sasSocketMaxAge + time.Hour)
	// Next day: Sas refresh returns malformed JSON. Units stay counted on both
	// total and Sas, stale malware evidence remains, and ordinary still gets 2 calls.
	d.prefetches("900", rows(), "echo '[]'; exit 0")
	if line := d.sasPrefetch("evil@1.0.0"); len(d.batches()) != 1 ||
		!strings.Contains(line, "0 of 1 package(s) have a recent score, 0 scored now, 1 known malware (100 of today's 300 units used); it stopped: socket returned an unrecognized result shape") {
		t.Fatalf("malformed sas refresh: %d calls, %q", len(d.batches()), line)
	}
	if rec := d.prefetchRecord(); rec.Units != 100 || rec.SasUnits != 100 {
		t.Fatalf("after malformed sas: %+v", rec)
	}
	d.lists(`{}`)
	if got := d.sas("npm", "evil@1.0.0")[0].Socket; got.Status != cidelta.CoverageMissing || got.Reason != sasSocketStale || got.Finding != cidelta.SocketFindingAdverse {
		t.Fatalf("stale malware lost: %+v", got)
	}
	d.prefetches("900", rows(row("o1", "1.0.0", "0.9", 5), row("o2", "1.0.0", "0.9", 5), row("o3", "1.0.0", "0.9", 5)))
	for _, pkg := range []string{"o1", "o2", "o3"} {
		d.write(pkg+"/package-lock.json", npmLock(npmjs(pkg, "1.0.0")))
		d.run(d.Prefetch, d.path(pkg))
	}
	if rec := d.prefetchRecord(); len(d.batches()) != 2 || rec.Units != 300 || rec.SasUnits != 100 {
		t.Fatalf("ordinary after malformed sas: %d calls, %+v", len(d.batches()), rec)
	}
}

func TestSasReserveLegacyStateAndBackwardReadability(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`)
	d.prefetches("900", rows(row("a", "1.0.0", "0.9", 5), row("b", "1.0.0", "0.9", 5), row("codex", "1.0.0", "0.9", 5)))
	// Legacy state written by an older release without sas_units.
	d.write("cache/socket-prefetch.json", `{"day":"2026-12-24","units":100,"unscored":{}}`)
	d.write("a/package-lock.json", npmLock(npmjs("a", "1.0.0")))
	d.write("b/package-lock.json", npmLock(npmjs("b", "1.0.0")))
	// Ordinary gets 1 remaining call (100 -> 200), holding 100 for Sas.
	d.run(d.Prefetch, d.path("a"))
	d.run(d.Prefetch, d.path("b"))
	if rec := d.prefetchRecord(); len(d.batches()) != 1 || rec.Units != 200 || rec.SasUnits != 0 {
		t.Fatalf("after legacy ordinary: %d calls, %+v", len(d.batches()), rec)
	}
	// When only ordinary has spent, sas_units is omitted from JSON.
	if raw := d.read("cache/socket-prefetch.json"); strings.Contains(raw, "sas_units") {
		t.Errorf("unexpected sas_units in ordinary-only state: %s", raw)
	}
	// Sas spends its reserved 100 units; the written file remains readable by the legacy reader shape.
	d.sasPrefetch("codex@1.0.0")
	raw := []byte(d.read("cache/socket-prefetch.json"))
	if err := strictjson.RejectRepeatedMembers(raw); err != nil {
		t.Fatalf("repeated members: %v", err)
	}
	var legacy struct {
		Day      string           `json:"day"`
		Units    *int             `json:"units"`
		Unscored map[string]int64 `json:"unscored"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil || legacy.Units == nil || *legacy.Units != 300 || legacy.Day != "2026-12-24" {
		t.Fatalf("legacy reader rejected new state %s: %v, %+v", string(raw), err, legacy)
	}
}

func TestSasReserveRolloverAndRetries(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":200}}}`)
	d.prefetches("900", rows(row("o1", "1.0.0", "0.9", 5), row("o2", "1.0.0", "0.9", 5), unknownRow("fix", "1.0.1")))
	d.write("o1/package-lock.json", npmLock(npmjs("o1", "1.0.0")))
	d.write("o2/package-lock.json", npmLock(npmjs("o2", "1.0.0")))
	// Day 1: ordinary gets 1 call (100 of 300, 200 configured as the Sas reserve).
	d.run(d.Prefetch, d.path("o1"))
	d.run(d.Prefetch, d.path("o2"))
	if rec := d.prefetchRecord(); len(d.batches()) != 1 || rec.Units != 100 || rec.SasUnits != 0 {
		t.Fatalf("day 1 ordinary: %d calls, %+v", len(d.batches()), rec)
	}
	// Sas asks once (unscored -> deferred 15m), then retries after 15m with its 2nd reserved call.
	d.sasPrefetch("fix@1.0.1")
	d.prefetches("900", rows(row("fix", "1.0.1", "0.9", 5)))
	d.after(sasUnscoredRetry)
	if line := d.sasPrefetch("fix@1.0.1"); !strings.Contains(line, "1 of 1 package(s) have a recent score, 1 scored now, 0 known malware (300 of today's 300 units used)") {
		t.Fatalf("day 1 sas retry: %q", line)
	}
	if rec := d.prefetchRecord(); rec.Units != 300 || rec.SasUnits != 200 {
		t.Fatalf("day 1 final: %+v", rec)
	}
	// Day 2 rollover resets both Units and SasUnits so ordinary still respects the 200 reserve.
	d.after(24 * time.Hour)
	d.prefetches("900", rows(row("o2", "1.0.0", "0.9", 5), row("o3", "1.0.0", "0.9", 5)))
	d.write("o3/package-lock.json", npmLock(npmjs("o3", "1.0.0")))
	d.run(d.Prefetch, d.path("o2"))
	d.run(d.Prefetch, d.path("o3"))
	if rec := d.prefetchRecord(); len(d.batches()) != 1 || rec.Day != "2026-12-25" || rec.Units != 100 || rec.SasUnits != 0 {
		t.Fatalf("day 2 ordinary after rollover: %d calls, %+v", len(d.batches()), rec)
	}
}
