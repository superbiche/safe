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
	var state prefetchState
	if err := json.Unmarshal([]byte(d.read("cache/socket-prefetch.json")), &state); err != nil {
		d.t.Fatal(err)
	}
	return state.Units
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
	for _, bad := range []string{`{"day":`, `null`, `{"day":"2026-01-01","units":-100}`, `{"day":"2026-01-01","units":100,"units":0}`} {
		d := newDesk(t)
		d.configure(socketOn)
		d.prefetches("500", rows(row("fix", "1.0.1", "0.9", 5)))
		d.write("cache/socket-prefetch.json", bad)
		line := d.sasPrefetch("fix@1.0.1")
		if d.socketQuestions() != 0 || d.read("cache/socket-prefetch.json") != bad || !strings.Contains(line, "cannot be recorded: check socket-prefetch.json in safe's cache directory, and preserve the day's count") || strings.Contains(line, "deferred") {
			t.Errorf("spent on uncertain state: %q", line)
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
