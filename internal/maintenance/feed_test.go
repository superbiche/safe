package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
)

func (e *example) publishSnapshot(dir string, gap bool) string {
	e.t.Helper()
	input := e.dir + "/obs.json"
	if gap {
		raw, err := os.ReadFile(input)
		var s sas.Snapshot
		if err != nil || sas.Decode(raw, &s) != nil {
			e.t.Fatal("snapshot")
		}
		s.Results[2] = sas.Result{Request: s.Results[2].Request, Gap: "release_not_listed"}
		input = e.write("gap.json", s)
	}
	p := e.run("sas sign", "--input", input, "--key", e.dir+"/keys/private.pem", "--watch", e.dir+"/public.json", "--out-dir", dir).(publication)
	return filepath.Join(dir, p.File)
}

func (e *example) useMirror(dir string) []string {
	delete(e.args, "bundle")
	e.args["feed"] = dir
	e.args["watch"] = e.dir + "/public.json"
	return []string{"--feed", dir, "--watch", e.args["watch"], "--trust", e.args["trust"]}
}

func TestMirrorCarriesFreshOutageAndRejectsRemovalBeforeAndAfterRollout(t *testing.T) {
	e := setup(t)
	dir := e.dir + "/mirror"
	original := e.publishSnapshot(dir, false)
	args := e.useMirror(dir)
	first := e.run("sas verify", args...).(sas.Report)
	if first.Observed != 4 || first.Requested != 5 {
		t.Fatal(first.ReleaseCounts)
	}
	selected := func() selection {
		t.Helper()
		return e.run("relais select", append(slices.Clone(args), "--project", e.args["project"], "--baseline", e.args["baseline"], "--policy", e.write("selection", e.policy))...).(selection)
	}
	if choice := selected(); len(choice.Candidates) != 1 || choice.Snapshot != first.Digest || choice.Authority != "none" {
		t.Fatal(choice)
	}
	e.args["deployment"] = "in-place"
	before := e.expect(relais.StatusReady)
	if before.Predeployment == nil || before.Snapshot != first.Digest {
		t.Fatal(before)
	}
	e.now = e.now.Add(time.Minute)
	e.collect()
	latest := e.publishSnapshot(dir, true)
	// Give the older report a newer filesystem timestamp.
	if err := os.Chtimes(original, e.now.Add(time.Hour), e.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.useMirror(dir)
	outage := e.run("sas verify", args...).(sas.Report)
	if outage.Digest == first.Digest || outage.Observed != 3 || outage.Snapshot.Results[2].Gap != "release_not_listed" {
		t.Fatal(outage.ReleaseCounts)
	}
	if choice := selected(); len(choice.Candidates) != 0 || choice.Snapshot != outage.Digest || !slices.Contains(choice.Reasons, "release_not_listed") {
		t.Fatal(choice)
	}
	if got := e.expect(relais.StatusIncomplete); got.Predeployment != nil || got.Mitigation.Status != relais.MitigationRecommended {
		t.Fatal(got)
	}
	if err := os.Remove(latest); err != nil {
		t.Fatal(err)
	}
	if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedOlder) {
		t.Fatalf("rollback: %v", err)
	}
	if choice := selected(); len(choice.Candidates) != 0 || !slices.Contains(choice.Reasons, "sas_mirror_rollback_or_conflict") {
		t.Fatal(choice)
	}
	e.deployInPlace(before)
	if got := e.expect(relais.StatusIncomplete); got.State != relais.StateOpen || !slices.Contains(got.Reasons, "sas_mirror_rollback_or_conflict") {
		t.Fatal(got)
	}
	// Inspection of one explicitly named file remains a separate input.
	if got := e.run("sas verify", "--trust", e.args["trust"], "--bundle", original).(sas.Report); got.Digest != first.Digest {
		t.Fatal("explicit bundle changed")
	}
	e.now = e.now.Add(time.Minute)
	e.collect()
	e.publishSnapshot(dir, false)
	e.useMirror(dir)
	if got := e.expect(relais.StatusEffective); got.State != relais.StateClosed || got.Snapshot == first.Digest {
		t.Fatal(got)
	}
}

func TestMirrorRefusesAmbiguousSourceOptions(t *testing.T) {
	e := setup(t)
	for _, cmd := range []string{"sas verify", "relais plan", "relais select"} {
		for mask := 0; mask < 16; mask++ {
			var args []string
			if cmd != "sas verify" {
				args = []string{"--project", e.args["project"], "--policy", e.write("policy", e.policy), "--baseline", e.args["baseline"]}
			}
			for i, flag := range []string{"bundle", "trust", "feed", "watch"} {
				if mask&(1<<i) != 0 {
					args = append(args, "--"+flag, "unknown")
				}
			}
			if mask == 3 || mask == 14 || cmd != "sas verify" && mask == 0 {
				continue
			}
			if _, err := e.runner.execute(t.Context(), cmd, args); err == nil {
				t.Fatalf("%s accepted combination %04b", cmd, mask)
			}
		}
	}
}

func TestMirrorChecksEachFileAndTheSignedWatch(t *testing.T) {
	for name, edit := range map[string]func(*example, string){
		"duplicate time with different report": func(e *example, path string) { e.publishSnapshot(filepath.Dir(path), true) },
		"wrong digest":                         func(e *example, path string) { e.write(path, "different") },
		"invalid name":                         func(e *example, path string) { e.write(filepath.Dir(path)+"/latest.dsse.json", "fake") },
		"other signer": func(e *example, path string) {
			e.run("sas keygen", "--out", e.dir+"/other")
			e.run("sas sign", "--watch", e.args["watch"], "--input", e.dir+"/obs.json", "--key", e.dir+"/other/private.pem", "--out-dir", filepath.Dir(path))
		},
		"stronger private policy": func(e *example, path string) {
			e.runner.Origin.Public = func(eco, name string) bool { return name != "fix" }
		},
		"mismatched watch": func(e *example, path string) {
			watch, err := e.runner.publicList(e.args["watch"])
			if err != nil {
				e.t.Fatal(err)
			}
			watch.Public[0].Priority = false
			e.write(e.args["watch"], watch)
		},
		"partial": func(e *example, path string) { e.write(path, []byte{}) },
		"unauthenticated": func(e *example, path string) {
			e.write(filepath.Dir(path)+"/"+sas.Digest([]byte("{}"))+".dsse.json", "{}")
		},
		"symlink": func(e *example, path string) {
			if err := os.Rename(path, path+".real"); err != nil {
				e.t.Fatal(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				e.t.Fatal(err)
			}
		},
		"pipe": func(e *example, path string) {
			if err := syscall.Mkfifo(filepath.Dir(path)+"/"+strings.Repeat("a", 64)+".dsse.json", 0600); err != nil {
				e.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			path := e.publishSnapshot(e.dir+"/results", false)
			args := e.useMirror(filepath.Dir(path))
			edit(e, path)
			if _, err := e.runner.execute(t.Context(), "sas verify", args); err == nil {
				t.Fatal("accepted unusable mirror")
			}
			if got := e.expect(relais.StatusIncomplete); got.State != relais.StateOpen {
				t.Fatal(got)
			}
			if _, err := os.Stat(e.dir + "/data/sas-feeds"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid feed advanced local state", err)
			}
		})
	}
}

func TestMirrorHistoryIsPerScopeAndAtomicAcrossReaders(t *testing.T) {
	e := setup(t)
	old, newer := e.dir+"/old", e.dir+"/fresh"
	e.publishSnapshot(old, false)
	first := e.useMirror(old)
	e.now = e.now.Add(time.Minute)
	e.collect()
	e.publishSnapshot(newer, true)
	last := e.useMirror(newer)
	// Both mirrors share the same watch and signer. Writers race to observe
	// two different collections. An older reader cannot move history back.
	var readers sync.WaitGroup
	for i := range 10 {
		readers.Go(func() {
			args := last
			if i%2 == 0 {
				args = first
			}
			_, err := e.runner.execute(t.Context(), "sas verify", args)
			if err != nil && !(i%2 == 0 && errors.Is(err, errFeedOlder)) {
				t.Errorf("reader %d: %v", i, err)
			}
		})
	}
	readers.Wait()
	if _, err := e.runner.execute(t.Context(), "sas verify", first); !errors.Is(err, errFeedOlder) {
		t.Fatal(err)
	}
	e.run("sas verify", last...)
	dir := e.dir + "/data/sas-feeds"
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("history or temporary files: %v %v", files, err)
	}
	path := filepath.Join(dir, files[0].Name())
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe history", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), "resident") || strings.Contains(string(raw), e.dir) {
		t.Fatal("history copied watch contents or deployment path")
	}
	e.write(path, `{"schema_version":1}`)
	if _, err := e.runner.execute(t.Context(), "sas verify", last); !errors.Is(err, errFeedHistory) {
		t.Fatalf("damaged local state: %v", err)
	}
	if got := e.expect(relais.StatusIncomplete); !slices.Contains(got.Coverage, "sas_mirror_history_unavailable") {
		t.Fatal(got)
	}
	// The same scope on a different signing key starts with its own floor.
	e.run("sas keygen", "--out", e.dir+"/other-key")
	keydir := e.dir + "/other"
	e.run("sas sign", "--input", e.dir+"/obs.json", "--watch", e.args["watch"], "--key", e.dir+"/other-key/private.pem", "--out-dir", keydir)
	e.run("sas verify", "--feed", keydir, "--watch", e.args["watch"], "--trust", e.dir+"/other-key/public.pem")
}

func TestMirrorBoundsAndInterruption(t *testing.T) {
	e := setup(t)
	dir := e.dir + "/mirror"
	original := e.publishSnapshot(dir, false)
	args := e.useMirror(dir)
	// Ignore a writer's staging file, but count it against the directory bound.
	e.write("mirror/.partial-unfinished", "{")
	e.run("sas verify", args...)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, cmd := range []string{"sas verify", "relais plan", "relais select"} {
		opts := slices.Clone(args)
		if cmd != "sas verify" {
			opts = append(opts, "--project", e.args["project"], "--baseline", e.args["baseline"], "--policy", e.write("policy", e.policy), "--head", e.args["head"])
			if cmd == "relais select" {
				opts = opts[:len(opts)-2]
			}
		}
		if _, err := e.runner.execute(ctx, cmd, opts); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled %s: %v", cmd, err)
		}
	}
	if err := readMirror(t.Context(), dir, func([]byte) bool {
		if err := os.Rename(original, original+".moved"); err != nil {
			t.Fatal(err)
		}
		stamp := e.now.Add(-time.Hour)
		if err := os.Chtimes(dir, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		return true
	}); !errors.Is(err, errFeedChanged) || observationGap(err) != "sas_mirror_changed_retry" {
		t.Fatal("rotation must request a retry", err)
	}
	if err := os.Rename(original+".moved", original); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= maxFeedEntries; i++ {
		e.write(fmt.Sprintf("mirror/unused-%d", i), "")
	}
	if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedLimit) {
		t.Fatal("unbounded feed", err)
	}
	if got := e.expect(relais.StatusIncomplete); !slices.Contains(got.Coverage, "sas_mirror_limit_exceeded") {
		t.Fatal(got)
	}
}

func TestMirrorSkewCannotHideANewerOutage(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprintf("success-already-seen=%v", first), func(t *testing.T) {
			e := setup(t)
			old, fresh := e.dir+"/good", e.dir+"/outage"
			prior := e.publishSnapshot(old, false)
			args := e.useMirror(old)
			if first {
				e.run("sas verify", args...)
			}
			e.now = e.now.Add(time.Minute)
			e.collect()
			e.publishSnapshot(fresh, true)
			later := e.useMirror(fresh)
			e.now = e.now.Add(-30 * time.Second)
			if _, err := e.runner.execute(t.Context(), "sas verify", later); err == nil {
				t.Fatal("accepted future evidence")
			}
			e.useMirror(old)
			if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedOlder) {
				t.Errorf("withheld newer outage after skew: %v", err)
			}
			if got := e.plan(); got.Status != relais.StatusIncomplete || got.State != relais.StateOpen || !slices.Contains(got.Reasons, "sas_mirror_rollback_or_conflict") {
				t.Errorf("rollback restored a proposal: %s %s %v", got.Status, got.State, got.Reasons)
			}
			e.run("sas verify", "--bundle", prior, "--trust", e.args["trust"])
			e.now = e.now.Add(30 * time.Second)
			if got := e.run("sas verify", later...).(sas.Report); got.Observed != 3 {
				t.Fatal("did not recover at the signed time", got.Observed)
			}
			if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedOlder) {
				t.Fatal("restored older evidence after clock caught up", err)
			}
		})
	}
}

func TestMirrorBadSignerClockRecoversWithIndependentTrust(t *testing.T) {
	e := setup(t)
	old, broken, corrected := e.dir+"/old", e.dir+"/broken", e.dir+"/corrected"
	e.publishSnapshot(old, false)
	first := e.useMirror(old)
	e.run("sas verify", first...)
	seen := e.now
	e.now = seen.Add(365 * 24 * time.Hour)
	e.collect()
	e.publishSnapshot(broken, true)
	ahead := e.useMirror(broken)
	e.now = seen
	if _, err := e.runner.execute(t.Context(), "sas verify", ahead); err == nil {
		t.Fatal("accepted a signer dated next year")
	}
	if _, err := e.runner.execute(t.Context(), "sas verify", first); !errors.Is(err, errFeedOlder) {
		t.Error("revived an old success", err)
	}
	e.now = seen.Add(sas.Lifetime - time.Second)
	if _, err := e.runner.execute(t.Context(), "sas verify", ahead); err == nil {
		t.Fatal("future report became usable")
	}
	e.collect()
	e.publishSnapshot(corrected, false)
	fixed := e.useMirror(corrected)
	if _, err := e.runner.execute(t.Context(), "sas verify", fixed); !errors.Is(err, errFeedOlder) {
		t.Error("cleared a time barrier early", err)
	}
	// Elapsed wall time cannot establish that the signing clock was wrong.
	e.now = seen.Add(sas.Lifetime)
	if _, err := e.runner.execute(t.Context(), "sas verify", fixed); !errors.Is(err, errFeedOlder) {
		t.Fatal("elapsed time restored an older report", err)
	}
	// The signer can recover immediately on an independently provisioned key.
	keys, renewed := e.dir+"/replacement", e.dir+"/renewed"
	e.run("sas keygen", "--out", keys)
	e.run("sas sign", "--input", e.dir+"/obs.json", "--key", keys+"/private.pem", "--watch", e.dir+"/public.json", "--out-dir", renewed)
	newArgs := e.useMirror(renewed)
	if _, err := e.runner.execute(t.Context(), "sas verify", newArgs); err == nil {
		t.Fatal("mirror changed the trusted signer")
	}
	e.args["trust"] = keys + "/public.pem"
	fresh := e.useMirror(renewed)
	e.run("sas verify", fresh...)
	e.expect(relais.StatusReady)
	if _, err := e.runner.execute(t.Context(), "sas verify", fixed); !errors.Is(err, errFeedOlder) {
		t.Fatal("new key reset the old key's history", err)
	}
}

func TestMirrorPathAndGapDiagnostics(t *testing.T) {
	e := setup(t)
	dir := e.dir + "/mirror"
	file := e.publishSnapshot(dir, false)
	e.useMirror(dir)
	e.expect(relais.StatusReady)
	for _, name := range []string{"link", "link/", "link//", "link/./"} {
		if name == "link" {
			if err := os.Symlink(dir, e.dir+"/link"); err != nil {
				t.Fatal(err)
			}
		}
		args := e.useMirror(e.dir + "/" + name)
		if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedUnreadable) {
			t.Errorf("mirror path %q accepted: %v", name, err)
		}
	}
	e.useMirror(dir + "//")
	e.expect(relais.StatusReady)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if got := e.expect(relais.StatusIncomplete); !slices.Contains(got.Reasons, "sas_mirror_no_match") {
		t.Errorf("no diagnosis after emptying a mirror: %v", got.Reasons)
	}
}

func TestMirrorClockRepairCannotLowerAVerifiedPosition(t *testing.T) {
	e := setup(t)
	seen := e.now
	publish := func(name string, at time.Time, gap bool) []string {
		e.now = at
		e.collect()
		dir := e.dir + "/" + name
		e.publishSnapshot(dir, gap)
		return e.useMirror(dir)
	}
	// A verified outage was seen before the host's clock was set back.
	used := publish("verified", seen.Add(24*time.Hour), true)
	e.run("sas verify", used...)
	bad := publish("badclock", seen.Add(365*24*time.Hour), true)
	e.now = seen
	if _, err := e.runner.execute(t.Context(), "sas verify", bad); err == nil {
		t.Fatal("accepted future evidence")
	}
	old := publish("old", seen.Add(7*time.Hour), false)
	if _, err := e.runner.execute(t.Context(), "sas verify", old); !errors.Is(err, errFeedOlder) {
		t.Fatalf("lowered verified position after a clock correction: %v", err)
	}
	if _, err := e.runner.execute(t.Context(), "sas verify", publish("current", seen.Add(31*time.Hour), false)); !errors.Is(err, errFeedOlder) {
		t.Fatalf("wall-clock time released an authenticated position: %v", err)
	}
	e.run("sas verify", publish("later", seen.Add(365*24*time.Hour+time.Minute), false)...)
}

func TestMirrorDistinguishesExpirationFromAnExpiredRollback(t *testing.T) {
	e := setup(t)
	old, fresh := e.dir+"/old", e.dir+"/more-recent"
	e.publishSnapshot(old, false)
	earlier := e.useMirror(old)
	e.now = e.now.Add(time.Minute)
	e.collect()
	e.publishSnapshot(fresh, true)
	later := e.useMirror(fresh)
	e.run("sas verify", later...)
	e.now = e.now.Add(sas.Lifetime)
	if _, err := e.runner.execute(t.Context(), "sas verify", earlier); !errors.Is(err, errFeedOlder) {
		t.Fatalf("expired rollback: %v", err)
	}
	if got := e.expect(relais.StatusIncomplete); !slices.Contains(got.Reasons, "sas_mirror_expired") {
		t.Fatal(got.Reasons)
	}
}

// A clock correction can jump by more than the mirror lifetime in either
// direction. Neither side of that jump makes an earlier success current.
func TestMirrorClockJumpCannotHideAnAuthenticatedOutage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
		want   error
	}{
		{"behind-by-seven-hours", -7 * time.Hour, errFeedFuture},
		{"before-disclosure", -9 * time.Hour, errFeedFuture},
		{"ahead-by-seven-hours", 7 * time.Hour, errFeedExpired},
	} {
		for _, seen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/seen=%v", tc.name, seen), func(t *testing.T) {
				e := setup(t)
				e.now = e.now.Add(8 * time.Hour)
				e.collect()
				old, later := e.dir+"/good", e.dir+"/gap"
				e.publishSnapshot(old, false)
				earlier := e.useMirror(old)
				if seen {
					e.run("sas verify", earlier...)
				}
				e.now = e.now.Add(time.Minute)
				e.collect()
				e.publishSnapshot(later, true)
				outage := e.useMirror(later)
				correct := e.now
				e.now = correct.Add(tc.offset)
				if tc.name == "before-disclosure" {
					if _, err := e.runner.execute(t.Context(), "sas collect", []string{"--watch", e.args["watch"]}); err == nil {
						t.Error("collected on an unconfirmed disclosure")
					}
				}
				if _, err := e.runner.execute(t.Context(), "sas verify", outage); !errors.Is(err, tc.want) {
					t.Errorf("clock fault: %v, want %v", err, tc.want)
				}
				e.now = correct
				e.useMirror(old)
				if _, err := e.runner.execute(t.Context(), "sas verify", earlier); !errors.Is(err, errFeedOlder) {
					t.Errorf("accepted older success: %v", err)
				}
				if got := e.plan(); got.Status != relais.StatusIncomplete || got.State != relais.StateOpen || !slices.Contains(got.Reasons, "sas_mirror_rollback_or_conflict") {
					t.Errorf("withheld outage restored a proposal: %s %s %v", got.Status, got.State, got.Reasons)
				}
				e.useMirror(later)
				if got := e.run("sas verify", outage...).(sas.Report); got.Observed != 3 {
					t.Fatal("correcting the clock did not recover the gap", got.Observed)
				}
			})
		}
	}
}

func TestMirrorClockJumpCannotForgetAnIntermediateOutage(t *testing.T) {
	e := setup(t)
	started := e.now
	publish := func(dir string, delta time.Duration, gap bool) []string {
		e.now = started.Add(delta)
		e.collect()
		e.publishSnapshot(e.dir+"/"+dir, gap)
		return e.useMirror(e.dir + "/" + dir)
	}
	skewed := publish("next-year", 365*24*time.Hour, true)
	e.now = started
	if _, err := e.runner.execute(t.Context(), "sas verify", skewed); !errors.Is(err, errFeedFuture) {
		t.Fatal(err)
	}
	old := publish("complete", time.Hour, false)
	newer := publish("outage", 2*time.Hour, true)
	e.now = started.Add(150 * time.Minute)
	if _, err := e.runner.execute(t.Context(), "sas verify", newer); !errors.Is(err, errFeedOlder) {
		t.Fatal(err)
	}
	e.now = started.Add(sas.Lifetime + 2*time.Minute)
	if _, err := e.runner.execute(t.Context(), "sas verify", old); !errors.Is(err, errFeedOlder) {
		t.Errorf("restored a withheld outage predecessor: %v", err)
	}
}

// A publisher may reschedule an announcement, disclose early or publish
// without notice. A workstation keeps the public list it already approved.
func TestMirrorFollowsNoticeChangesAndRetainsTheNewestPosition(t *testing.T) {
	e := setup(t)
	mirror := e.dir + "/mirror"
	watch, err := e.runner.publicList(e.dir + "/public.json")
	if err != nil {
		t.Fatal(err)
	}
	entry := &watch.Public[2]
	entry.DisclosedAt = ""
	consumer := e.write("approved.json", watch)
	publish := func(gap bool) string {
		t.Helper()
		w := e.write("public.json", watch)
		e.write("obs.json", e.run("sas collect", "--watch", w))
		return e.publishSnapshot(mirror, gap)
	}

	publish(false)
	args := e.useMirror(mirror)
	args[3] = consumer
	e.args["watch"] = consumer
	read := func() sas.Report {
		t.Helper()
		return e.run("sas verify", args...).(sas.Report)
	}
	before := read()
	e.now = e.now.Add(time.Minute)
	entry.AnnouncedFor = "2026-12-31T12:00:00Z"
	publish(false)
	notice := read()
	if got := notice.Snapshot.Results[2].Request; got != *entry || notice.Digest == before.Digest {
		t.Errorf("the first announcement did not reach the consumer: %+v", got)
	}
	e.now = e.now.Add(time.Minute)
	entry.AnnouncedFor = "2026-12-31T14:00:00Z"
	publish(false)
	if got := read().Snapshot.Results[2].Request; got != *entry {
		t.Errorf("announcement did not move: %+v", got)
	}
	e.now = e.now.Add(time.Minute)
	entry.DisclosedAt = e.now.Format(time.RFC3339)
	e.policy["disclosed_at"] = entry.DisclosedAt
	latest := publish(true)
	outage := read()
	if got := outage.Snapshot.Results[2]; got.Request != *entry || got.Gap != "release_not_listed" {
		t.Errorf("newer signed outage hidden: request %+v, gap %q", got.Request, got.Gap)
	}
	if plan := e.expect(relais.StatusIncomplete); plan.Snapshot != outage.Digest || plan.Mitigation.Status != relais.MitigationRecommended {
		t.Errorf("wrong evidence or mitigation for outage: %+v", plan)
	}
	if err := os.Remove(latest); err != nil {
		t.Fatal(err)
	}
	if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedOlder) {
		t.Errorf("removing disclosure restored a prior observation: %v", err)
	}
	// Editing the local notice alone must not forget the observed outage.
	args[3] = e.write("revised.json", watch)
	if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedOlder) {
		t.Errorf("a date-only change split history: %v", err)
	}
	e.now = e.now.Add(time.Minute)
	publish(false)
	e.expect(relais.StatusReady)
}

func TestMirrorInheritsDatedHistoryEvenWhenTheFirstReadRollsBack(t *testing.T) {
	e := setup(t)
	mirror := e.dir + "/mirror"
	e.publishSnapshot(mirror, false)
	e.now = e.now.Add(time.Minute)
	e.collect()
	latest := e.publishSnapshot(mirror, true)
	args := e.useMirror(mirror)
	observed := e.run("sas verify", args...).(sas.Report)
	w, err := e.runner.publicList(e.args["watch"])
	if err != nil {
		t.Fatal(err)
	}
	// Recreate the original reader's on-disk record. Its filename included
	// the consumer's exact notice times.
	original, err := json.Marshal(struct {
		Key   string
		Watch sas.Watch
	}{observed.KeyID, w})
	if err != nil {
		t.Fatal(err)
	}
	scope := sas.Digest(original)
	history := e.dir + "/data/sas-feeds/"
	files, err := os.ReadDir(history)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if err := os.Remove(history + files[0].Name()); err != nil {
		t.Fatal(err)
	}
	legacy := e.write(history+scope+".json", feedObservation{SchemaVersion: 1, Scope: scope,
		StartedAt: observed.Snapshot.StartedAt, EvaluatedAt: observed.Snapshot.EvaluatedAt, Digest: observed.Digest})
	if err := os.Remove(latest); err != nil {
		t.Fatal(err)
	}
	w.Public[2].DisclosedAt = ""
	for _, path := range []string{e.args["watch"], e.write("without-notice", w)} {
		args[3] = path
		if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedOlder) {
			t.Fatalf("read with %s forgot dated history: %v", filepath.Base(path), err)
		}
	}
	e.write(legacy, "{}")
	args[3] = e.args["watch"]
	if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, errFeedHistory) {
		t.Fatal("damaged legacy record was ignored", err)
	}
}

func TestMirrorLocalDisclosureRequiresNewCollection(t *testing.T) {
	e := setup(t)
	mirror := e.dir + "/mirror"
	e.publishSnapshot(mirror, false)
	args := e.useMirror(mirror)
	watch, err := e.runner.publicList(e.args["watch"])
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Second)
	watch.Public[3].DisclosedAt = e.now.Format(time.RFC3339)
	args[3] = e.write("local", watch)
	e.args["watch"] = args[3]
	if _, err := e.runner.execute(t.Context(), "sas verify", args); !errors.Is(err, sas.ErrFeedBeforeDisclosure) {
		t.Fatal("accepted the pre-disclosure observation or lost the reason", err)
	}
	if got := e.expect(relais.StatusIncomplete); !slices.Contains(got.Reasons, "recheck_after_disclosure") || got.Mitigation.Status != relais.MitigationRecommended {
		t.Fatal(got)
	}
	// The signer recollects at disclosure. A publication notice cannot
	// change the actual response time in the locally supplied policy.
	e.collect()
	e.publishSnapshot(mirror, false)
	e.useMirror(mirror)
	e.args["watch"] = args[3]
	e.expect(relais.StatusReady)
	e.policy["disclosed_at"] = e.now.Add(time.Second).Format(time.RFC3339)
	e.now = e.now.Add(time.Minute)
	if got := e.expect(relais.StatusIncomplete); !slices.Contains(got.Reasons, "recheck_after_disclosure") {
		t.Fatal(got)
	}
}
