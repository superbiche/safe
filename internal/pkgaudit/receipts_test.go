package pkgaudit

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/superbiche/safe/internal/host"
)

// row is the only approval of a package, or nil.
func (d *desk) row(key string) map[string]any {
	d.t.Helper()
	rows := approvals(d.store(), key)
	if len(rows) > 1 {
		d.t.Fatalf("%s has %d approvals", key, len(rows))
	}
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

func (d *desk) verdictOf(key string) string {
	d.t.Helper()
	return text(member(d.store(), "packages", key, "verdict"))
}

func npm(name, version string) artifact { return artifact{"npm", name, version, implicitDefault} }

func TestParallelWritesOfTheInstallStoreAllStay(t *testing.T) {
	d := newDesk(t)
	d.write("config/run/install-known.json", `{"packages":{"npm:removed":{"version":"1.0.0"}},"extra":7}`)
	var all sync.WaitGroup
	do := func(write func(a *Auditor) error) {
		// Each writer is a run of its own, as each command is.
		a := &Auditor{host: d.host, now: d.now, peers: Peers{Publish: func() {}}}
		all.Go(func() {
			if err := write(a); err != nil {
				t.Error(err)
			}
		})
	}
	for i := range 10 {
		id := npm(fmt.Sprint("peer", i), "1.0.0")
		do(func(a *Auditor) error { return a.writeReceipt(id, "GO", nil, "") })
		do(func(a *Auditor) error { return a.approve(id, answer{}) })
	}
	do(func(a *Auditor) error { return a.dropReceipts("npm", "removed", []string{"1.0.0"}) })
	all.Wait()
	store := d.store()
	packages, _ := store["packages"].(map[string]any)
	given, _ := store["approvals"].(map[string]any)
	if store["extra"] != json.Number("7") || len(packages) != 10 || packages["npm:removed"] != nil || len(given) != 10 {
		t.Errorf("%d receipts, %d approvals, extra %v", len(packages), len(given), store["extra"])
	}
}

func TestEveryChangeIsPublishedOnce(t *testing.T) {
	d := newDesk(t)
	steps := []struct {
		do   func() error
		want int
	}{
		{func() error { return d.writeReceipt(npm("left", "1.0.0"), "GO", nil, "") }, 1},
		{func() error { return d.approve(npm("left", "1.0.0"), answer{decision: "WARN_TTY_OVERRIDE"}) }, 1},
		{func() error { return d.dropReceipts("npm", "left", []string{"9.9.9"}) }, 0},
		{func() error { return d.standing(npm("left", "1.0.0"), true) }, 0},
		{func() error { return d.standing(npm("left", "1.0.0"), false) }, 1},
		{func() error { return d.dropReceipts("npm", "left", []string{"1.0.0"}) }, 1},
		{func() error { _, err := d.withdraw(npm("left", "1.0.0")); return err }, 1},
		{func() error { _, err := d.withdraw(npm("left", "1.0.0")); return err }, 0},
	}
	for i, step := range steps {
		d.published = 0
		if err := step.do(); err != nil || d.published != step.want {
			t.Errorf("step %d: published %d times, %v", i, d.published, err)
		}
	}
}

func TestARemovalMakesNoStore(t *testing.T) {
	d := newDesk(t)
	if err := d.dropReceipts("npm", "left", []string{"1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.runStore(installStore)); err == nil || d.published != 0 {
		t.Error("a removal wrote a store")
	}
}

func TestAStoreNobodyCanReadIsNotReplaced(t *testing.T) {
	for _, damaged := range []string{`{`, `[]`, `{"packages":[]}`, `{"packages":{}}{}`, `{"packages":{},"packages":{}}`, ""} {
		d := newDesk(t)
		d.write("config/run/install-known.json", damaged)
		if err := d.writeReceipt(npm("left", "1.0.0"), "GO", nil, ""); err == nil || d.read("config/run/install-known.json") != damaged {
			t.Errorf("%s: %v, now %s", damaged, err, d.read("config/run/install-known.json"))
		}
	}
	// A dangling symlink is an unreadable store, never an absent one.
	d := newDesk(t)
	if err := os.Symlink(d.path("missing.json"), d.path("config/run/install-known.json")); err != nil {
		t.Fatal(err)
	}
	if store, err := d.readStore(installStore); err == nil || store != nil {
		t.Errorf("dangling symlink readStore = %v, %v; want error", store, err)
	}
	// Repeated members in config.json must not override earlier settings.
	dCfg := newDesk(t)
	dCfg.configure(`{"install":{"socket":{"mode":"always"},"socket":{"mode":"never"}}}`)
	if p := dCfg.install(); p.socketMode == "never" {
		t.Errorf("repeated member in config.json disabled socket: %+v", p)
	}
}

func TestAnAnswerNeverMakesAnEarlierOneNarrower(t *testing.T) {
	d := newDesk(t)
	root, child := npm("root", "1.0.0"), npm("child", "1.0.0")
	for _, given := range []answer{
		{decision: "BLOCK_TTY_OVERRIDE", advisories: []string{"GHSA-2"}}, {decision: "TOLERATED_WARN_TTY_OVERRIDE"},
		{decision: "BLOCK_TTY_OVERRIDE", advisories: []string{"GHSA-1"}}, {decision: "SOCKET_RATE_LIMIT_COMMAND_OVERRIDE"}, {decision: "INFRA_TTY_OVERRIDE"},
	} {
		if err := d.approve(root, given); err != nil {
			t.Fatal(err)
		}
	}
	if row := d.row("npm:root"); row["decision"] != "BLOCK_TTY_OVERRIDE" || !slices.Equal(words(row["advisories"]), []string{"GHSA-1", "GHSA-2"}) {
		t.Errorf("root: %v", row)
	}
	for _, given := range []answer{
		{decision: "BLOCK_TTY_OVERRIDE", advisories: []string{"GHSA-3"}, closure: true},
		{decision: "TOLERATED_WARN_TTY_OVERRIDE", closure: true, waited: &closureAnswer{advisories: []string{"GHSA-5"}}},
		{decision: "TOLERATED_WARN_TTY_OVERRIDE", closure: true, waited: &closureAnswer{wait: true}},
		{decision: "GO_SOCKET_CONFIRMED"},
	} {
		if err := d.approve(child, given); err != nil {
			t.Fatal(err)
		}
	}
	rows := approvals(d.store(), "npm:child")
	if len(rows) != 2 || rows[0]["scope"] != "closure" || rows[1]["scope"] != nil || rows[1]["advisories"] != nil {
		t.Fatalf("child: %v", rows)
	}
	waited := rows[0]["closure"]
	if rows[0]["decision"] != "BLOCK_TTY_OVERRIDE" || member(waited, "wait") != true ||
		!slices.Equal(words(member(waited, "advisories")), []string{"GHSA-5"}) || !slices.Equal(words(rows[0]["advisories"]), []string{"GHSA-3"}) {
		t.Errorf("child: %v", rows[0])
	}
	var many []string
	for i := range 65 {
		many = append(many, fmt.Sprint("GHSA-", i))
	}
	if d.approve(npm("over", "1.0.0"), answer{decision: "BLOCK_TTY_OVERRIDE", advisories: many, closure: true}); !strings.Contains(d.read("err"), "sharing limits") {
		t.Errorf("nothing said of an answer that cannot be shared: %q", d.read("err"))
	}
}

// The operator's decision and the evidence of the last check are two records.
// The first stays through every check. While a check blocks the version, the
// signed export does not state it.
func TestADecisionOutlivesTheChecks(t *testing.T) {
	d := newDesk(t)
	d.configure(always)
	d.socket(score("90"))
	d.answers["left@1.0.0"] = highAdvisory
	accept := func() {
		t.Helper()
		if err := d.approve(npm("left", "1.0.0"), answer{decision: "WARN_TTY_OVERRIDE"}); err != nil {
			t.Fatal(err)
		}
		if err := d.writeReceipt(npm("left", "1.0.0"), "WARN_TTY_OVERRIDE", nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	accept()
	check := func(name string, want int, receipt string, stated bool) {
		t.Helper()
		code, errOut := d.gateNpm("left@1.0.0")
		row := d.row("npm:left")
		if code != want || d.verdictOf("npm:left") != receipt || row["decision"] != "WARN_TTY_OVERRIDE" || (row["allowed"] != nil) != stated {
			t.Errorf("%s: exit %d, receipt %q, approval %v\n%s", name, code, d.verdictOf("npm:left"), row, errOut)
		}
	}
	check("the same warning", exitLocalApproval, "WARN_TTY_OVERRIDE", true)
	d.answers["left@1.0.0"] = `{}`
	check("a clean check, whose evidence is kept", exitGO, "GO", true)
	d.answers["left@1.0.0"] = `{"vulns":[{"id":"MAL-2026-1"}]}`
	check("malware", exitBlock, "", false)
	check("malware again", exitBlock, "", false)
	d.answers["left@1.0.0"] = highAdvisory
	check("the block is gone", exitLocalApproval, "", true)
	if err := d.writeReceipt(npm("left", "1.0.1"), "GO", nil, ""); err != nil || d.row("npm:left")["allowed"] == nil {
		t.Errorf("another version took the decision away: %v", err)
	}
}

func TestTheOperatorWithdrawsAnApproval(t *testing.T) {
	d := newDesk(t)
	d.answers["left@1.0.0"] = highAdvisory
	for _, id := range []artifact{npm("left", "1.0.0"), npm("left", "2.0.0"), {"npm", "left", "1.0.0", "explicit:https://npm.example"}} {
		if err := d.approve(id, answer{decision: "WARN_TTY_OVERRIDE"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.approve(npm("left", "1.0.0"), answer{decision: "BLOCK_TTY_OVERRIDE", closure: true}); err != nil {
		t.Fatal(err)
	}
	if code, _ := d.gateNpm("left@1.0.0"); code != exitLocalApproval {
		t.Fatalf("exit %d", code)
	}
	if code, out, _ := d.run(d.Approvals); code != exitGO || strings.Count(out, "\n") != 4 || !strings.Contains(out, "left@1.0.0 (as a dependency) BLOCK_TTY_OVERRIDE\n") ||
		!strings.Contains(out, "npm:left@1.0.0 WARN_TTY_OVERRIDE --source explicit:https://npm.example\n") {
		t.Errorf("exit %d, list:\n%s", code, out)
	}
	// A test has no terminal, and an agent has none either.
	code, _, errOut := d.run(d.Approvals, "remove", "npm:left@1.0.0")
	if code != host.Operator || !strings.Contains(errOut, "safe audit approvals remove npm:left@1.0.0") || len(listApprovals(d.store())) != 4 {
		t.Errorf("exit %d: %s", code, errOut)
	}
	if removed, err := d.withdraw(npm("left", "1.0.0")); err != nil || removed != 2 {
		t.Fatalf("removed %d, %v", removed, err)
	}
	if code, _ := d.gateNpm("left@1.0.0"); code != exitWarn {
		t.Errorf("after the withdrawal: exit %d", code)
	}
	if left := listApprovals(d.store()); len(left) != 2 || left[0].version != "2.0.0" || left[1].source == implicitDefault {
		t.Errorf("the others: %v", left)
	}
	for _, args := range [][]string{{"remove"}, {"drop", "npm:left@1.0.0"}, {"remove", "npm:left"}, {"remove", "left@1.0.0"}, {"remove", "npm:left@1.0.0", "--source"}} {
		if code, _, errOut := d.run(d.Approvals, args...); code != 1 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%q: exit %d: %s", args, code, errOut)
		}
	}
}

func TestAConfirmedDependencyKeepsWhatItHad(t *testing.T) {
	d := newDesk(t)
	record := func() any { return member(d.store(), "closure_confirmed", "npm:dep@1.0.0") }
	for i, given := range []closureAnswer{{advisories: []string{"GHSA-2"}}, {wait: true}, {advisories: []string{"GHSA-1", "GHSA-2"}}} {
		if replaced, err := d.confirmClosure("dep", "1.0.0", given); err != nil || replaced {
			t.Fatalf("%d: %v, %v", i, replaced, err)
		}
	}
	if got := record(); !slices.Equal(words(member(got, "advisories")), []string{"GHSA-1", "GHSA-2"}) || member(got, "wait") != true {
		t.Errorf("%v", got)
	}
	d.write("config/run/install-known.json", strings.Replace(d.read("config/run/install-known.json"), `"wait": true`, `"wait": true, "note": 1`, 1))
	if replaced, err := d.confirmClosure("dep", "1.0.0", closureAnswer{advisories: []string{"GHSA-9"}}); err != nil || !replaced {
		t.Errorf("a record safe never writes: %v, %v", replaced, err)
	}
	if got := record(); !slices.Equal(words(member(got, "advisories")), []string{"GHSA-9"}) || member(got, "wait") != false {
		t.Errorf("it gave something to the new one: %v", got)
	}
}
