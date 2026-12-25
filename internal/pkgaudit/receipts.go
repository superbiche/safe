package pkgaudit

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/runstore"
	"github.com/superbiche/safe/internal/strictjson"
)

// The install store (install-known.json) holds two kinds of record.
//
// A receipt is evidence: what the last check of a package gave. There is one
// for each package, and the next check replaces or removes it.
//
// An approval is what the operator answered at a terminal, for one exact
// version from one source. Only the operator's own command removes it. Its
// "allowed" member is the time from which the signed export may state it to
// the machines that follow this one. A check that blocks the version takes the
// member away, and the next one that lets it pass gives it back.
const installStore = "install-known.json"

// Receipts that carry a decision of the operator or of their configuration.
var decisionReceipts = []string{"WARN_TTY_OVERRIDE", "GO_SOCKET_DECLINED", "GO_PENDING_CONFIRMED", "WARN_TOLERATED"}

// An artifact is one exact version from one source.
type artifact struct{ ecosystem, name, version, source string }

func (id artifact) key() string { return id.ecosystem + ":" + id.name }

func (a *Auditor) stamp() string { return a.now().Format("2006-01-02T15:04:05-07:00") }
func (a *Auditor) today() string { return a.now().Format(time.DateOnly) }

// readStore reads a store of the runner. One that is not there is nil; a
// dangling symlink, an empty file or a document with repeated members is an
// error.
func (a *Auditor) readStore(name string) (map[string]any, error) {
	path := a.runStore(name)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	raw, err := jsonfile.ReadRegular(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if err := strictjson.ExactDocument(raw); err != nil {
		return nil, fmt.Errorf("%s is not one JSON document: %w", path, err)
	}
	document, err := decode(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not one JSON document: %w", path, err)
	}
	object, ok := document.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a JSON object", path)
	}
	return object, nil
}

// errUnchanged ends an edit that has nothing to write.
var errUnchanged = errors.New("unchanged")

// editInstalls changes the install store under the lock every writer takes,
// and then tells the install peers. create says whether a missing store is
// made: a removal makes none.
func (a *Auditor) editInstalls(create bool, edit func(store map[string]any) error) error {
	dir := strings.TrimSuffix(a.runStore(""), "/")
	if create {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("cannot create %s: %w", dir, err)
		}
	}
	err := jsonfile.WithDirectoryLock(dir, func() error {
		store, err := a.readStore(installStore)
		if err != nil {
			return err
		}
		if store == nil {
			if !create {
				return errUnchanged
			}
			store = map[string]any{"packages": map[string]any{}}
		}
		if err := edit(store); err != nil {
			return err
		}
		return jsonfile.WriteAtomic(a.runStore(installStore), store)
	})
	switch {
	case errors.Is(err, errUnchanged), !create && errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("%s was not changed: %w", installStore, err)
	}
	a.peers.Publish()
	return nil
}

// child is an object inside a store, made when it is missing.
func child(parent map[string]any, name string) (map[string]any, error) {
	switch value := parent[name].(type) {
	case map[string]any:
		return value, nil
	case nil:
		made := map[string]any{}
		parent[name] = made
		return made, nil
	}
	return nil, fmt.Errorf("its member %s is not an object", name)
}

func receiptSource(receipt any) string {
	return cmp.Or(text(member(receipt, "source")), implicitDefault)
}

// ownDecision reports whether the receipt of a package is a decision about
// this artifact.
func ownDecision(store map[string]any, id artifact) bool {
	receipt := member(store, "packages", id.key())
	return text(member(receipt, "version")) == id.version && receiptSource(receipt) == id.source &&
		slices.Contains(decisionReceipts, text(member(receipt, "verdict")))
}

// writeReceipt records what a check gave.
func (a *Auditor) writeReceipt(id artifact, verdict string, reasons []string, evidence string) error {
	_, err := os.Lstat(a.runStore("install-peers.json"))
	peers := err == nil
	return a.editInstalls(true, func(store map[string]any) error {
		packages, err := child(store, "packages")
		if err != nil {
			return err
		}
		if peers && (verdict == "GO" || verdict == "WARN_TOLERATED") {
			// The peers get every version that passed, not the last one only.
			kept := store
			for _, name := range []string{"install_versions", id.key(), id.version} {
				if kept, err = child(kept, name); err != nil {
					return err
				}
			}
			kept[id.source] = verdict
		}
		first, used := any(a.stamp()), 0
		if old := packages[id.key()]; text(member(old, "version")) == id.version {
			if since := member(old, "first_allowed"); since != nil {
				first = since
			}
			if count, ok := member(old, "times_used").(json.Number); ok {
				n, _ := count.Int64()
				used = int(n)
			}
		}
		packages[id.key()] = map[string]any{
			"version": id.version, "verdict": verdict, "reasons": append([]string{}, reasons...), "evidence": evidence, "source": id.source,
			"first_allowed": first, "last_used": a.today(), "times_used": used + 1,
		}
		return nil
	})
}

// dropReceipts removes the clean evidence an adverse check replaces.
func (a *Auditor) dropReceipts(ecosystem, name string, versions []string) error {
	return a.editInstalls(false, func(store map[string]any) error {
		key, changed := ecosystem+":"+name, false
		for _, version := range versions {
			if packages, _ := store["packages"].(map[string]any); text(member(packages, key, "version")) == version {
				delete(packages, key)
				changed = true
			}
			if kept, _ := member(store, "install_versions", key).(map[string]any); kept[version] != nil {
				delete(kept, version)
				changed = true
			}
		}
		if !changed {
			return errUnchanged
		}
		return nil
	})
}

// approvals are the rows of one package.
func approvals(store map[string]any, key string) []map[string]any {
	var rows []map[string]any
	for _, item := range list(member(store, "approvals", key)) {
		if row, ok := item.(map[string]any); ok {
			rows = append(rows, row)
		}
	}
	return rows
}

func (id artifact) approvedBy(row map[string]any) bool {
	return row["version"] == id.version && row["source"] == id.source
}

func (id artifact) approved(store map[string]any) bool {
	return slices.ContainsFunc(approvals(store, id.key()), id.approvedBy)
}

// standing says whether the signed export may state the operator's decision on
// an artifact: not while a check blocks it. Only a decision of a kind the
// export carries is ever stated.
func (a *Auditor) standing(id artifact, stands bool) error {
	store, err := a.readStore(installStore)
	if err != nil {
		return err
	}
	stale := func(row map[string]any) bool {
		return id.approvedBy(row) && (row["allowed"] != nil) != (stands && runstore.TravellingDecision(row) != "")
	}
	if !slices.ContainsFunc(approvals(store, id.key()), stale) {
		return nil
	}
	return a.editInstalls(false, func(store map[string]any) error {
		for _, row := range approvals(store, id.key()) {
			if !stale(row) {
				continue
			}
			delete(row, "allowed")
			if stands {
				row["allowed"] = a.stamp()
			}
		}
		return nil
	})
}

// An answer is what the operator accepted at a terminal.
type answer struct {
	decision   string
	advisories []string // the ones a typed override accepted
	// closure is set for a package that the command only brings in: the answer
	// is then about it as a dependency, and never about an install by name.
	closure bool
	waited  *closureAnswer
}

type closureAnswer struct {
	advisories []string
	wait       bool
}

func overrides(decision string) bool {
	return decision == "BLOCK_TTY_OVERRIDE" || decision == "RECORDED_BLOCK_OVERRIDE_TTY"
}

// forCommand reports a decision about one command, that says nothing of the
// artifact itself.
func forCommand(decision string) bool {
	return decision == "" || decision == "INFRA_TTY_OVERRIDE" || decision == "SOCKET_RATE_LIMIT_COMMAND_OVERRIDE"
}

func union(a, b []string) []string {
	all := slices.Sorted(slices.Values(slices.Concat(a, b)))
	return slices.Compact(all)
}

// approve keeps an answer of the operator. Another answer about the same
// artifact never makes an earlier one narrower, and never turns a dependency
// into an install by name.
func (a *Auditor) approve(id artifact, given answer) error {
	shared := true
	err := a.editInstalls(true, func(store map[string]any) error {
		all, err := child(store, "approvals")
		if err != nil {
			return err
		}
		if all[id.key()] != nil && list(all[id.key()]) == nil {
			return fmt.Errorf("its approvals of %s are not a list", id.key())
		}
		var old map[string]any
		var rows []any
		for _, item := range list(all[id.key()]) {
			row, _ := item.(map[string]any)
			if id.approvedBy(row) && (row["scope"] == "closure") == given.closure {
				old = row
				continue
			}
			rows = append(rows, item)
		}
		before := text(old["decision"])
		row := map[string]any{"version": id.version, "source": id.source}
		if given.closure {
			row["scope"] = "closure"
			if given.waited != nil || old["closure"] != nil {
				waited := closureAnswer{}
				if given.waited != nil {
					waited = *given.waited
				}
				row["closure"] = map[string]any{
					"advisories": append([]string{}, union(words(member(old, "closure", "advisories")), waited.advisories)...),
					"wait":       member(old, "closure", "wait") == true || waited.wait,
				}
			}
		}
		decision := given.decision
		if overrides(before) || forCommand(given.decision) && before != "" {
			decision = before
		}
		if decision != "" {
			row["decision"] = decision
		}
		var accepted []string
		if overrides(before) {
			accepted = words(old["advisories"])
		}
		if overrides(given.decision) {
			accepted = append(accepted, given.advisories...)
		}
		if accepted = union(accepted, nil); len(accepted) > 0 {
			row["advisories"] = accepted
		}
		if runstore.TravellingDecision(row) != "" {
			row["allowed"] = a.stamp()
		}
		shared = !given.closure || projectlane.ValidClosureName(id.name) && projectlane.ExactClosureVersion(id.version) &&
			closureAdvisories(accepted) && closureAdvisories(words(member(row, "closure", "advisories")))
		all[id.key()] = append(rows, row)
		return nil
	})
	if err == nil && !shared {
		audittool.Warnf(a.host, "a dependency answer exceeds the sharing limits and may remain local")
	}
	return err
}

// closureAdvisories reports whether other machines accept the identifiers of
// an answer about a dependency.
func closureAdvisories(ids []string) bool {
	return len(ids) <= projectlane.MaxClosureAdvisories &&
		!slices.ContainsFunc(ids, func(id string) bool { return !projectlane.ValidClosureAdvisoryID(id) })
}

// closureRecords are the confirmed dependencies of the store, as they are.
func closureRecords(store map[string]any) map[string]any {
	records, _ := store["closure_confirmed"].(map[string]any)
	return records
}

// confirmClosure records the operator's answer about a dependency that a
// command brings in. replaced says that an earlier record was not one safe
// writes, and gave nothing to this one.
func (a *Auditor) confirmClosure(name, version string, given closureAnswer) (replaced bool, err error) {
	key := "npm:" + name + "@" + version
	err = a.editInstalls(true, func(store map[string]any) error {
		records, err := child(store, "closure_confirmed")
		if err != nil {
			return err
		}
		first := a.stamp()
		advisories, wait := given.advisories, given.wait
		if old, found := records[key]; found {
			if runstore.ValidClosureRecord(key, old) {
				first = text(member(old, "first_allowed"))
				advisories = append(slices.Clone(advisories), words(member(old, "advisories"))...)
				wait = wait || member(old, "wait") == true
			} else {
				replaced = true
			}
		}
		advisories = union(advisories, nil)
		if len(advisories) > projectlane.MaxClosureAdvisories {
			return fmt.Errorf("more than %d advisories after the merge", projectlane.MaxClosureAdvisories)
		}
		records[key] = map[string]any{
			"ecosystem": "npm", "name": name, "version": version, "source": implicitDefault,
			"advisories": append([]string{}, advisories...), "wait": wait, "first_allowed": first, "last_used": a.today(),
		}
		return nil
	})
	return replaced, err
}

// An installApproval is one row of the approvals, for the operator's list.
type installApproval struct {
	artifact
	Decision string
	Closure  bool
}

func listApprovals(store map[string]any) []installApproval {
	var all []installApproval
	keys, _ := store["approvals"].(map[string]any)
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		ecosystem, name, _ := strings.Cut(key, ":")
		for _, row := range approvals(store, key) {
			all = append(all, installApproval{
				artifact{ecosystem, name, text(row["version"]), text(row["source"])},
				text(row["decision"]), row["scope"] == "closure",
			})
		}
	}
	return all
}

// withdraw removes the approvals of one artifact and every other record of it,
// so that nothing states it to another machine. A check that passes writes its
// own again. It gives how many approvals there were.
func (a *Auditor) withdraw(id artifact) (removed int, err error) {
	err = a.editInstalls(false, func(store map[string]any) error {
		all, _ := store["approvals"].(map[string]any)
		rows := list(all[id.key()])
		kept := slices.DeleteFunc(slices.Clone(rows), func(item any) bool {
			row, _ := item.(map[string]any)
			return id.approvedBy(row)
		})
		if removed = len(rows) - len(kept); removed == 0 {
			return errUnchanged
		}
		if all[id.key()] = kept; len(kept) == 0 {
			delete(all, id.key())
		}
		dropReceipt(store, id)
		if id.ecosystem == "npm" && id.source == implicitDefault {
			delete(closureRecords(store), id.key()+"@"+id.version)
		}
		return nil
	})
	return removed, err
}
