package runstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/strictjson"
)

// Follower processes verified host statements in file order. A preview
// carries its planned local pins between origins, without creating a lock.
type Follower struct {
	Dir, Today string
	Preview    bool
	Report     io.Writer
	Pinned     func(string) bool
	Public     func(string, string) bool
	Lookup     func(string, string, string) ([]byte, error)
	Committed  func(id, old, origin, stamp string, count int)
	planned    []byte
}

type followBatch struct {
	*Follower
	s          Statement
	signer     string
	candidates followCollection
	observed   map[string]json.RawMessage
	failed     bool
}

func readOptional(path string) ([]byte, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, nil
	}
	raw, err := jsonfile.ReadRegular(path)
	if err == nil && len(raw) == 0 {
		return nil, errInvalid
	}
	return raw, err
}

func (f *Follower) store() ([]byte, error) {
	if f.Preview && f.planned != nil {
		return f.planned, nil
	}
	return readOptional(f.Dir + "/host-allow.json")
}

func hostRows(raw []byte) (map[string]json.RawMessage, packages, error) {
	if raw == nil {
		raw = []byte(`{"packages":{}}`)
	}
	return decodeRows(raw)
}

func (f *Follower) ledger() ([]byte, []byte, error) {
	raw, err := readOptional(f.Dir + "/follow-state.json")
	if err != nil {
		return nil, nil, err
	}
	if raw == nil {
		return nil, []byte(`{"origins":{}}`), nil
	}
	return raw, raw, nil
}

// Apply takes the exact verified bytes. Registry I/O never holds the lock.
// Re-select the generation and recheck the signer on the locked snapshot.
func (f *Follower) Apply(raw []byte, origin, signer string) (string, error) {
	s, err := ReadStatement(raw, origin)
	if err != nil {
		return "failed", errors.New("malformed signed envelope or invalid host metadata")
	}
	if !f.Pinned(signer) {
		return "failed", errInvalid
	}
	b := followBatch{Follower: f, s: s, signer: signer, observed: make(map[string]json.RawMessage)}
	_, state, err := f.ledger()
	if err != nil {
		return "failed", err
	}
	gen, m, err := readGeneration(state, origin, s.Stamp, s.Digest)
	if err != nil {
		return "failed", err
	}
	if gen.Action == "older" {
		return "stale", nil
	}
	if gen.Action == "collision" {
		return "failed", errCollision
	}
	if gen.Action == "new" {
		m = marks{}
	}
	if err = b.collect(m.applied); err != nil {
		return "failed", err
	}
	event := "failed"
	commit := func() error {
		var e error
		event, e = b.commit()
		return e
	}
	if f.Preview {
		err = commit()
	} else if err = os.MkdirAll(f.Dir, 0700); err == nil {
		err = jsonfile.WithRegularLock(f.Dir+"/host-allow.json", commit)
	}
	if errors.Is(err, jsonfile.ErrBusy) {
		return "failed", errors.New("another writer is running (lock timeout after 10s)")
	}
	if err != nil {
		return "failed", err
	}
	return event, nil
}

var errCollision = errors.New("different signed statement for the already-accepted generation")

func (b *followBatch) skip(msg string) {
	b.failed = true
	fmt.Fprintln(b.Report, "WARN follow:", msg)
}

func (b *followBatch) collect(applied []string) error {
	raw, err := b.store()
	if err != nil {
		return err
	}
	_, local, err := hostRows(raw)
	if err != nil {
		return err
	}
	for _, warning := range slices.Concat(b.s.Installs.Errors, b.s.Closures.Errors) {
		b.skip(warning)
	}
	var rows []FollowObservation
	for _, pin := range b.s.Pins {
		if pin.State != "ready" {
			reason := "invalid entry field types"
			switch pin.State {
			case "object":
				reason = "entry is not an object"
			case "version":
				reason = "not an exact pinned version"
			case "ecosystem":
				reason = "unknown ecosystem"
			case "name":
				reason = "invalid package name"
			}
			b.skip(fmt.Sprintf("%s in entry %q", reason, pin.Name))
			continue
		}
		id := pin.Name + "@" + pin.Version
		rows = append(rows, FollowObservation{Name: pin.Name, Version: pin.Version, Ecosystem: pin.Ecosystem, SHA: pin.SHA, Added: pin.Added, Override: string(pin.Override), Local: "skip"})
		row := &rows[len(rows)-1]
		if slices.Contains(applied, id) {
			continue
		}
		prior := local.rows[pin.Name]
		b.observed[pin.Name] = prior
		var fields map[string]json.RawMessage
		if prior != nil {
			var version string
			eco := "npm"
			if json.Unmarshal(prior, &fields) != nil || !importString(fields["version"], &version) || version == "" || (!absent(fields["ecosystem"]) && !importString(fields["ecosystem"], &eco)) {
				b.skip("CONFLICT " + pin.Name + ": local pins @invalid, follow has @" + pin.Version)
				continue
			}
			if canonicalEcosystem(eco) != canonicalEcosystem(pin.Ecosystem) {
				if pinRunner(eco) == "" {
					eco = "invalid"
				}
				b.skip("CONFLICT " + pin.Name + ": local pin is " + canonicalEcosystem(eco) + ", follow has " + canonicalEcosystem(pin.Ecosystem))
				continue
			}
			if version == pin.Version {
				row.Local = "present"
				continue
			}
		}
		eco := canonicalEcosystem(pin.Ecosystem)
		if !RegistryTarget(eco, pin.Name, pin.Version) {
			b.skip("not an exact pinned registry target: " + id)
			continue
		}
		if !b.Public(eco, pin.Name) {
			b.skip("private or unverifiable registry for " + id)
			continue
		}
		doc, err := b.Lookup(eco, pin.Name, pin.Version)
		sha, verify := RegistryIntegrity(eco, pin.Name, pin.Version, doc)
		if err != nil || verify != nil {
			b.skip("could not verify registry identity or integrity for " + id)
			continue
		}
		if pin.SHA != "" && pin.SHA != sha {
			b.skip("integrity mismatch for " + id)
			continue
		}
		row.RegistrySHA = sha
		row.Local = "absent"
		if prior != nil {
			row.Local = "different"
		}
	}
	data, err := CollectFollow(b.s.Host, b.s.Stamp, rows)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, &b.candidates)
}

// Merge the very same deltas used by run-follow-edit. Reset replaces only
// this origin. Remember the digest immediately, including on an interrupted
// first application, so a retry cannot switch statements at the same instant.
func (b *followBatch) edit(state []byte, op string, args ...string) ([]byte, error) {
	s := b.s
	delta, err := PrepareLedgerEdit(state, s.Host, s.Stamp, s.Digest, op, args)
	if err != nil {
		return nil, err
	}
	doc, err := strictjson.ParseObject(state)
	if err != nil {
		return nil, err
	}
	var origins map[string]map[string]json.RawMessage
	if json.Unmarshal(doc["origins"], &origins) != nil {
		return nil, errLedger
	}
	var changes map[string]json.RawMessage
	if json.Unmarshal(delta, &changes) != nil {
		return nil, errLedger
	}
	if op == "reset" {
		changes["statement_sha256"], _ = json.Marshal(s.Digest)
		origins[s.Host] = changes
	} else {
		maps.Copy(origins[s.Host], changes)
	}
	doc["origins"], err = json.Marshal(origins)
	if err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

func (b *followBatch) commit() (string, error) {
	if !b.Pinned(b.signer) {
		return "", errors.New("signer no longer pinned")
	}
	s := b.s
	prior, state, err := b.ledger()
	if err != nil {
		return "", err
	}
	before := state
	g, marks, err := readGeneration(state, s.Host, s.Stamp, s.Digest)
	if err != nil {
		return "", err
	}
	changed := false
	publish := func(next []byte) error {
		if !b.Preview {
			if err := jsonfile.ReplaceSnapshot(b.Dir+"/follow-state.json", prior, next); err != nil {
				return err
			}
		}
		prior, state = next, next
		changed = true
		return nil
	}
	switch g.Action {
	case "older":
		return "stale", nil
	case "collision":
		return "", errCollision
	case "new":
		next, err := b.edit(state, "reset")
		if err != nil {
			return "", err
		}
		if err := publish(next); err != nil {
			return "", err
		}
		marks.applied = nil
	}
	for _, c := range b.candidates.Candidates {
		id := c.Name + "@" + c.Version
		if slices.Contains(marks.applied, id) {
			continue
		}
		snapshot, err := b.store()
		if err != nil {
			return "", err
		}
		doc, p, err := hostRows(snapshot)
		if err != nil {
			return "", err
		}
		local := p.rows[c.Name]
		observed := b.observed[c.Name]
		// A matching pin revoked during another lookup must stay absent,
		// including on replay. The present plan records only the mark.
		revoked := c.Disposition == "present" && observed != nil && local == nil
		if !revoked && (local != nil || observed != nil) && !samePin(local, observed) {
			b.skip("CONFLICT " + id + ": local pin changed during verification")
			continue
		}
		if c.Disposition != "present" && !b.Public(canonicalEcosystem(c.Ecosystem), c.Name) {
			b.skip("private registry policy changed for " + id)
			continue
		}
		if local == nil {
			local = []byte("{}")
		}
		candidate, err := json.Marshal(c)
		if err != nil {
			return "", err
		}
		plan, err := PrepareFollowPin(s.Host, s.Stamp, b.Today, state, candidate, local)
		if err != nil {
			return "", err
		}
		old := ""
		switch plan.Action {
		case "skip":
			b.failed = true
			fmt.Fprintf(b.Report, "follow: skipped %s from %s (generation %s was refused)\n", id, s.Host, s.Stamp)
			continue
		case "conflict", "ecosystem":
			b.skip("CONFLICT " + id + ": inspect the local pin before retrying")
			continue
		case "refuse", "malformed":
			var row map[string]json.RawMessage
			var version, from string
			if json.Unmarshal(local, &row) != nil || !importString(row["version"], &version) || !importVersion.MatchString(version) {
				version = "invalid"
			}
			if !importString(row["followed_from"], &from) || !signedHost.MatchString(from) {
				from = "local operator"
			}
			b.skip(fmt.Sprintf("refusing %s from %s: local pin @%s from %s has a newer, equal or malformed generation. Review with safe run host-allow update %s", id, s.Host, version, from, id))
			if !plan.Refused {
				next, err := b.edit(state, "refuse", c.Name, c.Version)
				if err != nil {
					return "", err
				}
				if err = publish(next); err != nil {
					return "", err
				}
			}
			continue
		case "replace":
			var prev struct{ Version string }
			if json.Unmarshal(local, &prev) != nil {
				return "", errInvalid
			}
			old = prev.Version
		case "keep", "add", "refresh":
		default:
			return "", errInvalid
		}
		next, err := b.edit(state, "apply", c.Name, c.Version, old)
		if err != nil {
			return "", err
		}
		var updated []byte
		if plan.Row != nil {
			if err = p.put(c.Name, json.RawMessage(plan.Row)); err != nil {
				return "", err
			}
			doc["packages"], err = p.encode()
			if err != nil {
				return "", err
			}
			updated, err = json.Marshal(doc)
			if err != nil {
				return "", err
			}
		}
		// Mark before publishing a pin. Restore the exact preceding mark on a
		// failed store write, only if the ledger is still the one we just wrote.
		mark := state
		if err = publish(next); err != nil {
			return "", err
		}
		if updated != nil {
			if b.Preview {
				b.planned = updated
				if plan.Action == "replace" {
					fmt.Fprintf(b.Report, "  would-replace %s@%s -> @%s\n", c.Name, old, c.Version)
				} else {
					fmt.Fprintf(b.Report, "  would-%s %s\n", plan.Action, id)
				}
			} else {
				if err = jsonfile.ReplaceSnapshot(b.Dir+"/host-allow.json", snapshot, updated); err != nil {
					if publish(mark) != nil {
						return "", errors.New("pin write and ledger recovery failed; operator repair required")
					}
					return "", err
				}
				b.Committed(id, old, s.Host, s.Stamp, len(p.rows))
				detail := ""
				if old != "" {
					detail = " (replaced local pin @" + old + ")"
				} else if plan.Action == "refresh" {
					detail = " (BLOCK override updated)"
				}
				fmt.Fprintf(b.Report, "followed %s from %s%s\n", id, s.Host, detail)
			}
		}
		marks.applied = append(marks.applied, id)
	}
	args := []string{b.signer}
	for _, v := range []any{b.candidates.IDs, b.candidates.Overrides, s.Installs.Valid, s.Closures.Valid} {
		value, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		args = append(args, string(value))
	}
	next, err := b.edit(state, "snapshot", args...)
	if err != nil {
		return "", err
	}
	report, err := FollowReport(s.Host, before, next, b.Preview)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(state, next) {
		if err = publish(next); err != nil {
			return "", err
		}
	}
	if report != "" {
		fmt.Fprint(b.Report, report)
	}
	if b.failed {
		return "failed", nil
	}
	if !changed {
		return "current", nil
	}
	return "applied", nil
}
