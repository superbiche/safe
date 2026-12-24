package runstore

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/superbiche/safe/internal/projectlane"
)

// InstallDecision is only evidence for an exact install. It carries no
// executable pin, registry setting, lifecycle permission or audit result.
type InstallDecision struct {
	identity
	Advisories   []string `json:"advisories,omitempty"`
	Closure      bool     `json:"closure,omitempty"`
	ClosureBlock bool     `json:"closure_block,omitempty"`
	Wait         bool     `json:"wait,omitempty"`
	Source       string   `json:"source,omitempty"`
}

func (d InstallDecision) Valid() bool {
	switch d.Ecosystem {
	case "npm", "python", "cargo", "go", "composer":
	default:
		return false
	}
	if d.Name == "" || strings.IndexFunc(d.Name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 ||
		!exactAllowance(d.Version) || strings.ContainsAny(d.Version, "\n\r") {
		return false
	}
	if d.Source != "" {
		if b, err := hex.DecodeString(d.Source); err != nil || len(b) != sha256.Size || d.Closure {
			return false
		}
	}
	if d.Closure {
		if (d.ClosureBlock && d.Wait) || d.Ecosystem != "npm" || !projectlane.ValidClosureName(d.Name) || !projectlane.ExactClosureVersion(d.Version) ||
			len(d.Advisories) > projectlane.MaxClosureAdvisories || (!d.Wait && len(d.Advisories) == 0) {
			return false
		}
	} else if d.Wait || d.ClosureBlock {
		return false
	}
	for i, id := range d.Advisories {
		if !advisoryID.MatchString(id) || strings.HasPrefix(id, "MAL-") || (i > 0 && d.Advisories[i-1] >= id) ||
			(d.Closure && !projectlane.ValidClosureAdvisoryID(id)) {
			return false
		}
	}
	return true
}

// PeerEcosystem is the name of an ecosystem between install peers. The stores
// name Rust and PHP after the language, and a statement after the tool.
func PeerEcosystem(eco string) string {
	switch eco {
	case "rust":
		return "cargo"
	case "php":
		return "composer"
	}
	return canonicalEcosystem(eco)
}

// InstallDecisions selects local decisions from the two recorded stores.
// A followed pin or allowance must never acquire a second origin. In
// particular, the approvals map predates provenance and cannot on its own
// distinguish an operator decision from a per-command exception.
func InstallDecisions(host, known []byte, lane bool, public func(string, string) bool) ([]InstallDecision, error) {
	_, pins, err := decode(host)
	if err != nil {
		return nil, err
	}
	doc, receipts, err := decodeRows(known)
	if err != nil {
		return nil, err
	}
	type scoped struct {
		identity
		source string
	}
	decisions := map[scoped][]string{}
	add := func(eco, name, version, source string, ids ...string) {
		eco = PeerEcosystem(eco)
		slices.Sort(ids)
		d := InstallDecision{identity: identity{eco, name, version}, Advisories: slices.Compact(ids)}
		switch {
		case source == "implicit-default":
		case strings.HasPrefix(source, "explicit:") && len(source) > len("explicit:"):
			sum := sha256.Sum256([]byte(source))
			d.Source = hex.EncodeToString(sum[:])
		default:
			return
		}
		if !d.Valid() || !public(eco, name) {
			return
		}
		k := scoped{d.identity, d.Source}
		decisions[k] = append(decisions[k], d.Advisories...)
	}
	for name, raw := range pins.rows {
		var row map[string]json.RawMessage
		if json.Unmarshal(raw, &row) != nil || row["followed_from"] != nil {
			continue
		}
		pin := importRow(name, raw, false)
		if pin.State != "ready" || pin.Name != name {
			continue
		}
		var ids []string
		if pin.Override != nil {
			var fields map[string]json.RawMessage
			if json.Unmarshal(pin.Override, &fields) != nil || json.Unmarshal(fields["advisories"], &ids) != nil {
				continue
			}
		}
		add(pin.Ecosystem, pin.Name, pin.Version, "implicit-default", ids...)
	}
	for key, raw := range receipts.rows {
		eco, name, ok := strings.Cut(key, ":")
		var row map[string]json.RawMessage
		var version, source, verdict string
		if !ok || json.Unmarshal(raw, &row) != nil || json.Unmarshal(row["version"], &version) != nil ||
			json.Unmarshal(row["source"], &source) != nil || json.Unmarshal(row["verdict"], &verdict) != nil || !allowedVerdict(verdict) {
			continue
		}
		add(eco, name, version, source)
	}
	// The latest receipt remains the only evidence for the stale fallback.
	var versions map[string]map[string]map[string]string
	if raw := doc["install_versions"]; raw != nil && json.Unmarshal(raw, &versions) != nil {
		return nil, errInvalid
	}
	for key, list := range versions {
		eco, name, ok := strings.Cut(key, ":")
		if !ok {
			continue
		}
		for version, sources := range list {
			for source, verdict := range sources {
				if verdict == "GO" || verdict == "WARN_TOLERATED" {
					add(eco, name, version, source)
				}
			}
		}
	}
	var approvals map[string][]map[string]json.RawMessage
	if raw := doc["approvals"]; raw != nil && json.Unmarshal(raw, &approvals) != nil {
		return nil, errInvalid
	}
	var overrides []InstallDecision
	for _, key := range slices.Sorted(maps.Keys(approvals)) {
		list := approvals[key]
		eco, name, ok := strings.Cut(key, ":")
		if !ok {
			continue
		}
		for _, row := range list {
			var version, verdict, source string
			if json.Unmarshal(row["source"], &source) != nil || json.Unmarshal(row["version"], &version) != nil || json.Unmarshal(row["decision"], &verdict) != nil {
				continue
			}
			if scope, scoped := row["scope"]; scoped {
				// Install peers share the answer itself. The post-install
				// GPG record may be absent, for example after a typed override.
				var value string
				if !lane || json.Unmarshal(scope, &value) != nil || value != "closure" ||
					source != "implicit-default" || eco != "npm" || !public(eco, name) ||
					(verdict != "BLOCK_TTY_OVERRIDE" && verdict != "TOLERATED_WARN_TTY_OVERRIDE") {
					continue
				}
				scopedAnswer := func(ids []string, block, wait bool) {
					slices.Sort(ids)
					d := InstallDecision{identity: identity{eco, name, version}, Closure: true, ClosureBlock: block, Wait: wait, Advisories: slices.Compact(ids)}
					if d.Valid() {
						overrides = append(overrides, d)
					}
				}
				var ids []string
				if verdict == "BLOCK_TTY_OVERRIDE" && json.Unmarshal(row["advisories"], &ids) == nil {
					scopedAnswer(ids, true, false)
				}
				var answer struct {
					Advisories []string `json:"advisories"`
					Wait       bool     `json:"wait"`
				}
				if json.Unmarshal(row["closure"], &answer) == nil {
					scopedAnswer(answer.Advisories, false, answer.Wait)
				}
				continue
			}
			switch verdict {
			case "GO_SOCKET_CONFIRMED", "GO_SOCKET_DECLINED", "GO_PENDING_CONFIRMED", "WARN_TTY_OVERRIDE", "TOLERATED_WARN_TTY_OVERRIDE":
				add(eco, name, version, source)
			case "BLOCK_TTY_OVERRIDE", "RECORDED_BLOCK_OVERRIDE_TTY":
				var ids []string
				if json.Unmarshal(row["advisories"], &ids) == nil && len(ids) > 0 {
					add(eco, name, version, source, ids...)
				}
			}
		}
	}
	result := make([]InstallDecision, 0, len(decisions))
	for k, ids := range decisions {
		slices.Sort(ids)
		result = append(result, InstallDecision{identity: k.identity, Source: k.source, Advisories: slices.Compact(ids)})
	}
	slices.SortFunc(result, func(a, b InstallDecision) int {
		return cmp.Or(a.compare(b.identity), cmp.Compare(a.Source, b.Source))
	})
	// A confirmation for an unnamed dependency is never a named grant.
	if raw := doc["closure_confirmed"]; lane && raw != nil {
		var closures map[string]json.RawMessage
		if json.Unmarshal(raw, &closures) != nil {
			return nil, ErrClosureShape
		}
		for _, key := range slices.Sorted(maps.Keys(closures)) {
			var row map[string]any
			if json.Unmarshal(closures[key], &row) != nil {
				continue
			}
			c, ok := localConfirmation(key, row)
			if ok && public(c.Ecosystem, c.Name) {
				d := InstallDecision{identity: c.identity, Advisories: c.Advisories, Closure: true, Wait: c.Wait}
				if d.Valid() {
					result = append(result, d)
				}
			}
		}
	}
	return append(result, overrides...), nil
}
