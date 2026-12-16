package runstore

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// A reset replaces just the selected origin. Other edits are shallow patches
// so legacy fields and unrelated origins never pass through a Go encoder.
type resetEdit struct {
	Accepted string   `json:"accepted"`
	Applied  []string `json:"applied"`
	Replaced []string `json:"replaced"`
	Refused  []string `json:"refused"`
}

type applyEdit struct {
	Applied  []string `json:"applied"`
	Refused  []string `json:"refused"`
	Replaced []string `json:"replaced,omitempty"`
}

type snapshotEdit struct {
	Signer    string              `json:"signer"`
	Granted   []string            `json:"granted"`
	Installed []string            `json:"installed"`
	Closures  json.RawMessage     `json:"closure_allowances"`
	Overrides map[string][]string `json:"block_overrides"`
	Digest    string              `json:"statement_sha256,omitempty"`
}

// PrepareLedgerEdit rechecks the supplied snapshot. Only a strictly newer
// statement can reset the origin. Every subsequent edit must be current.
func PrepareLedgerEdit(raw []byte, origin, stamp, digest, op string, args []string) ([]byte, error) {
	g, m, err := readGeneration(raw, origin, stamp, digest)
	if err != nil {
		return nil, err
	}
	for _, s := range args {
		if !utf8.ValidString(s) {
			return nil, errLedger
		}
	}
	if op == "reset" && g.Action == "new" && len(args) == 0 {
		return json.Marshal(resetEdit{stamp, []string{}, []string{}, []string{}})
	}
	if g.Action != "current" {
		return nil, errLedger
	}
	switch op {
	case "snapshot":
		if len(args) != 5 || args[0] == "" {
			return nil, errLedger
		}
		return m.snapshot(args[0], digest, []byte(args[1]), []byte(args[2]), []byte(args[3]), []byte(args[4]))
	case "apply", "refuse":
		if (op == "apply" && len(args) != 3) || (op == "refuse" && len(args) != 2) || args[0] == "" || args[1] == "" {
			return nil, errLedger
		}
		id := args[0] + "@" + args[1]
		if slices.Contains(m.applied, id) {
			return nil, errLedger
		}
		if op == "refuse" {
			ids := append(m.refused, id)
			slices.Sort(ids)
			return json.Marshal(map[string][]string{"refused": slices.Compact(ids)})
		}
		edit := applyEdit{Applied: append(m.applied, id), Refused: slices.DeleteFunc(m.refused, func(s string) bool { return s == id })}
		if old := args[2]; old != "" {
			edit.Replaced = append(m.replaced, args[0]+"@"+old+"->"+args[1])
		}
		return json.Marshal(edit)
	}
	return nil, errLedger
}

// Only applied pins from this statement grant authority. Install allowances
// and closure confirmations are independent snapshots, never accumulated.
func (m marks) snapshot(signer, digest string, pins, overrides, installs, closures []byte) ([]byte, error) {
	ids, err := ledgerList(pins, false)
	if err != nil {
		return nil, err
	}
	installed, err := ledgerList(installs, false)
	if err != nil {
		return nil, err
	}
	if _, err := strictjson.ParseObject(closures); err != nil {
		return nil, errLedger
	}
	byID, err := strictjson.ParseObject(overrides)
	if err != nil {
		return nil, errLedger
	}
	applied := make(map[string]bool, len(m.applied))
	for _, id := range m.applied {
		applied[id] = true
	}
	granted := []string{}
	accepted := make(map[string][]string)
	for _, key := range ids {
		eco, id, ok := strings.Cut(key, ":")
		if !ok || eco == "" || id == "" {
			return nil, errLedger
		}
		if !applied[id] {
			continue
		}
		granted = append(granted, key)
		if raw, ok := byID[key]; ok {
			advisories, err := ledgerList(raw, false)
			if err != nil {
				return nil, err
			}
			accepted[key] = advisories
		}
	}
	slices.Sort(granted)
	slices.Sort(installed)
	return json.Marshal(snapshotEdit{signer, slices.Compact(granted), slices.Compact(installed), closures, accepted, digest})
}
