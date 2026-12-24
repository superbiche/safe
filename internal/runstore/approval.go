package runstore

import (
	"encoding/json"
	"maps"
	"slices"
)

// travelling are the answers of the operator that a signed export states, in
// the words a statement has for them. A typed override of a block and an
// answer about one command say nothing to another machine.
var travelling = map[string]string{
	"WARN_TTY_OVERRIDE":           "WARN_TTY_OVERRIDE",
	"GO_SOCKET_DECLINED":          "GO_SOCKET_DECLINED",
	"GO_PENDING_CONFIRMED":        "GO_PENDING_CONFIRMED",
	"TOLERATED_WARN_TTY_OVERRIDE": "WARN_TOLERATED",
}

// TravellingDecision is the verdict that a statement gives an approval, empty
// for one that stays on this machine: an answer about a dependency, or about
// another source than the default one, which a statement cannot name.
func TravellingDecision(row map[string]any) string {
	decision, _ := row["decision"].(string)
	if row["scope"] != nil || row["source"] != "implicit-default" {
		return ""
	}
	return travelling[decision]
}

// ValidClosureRecord reports whether an entry of closure_confirmed is exactly
// what safe writes under its key.
func ValidClosureRecord(key string, entry any) bool {
	row, ok := entry.(map[string]any)
	if ok {
		_, ok = localConfirmation(key, maps.Clone(row))
	}
	return ok
}

// approvedInstalls are the approvals the export states: those of a kind that
// travels, while they stand.
func approvedInstalls(raw json.RawMessage) []installAllowance {
	var all map[string]json.RawMessage
	if json.Unmarshal(raw, &all) != nil {
		return nil
	}
	var out []installAllowance
	for _, key := range slices.Sorted(maps.Keys(all)) {
		var rows []map[string]any
		if json.Unmarshal(all[key], &rows) != nil {
			continue
		}
		for _, row := range rows {
			allowed, stands := row["allowed"].(string)
			verdict := TravellingDecision(row)
			if !stands || allowed == "" || verdict == "" {
				continue
			}
			receipt, err := json.Marshal(map[string]any{
				"version": row["version"], "verdict": verdict, "source": row["source"], "first_allowed": allowed,
			})
			if err != nil {
				continue
			}
			if install, ok := installRow(key, receipt); ok {
				out = append(out, install)
			}
		}
	}
	return out
}
