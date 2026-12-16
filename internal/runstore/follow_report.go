package runstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

// A report compares one origin's published sets, independently of whether
// the two ledger documents have the same object key order.
type followSets struct {
	overrides map[string][]string
	installed []string
	closures  map[string]any
}

func reportSets(raw []byte, origin string, preview bool) (followSets, error) {
	var sets followSets
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) {
		return sets, errLedger
	}
	var origins map[string]json.RawMessage
	if json.Unmarshal(doc["origins"], &origins) != nil || origins == nil {
		return sets, errLedger
	}
	var row map[string]json.RawMessage
	if v, ok := origins[origin]; ok && (json.Unmarshal(v, &row) != nil || row == nil) {
		return sets, errLedger
	}
	sets.closures = map[string]any{}
	if v := row["closure_allowances"]; !absent(v) {
		d := json.NewDecoder(bytes.NewReader(v))
		d.UseNumber()
		if d.Decode(&sets.closures) != nil {
			return sets, errLedger
		}
	}
	if preview {
		sets.installed = []string{}
		if v := row["installed"]; !absent(v) && json.Unmarshal(v, &sets.installed) != nil {
			return sets, errLedger
		}
		if v := row["block_overrides"]; !absent(v) && json.Unmarshal(v, &sets.overrides) != nil {
			return sets, errLedger
		}
	}
	return sets, nil
}

// FollowReport renders only changed sets. Post-publication output is limited
// to closure confirmations. An equal count can still describe a changed set.
func FollowReport(origin string, before, after []byte, preview bool) (string, error) {
	if !signedHost.MatchString(origin) {
		return "", errLedger
	}
	old, err := reportSets(before, origin, preview)
	if err != nil {
		return "", err
	}
	cur, err := reportSets(after, origin, preview)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	if preview {
		keys := slices.AppendSeq(slices.Collect(maps.Keys(old.overrides)), maps.Keys(cur.overrides))
		slices.Sort(keys)
		for _, key := range slices.Compact(keys) {
			ids := cur.overrides[key]
			if reflect.DeepEqual(old.overrides[key], ids) {
				continue
			}
			if ids == nil {
				fmt.Fprintf(&out, "  would-drop-block-override %s from %s\n", key, origin)
			} else {
				fmt.Fprintf(&out, "  would-set-block-override %s from %s: %s\n", key, origin, strings.Join(ids, ","))
			}
		}
		if !slices.Equal(old.installed, cur.installed) {
			fmt.Fprintf(&out, "  would-follow-installs from %s: %d allowance(s) (%d before)\n", origin, len(cur.installed), len(old.installed))
		}
	}
	if !reflect.DeepEqual(old.closures, cur.closures) {
		if preview {
			fmt.Fprintf(&out, "  would-follow-closure-confirmations from %s: %d closure confirmation(s)", origin, len(cur.closures))
		} else {
			fmt.Fprintf(&out, "followed %d closure confirmation(s) from %s", len(cur.closures), origin)
		}
		fmt.Fprintf(&out, " (%d before; used by the project lane only)\n", len(old.closures))
	}
	if strings.IndexByte(out.String(), 0) >= 0 {
		return "", errLedger
	}
	return out.String(), nil
}
