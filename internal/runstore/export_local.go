package runstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
)

var ErrClosureShape = errors.New("closure_confirmed is not an object")

// ClosureSkips separates safe-to-display npm keys from arbitrary store text.
// The caller must still redact credentials in printable keys.
type ClosureSkips struct {
	Keys   []string
	Hidden int
}

// LocalHostExport applies the record-installed rules to the same snapshot used
// for install allowances. The shell protocol supplies its own selection instead.
func LocalHostExport(day string, host, known []byte, lane bool) ([]byte, ClosureSkips, error) {
	var skipped ClosureSkips
	body, err := buildHostExport(day, host, known, func(raw json.RawMessage) ([]closureAllowance, error) {
		if !lane || len(raw) == 0 || string(raw) == "null" {
			return []closureAllowance{}, nil
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if t, err := d.Token(); err != nil || t != json.Delim('{') {
			return nil, ErrClosureShape
		}
		rows := []closureAllowance{}
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			var value any
			if err != nil || !ok || d.Decode(&value) != nil {
				return nil, errInvalid
			}
			row, _ := value.(map[string]any)
			if c, ok := localConfirmation(key, row); ok {
				rows = append(rows, c)
			} else if printableClosureKey(key) {
				skipped.Keys = append(skipped.Keys, key)
			} else {
				skipped.Hidden++
			}
		}
		return rows, nil
	})
	return body, skipped, err
}

func printableClosureKey(key string) bool {
	name, ok := strings.CutPrefix(key, "npm:")
	i := strings.LastIndexByte(name, '@')
	return ok && i > 0 && projectlane.ValidClosureName(name[:i]) && projectlane.ExactClosureVersion(name[i+1:])
}

// GNU date -Iseconds can represent leap seconds and offsets up to 24:59.
// Validate the actual calendar dates separately from the time grammar.
var localStamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:([0-5][0-9]|60)[+-]([01][0-9]|2[0-4]):[0-5][0-9]$`)

func localDay(s string) bool {
	t, err := time.Parse(time.DateOnly, s)
	return err == nil && t.Year() >= 1000
}

func localConfirmation(key string, row map[string]any) (closureAllowance, bool) {
	id, ok := closureIdentity(row)
	stamp, _ := row["first_allowed"].(string)
	last, _ := row["last_used"].(string)
	if !ok || len(row) != 8 || row["source"] != "implicit-default" || key != "npm:"+id.Name+"@"+id.Version ||
		!localStamp.MatchString(stamp) || !localDay(stamp[:10]) || !localDay(last) {
		return closureAllowance{}, false
	}
	// Reuse the follower's shape and advisory checks. Local records also
	// require the original sorted order emitted by record-installed.
	delete(row, "source")
	delete(row, "first_allowed")
	delete(row, "last_used")
	row["allowed"] = stamp
	var c confirmation
	if closureReason(row, id, &c) != "" {
		return closureAllowance{}, false
	}
	for i, v := range row["advisories"].([]any) {
		if c.Advisories[i] != v {
			return closureAllowance{}, false
		}
	}
	return closureAllowance{id, c.Advisories, c.Wait, stamp}, true
}
