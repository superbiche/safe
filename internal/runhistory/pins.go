package runhistory

import (
	"encoding/json"
	"os"
	"strings"
	"time"
)

// ReviewPins reads the entire store before the first audit. A damaged
// entry stays visible as unknown without hiding its neighbors.
func ReviewPins(path string, now time.Time) ([]Entry, error) {
	d, err := packages(path, false)
	if err != nil {
		return nil, err
	}
	var rows []Entry
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		var raw any
		if err != nil || !ok || d.Decode(&raw) != nil {
			return nil, os.ErrInvalid
		}
		pin, _ := raw.(map[string]any)
		version, _ := pin["version"].(string)
		eco, _ := pin["ecosystem"].(string)
		added, _ := pin["added"].(string)
		if pin["ecosystem"] == nil || pin["ecosystem"] == false {
			eco = "npm"
		}
		valid := name != "" && version != "" && eco != "" && !strings.HasPrefix(name, "-")
		for _, s := range []string{name, version, eco, added} {
			if strings.ContainsAny(s, "\x00\r\n\t") {
				return nil, os.ErrInvalid
			}
		}
		if name == "" {
			name = "(invalid)"
		}
		if version == "" {
			version = "?"
		}
		e := Entry{Name: name, Version: version, Ecosystem: eco, Added: added, AgeDays: -1,
			Status: "unknown", Audit: AuditResult{Exit: -1, Causes: json.RawMessage("[]")}}
		if valid {
			e.Status = "unaudited"
		}
		stamp, err := time.ParseInLocation(time.DateOnly, added, now.Location())
		if err != nil {
			stamp, err = time.Parse(time.RFC3339, added)
		}
		if err == nil {
			e.AgeDays = (now.Unix() - stamp.Unix()) / 86400
		}
		rows = append(rows, e)
	}
	return rows, nil
}
