package runhistory

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
)

// ProjectList preserves the runner's two layers of escaping: a JSON path
// inside a TSV cell. The store owns identity checks and display order.
func ProjectList(store projectlane.OneShotStore) (string, error) {
	rows, err := store.List()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	widths := []int{60, 26}
	tableRow(&b, widths, "PROJECT", "ADDED", "STATE")
	for _, row := range rows {
		path := ProjectPath(row.Path)
		// Keep even a damaged timestamp in its own cell, out of the NUL framing.
		added := strings.ReplaceAll(tsv.Replace(row.Added), "\x00", "\\u0000")
		tableRow(&b, widths, tsv.Replace(path), added, row.State)
	}
	return b.String(), nil
}

// ProjectPath quotes paths identically in the list, commit notice and audit log.
func ProjectPath(path string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(path)
	return jqJSON.Replace(strings.TrimSuffix(buf.String(), "\n"))
}
