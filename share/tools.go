package share

import (
	"errors"
	"strings"
)

// Tool is one row of share/tools.list, which says what each column means.
type Tool struct{ Name, Class, Package, Debian, When, Feature string }

var toolRows = func() []Tool {
	rows, err := parseTools(tools)
	if err != nil {
		panic("share/tools.list: " + err.Error()) // built into the binary, and tested
	}
	return rows
}()

// Tools is what safe runs, in the order of the list.
func Tools() []Tool { return toolRows }

func parseTools(list string) ([]Tool, error) {
	var rows []Tool
	seen := map[string]bool{}
	for line := range strings.Lines(list) {
		line = strings.TrimSuffix(line, "\n")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 6 || strings.Contains(f[0], "/") || seen[f[0]] {
			return nil, errors.New("not a row of its own, or not six columns: " + line)
		}
		for _, field := range f {
			if field == "" {
				return nil, errors.New("an empty column: " + line)
			}
		}
		seen[f[0]] = true
		switch f[1] {
		case "plain", "project", "delegate", "probed":
		default:
			return nil, errors.New("no such class: " + line)
		}
		if f[4] != "start" && f[4] != "use" {
			return nil, errors.New("needed neither at the start nor in use: " + line)
		}
		rows = append(rows, Tool{f[0], f[1], f[2], f[3], f[4], f[5]})
	}
	if rows == nil {
		return nil, errors.New("no row")
	}
	return rows, nil
}
