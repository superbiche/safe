package misegate

import (
	"encoding/json"
	"path/filepath"
	"strings"
)

// configs are the configuration files mise loads for the command, read once.
func (r *run) configs() ([]string, error) {
	if r.configsRead {
		return r.configPaths, nil
	}
	out, err := r.mise("config", "ls", "--json")
	if err != nil {
		return nil, err
	}
	paths, err := parseConfigs(out)
	if err != nil {
		return nil, err
	}
	r.configPaths, r.configsRead = paths, true
	return paths, nil
}

func parseConfigs(raw []byte) ([]string, error) {
	var entries []json.RawMessage
	if kind(raw) != '[' || json.Unmarshal(raw, &entries) != nil {
		return nil, errSchema
	}
	var paths []string
	for _, entry := range entries {
		members, err := object(entry)
		if err != nil {
			return nil, err
		}
		path := ""
		for _, m := range members {
			if m.key == "path" && (kind(m.value) != '"' || json.Unmarshal(m.value, &path) != nil) {
				return nil, errSchema
			}
		}
		if path == "" {
			return nil, errSchema
		}
		paths = append(paths, path)
	}
	return paths, nil
}

// table is one table of a configuration file, as mise prints it, "" when the
// file has none. The other kinds of file (.tool-versions, .nvmrc) only name
// tools.
//
// mise fails in the same way for a table that is not there and for a file it
// cannot read, so the whole file is asked for first.
func (r *run) table(path, key string) (string, error) {
	if filepath.Ext(path) != ".toml" {
		return "", nil
	}
	whole, asked := r.files[path]
	if !asked {
		out, err := r.mise("config", "get", "-f", path)
		if err != nil {
			return "", err
		}
		whole = string(out)
		if r.files == nil {
			r.files = map[string]string{}
		}
		r.files[path] = whole
	}
	// A key can be written with escapes; then only mise can tell.
	word := key[strings.LastIndex(key, ".")+1:]
	if !strings.Contains(whole, word) && !strings.Contains(whole, `\`) {
		return "", nil
	}
	out, err := r.mise("config", "get", "-f", path, key)
	if err != nil {
		return "", nil
	}
	return string(out), nil
}
