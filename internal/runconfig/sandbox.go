package runconfig

import (
	"encoding/json"
	"os"
	"time"
	"unicode/utf8"
)

// Sandbox membership is by exact name, across versions. A missing file
// under --no-init is a miss. An unreadable file is never a grant.
func SandboxKnown(file, name string) (bool, error) {
	if _, err := os.Lstat(file); os.IsNotExist(err) {
		return false, nil
	}
	cfg, err := Read(file)
	if err != nil {
		return false, err
	}
	_, row, err := sandboxRow(cfg, name)
	return row != nil, err
}

func sandboxRow(cfg Config, name string) (map[string]any, map[string]any, error) {
	if name == "" || !utf8.ValidString(name) {
		return nil, nil, os.ErrInvalid
	}
	packages, ok := cfg["packages"].(map[string]any)
	if !ok {
		return nil, nil, os.ErrInvalid
	}
	v := packages[name]
	if v == nil || v == false {
		return packages, nil, nil
	}
	row, ok := v.(map[string]any)
	if !ok {
		return nil, nil, os.ErrInvalid
	}
	return packages, row, nil
}

// SandboxUse prepares a new snapshot under the caller's lock. Only an
// explicit remember can add a missing name. Never resurrect a removed
// entry on a refresh after an earlier lookup.
func SandboxUse(file, name, version, day string, remember bool) (Config, error) {
	cfg, err := Read(file)
	if err != nil {
		return nil, err
	}
	return sandboxUse(cfg, name, version, day, remember)
}

// SandboxUseSnapshot edits exactly the bytes the publisher will compare.
func SandboxUseSnapshot(raw []byte, name, version, day string, remember bool) (Config, error) {
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	return sandboxUse(cfg, name, version, day, remember)
}

func sandboxUse(cfg Config, name, version, day string, remember bool) (Config, error) {
	if !utf8.ValidString(version) {
		return nil, os.ErrInvalid
	}
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return nil, err
	}
	packages, row, err := sandboxRow(cfg, name)
	if err != nil {
		return nil, err
	}
	if !remember && row == nil {
		return nil, os.ErrNotExist
	}
	var count int64
	if v := row["times_used"]; v != nil && v != false {
		n, ok := v.(json.Number)
		if !ok {
			return nil, os.ErrInvalid
		}
		count, err = n.Int64()
		// Keep the increment exact in jq as well as Go.
		if err != nil || count < 0 || count >= 1<<53-1 {
			return nil, os.ErrInvalid
		}
	}
	packages[name] = map[string]any{"last_version": version, "last_used": day, "times_used": count + 1}
	return cfg, nil
}
