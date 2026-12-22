package runconfig

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/jsonfile"
)

// EditRunner updates a private copy. The shell holds the link lock and
// publishes the copy only after checking the receipt and requested change.
func EditRunner(file, op, runner, value string) error {
	if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	cfg, err := Read(file)
	if err != nil {
		return err
	}
	if err := cfg.editRunner(op, runner, value); err != nil {
		return err
	}
	return jsonfile.WriteAtomic(file, cfg)
}

func validateRunnerEdit(op, runner, value string) error {
	switch op {
	case "save":
		if (runner != "npx" && runner != "bunx" && runner != "uvx") ||
			!strings.HasSuffix(value, ".original") || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return os.ErrInvalid
		}
	case "clear":
		if (runner != "npx" && runner != "bunx" && runner != "uvx" && runner != "pipx") || value != "" {
			return os.ErrInvalid
		}
	case "retire":
		if runner != "npx-volta" || value != "" {
			return os.ErrInvalid
		}
	default:
		return os.ErrInvalid
	}
	return nil
}

// VerifyRunnerEdit checks a private proposal independently of the writer.
// Check the requested field first, then compare everything else. In
// particular, deleting a key and setting it to null are distinct edits.
func VerifyRunnerEdit(original, proposal []byte, op, runner, value string) error {
	if err := validateRunnerEdit(op, runner, value); err != nil {
		return err
	}
	before, err := parseConfig(original)
	if err != nil {
		return err
	}
	after, err := parseConfig(proposal)
	if err != nil {
		return err
	}
	old, ok := before["runners"].(map[string]any)
	if !ok && before["runners"] != nil {
		return os.ErrInvalid
	}
	next, _ := after["runners"].(map[string]any)
	key := runner + "_real"
	got, present := next[key]
	switch op {
	case "save":
		if got != value {
			return os.ErrInvalid
		}
	case "clear":
		if !present || got != nil {
			return os.ErrInvalid
		}
	case "retire":
		if present {
			return os.ErrInvalid
		}
	}
	// Only save and clear can introduce the runners object.
	if old == nil && op != "retire" {
		before["runners"] = map[string]any{}
	}
	delete(old, key)
	delete(next, key)
	if !reflect.DeepEqual(before, after) {
		return os.ErrInvalid
	}
	return nil
}

func (cfg Config) editRunner(op, runner, value string) error {
	if err := validateRunnerEdit(op, runner, value); err != nil {
		return err
	}
	runners, ok := cfg["runners"].(map[string]any)
	if !ok {
		if cfg["runners"] != nil {
			return os.ErrInvalid
		}
		if op == "retire" {
			return nil
		}
		runners = make(map[string]any)
		cfg["runners"] = runners
	}
	key := runner + "_real"
	switch op {
	case "save":
		runners[key] = value
	case "clear":
		runners[key] = nil
	case "retire":
		if _, ok := runners[key]; !ok {
			return nil
		}
		delete(runners, key)
	}
	return nil
}

// EditSigners prepares the complete configuration from the locked snapshot.
// The runner checks the primary key before taking the writer lock.
func EditSigners(raw []byte, action, fingerprint string) (Config, error) {
	if (action != "add" && action != "remove") || !gpgstatus.ValidFingerprint(fingerprint) {
		return nil, os.ErrInvalid
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	keys, err := cfg.signerList()
	if err != nil {
		return nil, err
	}
	fingerprint = strings.ToUpper(fingerprint)
	if action == "add" {
		keys = append(keys, fingerprint)
		slices.Sort(keys)
		keys = slices.Compact(keys)
	} else {
		keys = slices.DeleteFunc(keys, func(key string) bool { return key == fingerprint })
	}
	follow, _ := cfg["follow"].(map[string]any)
	if follow == nil {
		follow = make(map[string]any)
		cfg["follow"] = follow
	}
	follow["signers"] = keys
	return cfg, nil
}
