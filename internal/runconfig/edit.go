package runconfig

import (
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/gpgstatus"

	"github.com/superbiche/safe/internal/jsonfile"
)

// EditRunner records or forgets the real program of a runner name in the run
// configuration. The caller holds the lock of the file.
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
	if !slices.Contains(linkNames, runner) {
		return os.ErrInvalid
	}
	switch op {
	case "save":
		if !strings.HasSuffix(value, ".original") || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return os.ErrInvalid
		}
	case "clear":
		if value != "" {
			return os.ErrInvalid
		}
	default:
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
		runners = make(map[string]any)
		cfg["runners"] = runners
	}
	key := runner + "_real"
	switch op {
	case "save":
		runners[key] = value
	case "clear":
		runners[key] = nil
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
