package runconfig

import (
	"os"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/jsonfile"
)

// EditRunner updates a private copy. The shell holds the link lock and
// publishes the copy only after checking the receipt and requested change.
func EditRunner(file, op, runner, value string) error {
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
	if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	cfg, err := Read(file)
	if err != nil {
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
	return jsonfile.WriteAtomic(file, cfg)
}
