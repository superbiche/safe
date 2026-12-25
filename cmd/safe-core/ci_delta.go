package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/laneredact"
)

const ciDeltaUsage = "safe-core: usage: safe-core ci-delta --base <lockfile> --head <lockfile> --evaluated-at <YYYY-MM-DDTHH:MM:SSZ> [--format auto|npm|composer] [--evidence <evidence.json>] [--registry-host <host>]... [--base-status compared|missing|failed|inapplicable]"

type ciDeltaCLI struct {
	basePath      string
	headPath      string
	evaluatedAt   string
	format        string
	evidencePath  string
	baseStatus    string
	registryHosts []string
}

func ciDelta(args []string, stdout, stderr io.Writer) int {
	cfg, ok := parseCIDeltaArgs(args)
	if !ok {
		fmt.Fprintln(stderr, ciDeltaUsage)
		return 2
	}

	opts := cidelta.Options{
		BaseStatus:    cfg.baseStatus,
		EvaluatedAt:   cfg.evaluatedAt,
		Format:        cfg.format,
		RegistryHosts: cfg.registryHosts,
	}

	if cfg.basePath != "" {
		raw, err := os.ReadFile(cfg.basePath)
		if err != nil {
			writeRedactedErr(stderr, "safe-core: ci-delta: read base: %v", err)
			return 3
		}
		opts.BaseBytes = raw
		opts.BaseProvided = true
	}

	if cfg.headPath != "" {
		raw, err := os.ReadFile(cfg.headPath)
		if err != nil {
			writeRedactedErr(stderr, "safe-core: ci-delta: read head: %v", err)
			return 3
		}
		opts.HeadBytes = raw
		opts.HeadProvided = true
	}

	if cfg.evidencePath != "" {
		raw, err := os.ReadFile(cfg.evidencePath)
		if err != nil {
			writeRedactedErr(stderr, "safe-core: ci-delta: read evidence: %v", err)
			return 3
		}
		ev, err := cidelta.ParseEvidence(raw)
		if err != nil {
			writeRedactedErr(stderr, "safe-core: ci-delta: %v", err)
			return 3
		}
		opts.Evidence = &ev
		opts.EvidenceProvided = true
	}

	report, err := cidelta.Observe(opts)
	if err != nil {
		writeRedactedErr(stderr, "safe-core: ci-delta: %v", err)
		return 2
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(report); err != nil {
		writeRedactedErr(stderr, "safe-core: ci-delta: write JSON: %v", err)
		return 3
	}
	return 0
}

func parseCIDeltaArgs(args []string) (ciDeltaCLI, bool) {
	cfg := ciDeltaCLI{
		format:     cidelta.FormatAuto,
		baseStatus: cidelta.BaseStatusCompared,
	}
	seen := map[string]bool{}
	setOnce := func(name string, dst *string, val string) bool {
		if seen[name] || val == "" {
			return false
		}
		seen[name] = true
		*dst = val
		return true
	}

	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--base", strings.HasPrefix(args[i], "--base="):
			val, ok := flagValue(args, &i, "--base=")
			if !ok || !setOnce("base", &cfg.basePath, val) {
				return ciDeltaCLI{}, false
			}
		case args[i] == "--head", strings.HasPrefix(args[i], "--head="):
			val, ok := flagValue(args, &i, "--head=")
			if !ok || !setOnce("head", &cfg.headPath, val) {
				return ciDeltaCLI{}, false
			}
		case args[i] == "--evaluated-at", strings.HasPrefix(args[i], "--evaluated-at="):
			val, ok := flagValue(args, &i, "--evaluated-at=")
			if !ok || !setOnce("evaluated-at", &cfg.evaluatedAt, val) {
				return ciDeltaCLI{}, false
			}
		case args[i] == "--format", strings.HasPrefix(args[i], "--format="):
			val, ok := flagValue(args, &i, "--format=")
			if !ok || !setOnce("format", &cfg.format, val) {
				return ciDeltaCLI{}, false
			}
		case args[i] == "--evidence", strings.HasPrefix(args[i], "--evidence="):
			val, ok := flagValue(args, &i, "--evidence=")
			if !ok || !setOnce("evidence", &cfg.evidencePath, val) {
				return ciDeltaCLI{}, false
			}
		case args[i] == "--base-status", strings.HasPrefix(args[i], "--base-status="):
			val, ok := flagValue(args, &i, "--base-status=")
			if !ok || !setOnce("base-status", &cfg.baseStatus, val) {
				return ciDeltaCLI{}, false
			}
		case args[i] == "--registry-host", strings.HasPrefix(args[i], "--registry-host="):
			val, ok := flagValue(args, &i, "--registry-host=")
			if !ok {
				return ciDeltaCLI{}, false
			}
			cfg.registryHosts = append(cfg.registryHosts, val)
		default:
			return ciDeltaCLI{}, false
		}
	}

	if cfg.evaluatedAt == "" {
		return ciDeltaCLI{}, false
	}
	if _, err := cidelta.ParseUTCInstant(cfg.evaluatedAt); err != nil {
		return ciDeltaCLI{}, false
	}
	switch cfg.format {
	case cidelta.FormatAuto, cidelta.EcosystemNPM, cidelta.EcosystemComposer:
	default:
		return ciDeltaCLI{}, false
	}
	switch cfg.baseStatus {
	case cidelta.BaseStatusCompared:
		if cfg.basePath == "" || cfg.headPath == "" {
			return ciDeltaCLI{}, false
		}
	case cidelta.BaseStatusMissing, cidelta.BaseStatusFailed, cidelta.BaseStatusInapplicable:
	default:
		return ciDeltaCLI{}, false
	}
	return cfg, true
}

func writeRedactedErr(w io.Writer, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(w, string(laneredact.Redact([]byte(msg))))
}

// flagValue reads either form of an option with a value (`--flag value` or
// `--flag=value`) and moves the cursor past a value of its own.
func flagValue(args []string, i *int, prefix string) (string, bool) {
	if value, valued := strings.CutPrefix(args[*i], prefix); valued {
		return value, value != ""
	}
	if *i+1 >= len(args) || args[*i+1] == "" {
		return "", false
	}
	*i++
	return args[*i], true
}
