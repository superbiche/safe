package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runstore"
)

// Bind only original arguments. In particular --ecosystem consumes its
// following word even if that word looks like another switch.
func hostAddOptions(args []string) (string, bool, bool) {
	roles, ok := runcli.TrustOptions("host-allow:add", args)
	if !ok {
		return "", false, false
	}
	eco, accept := "npm", false
	for _, role := range roles {
		switch role {
		case "--accept-block":
			accept = true
		case "--ecosystem":
			eco = args[1]
			args = args[1:]
		case "--ecosystem=":
			eco = strings.TrimPrefix(args[0], role)
		default:
			return "", false, false
		}
		args = args[1:]
	}
	return eco, accept, true
}

func confirmHostBlock(registry, target, name, version string, code int, raw []byte, tty io.Reader, prompt, display io.Writer) ([]string, error) {
	if code == 127 {
		return nil, errors.New("--accept-block needs safe audit to name the advisories it accepts (safe-audit not found)")
	}
	if code != 20 {
		return nil, fmt.Errorf("--accept-block: safe audit did not return BLOCK for %s (exit %d) — nothing to accept; without a BLOCK use host-allow add without --accept-block", target, code)
	}
	ids, err := runstore.BlockingAdvisories(raw, registry, name, version)
	if err != nil {
		if errors.Is(err, runstore.ErrNotAdvisory) {
			return nil, errors.New("--accept-block requires valid advisory IDs alone; malware, supply-chain and blocklist overrides are never recorded")
		}
		return nil, fmt.Errorf("--accept-block: cannot confirm one exact BLOCK for %s; inspect the audit and retry", target)
	}
	warning := runWarning + "safe audit reported BLOCK for " + target + ": critical advisories " + strings.Join(ids, ", ") + "\n" +
		runWarning + "  inspect: safe audit package-audit " + target + " --ecosystem " + registry + "\n" +
		runWarning + "  recording accepts exactly these advisories for this exact version; the install gate asks again if another one appears, and signed exports carry the override to followed hosts\n"
	question := runWarning + "type " + target + " to accept them: "
	for _, w := range []struct {
		out  io.Writer
		text string
	}{{display, warning}, {prompt, question}} {
		if n, err := io.WriteString(w.out, w.text); err != nil || n != len(w.text) {
			return nil, errors.New("cannot display the advisory confirmation; retry at an operator terminal")
		}
	}
	// Consume this line even on a mismatch. Do not buffer input from a
	// later prompt, or leave part of a mistyped answer in the terminal.
	var b [1]byte
	matched := true
	for i := 0; ; i++ {
		if n, err := tty.Read(b[:]); n != 1 || err != nil {
			break
		}
		if b[0] == '\n' {
			if matched && i == len(target) {
				return ids, nil
			}
			break
		}
		if i >= len(target) || b[0] != target[i] {
			matched = false
		}
	}
	return nil, fmt.Errorf("aborted (typed text did not match %s)", target)
}
