package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/npm"
)

// The readings of doctor that start the operator's version manager run in a
// process of their own, which doctor ends when it takes too long.
const (
	laneProbe  = "--lane-readiness-probe" // with the scratch directory doctor removes
	trustProbe = "--manager-trust-probe"
)

func printReading(h *host.Host, reading any) int {
	raw, err := json.Marshal(reading)
	if err != nil {
		return fail(h, "doctor: %v", err)
	}
	fmt.Fprintf(h.Stdout, "%s\n", raw)
	return 0
}

func probeLane(g *gate.Gate, args []string) int {
	if len(args) != 1 {
		return fail(g.Host, "usage: safe doctor %s <scratch directory>", laneProbe)
	}
	g.Host.UseScratch(args[0])
	return printReading(g.Host, npm.Ready(g))
}

// trustOf reads whether the version manager answers its own questions, and
// which directories' configuration it trusts. The manager's own answer is the
// only truth, and what cannot be read is said to be unread, never untrusted.
func trustOf(ctx context.Context, g *gate.Gate) managerTrust {
	unread := func(state, path, why string) managerTrust {
		trust := managerTrust{Manager: state, Reason: &why}
		if path != "" {
			trust.ManagerPath = &path
		}
		return trust
	}
	manager, found, refusal := g.FindManager()
	switch {
	case refusal != nil && refusal.Unread != "":
		return unread("unknown", refusal.Unread, "this file could not be read to check whether it is safe's own wrapper, so it was not started")
	case refusal != nil:
		return unread("relative", "", refusal.Reason+", so it was not started")
	case !found:
		return managerTrust{Manager: "absent"}
	}
	yes, err := askManager(ctx, g, manager, "yes")
	if err == nil && yes != "true" && yes != "false" {
		err = errors.New("its answer to `mise settings get yes` is neither true nor false")
	}
	if err != nil {
		return unread("found", manager, err.Error())
	}
	answer, err := askManager(ctx, g, manager, "trusted_config_paths")
	if err != nil {
		return unread("found", manager, err.Error())
	}
	paths, ok := tomlStrings(answer)
	if !ok {
		return unread("found", manager, "its answer to `mise settings get trusted_config_paths` is not a list of strings")
	}
	// The manager takes a variable that is not empty over its own files.
	source := func(variable string) string {
		if g.Host.Caller.Get(variable) != "" {
			return variable
		}
		return "settings"
	}
	accepts := yes == "true"
	trust := managerTrust{Manager: "found", ManagerPath: &manager, Read: true, Yes: &accepts, Trusted: []trustedPath{}}
	if accepts {
		from := source("MISE_YES")
		trust.YesFrom = &from
	}
	for _, path := range paths {
		trust.Trusted = append(trust.Trusted, trustedPath{path, source("MISE_TRUSTED_CONFIG_PATHS")})
	}
	return trust
}

const longestAnswer = 65536

// askManager is one setting of the version manager, asked from / so that no
// file of a project is in the answer.
func askManager(ctx context.Context, g *gate.Gate, manager, setting string) (string, error) {
	cmd := g.Host.AsCaller(ctx, manager, "settings", "get", setting)
	cmd.Dir = "/"
	var answer capped
	cmd.Stdout = &answer
	err := cmd.Run()
	if answer.full {
		return "", fmt.Errorf("its answer to `mise settings get %s` is longer than %d bytes", setting, longestAnswer)
	}
	if err != nil {
		return "", fmt.Errorf("`mise settings get %s` failed (exit %d)", setting, host.ExitCode(err))
	}
	return strings.TrimRight(answer.text.String(), "\n"), nil
}

// capped refuses what comes after the longest answer, which ends the program
// that writes it.
type capped struct {
	text strings.Builder
	full bool
}

func (c *capped) Write(raw []byte) (int, error) {
	if c.text.Len()+len(raw) > longestAnswer {
		c.full = true
		return 0, errors.New("too long")
	}
	return c.text.Write(raw)
}

// tomlStrings reads a list of strings as the version manager prints one: TOML
// strings of any of the four kinds, separated by ", ". Anything else is not
// read: a path that is nearly right is another path.
func tomlStrings(text string) (list []string, ok bool) {
	rest, open := strings.CutPrefix(text, "[")
	rest, closed := strings.CutSuffix(rest, "]")
	if !open || !closed || !utf8.ValidString(rest) {
		return nil, false
	}
	for rest != "" {
		if len(list) > 0 {
			if rest, ok = strings.CutPrefix(rest, ", "); !ok {
				return nil, false
			}
		}
		var word string
		if word, rest, ok = tomlString(rest); !ok {
			return nil, false
		}
		list = append(list, word)
	}
	return list, true
}

func tomlString(text string) (word, rest string, ok bool) {
	if text == "" || text[0] != '"' && text[0] != '\'' {
		return "", "", false
	}
	quote := text[:1]
	long := strings.HasPrefix(text, strings.Repeat(quote, 3))
	if long {
		// A line break right after the quotes is not part of the string.
		text = strings.TrimPrefix(text[3:], "\n")
	} else {
		text = text[1:]
	}
	var out strings.Builder
	for text != "" {
		c := text[0]
		switch {
		case text[:1] == quote && !long:
			return out.String(), text[1:], true
		case text[:1] == quote:
			// Up to two quotes belong to the string, and so do up to two before
			// the three that end it.
			run := len(text) - len(strings.TrimLeft(text, quote))
			if run > 5 {
				return "", "", false
			}
			if run >= 3 {
				out.WriteString(text[:run-3])
				return out.String(), text[run:], true
			}
			out.WriteString(text[:run])
			text = text[run:]
			continue
		case c == '\\' && quote == `"`:
			// The escapes JSON has too. Go reads them as TOML does.
			if len(text) < 2 || !strings.ContainsRune(`"\btnfru`, rune(text[1])) {
				return "", "", false
			}
			if text[1] == '"' {
				out.WriteByte('"')
				text = text[2:]
				continue
			}
			char, _, tail, err := strconv.UnquoteChar(text, '"')
			if err != nil {
				return "", "", false
			}
			out.WriteRune(char)
			text = tail
			continue
		case c < ' ' && c != '\t' && (c != '\n' || !long), c == 0x7f:
			return "", "", false
		}
		out.WriteByte(c)
		text = text[1:]
	}
	return "", "", false
}
