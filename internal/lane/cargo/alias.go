//go:build linux

package cargo

import (
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/tomlread"
)

// Expanded gives a tool the command that cargo makes of an alias, so that
// "cargo i evil" is a "cargo install evil" for every gate behind it. What an
// alias names cannot change between the judgement and cargo then either.
func Expanded(tool gate.Tool) gate.Tool {
	return func(g *gate.Gate, args []string) int { return tool(g, expand(g, args)) }
}

func expand(g *gate.Gate, args []string) []string {
	var seen []string
	for {
		l := readLine(args)
		if l.word == "" || slices.Contains(builtin, l.word) || slices.Contains(seen, l.word) {
			return args // cargo reports an alias that leads to itself
		}
		alias := aliasOf(g, l)
		if len(alias) == 0 {
			return args
		}
		seen = append(seen, l.word)
		args = slices.Concat(l.before, alias, l.after)
	}
}

// aliasOf are the words of an alias, from the places cargo reads, the first
// one that has it: the command line, the environment, the configuration files.
func aliasOf(g *gate.Gate, l line) []string {
	dir := g.Path(".")
	if l.dir != "" {
		dir = g.Path(l.dir)
	}
	for i := len(l.shared) - 2; i >= 0; i -= 2 {
		if l.shared[i] != "--config" {
			continue
		}
		raw, err := os.ReadFile(join(dir, l.shared[i+1]))
		if err != nil {
			raw = []byte(l.shared[i+1])
		}
		if found := aliasIn(raw, l.word); len(found) > 0 {
			return found
		}
	}
	if set := g.Host.Caller.Get("CARGO_ALIAS_" + strings.ToUpper(strings.ReplaceAll(l.word, "-", "_"))); set != "" {
		return strings.Fields(set)
	}
	home := homeOf(g, dir)
	physicalDir, err := physical(dir)
	if err != nil {
		return nil
	}
	for _, file := range append(configsOf(physicalDir, home), configIn(home)) {
		if raw, err := os.ReadFile(file); err == nil {
			if found := aliasIn(raw, l.word); len(found) > 0 {
				return found
			}
		}
	}
	return nil
}

func aliasIn(raw []byte, name string) []string {
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return nil
	}
	aliases := doc.Table("alias")
	if text := aliases.Text(name); text != "" {
		return strings.Fields(text)
	}
	list, _ := aliases.Strings(name)
	return list
}
