package gate

import (
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// cargoValue are the options of "cargo install" that take a value.
var cargoValue = words(`--version --vers --index --registry --git --branch --tag --rev --path --root --message-format --color --config --bin
	--example --features -F --jobs -j --profile --target --target-dir --manifest-path --lockfile-path -Z -C`)

func cargo(g *Gate, args []string) int {
	if code := g.cargoCheck(args); code != 0 {
		return code
	}
	return g.Exec("cargo", args...)
}

func (g *Gate) cargoCheck(args []string) int {
	if len(args) > 0 && strings.HasPrefix(args[0], "+") {
		// The toolchain, for rustup.
		args = args[1:]
	}
	_, after, code := g.Route("cargo", args)
	if code != 0 {
		return code
	}
	g.Selectors = ReadSelectors("cargo", args)
	switch g.Subcommand {
	case "build", "b", "check", "c", "test", "t", "update":
		there := g
		if manifest, ok := optionValue(after, "--manifest-path"); ok && manifest != "" {
			there = g.at(filepath.Dir(manifest))
		}
		if there.Exists("Cargo.lock", "Cargo.toml") {
			return there.ScanProject()
		}
	case "install":
		if _, ok := optionValue(args, "--path", "--git"); ok {
			return 0
		}
		if _, ok := optionValue(args, "--config"); ok {
			// It can set any key of cargo's configuration, the replacement of
			// a source among them, which the audit cannot see.
			return g.refuse(host.Policy, "safe: BLOCKED cargo install — --config can redirect the install source ([source] replacement, registry.default) in ways safe cannot audit; put persistent configuration in a config.toml and drop --config, then retry; details: safe explain")
		}
		crates := operands(after, cargoValue)
		// One version for every crate of the command.
		if version, ok := optionValue(after, "--version", "--vers"); ok && version != "" {
			for i := range crates {
				crates[i] += "@" + version
			}
		}
		return g.CheckMany("cargo", crates...)
	}
	return 0
}

// optionValue is the value of an option among args, the last one given, up to
// "--". An option without one has an empty value.
func optionValue(args []string, names ...string) (value string, given bool) {
	for i, word := range args {
		if word == "--" {
			break
		}
		for _, name := range names {
			if attached, ok := strings.CutPrefix(word, name+"="); ok {
				value, given = attached, true
			} else if word == name {
				value, given = "", true
				if i+1 < len(args) {
					value = args[i+1]
				}
			}
		}
	}
	return value, given
}
