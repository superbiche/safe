package gate

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// cargoValue are the options of "cargo install" that take a value.
var cargoValue = words(`--version --vers --index --registry --git --branch --tag --rev --path --root --message-format --color --config --bin
	--example --features -F --jobs -j --profile --target --target-dir --manifest-path --lockfile-path -Z -C`)

func cargo(g *Gate, args []string) int {
	rewritten, code := g.cargoCheckRewrite(args)
	if code != 0 {
		return code
	}
	return g.Exec("cargo", rewritten...)
}

func (g *Gate) cargoCheck(args []string) int {
	_, code := g.cargoCheckRewrite(args)
	return code
}

func (g *Gate) cargoCheckRewrite(args []string) ([]string, int) {
	outArgs := slices.Clone(args)
	scan := outArgs
	if len(scan) > 0 && strings.HasPrefix(scan[0], "+") {
		// The toolchain, for rustup.
		scan = scan[1:]
	}
	_, after, code := g.Route("cargo", scan)
	if code != 0 {
		return nil, code
	}
	g.Selectors = ReadSelectors("cargo", scan)
	switch g.Subcommand {
	case "build", "b", "check", "c", "test", "t", "update":
		there := g
		if manifest, ok := optionValue(after, "--manifest-path"); ok && manifest != "" {
			there = g.at(filepath.Dir(manifest))
		}
		if there.Exists("Cargo.lock", "Cargo.toml") {
			return outArgs, there.ScanProject()
		}
	case "install":
		if _, ok := optionValue(scan, "--path", "--git"); ok {
			return outArgs, 0
		}
		if _, ok := optionValue(scan, "--config"); ok {
			// It can set any key of cargo's configuration, the replacement of
			// a source among them, which the audit cannot see.
			return nil, g.refuse(host.Policy, "safe: BLOCKED cargo install — --config can redirect the install source ([source] replacement, registry.default) in ways safe cannot audit; put persistent configuration in a config.toml and drop --config, then retry; details: safe explain")
		}
		_, hasVer := optionValue(after, "--version", "--vers")
		if !hasVer {
			for _, pos := range operandIndices(after, cargoValue) {
				word := after[pos]
				name, ok := strings.CutSuffix(word, "@latest")
				if !ok || name == "" || strings.ContainsAny(name, ":/@") {
					continue
				}
				out := g.TranslateLatest(LatestRequest{
					Ecosystem: "rust", Name: name, OrigSpec: word, Command: "cargo install", PinSep: "@",
				})
				if out.Code != 0 {
					return nil, out.Code
				}
				if out.Translated {
					after[pos] = name + "@" + out.Version
				}
			}
		}
		crates := operands(after, cargoValue)
		// One version for every crate of the command.
		if version, ok := optionValue(after, "--version", "--vers"); ok && version != "" {
			for i := range crates {
				crates[i] += "@" + version
			}
		}
		return outArgs, g.CheckMany("cargo", crates...)
	}
	return outArgs, 0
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
