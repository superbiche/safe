package gate

import (
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/yamlsubset"
)

var pnpmRun = ExecGate{Check: (*Gate).checkPnpm, From: words("--package"), Value: pnpmValue, Switch: append(words("-c --shell-mode -s"), globalFlags["pnpm"].Switch...)}

var pnpmValue = words(`--filter -F --filter-prod --dir -C --prefix --registry --tag --save-prefix --save-catalog-name --reporter --loglevel
	--cpu --os --libc --allow-build --store-dir --virtual-store-dir --state-dir --cache-dir --global-dir --global-bin-dir --lockfile-dir
	--modules-dir --userconfig --npmrc-auth-file --env-file --proxy --https-proxy --http-proxy --no-proxy --workspace-packages --node-linker
	--network-concurrency --child-concurrency --workspace-concurrency --fetch-timeout --fetch-min-speed-ki-bps --fetch-warn-timeout-ms
	--user-agent --package-import-method --resolution-mode --test-pattern --changed-files-ignore-pattern --depth --hoist-pattern
	--public-hoist-pattern --trust-policy-exclude --trust-policy-ignore-after --merge-git-branch-lockfiles-branch-pattern --pnpr-server`)

// checkPnpm audits the packages that words of "pnpm add" or "pnpm dlx" name.
// Since its release 12 pnpm installs crates and Python packages too.
func (g *Gate) checkPnpm(named []string) int {
	specs := map[string][]string{}
	for _, word := range named {
		ecosystem, spec := pnpmSpec(word)
		specs[ecosystem] = append(specs[ecosystem], spec)
		if name, version := SplitSpec(word); ecosystem == "npm" && name == "yarn" {
			// That release takes Yarn where Yarn publishes it, and older ones
			// take the package "yarn". The gate cannot tell which one runs.
			other := managerRelease("yarn", or(version, "*"))
			switch major := leading.FindString(version); {
			case major == "" || major == "2":
				specs["npm"] = append(specs["npm"], other)
			case spec != other:
				specs["npm"][len(specs["npm"])-1] = other
			}
		}
	}
	for _, ecosystem := range []string{"npm", "cargo", "python"} {
		if len(specs[ecosystem]) == 0 {
			continue
		}
		there := *g
		if ecosystem != "npm" {
			there.Selectors.AddRegistry(g.pnpmIndex(ecosystem))
		}
		if code := there.CheckMany(ecosystem, specs[ecosystem]...); code != 0 {
			return code
		}
	}
	return 0
}

// pnpmSpec reads a package as pnpm writes it: as npm does, or with the prefix
// of another registry (crate:serde@1, serde@crate:1, pypi:httpx>=0.28), or as a
// package URL (pkg:cargo/serde@1).
func pnpmSpec(word string) (ecosystem, spec string) {
	if len(word) > 4 && strings.EqualFold(word[:4], "pkg:") && !strings.ContainsAny(word, "?#") {
		// "?" can name another registry. Such a word stays as it is, and the
		// auditor finds no package in it.
		kind, name, _ := strings.Cut(word[4:], "/")
		if plain, err := url.PathUnescape(name); err == nil {
			switch strings.ToLower(kind) {
			case "npm":
				return "npm", joinSpec(SplitSpec(plain))
			case "cargo":
				return "cargo", joinSpec(SplitSpec(plain))
			case "pypi":
				return "python", PythonSpec(plain)
			}
		}
	}
	for prefix, ecosystem := range map[string]string{"crate:": "cargo", "pypi:": "python"} {
		alias, rest, found := strings.Cut(word, prefix)
		if !found || alias != "" && !strings.HasSuffix(alias, "@") {
			continue
		}
		if alias != "" && (rest == "" || !isLetter(rest[0])) {
			// Only a version: the alias is the name.
			return ecosystem, joinSpec(strings.TrimSuffix(alias, "@"), rest)
		}
		if ecosystem == "python" {
			return ecosystem, PythonSpec(rest)
		}
		return ecosystem, joinSpec(SplitSpec(rest))
	}
	return "npm", NpmSpec(word)
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// pnpmIndex is the registry that the workspace declares for crates or for
// Python packages, empty for the public one. The auditor reads the settings of
// cargo, pip and uv, and pnpm uses none of them.
func (g *Gate) pnpmIndex(ecosystem string) string {
	dir, err := physical(g.ProjectDir())
	if err != nil {
		return ""
	}
	raw := []byte(nil)
	for _, dir := range upward(dir) {
		if raw, err = os.ReadFile(dir + "/pnpm-workspace.yaml"); err == nil {
			break
		}
	}
	documents, err := yamlsubset.Parse(raw)
	if err != nil || len(documents) > 1 {
		return "unreadable:pnpm-workspace.yaml"
	}
	if len(documents) == 0 {
		return ""
	}
	kind := map[string]string{"cargo": "cargo", "python": "pypi"}[ecosystem]
	if registries := documents[0].Get("registries"); registries != nil {
		for _, address := range registries.Keys {
			if registries.Get(address, "ecosystem").String() == kind {
				return address
			}
		}
	}
	return ""
}

// pnpmWords splits "a,b", which pnpm installs together in a global install.
func pnpmWords(named []string) []string {
	var out []string
	for _, word := range named {
		if strings.Contains(word, "://") {
			out = append(out, word)
			continue
		}
		out = append(out, strings.FieldsFunc(word, func(r rune) bool { return r == ',' })...)
	}
	return out
}

// setPnpm gives pnpm a setting through its environment, which outranks the
// files of the project.
func (g *Gate) setPnpm(setting, value string) {
	for _, name := range pnpmVariables(setting) {
		g.Host.Caller.Set(name, value)
	}
}

func pnpmVariables(setting string) []string {
	name := "pnpm_config_" + strings.ReplaceAll(setting, "-", "_")
	return []string{name, strings.ToUpper(name)}
}

// holdPnpmTypes keeps pnpm from adding @types/<name> beside each package it
// adds: no word of the command names those, and which ones exist is known only
// to pnpm.
func (g *Gate) holdPnpmTypes(args []string) int {
	for _, word := range args {
		if word == "--" {
			break
		}
		option, value, attached := strings.Cut(word, "=")
		if slices.Contains(words("--save-types --config.save-types --config.saveTypes"), option) && (!attached || value != "false") {
			return g.refuse(host.Policy, "safe: BLOCKED pnpm %s — --save-types also installs @types packages that the command does not name, so safe cannot audit them; to allow: name them (pnpm add -D @types/<package>@<version>), then retry; details: safe explain", g.Subcommand)
		}
	}
	g.setPnpm("save-types", "false")
	return 0
}

// holdPnpmChecks keeps pnpm from installing on its own. Before it runs a
// script or a program, pnpm checks the project's dependencies and by default
// installs what is out of date, with no audit. The environment outranks the
// project's setting, so the command gets a value there that installs nothing.
// The result is "install" when the caller asked for that install.
func (g *Gate) holdPnpmChecks(args []string) string {
	const setting = "verify-deps-before-run"
	line, environment := "", ""
	note := func(into *string, value string) {
		if value != "false" && value != "warn" && value != "error" {
			*into = "install"
		} else if *into == "" {
			*into = "no"
		}
	}
	for _, word := range args {
		if word == "--" {
			break
		}
		option, value, _ := strings.Cut(word, "=")
		switch option {
		case "--" + setting, "--config." + setting, "--config.verifyDepsBeforeRun":
			// Without a value it means yes.
			note(&line, value)
		case "--no-" + setting, "--config.no-" + setting:
			note(&line, "")
		}
	}
	for _, name := range pnpmVariables(setting) {
		if value := g.Host.Caller.Get(name); value != "" {
			note(&environment, value)
		}
	}
	// The command line outranks the environment.
	asked := or(line, environment)
	// "no" on the command line proves nothing here: after "exec <program>" the
	// option belongs to the program, and pnpm never reads it.
	if asked != "install" && environment != "no" {
		g.setPnpm(setting, "warn")
	}
	return asked
}

// pnpx is "pnpm dlx".
func pnpx(g *Gate, args []string) int {
	g.Subcommand = "dlx"
	g.Selectors = jsTools["pnpm"].selectors(args)
	g.sayPnpmSwitch(args, g.Subcommand)
	run := pnpmRun
	run.Label, run.Ecosystem = "pnpx", "npm"
	rewritten, code := g.ExecGateRewrite(run, args)
	if code != 0 {
		return code
	}
	return g.Exec("pnpx", rewritten...)
}
