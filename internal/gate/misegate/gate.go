package misegate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// gateInstall gates install and upgrade. Without targets they install from
// the configuration, which is enumerated.
func (r *run) gateInstall(sub string, args []string) int {
	if code := r.parseSub(sub, args); code != 0 {
		return code
	}
	specs := append([]string(nil), r.cmd.specs...)
	fromConfig := len(specs) == 0
	if fromConfig {
		var code int
		if specs, code = r.collect(r.cmd.mode, "a bare "+sub); code != 0 {
			return code
		}
	}
	// Exclusions first: a target mise will not touch is never refused for
	// being unconfigured.
	specs, code := r.filterExcluded(specs)
	if code != 0 {
		return code
	}
	// An unversioned upgrade target keeps its configured request, while a
	// bare package audit would resolve the latest release.
	if sub == "upgrade" && !fromConfig {
		if specs, code = r.pinUpgradeTargets(specs); code != 0 {
			return code
		}
	}
	return r.audit(targetsOf(specs, nil, fromConfig))
}

// gateUse gates use, which installs its targets and records them.
func (r *run) gateUse(args []string) int {
	if code := r.parseSub("use", args); code != 0 {
		return code
	}
	if len(r.cmd.specs) == 0 {
		// Removal installs nothing; anything else opens the registry
		// picker, which installs a choice safe never sees.
		if r.cmd.remove {
			return r.audit(nil)
		}
		return r.refuse("safe: BLOCKED mise use — interactive tool selection cannot be audited; rerun as: mise use <tool>@<version>; details: safe explain")
	}
	return r.audit(targetsOf(r.cmd.specs, r.cmd.specOpts, false))
}

// target is one tool an operation fetches.
type target struct {
	spec    string
	options string // the option keys given beside it, comma-joined
	// configured: collect already asked about the options mise's
	// configuration gives this tool.
	configured bool
}

func targetsOf(specs, options []string, configured bool) []target {
	targets := make([]target, len(specs))
	for i, spec := range specs {
		targets[i] = target{spec: spec, configured: configured}
		if i < len(options) {
			targets[i].options = options[i]
		}
	}
	return targets
}

// audit audits targets in order and stops at the first that does not let
// the command go on. Release binaries share one notice at the end. Without a
// target mise still fetches the plugins the configuration names.
func (r *run) audit(targets []target) int {
	specs := make([]string, len(targets))
	for i, t := range targets {
		specs[i] = t.spec
	}
	if code := r.gatePlugins(specs, "plugins"); code != 0 {
		return code
	}
	if len(targets) == 0 {
		return 0
	}
	if code := r.minAgeGuard(targets); code != 0 {
		return code
	}
	if code := r.loadOverlay(); code != 0 {
		return code
	}
	r.released, r.npm = nil, nil
	for _, t := range targets {
		if code := r.checkSpec(t.spec, t.configured, t.options); code != 0 {
			return code
		}
	}
	r.flushReleased()
	if len(r.npm) > 0 {
		return r.g.Brings(r.npm)
	}
	return 0
}

var innerGated = words("npm pnpm pn pnpx pnx bun yarn yarnpkg corepack vp vpx pip pip3 uv cargo go composer")

// gateExec gates the tools exec installs on demand (its targets, and the
// missing configured tools unless a setting turns that off). mise starts the
// command behind --. When that is a package manager, mise starts its gate
// instead: the gate then finds the version mise selected first on PATH and
// reads the variables mise set, as for a command typed in that environment.
func (r *run) gateExec(args []string) int {
	if code := r.parseSub("exec", args); code != 0 {
		return code
	}
	r.tools = r.cmd.specs
	targets := targetsOf(r.cmd.specs, nil, false)
	if r.autoInstall("exec_auto_install") && r.autoInstall("auto_install") {
		configured, code := r.collect(0, "exec auto-install")
		if code != 0 {
			return code
		}
		targets = append(targets, targetsOf(configured, nil, true)...)
	}
	if code := r.audit(targets); code != 0 {
		return code
	}
	inner := r.cmd.inner
	if len(inner) == 0 || !innerGated[inner[0]] {
		return 0
	}
	// A sandbox that hides the files hides safe's too.
	for _, arg := range args[:len(args)-len(inner)] {
		switch flag, _, _ := strings.Cut(arg, "="); flag {
		case "--deny-all", "--deny-read", "--allow-read":
			return r.g.Approve(Approval{
				Subject:  "mise exec -- " + inner[0],
				Event:    "MISE_SANDBOX",
				Says:     "safe: " + flag + " keeps safe's gate from starting in the sandbox of mise exec. What " + inner[0] + " installs there would not be audited.",
				Question: "safe: run it in the sandbox anyway, this once?",
				Refusal:  "mise exec -- " + inner[0] + " — " + flag + " keeps safe's gate from starting in the sandbox, so what it installs would not be audited; leave that flag out (the other --deny flags can stay), or an operator runs the same command at their terminal and confirms",
			})
		}
	}
	r.gated = true
	// The npm gate drops a script policy that mise's [env] sets. pnpm and bun
	// would follow it.
	if inner[0] != "pnpm" && inner[0] != "pn" && inner[0] != "bun" {
		return 0
	}
	if code := r.loadOverlay(); code != 0 {
		return code
	}
	if name := r.overlay.scriptPolicy(); name != "" {
		return r.refuse("safe: BLOCKED mise exec %s — the mise [env] overlay sets %s, which overrides the operator's script policy; remove it from the mise config (operator) and retry; details: safe explain", inner[0], name)
	}
	return 0
}

// checkSpec audits one target, given on the command line or read from the
// configuration. The audited identity is canonical: options stripped, a
// bare name resolved to its backend. A form that fetches from elsewhere
// takes a notice: a registry verdict never vouches for code from another
// source.
func (r *run) checkSpec(spec string, fromConfig bool, cliOpts string) int {
	stripped, off, ok := stripOptions(spec)
	if !ok {
		return r.refuse("safe: BLOCKED mise — malformed tool options in '%s'; details: safe explain", spec)
	}
	if off == "" && cliOpts != "" {
		off = offender(cliOpts)
	}
	if off != "" {
		r.say("safe: mise %s: tool option '%s' can change the install source or run installer arguments safe cannot model — not audit-gated; review manually, or install without the option to get a checked verdict", spec, off)
		return 0
	}
	if !strings.Contains(stripped, ":") {
		name, version := stripped, ""
		if scopedVersion(stripped) {
			at := strings.LastIndex(stripped, "@")
			name, version = stripped[:at], stripped[at+1:]
		} else if strings.Contains(stripped, "@") && !strings.HasPrefix(stripped, "@") {
			name, version, _ = strings.Cut(stripped, "@")
		}
		if name == "" {
			return r.refuse("safe: BLOCKED mise — malformed tool spec '%s'; details: safe explain", spec)
		}
		resolved, ok := r.resolveBare(name)
		if !ok {
			return r.bareRefuse(name, spec, fmt.Sprintf("cannot resolve '%s' to its backend (mise registry unavailable or unknown tool); use an explicit backend spec (npm:%s)", name, name))
		}
		stripped = resolved
		if version != "" {
			stripped += "@" + version
		}
	}
	backend, rest, _ := strings.Cut(stripped, ":")
	if backend == "" || rest == "" {
		return r.refuse("safe: BLOCKED mise — malformed tool spec '%s'; details: safe explain", spec)
	}
	// Official runtimes (core:node) are not registry packages.
	if backend == "core" {
		return 0
	}
	eco, ok := ecosystem(backend)
	if !ok {
		if releaseBackend(backend) {
			r.released = append(r.released, rest)
			return 0
		}
		r.say("safe: mise %s: '%s' backend has no registry advisory source; not audit-gated — review manually if untrusted", spec, backend)
		return 0
	}
	if sourceBearing(backend, rest) {
		r.say("safe: mise %s: fetches from a source location, not the %s registry — no advisory source; not audit-gated — review manually if untrusted", spec, eco)
		return 0
	}
	name, version, _ := splitLast(rest)
	// A target named on the command line inherits the configured options
	// of its key: mise applies them.
	if !fromConfig {
		key := backend + ":" + name
		if r.loadRows() != nil {
			return r.infra("cannot enumerate configured tools to attribute the options of '%s' (mise ls failed or returned malformed output)", key)
		}
		// mise reports one option set per key: with several requests safe
		// cannot tell which one carries which source. No row is a new
		// install and stays auditable.
		if r.multiplicity(key) > 1 {
			r.say("safe: mise %s: several configured versions share this tool and mise reports one option set for all of them — safe cannot tell which install carries which source; not audit-gated, review manually", spec)
			return 0
		}
		configured, err := r.optionOffender(key)
		if err != nil {
			return r.infra("cannot read the configured tool options for '%s' (mise tool --json failed or returned no tool_options) — the install would proceed without knowing its source", key)
		}
		if configured != "" {
			r.say("safe: mise %s: configured tool option '%s' can change the install source or run installer arguments safe cannot model — not audit-gated; review manually", spec, configured)
			return 0
		}
	}
	pkg := name
	// latest is the unpinned marker: on explicit CLI specs translate it to the
	// newest version outside install.cooldown_days and rewrite mise's argv.
	if version != "" && version != "latest" {
		pkg = name + "@" + version
	}
	installer, ok := r.backendInstaller(backend)
	if !ok {
		return r.infra("cannot determine which installer mise will use for '%s' (npm.package_manager unreadable or unrecognized)", spec)
	}
	if !fromConfig && version == "latest" {
		if tr, ok := r.g.(latestTranslator); ok && !(installer == "cargo" && r.effective("CARGO_HOME") != "") {
			dir, code := r.enter("to translate @latest from the same place mise installs")
			if code != 0 {
				return code
			}
			c := r.buildCheck(name, eco, installer, dir)
			pinPrefix := ""
			if strings.Contains(spec, ":") {
				pinPrefix = backend + ":"
			}
			resolvedVer, code := tr.TranslateLatest(c, spec, r.verb, pinPrefix)
			if code != 0 {
				return code
			}
			if resolvedVer != "" {
				pkg = name + "@" + resolvedVer
				if r.rewrites == nil {
					r.rewrites = map[string]string{}
				}
				r.rewrites[spec] = replaceLatestSpec(spec, resolvedVer)
			}
		}
	}
	return r.checkWithEnv(pkg, eco, installer)
}

type latestTranslator interface {
	TranslateLatest(check Check, origSpec, verb, pinPrefix string) (string, int)
}

// replaceLatestSpec swaps the trailing `@latest` version in a mise tool spec
// (including `backend:pkg[opts]@latest`) for the resolved exact version.
func replaceLatestSpec(spec, version string) string {
	if base, ok := strings.CutSuffix(spec, "@latest"); ok {
		return base + "@" + version
	}
	return spec
}

func (r *run) buildCheck(pkg, eco, installer, dir string) Check {
	c := Check{Package: pkg, Ecosystem: eco, Env: r.env(), Dir: dir}
	// mise gives its own registry settings to cargo and pip as arguments
	// the audit would not see: they become the audit's --registry.
	switch installer {
	case "bun":
		c.Installer = installer
	case "cargo":
		c.Installer = installer
		c.Registry = r.effective("MISE_CARGO_REGISTRY_NAME")
	case "pipx":
		c.Installer = installer
		if url := r.effective("MISE_PIPX_REGISTRY_URL"); url != "" {
			c.Registry = pipxIndexURL(url)
		}
	}
	return c
}

// checkWithEnv has one package audited under mise's sources and from the
// directory mise installs from: -C changes which npmrc, Cargo or pip
// configuration the audit's own source derivation reads.
func (r *run) checkWithEnv(pkg, eco, installer string) int {
	// CARGO_HOME points cargo at a config.toml ([source] replacement
	// included) that no environment sweep represents.
	if installer == "cargo" && r.effective("CARGO_HOME") != "" {
		r.say("safe: mise %s: %s selects a %s source safe cannot resolve advisories against — not audit-gated; review manually, or install from the default source to get a checked verdict", pkg, "CARGO_HOME", installer)
		return 0
	}
	dir, code := r.enter("to audit from the same place mise installs")
	if code != 0 {
		return code
	}
	c := r.buildCheck(pkg, eco, installer, dir)
	code = r.g.Check(c)
	if code == 0 && eco == "npm" {
		if installer == "npm" {
			r.npm = append(r.npm, c)
		} else {
			r.say("safe: mise %s: what it brings with it is not judged: %s installs it", pkg, installer)
		}
	}
	return code
}

// enter is the physical directory of -C, as mise's chdir(2) enters it: a
// symlink before .. is followed, CDPATH is not read. "" without -C.
func (r *run) enter(why string) (string, int) {
	if r.dir == "" {
		return "", 0
	}
	dir := r.dir
	if !filepath.IsAbs(dir) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", r.infra("cannot enter the -C directory '%s' %s", r.dir, why)
		}
		dir = cwd + "/" + dir
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err == nil {
		var info os.FileInfo
		if info, err = os.Stat(resolved); err == nil && !info.IsDir() {
			err = syscall.ENOTDIR
		}
	}
	if err == nil {
		err = syscall.Access(resolved, 1)
	}
	if err != nil {
		return "", r.infra("cannot enter the -C directory '%s' %s", r.dir, why)
	}
	return resolved, 0
}

// backendInstaller is the program behind a backend: mise's
// npm.package_manager selects npm, pnpm or bun for npm:. "" when the
// backend has no installer-specific source (go). false when mise's choice
// cannot be read: auditing npm's default source for a bun install would
// judge the wrong source.
func (r *run) backendInstaller(backend string) (string, bool) {
	switch backend {
	case "npm":
		value := r.effective("MISE_NPM_PACKAGE_MANAGER")
		if value == "" {
			var err error
			if value, err = r.setting("npm.package_manager"); err != nil {
				return "", false
			}
		}
		return npmInstaller(value)
	case "pipx", "pip":
		return "pipx", true
	case "cargo":
		return "cargo", true
	}
	return "", true
}

// npmInstaller validates mise's npm.package_manager (mise 2026.7.16 accepts
// these and refuses yarn). aube reads npm's sources; bun reads its own.
func npmInstaller(value string) (string, bool) {
	switch value {
	case "auto", "npm", "aube", "aube_cli":
		return "npm", true
	case "pnpm", "bun":
		return value, true
	}
	return "", false
}

func (r *run) flushReleased() {
	n := len(r.released)
	if n == 0 {
		return
	}
	noun := "release binaries"
	if n == 1 {
		noun = "release binary"
	}
	r.say("safe: mise: %d %s not advisory-audited (mise checksum/signature checks only): %s", n, noun, strings.Join(r.released, ", "))
	r.released = nil
}

// minAgeGuard refuses a target that is not an exact pin when
// --minimum-release-age makes mise pick an older release than the newest
// matching one: safe would audit a version mise will not install.
func (r *run) minAgeGuard(targets []target) int {
	if !r.cmd.minAge {
		return 0
	}
	for _, t := range targets {
		version := ""
		if at := strings.LastIndex(t.spec, "@"); at >= 0 {
			version = t.spec[at+1:]
		}
		if !exactPin.MatchString(version) {
			return r.refuse("safe: BLOCKED mise — --minimum-release-age selects an older release than safe would check for '%s'; pin the exact version you want installed; details: safe explain", t.spec)
		}
	}
	return 0
}
