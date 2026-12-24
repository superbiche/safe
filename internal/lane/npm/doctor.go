//go:build linux

package npm

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
)

func (d *Readiness) add(code, key, layer, detail, remedy string) {
	d.Causes = append(d.Causes, Cause{Code: code, Key: key, Layer: orNull(layer), Detail: detail, Remedy: remedy})
}

const (
	repairNode   = "repair the Node/npm installation or rerun install.sh"
	repairConfig = "fix npm configuration or rerun install.sh"
)

// Ready reads whether the lane can serve this machine and this session. It
// writes in scratch, which the caller made and removes: a reading that is
// killed cleans nothing.
func Ready(g *gate.Gate, scratch string) Readiness {
	d := Readiness{State: "ready", Ready: true, Causes: []Cause{}}
	read(g, scratch, &d)
	if len(d.Causes) > 0 {
		d.State, d.Ready = "not_ready", false
	}
	return d
}

func read(g *gate.Gate, scratch string, d *Readiness) {
	dir, err := filepath.EvalSymlinks(g.Path("."))
	if err == nil {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		d.add("cwd_unreadable", "cwd", "runtime", "the working directory cannot be read", "run safe doctor from a readable directory")
		return
	}
	storage, err := lane.NewStorage(g.Host.Roots.Data)
	if err != nil || storage.Check("npm-cache", "npm-logs", "state") != nil {
		d.add("lane_storage_unavailable", "data_root", "runtime", "safe's lane storage cannot be established as private",
			"ensure safe's data directory and project-lane subdirectories are writable, user-owned directories (not symlinks)")
	}
	otherFiles := d.environment(g)
	rt := &runtime{gate: g, child: lane.Limited}
	found := d.runtime(rt, dir)
	if _, dropped := gate.NodeOptions(g.Host.Caller.Get("NODE_OPTIONS")); dropped {
		d.add("env_node_options", "NODE_OPTIONS", "env", optionNotCarried,
			"unset NODE_OPTIONS or keep only --max-old-space-size, --max-http-header-size, --stack-trace-limit and --no-warnings")
	}
	if !host.Executable(g.Host.Dir + "/safe-audit") {
		d.add("safe_audit_unavailable", "safe-audit", "runtime", "the advisory reader (safe-audit) is missing beside safe", "rerun install.sh")
	}
	if _, err := privtrust.LoadStrict(privtrust.StoresForConfigRoot(g.Host.Roots.Config)); err != nil {
		d.add("private_store_unreadable", "private-registries", "config", "the private-registry stores cannot be read (private-registries.json, private-follow-state.json, or follow.signers)",
			"repair the store files or set follow.signers to a list of fingerprints at an operator terminal")
	}
	config, _ := os.ReadFile(g.Host.Roots.Config + "/run/config.json")
	policy, err := lane.Cooldown(config)
	if err != nil {
		d.add("cooldown_policy", "install.cooldown_days", "config", "the configuration key install.cooldown_days is out of range (must be 0..36500)",
			"set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables)")
	}
	if !found {
		return
	}
	if info, err := os.Stat(scratch); err != nil || !info.IsDir() {
		d.add("scratch_unavailable", "TMPDIR", "runtime", "cannot allocate temporary probe directory", "fix temporary storage and retry")
		return
	}
	rt.scratch = scratch
	rt.environment()
	d.npm(rt, policy, otherFiles)
}

// environment reads the caller's variables. otherFiles: one of them names a
// configuration file npm must not be given to read.
func (d *Readiness) environment(g *gate.Gate) (otherFiles bool) {
	env := g.Host.Caller
	for _, name := range selectors(env) {
		d.add("env_selector", name, "env", "the environment variable "+name+" selects where npm reads its configuration from and would be dropped from the lane's environment", "unset "+name)
	}
	for _, name := range workspaceSelectors(env) {
		d.add("env_workspace_selector", name, "env", "a workspace selection is set by environment variable "+name, "unset "+name+" and pass -w or --workspaces on the command line")
	}
	for _, name := range destinations(env, "") {
		key := settingName(name)
		otherFiles = otherFiles || key == "npm_config_userconfig" || key == "npm_config_globalconfig"
		d.add("env_destination", name, "env", "the environment setting "+name+" is not a plain absolute path", "unset "+name+" or set it to a plain absolute path, outside the projects npm is run in")
	}
	return otherFiles
}

func (d *Readiness) runtime(rt *runtime, dir string) bool {
	switch err := rt.resolve(dir); {
	case err == errNoNpm:
		d.add("npm_not_found", "npm", "runtime", "no non-wrapper npm on PATH, or none that answers in this directory", "install npm 11.17.0 or later on PATH (or check your version manager)")
	case err != nil:
		d.add("unsupported_launcher", "npm", "runtime", err.Error(), "use npm's own CLI file with Node beside it or a supported version-manager launcher")
	default:
		return true
	}
	return false
}

// npm asks the selected npm what it can do and which configuration it loads
// for an empty project.
func (d *Readiness) npm(rt *runtime, policy projectlane.ReleasePolicy, otherFiles bool) {
	if rt.writeProbe() != nil {
		d.add("scratch_unavailable", "TMPDIR", "runtime", "cannot allocate temporary probe directory", "fix temporary storage and retry")
		return
	}
	err := rt.capability()
	d.NpmVersion = orNull(rt.version)
	switch {
	case errors.As(err, new(unfit)):
		d.add("npm_capability", "npm", "capability", err.Error(), "use npm 11.17.0 or later")
		return
	case err != nil:
		d.add("capability_probe_failed", "npm", "capability", "the selected npm's definitions cannot be read", repairNode)
		return
	}
	if otherFiles {
		return
	}
	for _, copied := range []string{"snapshot", "projection", "frozen"} {
		if lane.WriteFile(rt.scratch+"/"+copied+"/package.json", []byte(`{"name":"safe-doctor-probe","version":"0.0.0"}`+"\n")) != nil {
			d.add("scratch_unavailable", "TMPDIR", "runtime", "cannot allocate temporary probe directory", "fix temporary storage and retry")
			return
		}
	}
	answer, found, err := rt.settings(lines{cache: rt.scratch + "/npm-cache", logs: rt.scratch + "/npm-logs", days: policy.CooldownDays,
		projected: []string{"install"}, allowRemote: rt.allowRemote})
	switch {
	case err == errNames:
		d.add("config_discover_failed", "npmrc", "config", err.Error(), repairConfig)
		return
	case err != nil:
		d.add("config_audit_failed", "npmrc", "config", err.Error(), repairConfig)
		return
	case found != nil:
		d.setting(*found, len(workspaceSelectors(rt.gate.Host.Caller)) > 0)
		return
	}
	if _, err := rt.selected(answer.Platform); err != nil {
		d.add("platform_selection_unreadable", "npm", "runtime", "an npm whose platform selection cannot be read from its Node runtime", "repair the Node/npm installation and retry")
	}
	registries, err := projectlane.ReadRegistriesConfig(answer.Registries)
	if err != nil || strings.TrimSuffix(registries.Registry, "/")+"/" != projectlane.CanonicalRegistry {
		d.add("non_canonical_registry", "registry", "config", "the default npm registry is not the canonical public registry ("+projectlane.CanonicalRegistry+")",
			"remove the default registry override from npm configuration (scope private registries with safe run private-registry add)")
	}
}

// setting is a finding with its remedy. A workspace selection of the
// environment was already said by the variable's name.
func (d *Readiness) setting(f finding, saidWorkspace bool) {
	workspace := f.Key == "workspace" || f.Key == "workspaces" || f.Key == "include-workspace-root"
	if saidWorkspace && workspace && f.Cause == "setting" && f.Layer == "env" {
		return
	}
	layer, variable := f.Layer, "${"+f.Variable+"}"
	if layer == "" {
		layer = "npm"
	}
	remedy, code := "", f.Cause
	switch f.Cause {
	case "startup":
		remedy = "remove " + f.Key + " from the " + layer + " configuration"
	case "control_variable":
		remedy = "rename " + variable + " in " + f.Key + " to a variable name that is not a control variable"
	case "alternate_config":
		remedy = "move " + f.Key + " to the default user or global npm configuration, or unset the alternate configuration selector"
	case "untrusted_expansion":
		remedy = "move the " + variable + " reference in " + f.Key + " to the default user or global npm configuration"
	case "setting_expansion":
		remedy = "remove the " + variable + " reference from " + f.Key + " (only credential and transport settings can expand environment variables)"
	case "relative_tls_file":
		remedy = "set " + f.Key + " in the " + layer + " configuration to an absolute path"
	case "parity":
		remedy = "remove the PWD-dependent setting " + f.Key + " from npm configuration"
	case "projection_parity":
		remedy = "remove the location-dependent setting " + f.Key + " from npm configuration"
	case "frozen_parity":
		remedy = "remove the conflicting setting " + f.Key + " from npm configuration"
	case "setting":
		remedy = "remove " + f.Key + " from npm configuration"
		if f.Key == "global" {
			remedy = "remove global or location from npm configuration and pass -g or --global on the command line"
		} else if workspace {
			remedy += " and pass -w or --workspaces on the command line"
		}
	case "invariant", "changed_config":
		remedy = "fix or remove " + f.Key + " in npm configuration, or rerun install.sh"
		if f.leaves() {
			remedy = "update npm and retry"
		}
	default:
		code, remedy = "config_probe_unknown", "rerun install.sh and retry"
	}
	detail, _, _ := f.text()
	d.Causes = append(d.Causes, Cause{Code: code, Key: f.Key, Layer: orNull(f.Layer), Variable: orNull(f.Variable), Detail: detail, Remedy: remedy})
}
