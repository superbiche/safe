package dispatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/internal/wrapper"
)

// Doctor reports what of safe works on this machine and what is missing.
func Doctor(g *gate.Gate, args []string) int {
	h := g.Host
	if len(args) > 0 && args[0] == laneProbe {
		return probeLane(g, args[1:])
	}
	if len(args) == 1 && args[0] == trustProbe {
		return printReading(h, trustOf(context.Background(), g))
	}
	asJSON := false
	for _, arg := range args {
		switch {
		case arg == "--json":
			asJSON = true
		case strings.HasPrefix(arg, "-"):
			return fail(h, "unknown doctor flag: %s", arg)
		default:
			return fail(h, "unexpected argument for doctor: %s", arg)
		}
	}
	ctx, stop := host.Stoppable()
	defer stop()
	report := diagnose(ctx, h)
	if code := host.Stopped(ctx); code != 0 {
		return code
	}
	if !asJSON {
		report.print(h.Stdout)
		return 0
	}
	encoder := json.NewEncoder(h.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fail(h, "doctor: %v", err)
	}
	return 0
}

type doctorReport struct {
	Command    string          `json:"command"`
	Version    string          `json:"version"`
	Tools      json.RawMessage `json:"tools"`
	tools      toolsReport
	Roots      rootsReport     `json:"roots"`
	Components componentRecord `json:"components"`
	Ignored    []string        `json:"ignored_variables"`
	Paths      struct {
		Safe   componentPath `json:"safe"`
		Run    componentPath `json:"safe_run"`
		Audit  componentPath `json:"safe_audit"`
		Config string        `json:"config_dir"`
		Data   string        `json:"data_dir"`
	} `json:"paths"`
	Dispatch struct {
		Audit auditParity `json:"audit_version_parity"`
		Run   runParity   `json:"run_version_parity"`
	} `json:"dispatch"`
	Dependencies struct {
		Core struct {
			Bash presence `json:"bash"`
			Jq   presence `json:"jq"`
			Core presence `json:"safe_core"`
		} `json:"core"`
		Audit struct {
			Curl presence `json:"curl"`
			Tar  presence `json:"tar"`
			SSH  presence `json:"ssh"`
		} `json:"audit"`
		Verify struct {
			SHA256sum presence `json:"sha256sum"`
			Python    presence `json:"python3"`
		} `json:"verify"`
		Sandbox struct {
			Podman  presence `json:"podman"`
			Timeout presence `json:"timeout"`
		} `json:"sandbox"`
	} `json:"dependencies"`
	Features struct {
		Capabilities capabilities `json:"safe_audit_capabilities"`
		Sandbox      struct {
			Supported bool     `json:"supported"`
			Ready     bool     `json:"ready"`
			Missing   []string `json:"missing"`
		} `json:"safe_run_sandbox"`
		Lane      string          `json:"npm_project_lane"`
		Readiness laneReadiness   `json:"npm_project_lane_readiness"`
		Lockfiles json.RawMessage `json:"osv_lockfile_support"`
		lockfiles lockfileSupport
		Auditors  struct {
			Govulncheck presence `json:"govulncheck"`
			PipAudit    presence `json:"pip_audit"`
			CargoAudit  presence `json:"cargo_audit"`
			Composer    presence `json:"composer"`
		} `json:"ecosystem_auditors"`
	} `json:"features"`
	Environment struct {
		List   []string `json:"list"`
		Set    []string `json:"set"`
		Unheld struct {
			Loader    []string     `json:"loader"`
			Functions []string     `json:"exported_functions"`
			Trust     managerTrust `json:"version_manager_trust"`
		} `json:"unheld"`
		Core struct {
			Matches bool    `json:"version_matches"`
			Warning *string `json:"warning"`
		} `json:"safe_core"`
		Follow struct {
			Last    json.RawMessage `json:"last_pass"`
			Warning *string         `json:"warning"`
		} `json:"release_follow"`
		Run struct {
			Config       bool            `json:"config_present"`
			HostAllow    bool            `json:"host_allow_file"`
			SandboxKnown bool            `json:"sandbox_known_file"`
			InstallKnown bool            `json:"install_known_file"`
			Blocked      bool            `json:"blocked_file"`
			Linked       map[string]bool `json:"linked_runners"`
		} `json:"safe_run"`
		Audit struct {
			Config   bool `json:"config_present"`
			Machines bool `json:"machines_file"`
			Tools    bool `json:"tools_file"`
		} `json:"safe_audit"`
		Wrappers struct {
			Gates          map[string]string       `json:"gate_wrappers"`
			GatesHealthy   bool                    `json:"gate_wrappers_healthy"`
			Runners        map[string]runnerReport `json:"runner_links"`
			RunnersHealthy bool                    `json:"runner_links_healthy"`
			ShimsBound     int                     `json:"mise_shims_bound_to_wrapper"`
			ShimsUnbound   int                     `json:"mise_shims_unbound"`
			Bin            string                  `json:"bin_root"`
			Completion     bool                    `json:"completion_present"`
		} `json:"install_wrappers"`
		Socket struct {
			Mode         string `json:"mode"`
			CLI          bool   `json:"cli_present"`
			Path         string `json:"cli_path"`
			TokenSet     bool   `json:"token_env_set"`
			TokenIgnored bool   `json:"token_env_ignored"`
			Mapping      bool   `json:"vault_mapping_present"`
		} `json:"socket"`
	} `json:"environment"`
}

type componentPath struct {
	Resolved   string `json:"resolved"`
	Exists     bool   `json:"exists"`
	Executable bool   `json:"executable"`
}

// componentRecord is what the installer wrote of the parts it installed.
type componentRecord struct {
	Present    bool     `json:"present"`
	Readable   bool     `json:"readable"`
	Schema     *int     `json:"schema"`
	Components []string `json:"components"`
}

// parity is what a program answers directly and through safe. The two others
// are its names in the document.
type parity struct {
	Supported, OK  bool
	Direct, Routed *string
}

type auditParity struct {
	Supported bool    `json:"supported"`
	OK        bool    `json:"ok"`
	Direct    *string `json:"safe_audit_version"`
	Routed    *string `json:"safe_audit_via_dispatcher"`
}

type runParity struct {
	Supported bool    `json:"supported"`
	OK        bool    `json:"ok"`
	Direct    *string `json:"safe_run_version"`
	Routed    *string `json:"safe_run_via_dispatcher"`
}

type presence struct {
	Present bool    `json:"present"`
	Path    *string `json:"path"`
	Version string  `json:"version,omitempty"`
	Probed  *bool   `json:"probed,omitempty"`
	Note    string  `json:"note,omitempty"`
}

type capabilities struct {
	Available    bool            `json:"available"`
	Command      string          `json:"command"`
	Version      *string         `json:"version"`
	Capabilities json.RawMessage `json:"capabilities"`
}

type lockfileSupport struct {
	Scanner     *string  `json:"scanner"`
	OK          bool     `json:"ok"`
	Formats     []any    `json:"formats"`
	Unsupported []string `json:"unsupported"`
	Unknown     []string `json:"unknown"`
	Note        string   `json:"note"`
}

type laneReadiness struct {
	State      string      `json:"state"`
	Ready      bool        `json:"ready"`
	NpmVersion *string     `json:"npm_version"`
	Causes     []laneCause `json:"causes"`
}

type laneCause struct {
	Code     string  `json:"code"`
	Key      *string `json:"key"`
	Layer    *string `json:"layer"`
	Variable *string `json:"variable"`
	Detail   string  `json:"detail"`
	Remedy   string  `json:"remedy"`
}

// managerTrust is what the version manager runs of a project that nobody
// decided to trust. Its paths are the manager's own strings, unchanged.
type managerTrust struct {
	Manager     string        `json:"manager"`
	ManagerPath *string       `json:"manager_path"`
	Read        bool          `json:"read"`
	Reason      *string       `json:"reason"`
	Yes         *bool         `json:"yes"`
	YesFrom     *string       `json:"yes_from"`
	Trusted     []trustedPath `json:"trusted_config_paths"`
}

type trustedPath struct {
	Path string `json:"path"`
	From string `json:"from"`
}

// The probes that start the operator's version manager have a deadline: one
// that hangs must not hang doctor.
const (
	laneLimit  = 15
	trustLimit = 5
)

func diagnose(ctx context.Context, h *host.Host) *doctorReport {
	r := &doctorReport{Command: "safe doctor", Version: h.Version, Roots: readRoots(h), Ignored: Ignored(h), Components: readComponents(h.Dir)}
	r.Ignored = append([]string{}, r.Ignored...)
	var err error
	if r.tools, r.Tools, err = readTools(ctx, h); err != nil {
		r.Tools = json.RawMessage(`{"system_path":null,"tools":[],"looked_up_on_caller_path":[],"unrecorded_on_caller_path":[],"error":"safe audit tools-report failed"}`)
	}
	cfg, stores, home := readConfig(h), h.Roots.Config+"/run/", h.Roots.Home

	r.Paths.Safe, r.Paths.Run, r.Paths.Audit = component(h.Exe), component(h.Dir+"/safe-run"), component(h.Dir+"/safe-audit")
	r.Paths.Config, r.Paths.Data = h.Roots.Config, h.Roots.Data

	deps := &r.Dependencies
	for name, to := range map[string]*presence{
		"bash": &deps.Core.Bash, "jq": &deps.Core.Jq, "curl": &deps.Audit.Curl, "tar": &deps.Audit.Tar, "ssh": &deps.Audit.SSH,
		"sha256sum": &deps.Verify.SHA256sum, "python3": &deps.Verify.Python, "podman": &deps.Sandbox.Podman, "timeout": &deps.Sandbox.Timeout,
		"govulncheck": &r.Features.Auditors.Govulncheck, "pip-audit": &r.Features.Auditors.PipAudit,
		"cargo-audit": &r.Features.Auditors.CargoAudit, "composer": &r.Features.Auditors.Composer,
	} {
		*to = r.tools.presence(name)
	}
	r.Features.Lane = "on"
	if install, _ := cfg["install"].(map[string]any); install["project_lane"] == false {
		r.Features.Lane = "off"
	}

	// Each of these starts a program and waits for it.
	var probes sync.WaitGroup
	probes.Go(func() { r.Dispatch.Audit = auditParity(readParity(ctx, h, "audit", "--version")) })
	probes.Go(func() { r.Dispatch.Run = runParity(readParity(ctx, h, "run", "version")) })
	probes.Go(func() { deps.Core.Core = coreState(ctx, h) })
	probes.Go(func() { deps.Verify.Python.askVersion(ctx, h, nil) })
	probes.Go(func() { podmanVersion(ctx, h, &deps.Sandbox.Podman) })
	probes.Go(func() { r.Features.Capabilities = readCapabilities(ctx, h) })
	probes.Go(func() { r.Features.Lockfiles, r.Features.lockfiles = readLockfileSupport(ctx, h) })
	probes.Go(func() { r.Features.Readiness = readReadiness(ctx, h, r.Features.Lane) })
	probes.Go(func() { r.Environment.Unheld.Trust = readManagerTrust(ctx, h) })
	probes.Wait()

	sandbox := &r.Features.Sandbox
	sandbox.Supported, sandbox.Ready, sandbox.Missing = true, deps.Sandbox.Podman.Present, []string{}
	if !sandbox.Ready {
		sandbox.Missing = append(sandbox.Missing, "podman")
	}

	env := &r.Environment
	env.List, env.Set = listedNames(), []string{}
	for _, name := range env.List {
		if h.Caller.Get(name) != "" {
			env.Set = append(env.Set, name)
		}
	}
	env.Unheld.Loader, env.Unheld.Functions = []string{}, []string{}
	for _, name := range h.Caller.Names() {
		if strings.HasPrefix(name, "LD_") || name == "GLIBC_TUNABLES" {
			env.Unheld.Loader = append(env.Unheld.Loader, name)
		} else if function, ok := strings.CutPrefix(name, "BASH_FUNC_"); ok && strings.HasSuffix(function, "%%") {
			env.Unheld.Functions = append(env.Unheld.Functions, strings.TrimSuffix(function, "%%"))
		}
	}
	switch core := deps.Core.Core; {
	case !core.Present:
		env.Core.Warning = text("safe-core is missing beside safe; rerun install.sh")
	case core.Version != h.Version:
		env.Core.Warning = text("installed safe-core version differs from safe " + h.Version + "; rerun install.sh")
	default:
		env.Core.Matches = true
	}
	_, warning, last := lastFollow(h, time.Now())
	if env.Follow.Last = last; warning != "" {
		env.Follow.Warning = &warning
	}
	env.Run.Config, env.Run.HostAllow = isFile(stores+"config.json"), isFile(stores+"host-allow.json")
	env.Run.SandboxKnown, env.Run.InstallKnown = isFile(stores+"sandbox-known.json"), isFile(stores+"install-known.json")
	env.Run.Blocked = isFile(stores + "blocked.json")
	runners, _ := cfg["runners"].(map[string]any)
	env.Run.Linked = map[string]bool{}
	for _, name := range []string{"npx", "bunx", "uvx", "pipx"} {
		path, _ := runners[name+"_real"].(string)
		env.Run.Linked[name] = host.Executable(path)
	}
	audit := h.Roots.Config + "/audit"
	env.Audit.Config, env.Audit.Machines, env.Audit.Tools = isDir(audit), isFile(audit+"/machines.json"), isFile(audit+"/tools.json")

	gates := &env.Wrappers
	gates.Gates, gates.GatesHealthy = map[string]string{}, true
	for _, tool := range wrapper.Tools {
		gates.Gates[tool] = gateState(h, tool)
		gates.GatesHealthy = gates.GatesHealthy && gates.Gates[tool] == "installed"
	}
	gates.Runners, gates.RunnersHealthy = map[string]runnerReport{}, true
	for _, name := range wrapper.Runners {
		gates.Runners[name] = runnerState(h, name)
		gates.RunnersHealthy = gates.RunnersHealthy && gates.Runners[name].gated()
	}
	gates.ShimsBound, gates.ShimsUnbound = miseShims(h)
	gates.Bin, gates.Completion = h.Roots.Bin, isFile(h.Roots.Completions+"/safe")

	// A failing Socket score stops installs, so the whole chain that gives the
	// credential is told, and the policy that decides when it is read.
	env.Socket.Mode = SocketMode(cfg)
	if cli, _ := r.tools.find("socket"); cli.Path != nil {
		env.Socket.CLI, env.Socket.Path = true, *cli.Path
	}
	env.Socket.TokenIgnored, env.Socket.Mapping = true, isFile(home+"/.config/setup-new-machines/bw-env.d/socket.env")
	env.Socket.TokenSet = slices.ContainsFunc(socketTokens, func(name string) bool { return h.Caller.Get(name) != "" })
	return r
}

var socketTokens = []string{"SOCKET_CLI_API_TOKEN", "SOCKET_CLI_API_KEY", "SOCKET_SECURITY_API_TOKEN", "SOCKET_SECURITY_API_KEY", "SOCKET_API_TOKEN", "SOCKET_API_KEY"}

// SocketMode is when a gated install reads Socket: always, never, or auto. An
// unknown value is auto, as the auditor reads it.
func SocketMode(cfg runconfig.Config) string {
	if mode := installSetting(cfg, "socket", "mode"); mode == "always" || mode == "never" {
		return mode
	}
	return "auto"
}

func text(s string) *string { return &s }

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func component(path string) componentPath {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	_, err := os.Stat(path)
	return componentPath{Resolved: path, Exists: err == nil, Executable: host.Executable(path)}
}

func readComponents(dir string) componentRecord {
	record := componentRecord{Components: []string{}}
	path := dir + "/safe-components"
	if _, err := os.Lstat(path); err != nil {
		return record
	}
	record.Present = true
	raw, err := readOwn(path)
	if err != nil {
		return record
	}
	schema, list := "", ""
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSuffix(line, "\n")
		if value, ok := strings.CutPrefix(line, "schema="); ok {
			schema = value
		} else if value, ok := strings.CutPrefix(line, "components="); ok {
			list = value
		}
	}
	if schema != "1" || strings.Trim(list, "abcdefghijklmnopqrstuvwxyz,") != "" {
		return record
	}
	one := 1
	record.Readable, record.Schema = true, &one
	record.Components = append(record.Components, strings.FieldsFunc(list, func(c rune) bool { return c == ',' })...)
	return record
}

func readParity(ctx context.Context, h *host.Host, name, version string) parity {
	var p parity
	if out, err := h.Sibling(ctx, "safe-"+name, "--no-init", version).Output(); err == nil {
		p.Direct = text(strings.TrimRight(string(out), "\n"))
	}
	if out, err := h.Sibling(ctx, "safe", name, "--no-init", "--version").Output(); err == nil {
		p.Routed = text(strings.TrimRight(string(out), "\n"))
	}
	p.Supported = p.Direct != nil && p.Routed != nil
	p.OK = p.Supported && *p.Direct == *p.Routed
	return p
}

func (t toolsReport) presence(name string) presence {
	path := ""
	if tool, listed := t.find(name); !listed {
		path, _ = host.Tool(name)
	} else if tool.Path != nil {
		path = *tool.Path
	}
	if path == "" {
		return presence{}
	}
	path = component(path).Resolved
	return presence{Present: true, Path: &path}
}

// versionLimit is how long a tool has to print its version.
const versionLimit = 10 * time.Second

func (p *presence) askVersion(ctx context.Context, h *host.Host, env []string) {
	if !p.Present {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, versionLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, *p.Path, "--version")
	cmd.Env = append(h.ToolEnv(), env...)
	out, _ := cmd.Output()
	line, _, _ := strings.Cut(string(out), "\n")
	p.Version = strings.ToValidUTF8(line, "?")
}

func coreState(ctx context.Context, h *host.Host) presence {
	core := component(h.Dir + "/safe-core")
	if !core.Executable {
		return presence{}
	}
	p := presence{Present: true, Path: &core.Resolved}
	out, _ := h.Sibling(ctx, "safe-core", "--version").Output()
	p.Version, _, _ = strings.Cut(string(out), "\n")
	return p
}

// podmanVersion starts podman as the runner does: it keeps its configuration
// under the home and refuses one that is no directory. In a process that can
// gain no privilege every start of podman is denied and fills the audit log
// of SELinux, so there it is looked up and not started.
func podmanVersion(ctx context.Context, h *host.Host, p *presence) {
	if !p.Present {
		return
	}
	if status, _ := os.ReadFile("/proc/self/status"); bytes.Contains(status, []byte("\nNoNewPrivs:\t1")) {
		no := false
		p.Probed = &no
		p.Note = "present but not probed: this process runs no-new-privs (sandbox) and podman needs a privilege transition the sandbox denies"
		return
	}
	env := []string{"HOME=" + h.Roots.Home}
	if dir := fmt.Sprintf("/run/user/%d", os.Getuid()); isDir(dir) {
		env = append(env, "XDG_RUNTIME_DIR="+dir)
	}
	p.askVersion(ctx, h, env)
}

func readCapabilities(ctx context.Context, h *host.Host) capabilities {
	c := capabilities{Command: "safe audit capabilities", Capabilities: json.RawMessage("{}")}
	raw, err := h.Sibling(ctx, "safe-audit", "capabilities", "--json").Output()
	var answer struct {
		Version      string          `json:"version"`
		Capabilities json.RawMessage `json:"capabilities"`
	}
	if err != nil || json.Unmarshal(raw, &answer) != nil {
		return c
	}
	c.Available, c.Version = true, &answer.Version
	if answer.Capabilities != nil {
		c.Capabilities = answer.Capabilities
	}
	return c
}

// readLockfileSupport asks what the installed scanner reads: a scanner that
// lost a format is present and says nothing of the projects that use it.
func readLockfileSupport(ctx context.Context, h *host.Host) (json.RawMessage, lockfileSupport) {
	var support lockfileSupport
	raw, err := h.Sibling(ctx, "safe-audit", "lockfile-support", "--json").Output()
	if err != nil || json.Unmarshal(raw, &support) != nil {
		raw = []byte(`{"scanner":null,"version":null,"ok":false,"formats":[],"unsupported":[],"note":"probe unavailable"}`)
		support = lockfileSupport{Note: "probe unavailable"}
	}
	return raw, support
}

var errLimit = errors.New("the probe did not finish")

// probe runs a hidden command of doctor under a deadline in its own process
// group, and ends the group with it.
func probe(ctx context.Context, h *host.Host, seconds int, args ...string) ([]byte, error) {
	limited, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	cmd := h.Sibling(limited, "safe", append([]string{"doctor"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if limited.Err() != nil {
		// Whatever ignored the first signal.
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return nil, errLimit
	}
	return out, err
}

// limit is a deadline a suite can shorten.
func limit(h *host.Host, name string, seconds int) int {
	if value, _ := seam.Value("keep." + name); value == "1" {
		fmt.Sscan(h.Caller.Get(name), &seconds)
	}
	return seconds
}

func readReadiness(ctx context.Context, h *host.Host, lane string) laneReadiness {
	if lane == "off" {
		return laneReadiness{State: "off", Causes: []laneCause{}}
	}
	return readReadinessWithin(ctx, h, limit(h, "SAFE_DOCTOR_LANE_READINESS_TIMEOUT", laneLimit))
}

func readReadinessWithin(ctx context.Context, h *host.Host, seconds int) laneReadiness {
	not := func(code, key, detail, remedy string) laneReadiness {
		return laneReadiness{State: "not_ready", Causes: []laneCause{{Code: code, Key: &key, Layer: text("runtime"), Detail: detail, Remedy: remedy}}}
	}
	failed := not("readiness_probe_failed", "npm", "the npm project lane readiness check could not complete", "rerun install.sh")
	// The directory is made and removed here: a reading that is killed cleans
	// nothing.
	scratch, err := h.MkdirTemp("safe-gate-project-lane.")
	if err != nil {
		return failed
	}
	defer os.RemoveAll(scratch)
	out, err := probe(ctx, h, seconds, laneProbe, scratch)
	if errors.Is(err, errLimit) {
		return not("readiness_timeout", "npm", fmt.Sprintf("the npm project lane readiness check did not finish within %ds (a version manager or npm probe may be hanging)", seconds),
			"run mise which npm (or npm --version) in this directory to see what hangs")
	}
	// The exit status repeats what the document says.
	var reading laneReadiness
	if json.Unmarshal(out, &reading) != nil || reading.State == "" || reading.Causes == nil {
		return failed
	}
	return reading
}

func readManagerTrust(ctx context.Context, h *host.Host) managerTrust {
	unread := func(manager, reason string) managerTrust { return managerTrust{Manager: manager, Reason: &reason} }
	seconds := limit(h, "SAFE_DOCTOR_MANAGER_TRUST_TIMEOUT", trustLimit)
	out, err := probe(ctx, h, seconds, trustProbe)
	if errors.Is(err, errLimit) {
		return unread("found", fmt.Sprintf("the version manager did not answer within %ds", seconds))
	}
	var trust managerTrust
	if err != nil || json.Unmarshal(out, &trust) != nil || !trust.valid() {
		return unread("unknown", "the reading of the version manager's trust settings failed")
	}
	return trust
}

func (t managerTrust) valid() bool {
	if !slices.Contains([]string{"absent", "found", "relative", "unknown"}, t.Manager) {
		return false
	}
	if t.Read {
		return t.Yes != nil && t.Trusted != nil
	}
	return t.Reason != nil || t.Manager == "absent"
}

// miseShims counts the shims that lead to safe's mise wrapper, and those that
// lead to the manager itself and so around the gate.
func miseShims(h *host.Host) (bound, unbound int) {
	gate := h.Roots.Bin + "/mise"
	if wrapper.Marked(gate, "mise") != wrapper.Ours {
		return 0, 0
	}
	data := h.Caller.Get("MISE_DATA_DIR")
	if data == "" {
		data = h.Roots.Home + "/.local/share/mise"
	}
	shims, _ := os.ReadDir(data + "/shims")
	for _, shim := range shims {
		if shim.Type()&os.ModeSymlink == 0 {
			continue
		}
		if sameFile(data+"/shims/"+shim.Name(), gate) {
			bound++
		} else {
			unbound++
		}
	}
	return bound, unbound
}
