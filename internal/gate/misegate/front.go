package misegate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/wrapper"
)

// mise puts the [env] _.path directories of its configuration before those of
// its tools: the project's first, then the user's, then the system's. A
// variable can name the system configuration, so safe gives mise one whose
// only entry is a directory of links to its wrappers.

const systemConfig = "MISE_SYSTEM_CONFIG_FILE"

// frontTools are the package managers with a wrapper. mise itself and the
// programs that run a package are found on the caller's PATH, as before.
var frontTools = slices.DeleteFunc(slices.Clone(wrapper.Tools), func(name string) bool { return name == "mise" })

// front writes the directory and the configuration that names it. It returns
// that file and the tools that have a wrapper. Both stay on disk: the command
// replaces this process, so nothing is left to remove them.
func front(g *gate.Gate) (config string, wrapped []string, err error) {
	dir := g.Host.Roots.Cache + "/mise-front"
	bin := dir + "/bin"
	if err := os.MkdirAll(bin, 0o700); err != nil {
		return "", nil, err
	}
	for _, tool := range frontTools {
		link, wrapper := bin+"/"+tool, g.Host.Roots.Bin+"/"+tool
		if !g.Wrapped(wrapper) {
			if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
				return "", nil, err
			}
			continue
		}
		wrapped = append(wrapped, tool)
		if at, err := os.Readlink(link); err == nil && at == wrapper {
			continue
		}
		if err := publish(link, func(name string) error { return os.Symlink(wrapper, name) }); err != nil {
			return "", nil, err
		}
	}
	// A JSON string is a TOML string.
	path, err := json.Marshal(bin)
	if err != nil {
		return "", nil, err
	}
	config = dir + "/system.toml"
	text := "[env]\n_.path = [" + string(path) + "]\n"
	if old, err := os.ReadFile(config); err == nil && string(old) == text {
		return config, wrapped, nil
	}
	return config, wrapped, publish(config, func(name string) error { return os.WriteFile(name, []byte(text), 0o600) })
}

// publish puts a file in place in one step: another command can be reading it.
func publish(path string, write func(string) error) error {
	dir, err := os.MkdirTemp(filepath.Dir(filepath.Dir(path)), ".mise-front-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	staged := dir + "/" + filepath.Base(path)
	if err := write(staged); err != nil {
		return err
	}
	return os.Rename(staged, path)
}

// guard has the package managers of p start through safe's wrappers. It runs
// p.First, and leaves in the caller's environment what the command needs. Any
// result but 0 ends the command.
func (c *command) guard(p *Providers) int {
	var named []string
	for _, tool := range frontTools {
		if regexp.MustCompile(`(^|[^A-Za-z0-9_])` + tool + `($|[^A-Za-z0-9_])`).MatchString(p.Named) {
			named = append(named, tool)
		}
	}
	if len(named) == 0 {
		return c.first(p)
	}
	caller := c.gate.Host.Caller
	before, was := caller.Lookup(systemConfig)
	restore := func() {
		if was {
			caller.Set(systemConfig, before)
		} else {
			caller.Unset(systemConfig)
		}
	}
	if why := c.lead(p, named); why != "" {
		restore()
		if code := c.Approve(Approval{
			Subject:  "mise " + p.Verb,
			Event:    "MISE_DEPS",
			Says:     "safe: the [deps] of the mise configuration start a package manager, and " + why + ". What it installs would not be audited.",
			Question: "safe: run mise " + p.Verb + " anyway, this once?",
			Refusal:  "mise " + p.Verb + " — the [deps] of the mise configuration start a package manager, and " + why + ", so what it installs would not be audited; run the package manager itself, or an operator runs the same command at their terminal and confirms",
		}); code != 0 {
			return code
		}
		return c.first(p)
	}
	if code := c.first(p); code != 0 || p.First == nil {
		return code
	}
	restore()
	return 0
}

// lead sets the variable and checks what it gives: a project can put its own
// programs before the wrappers, and a system configuration of the machine
// would not be read any more. It returns why the wrappers do not lead.
func (c *command) lead(p *Providers, named []string) string {
	const unknown = "safe cannot tell which program mise would start"
	ask := func(args ...string) ([]byte, error) { return c.Mise(append(slices.Clone(p.Context), args...)...) }
	configs := func() ([]string, error) {
		out, err := ask("config", "ls", "--json")
		if err != nil {
			return nil, err
		}
		return parseConfigs(out)
	}
	before, err := configs()
	if err != nil {
		return unknown
	}
	config, wrapped, err := front(c.gate)
	if err != nil {
		return "safe cannot write its directory of wrappers (" + err.Error() + ")"
	}
	c.gate.Host.Caller.Set(systemConfig, config)
	after, err := configs()
	if err != nil {
		return unknown
	}
	for _, path := range before {
		if !slices.Contains(after, path) {
			return "safe can put its wrappers first only in place of the system configuration " + path
		}
	}
	out, err := ask("env", "--json")
	if err != nil {
		return unknown
	}
	vars, err := object(out)
	if err != nil {
		return unknown
	}
	path := ""
	for _, v := range vars {
		if v.key == "PATH" && json.Unmarshal(v.value, &path) != nil {
			return unknown
		}
	}
	for _, tool := range named {
		if !slices.Contains(wrapped, tool) {
			// This installation gates it nowhere.
			c.Say("safe: mise " + p.Verb + ": safe has no wrapper for " + tool + " in " + c.gate.Host.Roots.Bin + " — not audit-gated; to gate it: install.sh --wrappers")
			continue
		}
		program := ""
		for _, dir := range strings.Split(path, ":") {
			if candidate := strings.TrimSuffix(dir, "/") + "/" + tool; dir != "" && c.gate.Executable(candidate) {
				program = candidate
				break
			}
		}
		switch {
		case program == "":
			return unknown
		case !c.gate.Wrapped(program):
			return "mise would start " + program + " before safe's wrapper"
		}
	}
	return ""
}

// first runs the automatic providers. mise stops a command when one fails, and
// so does this.
func (c *command) first(p *Providers) int {
	if p.First == nil {
		return 0
	}
	d, refusal := c.gate.FindDelegate("mise")
	if refusal != nil {
		return c.gate.Host.Refuse(refusal.Code, "%s", refusal.Line("mise"))
	}
	cmd, finish := c.gate.DelegateCommand(context.Background(), d, p.First...)
	defer finish()
	h := c.gate.Host
	cmd.Stdin, cmd.Stdout, cmd.Stderr = h.Stdin, h.Stdout, h.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return exit.ExitCode()
	}
	return c.gate.Host.Refuse(1, "safe: mise %s: the package managers of [deps] did not run: %v", p.Verb, err)
}
