//go:build linux

package golang

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/lane"
)

// goEnv is what "go env" says of where the modules of a command come from.
type goEnv struct {
	GOMOD, GOWORK, GOMODCACHE, GOFLAGS, GOTOOLCHAIN, GOVERSION string
	GOPROXY, GONOPROXY, GONOSUMDB, GOPRIVATE, GOSUMDB          string
}

var envNames = []string{"GOMOD", "GOWORK", "GOMODCACHE", "GOFLAGS", "GOTOOLCHAIN", "GOVERSION", "GOPROXY", "GONOPROXY", "GONOSUMDB", "GOPRIVATE", "GOSUMDB"}

// replaceEnv deletes any existing entry whose key is set in overrides and
// appends overrides.
func replaceEnv(env, overrides []string) []string {
	keys := make([]string, 0, len(overrides))
	for _, entry := range overrides {
		name, _, _ := strings.Cut(entry, "=")
		keys = append(keys, name)
	}
	env = slices.DeleteFunc(env, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.Contains(keys, name)
	})
	return append(env, overrides...)
}

// ask runs "go env". It reads go.mod, and never fetches another Go for it.
func (c *command) ask(more ...string) (env goEnv, ok bool) {
	delegate, refusal := c.gate.FindDelegate("go")
	if refusal != nil {
		return env, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd, finish := c.gate.DelegateCommand(ctx, delegate, append([]string{"env", "-json"}, envNames...)...)
	defer finish()
	cmd.Dir = c.dir
	cmd.Env = replaceEnv(cmd.Env, append([]string{"GOTOOLCHAIN=local"}, more...))
	out, err := cmd.Output()
	return env, err == nil && json.Unmarshal(out, &env) == nil
}

// askOperator reads the settings of the operator's own Go configuration from
// the home of the roots record, never from the caller's HOME,
// XDG_CONFIG_HOME, GOENV or GOROOT.
func (c *command) askOperator() {
	c.operator, _ = c.ask(
		"HOME="+c.gate.Host.Roots.Home, "XDG_CONFIG_HOME=", "GOENV=", "GOROOT=",
		"GOPROXY=", "GONOPROXY=", "GONOSUMDB=", "GOPRIVATE=", "GOSUMDB=",
	)
}

// look finds the project of a command and the files that name its modules.
// false: there is no module, or go cannot say.
func (c *command) look() bool {
	c.dir = c.gate.Path(".")
	if c.line.dir != "" {
		c.dir = c.gate.Path(c.line.dir)
	}
	dir, err := filepath.Abs(c.dir)
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return false
	}
	c.dir = dir
	env, ok := c.ask()
	if !ok {
		return false
	}
	c.env = env
	c.line.settings(env.GOFLAGS)
	work := env.GOWORK
	if work == "off" || c.line.verb == "get" || c.line.verb == "mod tidy" || c.line.verb == "mod vendor" {
		// These work on one module, whatever go.work says.
		work = ""
	}
	if work != "" {
		return c.lookWork(work)
	}
	if !filepath.IsAbs(env.GOMOD) || env.GOMOD == os.DevNull {
		return false
	}
	root, err := filepath.EvalSymlinks(filepath.Dir(env.GOMOD))
	if err != nil {
		return false
	}
	c.root = root
	mod := root + "/go.mod"
	if name := c.line.modfile; name != "" {
		if !filepath.IsAbs(name) {
			name = c.dir + "/" + name
		}
		if !strings.HasSuffix(name, ".mod") {
			// go refuses it.
			return false
		}
		mod = filepath.Clean(name)
	}
	c.modules = []source{{root, mod, strings.TrimSuffix(mod, ".mod") + ".sum"}}
	parsed := c.parse(mod)
	if parsed == nil {
		return c.odd != ""
	}
	if !c.line.changes() && c.vendors(root, parsed.minor() >= 14) {
		c.vendor = root + "/vendor/modules.txt"
	}
	c.whole = c.vendor == "" && (parsed.minor() < 17 || !c.line.changes() && c.line.abroad(parsed.module))
	return true
}

// lookWork finds the modules of an active workspace.
func (c *command) lookWork(file string) bool {
	root, err := filepath.EvalSymlinks(filepath.Dir(file))
	if err != nil {
		return false
	}
	if c.line.changes() {
		// go refuses -mod=mod there.
		return false
	}
	c.root, c.workFile = root, root+"/"+filepath.Base(file)
	work := c.parse(c.workFile)
	if work == nil {
		return c.odd != ""
	}
	for _, use := range work.uses {
		if !filepath.IsAbs(use) {
			use = root + "/" + use
		}
		dir, err := filepath.EvalSymlinks(use)
		if err != nil {
			return false
		}
		c.modules = append(c.modules, source{dir, dir + "/go.mod", dir + "/go.sum"})
	}
	if len(c.modules) == 0 {
		return false
	}
	slices.SortFunc(c.modules, func(a, b source) int { return strings.Compare(a.dir, b.dir) })
	if c.vendors(root, work.minor() >= 22) {
		c.vendor = root + "/vendor/modules.txt"
	}
	c.whole = c.vendor == ""
	return true
}

func (c *command) parse(file string) *modfile {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	parsed, err := readModfile(raw)
	if err != nil {
		c.odd, c.oddFile = filepath.Base(file)+": "+err.Error(), file
		return nil
	}
	return parsed
}

// vendors reports whether go builds from the vendor directory. It does on its
// own from a version of Go on.
func (c *command) vendors(root string, byItself bool) bool {
	if c.line.verb == "mod vendor" || c.line.verb == "mod download" {
		return false
	}
	return (c.line.mod == "vendor" || c.line.mod == "" && byItself) && lane.Regular(root+"/vendor/modules.txt")
}

// overlaid refuses an -overlay that gives go other module files than those the
// lane reads.
func (c *command) overlaid(r *lane.Run) *lane.Stop {
	name := c.line.overlay
	if !filepath.IsAbs(name) {
		name = c.dir + "/" + name
	}
	var overlay struct{ Replace map[string]string }
	raw, err := os.ReadFile(name)
	if err != nil || json.Unmarshal(raw, &overlay) != nil {
		return &lane.Stop{Route: lane.HandOver} // go refuses it
	}
	guarded := []string{"go.mod", "go.sum", "go.work", "go.work.sum", "modules.txt"}
	for _, m := range c.modules {
		guarded = append(guarded, filepath.Base(m.mod), filepath.Base(m.sum))
	}
	if c.workFile != "" {
		guarded = append(guarded, filepath.Base(c.workFile), filepath.Base(c.workFile)+".sum")
	}
	for file := range overlay.Replace {
		base := filepath.Base(filepath.Clean(file))
		if slices.Contains(guarded, base) {
			return r.Unsupported("an -overlay that replaces " + base).As(lane.CommandForm)
		}
	}
	return nil
}

// --- running go ----------------------------------------------------------------

// ownNames are the variables that decide where modules come from and where
// they go. Each go of the lane gets the lane's own.
var ownNames = words(`GOFLAGS GOPROXY GOPRIVATE GONOPROXY GONOSUMDB GOSUMDB GOINSECURE GOMODCACHE GOENV GOWORK GOTOOLCHAIN GO111MODULE GONOSUMCHECK GOPACKAGESDRIVER`)

// setting is a value of a variable of go that is never empty: an empty one
// reads as unset, and the operator's file would speak.
func setting(name, value string) string {
	if value == "" {
		value = "none"
	}
	return name + "=" + value
}

// environment is that of a go of the lane.
func (c *command) environment(cache string, proxies []string, more ...string) []string {
	noSum := c.operator.GONOSUMDB
	for name := range c.accepted {
		if _, unlisted := c.origin(name); unlisted {
			noSum += "," + name
		}
	}
	if c.view != nil {
		for _, registry := range c.view.Registries(ecosystem) {
			noSum += "," + strings.Join(registry.Namespace, ",")
		}
	}
	sumDB := c.operator.GOSUMDB
	if sumDB == "" {
		sumDB = "sum.golang.org"
	}
	return append([]string{"GOFLAGS=-modcacherw", "GO111MODULE=on", "GOWORK=off", "GOTOOLCHAIN=local", "GOMODCACHE=" + cache,
		"GOENV=" + c.gate.Host.Roots.Home + "/.config/go/env",
		"GOPROXY=" + strings.Join(append(proxies, c.env.GOPROXY), ","), "GOSUMDB=" + sumDB,
		setting("GOPRIVATE", ""), setting("GOINSECURE", ""),
		setting("GONOPROXY", c.env.GONOPROXY), setting("GONOSUMDB", strings.Trim(noSum, ","))}, more...)
}

// goLimit ends a go that will not end.
const goLimit = time.Hour

// run runs go in a directory, and gives its standard output apart.
func (c *command) run(r *lane.Run, dir string, env []string, args ...string) (out, said []byte, code int) {
	delegate, refusal := c.gate.FindDelegate("go")
	if refusal != nil {
		return nil, []byte(refusal.Line("go")), refusal.Code
	}
	cmd, finish := c.gate.DelegateCommand(context.Background(), delegate, args...)
	defer finish()
	cmd.Dir = dir
	cmd.Env = slices.DeleteFunc(cmd.Env, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.Contains(ownNames, name)
	})
	cmd.Env = append(cmd.Env, env...)
	return capture(r, cmd)
}

func capture(r *lane.Run, cmd *exec.Cmd) (out, said []byte, code int) {
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code = r.Child(cmd, goLimit)
	return []byte(stdout.String()), []byte(stderr.String()), code
}
