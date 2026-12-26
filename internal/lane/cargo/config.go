//go:build linux

package cargo

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/tomlread"
)

// cargo takes its settings from files, the command line and the environment.
// The operator's own file is in .cargo of the home that safe's record names:
// it alone says which other registries they use. A setting of any other place
// can put a crate that nobody judged in the place of a judged one, so each
// place is held to the same reading.

// homeOf is cargo's own directory.
func homeOf(g *gate.Gate, dir string) string {
	home := g.Host.Caller.Get("CARGO_HOME")
	if home == "" {
		home = g.Host.Caller.Get("HOME") + "/.cargo"
	}
	return join(dir, home)
}

// configsOf are cargo's configuration files for a directory, the nearest
// first, without the operator's own in home.
func configsOf(dir, home string) (files []string) {
	for {
		if at := dir + "/.cargo"; at != home {
			if file := configIn(at); file != "" {
				files = append(files, file)
			}
		}
		if dir == "/" {
			return files
		}
		dir = filepath.Dir(dir)
	}
}

// configIn is the configuration file in a directory, "" without one. cargo
// reads the older name when it finds both.
func configIn(dir string) string {
	for _, name := range []string{"config", "config.toml"} {
		if file := dir + "/" + name; lane.Exists(file) {
			return file
		}
	}
	return ""
}

// ownConfig is the directory of the operator's own configuration.
func ownConfig(g *gate.Gate) string { return g.Host.Roots.Home + "/.cargo" }

// toolchainOf is the file that names rustup's toolchain for a directory.
func toolchainOf(dir string) string {
	for {
		for _, name := range []string{"rust-toolchain", "rust-toolchain.toml"} {
			if file := dir + "/" + name; lane.Exists(file) {
				return file
			}
		}
		if dir == "/" {
			return ""
		}
		dir = filepath.Dir(dir)
	}
}

// harmless are the tables of a configuration that change neither which crates
// a command needs nor where they come from.
var harmless = words(`alias build cache cargo-new doc env future-incompat-report host http install net profile target term`)

// carried are the settings of a project that say where crates come from.
var carried = map[string][]string{
	"registries": words("index token protocol"),
	"registry":   words("default token"),
	"source":     words("replace-with registry local-registry directory git branch tag rev"),
	"resolver":   words("incompatible-rust-versions feature-unification"),
}

// configuration is what one place says.
type configuration struct {
	// lines are the settings that the copy of the project needs, in cargo's
	// own form, one each.
	lines []string
	// odd are the ones that the lane does not follow.
	odd []string
	// replaced: another source stands in the place of the one that Cargo.lock
	// names. cargo then compiles what that source has, a directory with any
	// files in it for instance.
	replaced      bool
	customDefault bool
	tokens        []string
}

// settings reads one place. A path in it is relative to dir.
func settings(dir string, raw []byte) (found configuration, err error) {
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return found, err
	}
	keep := func(table string, path []string, value any) {
		key := path[len(path)-1]
		written, ok := value.(string)
		if !ok || !slices.Contains(carried[table], key) {
			found.odd = append(found.odd, strings.Join(path, "."))
			return
		}
		switch key {
		case "directory", "local-registry":
			written = join(dir, written)
		case "replace-with":
			found.replaced = true
		case "default":
			if table == "registry" && written != "crates-io" {
				found.customDefault = true
			}
		case "token":
			found.tokens = append(found.tokens, written)
		}
		quoted := make([]string, len(path))
		for i, name := range path {
			quoted[i] = quote(name)
		}
		found.lines = append(found.lines, strings.Join(quoted, ".")+" = "+quote(written))
	}
	for table, value := range doc {
		if slices.Contains(harmless, table) {
			// How git is started decides whether a private repository opens.
			if cli, ok := doc.Table("net")["git-fetch-with-cli"].(bool); ok && table == "net" {
				found.lines = append(found.lines, "net.git-fetch-with-cli = "+strconv.FormatBool(cli))
			}
			continue
		}
		members, ok := value.(tomlread.Table)
		if !ok || carried[table] == nil {
			found.odd = append(found.odd, table)
			continue
		}
		for key, value := range members {
			inner, nested := value.(tomlread.Table)
			if !nested {
				keep(table, []string{table, key}, value)
				continue
			}
			for name, value := range inner {
				keep(table, []string{table, key, name}, value)
			}
		}
	}
	slices.Sort(found.odd)
	slices.Sort(found.lines)
	return found, nil
}

// readCommandLine reads the --config of the command: a file, or one setting.
func (c *command) readCommandLine() {
	for i := 0; i < len(c.line.shared); i += 2 {
		if c.line.shared[i] != "--config" {
			continue
		}
		value := c.line.shared[i+1]
		dir, raw := c.dir, []byte(value)
		if file := join(c.dir, value); value != "" && lane.Exists(file) {
			dir = filepath.Dir(filepath.Dir(file))
			var err error
			if raw, err = os.ReadFile(file); err != nil {
				c.aside, c.asideKind = "a --config file that cannot be read", lane.CommandForm
				return
			}
		}
		found, err := settings(dir, raw)
		if what := found.decisive(err); what != "" {
			c.aside, c.asideKind = "a --config that can change the crates of the project ("+what+")", lane.CommandForm
			return
		}
		c.given = append(c.given, found.lines...)
		c.secrets = append(c.secrets, found.tokens...)
		c.customDefault = c.customDefault || found.customDefault
	}
}

// decisive is what of a place cannot be taken along, "" for nothing.
func (f configuration) decisive(err error) string {
	switch {
	case err != nil:
		return err.Error()
	case f.replaced:
		return "source replacement"
	}
	return strings.Join(f.odd, ", ")
}

// readEnvironment reads the variables that cargo takes as settings, and the
// configuration of a CARGO_HOME that is not the operator's own directory.
func (c *command) readEnvironment() {
	caller := c.gate.Host.Caller
	if name := steering(caller); name != "" {
		c.aside, c.asideKind = "the environment variable "+name+", which can change the crates of the project,", lane.ManagerSetting
		return
	}
	for _, name := range caller.Names() {
		if strings.HasPrefix(name, "CARGO_REGISTR") && strings.HasSuffix(name, "_TOKEN") {
			c.secrets = append(c.secrets, caller.Get(name))
		}
	}
	own := ownConfig(c.gate)
	c.secrets = append(c.secrets, tokensIn(own)...)
	if same(c.home, own) {
		return
	}
	c.secrets = append(c.secrets, tokensIn(c.home)...)
	file := configIn(c.home)
	if file == "" || slices.Contains(c.configs, file) {
		return
	}
	raw, err := os.ReadFile(file)
	var found configuration
	if err == nil {
		found, err = settings(filepath.Dir(c.home), raw)
	}
	// Where a token comes from is the machine's own matter.
	found.odd = slices.DeleteFunc(found.odd, func(key string) bool { return strings.Contains(key, "credential") })
	if what := found.decisive(err); what != "" {
		c.aside, c.asideKind = "the configuration of another CARGO_HOME than your own ("+what+" in "+file+")", lane.ManagerSetting
	}
}

// steering is a variable that puts other crates in the place of those that
// Cargo.lock names, "" without one.
func steering(caller *callerenv.Env) string {
	for _, name := range caller.Names() {
		if caller.Get(name) == "" {
			continue
		}
		switch {
		case name == "CARGO_PATHS", name == "CARGO_INCLUDE", name == "CARGO_UNSTABLE_CONFIG_INCLUDE",
			strings.HasPrefix(name, "CARGO_SOURCE_"), strings.HasPrefix(name, "CARGO_PATCH_"), strings.HasPrefix(name, "__CARGO_"):
			return name
		}
	}
	return ""
}

// quietCompiler keeps the programs that settings put around the compiler out
// of a cargo that only resolves: it asks the compiler for its version.
var quietCompiler = []string{"RUSTC_WRAPPER=", "RUSTC_WORKSPACE_WRAPPER=", "CARGO_BUILD_RUSTC_WRAPPER=", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER="}

// tokensIn are the tokens in cargo's own directory.
func tokensIn(home string) (tokens []string) {
	for _, name := range []string{"credentials", "credentials.toml", "config", "config.toml"} {
		raw, err := os.ReadFile(home + "/" + name)
		if err != nil {
			continue
		}
		if found, err := settings(home, raw); err == nil {
			tokens = append(tokens, found.tokens...)
		}
	}
	return tokens
}

func same(one, other string) bool {
	if one == other {
		return true
	}
	a, errA := physical(one)
	b, errB := physical(other)
	return errA == nil && errB == nil && a == b
}

// configure gives the copy of the project the project's own configuration of
// where crates come from. What else could change the crates is a shape the
// lane does not cover.
func (c *command) configure(r *lane.Run) *lane.Stop {
	r.Conceal(c.secrets...)
	for _, file := range c.configs {
		raw, err := os.ReadFile(file)
		if err != nil {
			return lane.Broken("the cargo configuration "+file+" cannot be read", "verify the file and retry")
		}
		found, err := settings(filepath.Dir(filepath.Dir(file)), raw)
		if err != nil {
			found.odd = []string{err.Error()}
		}
		r.Conceal(found.tokens...)
		if lane.WriteFile(c.base+filepath.Dir(file)+"/config.toml", []byte(strings.Join(found.lines, "\n")+"\n")) != nil {
			return lane.Broken("cannot prepare the copy of the project", "fix temporary storage and retry")
		}
		if len(found.odd) > 0 {
			what := "a cargo configuration that can change the crates of the project (" + laneredact.Text(strings.Join(found.odd, ", ")) + ")"
			if stop := c.apart(r, file, raw, what); stop != nil {
				return stop
			}
			continue
		}
		if found.customDefault {
			c.customDefault = true
		}
		if !found.replaced {
			continue
		}
		c.replacedSource = true
		if !c.isCommitted(file, raw) {
			return lane.Refuse(host.Policy, "the cargo configuration "+file+" puts another source in the place of a registry, and that is not committed: nothing says whose code it is",
				"commit it, or put the setting in the cargo configuration of your home directory, then retry").As(lane.ProjectShape)
		}
		r.Say("%s puts another source in the place of a registry: what cargo compiles is held to that source, and its files to the project's own history", laneredact.Text(file))
	}
	if c.toolchain == "" {
		return nil
	}
	raw, err := os.ReadFile(c.toolchain)
	if err != nil {
		return lane.Broken(c.toolchain+" cannot be read", "verify the file and retry")
	}
	if doc, err := tomlread.Parse(raw); err == nil && doc.Table("toolchain").Text("path") != "" {
		return c.apart(r, c.toolchain, raw, "a toolchain at a path of its own")
	}
	return nil
}

// apart routes a project for what one of its files says: the ordinary gate
// when the file is committed, a refusal otherwise.
func (c *command) apart(r *lane.Run, file string, raw []byte, what string) *lane.Stop {
	if rel, err := filepath.Rel(c.root, file); err == nil && filepath.IsLocal(rel) {
		if lane.WriteFile(r.Scratch+"/snapshot/"+rel, raw) != nil {
			return lane.Broken("cannot snapshot "+rel, "fix temporary storage and retry")
		}
		r.Collect(what, rel)
		return nil
	}
	what += " in " + laneredact.Text(file)
	if c.isCommitted(file, raw) {
		return r.OneShot(what)
	}
	return r.Unsupported(what).As(lane.ManagerSetting)
}

// isCommitted reports whether a file is as the head of its git work tree has
// it.
func (c *command) isCommitted(file string, raw []byte) bool {
	committed, err := lane.ReadCommitted(c.gate.Host, filepath.Dir(file), filepath.Base(file))
	return err == nil && committed.Found && bytes.Equal(committed.Raw, raw)
}
