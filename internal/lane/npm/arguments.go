//go:build linux

package npm

import (
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// neverKeys are the settings of npm that name what npm or Node loads when it
// starts, or a place it writes to. A refusal of a command that has one, from
// wherever, can never be answered away: npm would load the file before the
// lane could look at it.
var neverKeys = []string{"node-options", "script-shell", "onload-script", "extension-file", "userconfig", "globalconfig", "cache", "logs-dir"}

// StartupInput reads the command line as npm does, so that an abbreviation or
// a shorthand counts.
func (c *command) StartupInput(r *lane.Run) bool {
	env := r.Gate.Host.Caller
	if c.startup || env.Get("NODE_OPTIONS") != "" {
		return true
	}
	seen := npmgate.Parse(c.args).Seen
	if slices.ContainsFunc(neverKeys, func(key string) bool { return seen[key] }) {
		return true
	}
	return slices.ContainsFunc(env.Names(), func(name string) bool {
		key, ok := strings.CutPrefix(settingName(name), "npm_config_")
		// npm reads an empty variable as one that is not set.
		return ok && env.Get(name) != "" && slices.Contains(neverKeys, strings.ReplaceAll(key, "_", "-"))
	})
}

// globalForm refuses the spellings that choose or negate global mode other
// than -g and --global without a value: npm versions do not read them alike.
func globalForm(r *lane.Run, args []string) *lane.Stop {
	plain := ""
	for _, arg := range args {
		if arg == "--" {
			return nil
		}
		if plain != "" && (arg == "true" || arg == "false") {
			return r.Unsupported(plain + " followed by a separate value (" + arg + "); use the plain form -g or --global").As(lane.CommandForm)
		}
		plain = ""
		name, _, valued := strings.Cut(arg, "=")
		switch name {
		case "-g", "--global":
			if !valued {
				plain = arg
				continue
			}
		case "--no-global", "--location", "--no-location":
		default:
			continue
		}
		return r.Unsupported("the option " + name + ", which selects or negates global mode in a form the lane cannot carry; use the plain form -g or --global for a global command").As(lane.CommandForm)
	}
	return nil
}

// plainGlobal reports whether npm reads the command as a global one. Without
// an option there is nothing to read.
func plainGlobal(args []string) bool {
	if end := slices.Index(args, "--"); end >= 0 {
		args = args[:end]
	}
	for _, arg := range args {
		if npmgate.IsTerminator(arg) {
			return false
		}
		if len(arg) > 1 && arg[0] == '-' {
			return npmgate.Parse(args).Global
		}
	}
	return false
}

// destinationOption refuses an option that has npm read or write a file of the
// caller's choice when it starts.
func destinationOption(r *lane.Run, args []string) *lane.Stop {
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "--":
			return nil
		case "--userconfig", "--globalconfig":
			return r.Unsupported("the option " + name + ", which selects a configuration file npm reads at start-up")
		case "--cache", "--logs-dir":
			return r.Unsupported("the option " + name + ", which selects a storage destination")
		}
	}
	return nil
}

// choice is the workspace selection of the command line.
type choice struct {
	any, all, none bool
	// root is what the command says of the root package: "", "with" or
	// "without".
	root string
	// named are the values of -w and --workspace, and args the options as they
	// were written.
	named, args []string
}

// parse reads the words after the verb. An option the lane does not know how
// to give to the projection and to the frozen install alike is refused: it
// would act on one of them only.
func (c *command) parse(r *lane.Run) *lane.Stop {
	refuse := func(what string) *lane.Stop { return r.Unsupported(what).As(lane.CommandForm) }
	project := func(words ...string) { c.projected = append(c.projected, words...) }
	c.projected = []string{c.args[0]}
	workspace := func(words ...string) {
		c.choice.any = true
		c.choice.args = append(c.choice.args, words...)
		project(words...)
	}
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		name, value, valued := strings.Cut(arg, "=")
		switch name {
		case "--dry-run":
			if valued && value != "true" {
				return refuse(notCarried(name))
			}
			r.Plan.DryRun = true
		case "--omit", "--include":
			if value != "dev" && value != "optional" && value != "peer" {
				return refuse(notCarried(name))
			}
			c.carried = append(c.carried, arg)
			project(arg)
		case "--os", "--cpu", "--libc":
			if value == "" {
				return refuse(notCarried(name))
			}
			c.carried = append(c.carried, arg)
			project(arg)
		case "--production", "--only", "--no-optional":
			// npm's older words for an omission.
			omit := "--omit=dev"
			switch {
			case name == "--no-optional" && !valued:
				omit = "--omit=optional"
			case name == "--production" && (!valued || value == "true"), name == "--only" && (value == "prod" || value == "production"):
			default:
				return refuse(notCarried(name))
			}
			c.carried = append(c.carried, omit)
			project(omit)
		case "--legacy-peer-deps", "--strict-peer-deps", "--force", "-f", "--prefer-offline", "--prefer-online", "--progress", "--no-progress":
			if valued && (value != "true" || name == "--no-progress") {
				return refuse(notCarried(name))
			}
			c.carried = append(c.carried, arg)
			project(arg)
		case "--loglevel", "--silent", "-s", "--quiet", "-q", "--verbose", "-d", "-dd", "-ddd":
			// What the caller sees is the install. The plan's npm speaks to the
			// lane.
			if valued && (name != "--loglevel" || value == "") {
				return refuse(notCarried(name))
			}
			c.shown = append(c.shown, arg)
			if name == "--loglevel" && !valued {
				if i++; i == len(c.args) || strings.HasPrefix(c.args[i], "-") {
					return refuse(arg + " without a value")
				}
				c.shown = append(c.shown, c.args[i])
			}
		case "--ignore-scripts":
			if valued && value != "true" {
				return refuse(notCarried(name))
			}
			project(arg)
		case "--audit", "--fund":
			if value != "false" {
				return refuse(notCarried(name))
			}
			project(arg)
		case "--no-audit", "--no-fund":
			if valued {
				return refuse(notCarried(name))
			}
			project(arg)
		case "--save-exact", "-E", "--save", "-S", "--save-dev", "-D", "--save-prod", "-P", "--save-optional", "-O", "--save-peer":
			if valued {
				return refuse(notCarried(name))
			}
			c.saves = true
			project(arg)
		case "-w", "--workspace":
			if valued && name == "-w" {
				return refuse(notCarried(name))
			}
			if valued && value == "" {
				return refuse("--workspace with an empty value")
			}
			if !valued {
				if i++; i == len(c.args) || c.args[i] == "" {
					return refuse(arg + " without a workspace member value")
				}
				value = c.args[i]
				workspace(arg, value)
			} else {
				workspace(arg)
			}
			c.choice.named = append(c.choice.named, value)
		case "-ws":
			if valued {
				return refuse(notCarried(name))
			}
			return refuse("-ws is not accepted (use --ws or --workspaces)")
		case "--ws", "--workspaces", "--no-workspaces":
			if valued && (name != "--workspaces" || value != "true" && value != "false") {
				if name == "--workspaces" {
					return refuse(name + " with a value other than true or false")
				}
				return refuse(notCarried(name))
			}
			c.choice.none = name == "--no-workspaces" || value == "false"
			c.choice.all = !c.choice.none
			workspace(arg)
		case "--include-workspace-root", "--iwr", "--no-include-workspace-root", "--no-iwr":
			negated := strings.HasPrefix(name, "--no-")
			switch {
			case valued && negated:
				return refuse(notCarried(name))
			case valued && value != "true" && value != "false":
				return refuse(name + " with a value other than true or false")
			case negated || value == "false":
				c.choice.root = "without"
				workspace("--no-include-workspace-root")
			default:
				c.choice.root = "with"
				workspace("--include-workspace-root")
			}
		case "--package-lock-only":
			switch {
			case valued && value != "true":
				return refuse(name + " with a value other than true")
			case r.Verb == "ci":
				return refuse("npm ci with --package-lock-only (a combination npm does not define: ci installs from the lockfile and never writes one)")
			case r.Verb == "prune":
				return refuse("npm prune with --package-lock-only (the lane takes that caller mode for install, update and dedupe only)")
			}
			r.Plan.LockOnly, r.Plan.LockOnlyOption = true, "--package-lock-only"
			project(arg)
		default:
			if strings.HasPrefix(arg, "-") {
				return refuse(notCarried(name))
			}
			if r.Verb == "update" {
				if !projectlane.ValidPackageName(arg) {
					return refuse("naming what is no package of the registry to npm update (" + laneredact.Text(arg) + ")")
				}
				project(arg)
				continue
			}
			if r.Verb != "install" {
				return refuse("naming packages to npm " + r.Verb)
			}
			c.specs = append(c.specs, arg)
			project(arg)
		}
	}
	return nil
}

func notCarried(option string) string {
	return "the option " + option + unfaithful
}

const unfaithful = ", which cannot be carried faithfully to the frozen installation"

// Again keeps the command when it names packages, and is an npm install of the
// other versions when it names none. npm leaves a package in the group of
// dependencies it is in.
func (c *command) Again(r *lane.Run, picks []lane.Pick) []string {
	var named, now, member []string
	for _, pick := range picks {
		if !pick.Direct {
			// Only an override in package.json reaches it.
			return nil
		}
		name := pick.Name
		if pick.Alias != "" {
			name = pick.Alias
		}
		for _, spec := range c.specs {
			if _, asked, _ := projectlane.ClassifyArg(spec); asked == name || asked == pick.Name {
				named = append(named, spec)
			}
		}
		if pick.Alias != "" {
			name += "@npm:" + pick.Name
		}
		now = append(now, name+"@"+pick.Version)
		if pick.Dir != "" {
			member = []string{"-w", pick.Dir}
		}
	}
	if len(c.specs) > 0 {
		return append([]string{"npm"}, lane.Reworded(c.args, named, now)...)
	}
	words := append([]string{"npm", "install"}, c.carried...)
	if r.Plan.LockOnly {
		words = append(words, r.Plan.LockOnlyOption)
	}
	if r.Plan.DryRun {
		words = append(words, "--dry-run")
	}
	return slices.Concat(words, member, now)
}
