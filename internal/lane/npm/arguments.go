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

// withoutPrefix takes the one --prefix of a command away and gives its value.
// found is false when there is none, and when it is written in a way that only
// npm's own parser follows: that word is refused with the others.
func withoutPrefix(words []string) (rest []string, dir string, found bool) {
	for i := 0; i < len(words); i++ {
		name, value, valued := strings.Cut(words[i], "=")
		switch {
		case words[i] == "--":
			rest = append(rest, words[i:]...)
			i = len(words)
			continue
		case found || name != "--prefix" && words[i] != "-C":
			rest = append(rest, words[i])
			continue
		case !valued:
			if i++; i == len(words) {
				return words, "", false
			}
			value = words[i]
		}
		dir, found = value, true
	}
	if !found || dir == "" || strings.HasPrefix(dir, "~") || npmgate.Parse(words).Prefix != dir || npmgate.Parse(rest).Seen["prefix"] {
		return words, "", false
	}
	return rest, dir, true
}

// The options that both npm runs of the lane take as they are. npm reads them
// with the rest of its settings, and the lane checks what comes of that for
// each run (config.go). An option that the lane sets itself, that says where
// npm reads or writes, or that can hold a secret is in neither list.
var (
	switches = []string{"--bin-links", "--engine-strict", "--force", "--foreground-scripts", "--format-package-lock", "--install-links", "--legacy-peer-deps",
		"--prefer-dedupe", "--prefer-offline", "--prefer-online", "--progress", "--strict-peer-deps", "--yes"}
	valued = []string{"--cpu", "--fetch-retries", "--fetch-retry-factor", "--fetch-retry-maxtimeout", "--fetch-retry-mintimeout", "--fetch-timeout", "--include", "--libc",
		"--lockfile-version", "--maxsockets", "--omit", "--os", "--registry", "--save-prefix", "--tag"}
)

// boolean reads the value of a switch, "" when it has none.
func boolean(value string) bool { return value == "" || value == "true" || value == "false" }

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
	c.projected = []string{c.words[0]}
	both := func(word string) {
		c.carried = append(c.carried, word)
		project(word)
	}
	workspace := func(words ...string) {
		c.choice.any = true
		c.choice.args = append(c.choice.args, words...)
		project(words...)
	}
	operands := false
	for i := 1; i < len(c.words); i++ {
		arg := c.words[i]
		if operands || !strings.HasPrefix(arg, "-") {
			if stop := c.operand(r, arg); stop != nil {
				return stop
			}
			continue
		}
		name, value, given := strings.Cut(arg, "=")
		// next is the value of an option that needs one.
		next := func() bool {
			if !given {
				if i++; i < len(c.words) && !strings.HasPrefix(c.words[i], "-") {
					value = c.words[i]
				}
			}
			return value != ""
		}
		plain := strings.Replace(name, "--no-", "--", 1)
		switch {
		case name == "--":
			operands = true
		case name == "-f" || name == "-y":
			if given {
				return refuse(notCarried(name))
			}
			both(arg)
		case slices.Contains(switches, plain):
			if !boolean(value) || given && (value == "" || plain != name) {
				return refuse(notCarried(name))
			}
			both(arg)
		case slices.Contains(valued, name):
			if !next() || !carries(name, value) {
				return refuse(notCarried(name))
			}
			both(name + "=" + value)
		case name == "--production" || name == "--only" || name == "--no-optional":
			// npm's older words for an omission.
			switch {
			case name == "--no-optional" && !given:
				both("--omit=optional")
			case name == "--production" && (!given || value == "true"), name == "--only" && next() && (value == "prod" || value == "production"):
				both("--omit=dev")
			default:
				return refuse(notCarried(name))
			}
		// What the caller sees is the install. The plan's npm speaks to the
		// lane.
		case slices.Contains([]string{"--silent", "-s", "--quiet", "-q", "--verbose", "-d", "-dd", "-ddd"}, name):
			if given {
				return refuse(notCarried(name))
			}
			c.shown = append(c.shown, arg)
		case name == "--loglevel":
			if !next() {
				return refuse(arg + " without a value")
			}
			c.shown = append(c.shown, name+"="+value)
		case plain == "--color" || plain == "--unicode":
			if !boolean(value) && (value != "always" || name != "--color") {
				return refuse(notCarried(name))
			}
			c.shown = append(c.shown, arg)
		case name == "--audit" || name == "--fund":
			// The lane says itself what npm audit would, and asks nobody for
			// money.
			if !boolean(value) {
				return refuse(notCarried(name))
			}
		case name == "--no-audit" || name == "--no-fund":
			if given {
				return refuse(notCarried(name))
			}
			project(arg)
		case name == "--ignore-scripts":
			if given && value != "true" {
				return refuse(notCarried(name))
			}
			project(arg)
		case name == "--dry-run":
			if value == "false" && !r.Plan.DryRun {
				continue // as without it
			}
			if given && value != "true" {
				return refuse(notCarried(name))
			}
			r.Plan.DryRun = true
		case slices.Contains([]string{"-E", "-S", "-D", "-P", "-O"}, name) && !given,
			slices.Contains([]string{"--save", "--save-exact", "--save-dev", "--save-prod", "--save-optional", "--save-peer"}, name) && (!given || value == "true"):
			c.saves = true
			project(arg)
		case name == "-w" || name == "--workspace":
			if given && name == "-w" {
				return refuse(notCarried(name))
			}
			if given && value == "" {
				return refuse("--workspace with an empty value")
			}
			if !given {
				if i++; i == len(c.words) || c.words[i] == "" {
					return refuse(arg + " without a workspace member value")
				}
				value = c.words[i]
				workspace(arg, value)
			} else {
				workspace(arg)
			}
			c.choice.named = append(c.choice.named, value)
		case name == "-ws" && !given:
			return refuse("-ws is not accepted (use --ws or --workspaces)")
		case name == "--ws" || name == "--workspaces" || name == "--no-workspaces":
			if given && (name != "--workspaces" || value != "true" && value != "false") {
				if name == "--workspaces" {
					return refuse(name + " with a value other than true or false")
				}
				return refuse(notCarried(name))
			}
			c.choice.none = name == "--no-workspaces" || value == "false"
			c.choice.all = !c.choice.none
			workspace(arg)
		case plain == "--include-workspace-root" || plain == "--iwr":
			switch {
			case given && plain != name:
				return refuse(notCarried(name))
			case given && value != "true" && value != "false":
				return refuse(name + " with a value other than true or false")
			case plain != name || value == "false":
				c.choice.root = "without"
				workspace("--no-include-workspace-root")
			default:
				c.choice.root = "with"
				workspace("--include-workspace-root")
			}
		case name == "--package-lock-only":
			switch {
			case value == "false" && !r.Plan.LockOnly:
				continue // as without it
			case given && value != "true":
				return refuse(name + " with a value other than true")
			case r.Verb == "ci":
				return refuse("npm ci with --package-lock-only (a combination npm does not define: ci installs from the lockfile and never writes one)")
			case r.Verb == "prune":
				return refuse("npm prune with --package-lock-only (the lane takes that caller mode for install, update and dedupe only)")
			}
			r.Plan.LockOnly, r.Plan.LockOnlyOption = true, "--package-lock-only"
			project(arg)
		default:
			return refuse(notCarried(name))
		}
	}
	return nil
}

// operand reads a word that is no option.
func (c *command) operand(r *lane.Run, word string) *lane.Stop {
	refuse := func(what string) *lane.Stop { return r.Unsupported(what).As(lane.CommandForm) }
	switch {
	case strings.HasPrefix(word, "-"):
		return refuse("the option terminator -- before " + laneredact.Text(word))
	case r.Verb == "update":
		if !projectlane.ValidPackageName(word) {
			return refuse("naming what is no package of the registry to npm update (" + laneredact.Text(word) + ")")
		}
	case r.Verb == "install":
		c.specs = append(c.specs, word)
		c.specPos = append(c.specPos, len(c.projected))
	default:
		return refuse("naming packages to npm " + r.Verb)
	}
	c.projected = append(c.projected, word)
	return nil
}

// carries holds the value of an option to what the lane can follow.
func carries(name, value string) bool {
	switch name {
	case "--omit", "--include":
		return value == "dev" || value == "optional" || value == "peer"
	case "--lockfile-version":
		return value == "2" || value == "3"
	case "--registry":
		// A login in the address would be repeated in what the lane says.
		return !strings.Contains(value, "@") && (strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://"))
	}
	return true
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
		for _, spec := range slices.Concat(c.specs, c.origSpecs) {
			if _, asked, _ := projectlane.ClassifyArg(spec); asked == name || asked == pick.Name {
				if !slices.Contains(named, spec) {
					named = append(named, spec)
				}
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
	if c.prefixed {
		words = append(words, "--prefix="+r.Project)
	}
	if r.Plan.LockOnly {
		words = append(words, r.Plan.LockOnlyOption)
	}
	if r.Plan.DryRun {
		words = append(words, "--dry-run")
	}
	return slices.Concat(words, member, now)
}
