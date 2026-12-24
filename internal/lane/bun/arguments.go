package bun

import (
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
)

// verbs are the words Bun has for the commands of the lane. bun upgrade
// changes Bun itself.
var verbs = map[string]string{
	"install": "install", "i": "install", "ci": "ci",
	"add": "add", "a": "add",
	"update": "update", "up": "update",
	"remove": "remove", "rm": "remove", "r": "remove",
}

// commandLine is a bun command as the lane reads it.
type commandLine struct {
	verb   string // empty for a command that is not the lane's
	dir    string // --cwd
	global bool
	// projected are the options of the resolution alone, both those that the
	// frozen install gets as well.
	projected, both  []string
	specs            []string
	without          []string // the groups that are left out
	frozen, lockOnly bool
	dryRun           bool
	foreign          bool // --os, --cpu, --libc
	window           int  // --minimum-release-age in seconds, -1 without
	exempt           []string
	widened          []string
	registry         string
	thawed           bool // --no-frozen-lockfile
	refused          string
}

// Options by what the lane does with them. Those with a value are listed once
// more in valued.
var (
	// ignored change what Bun prints or how fast it fetches. The lane has a cache
	// of its own, makes every tree anew and always holds an archive to its hash.
	ignored = words(`--silent --quiet --verbose --no-progress --no-summary --network-concurrency --concurrent-scripts --no-cache --prefer-offline
		--ignore-scripts --backend --save-text-lockfile --cache-dir --no-verify --no-env-file --save`)
	valued = words(`--config -c --ca --cafile --cwd --env-file --backend --registry --concurrent-scripts --network-concurrency --cache-dir --omit --linker
		--minimum-release-age --minimum-release-age-excludes --cpu --os --libc --filter -F`)
	// carried go to both runs of Bun.
	carried = words(`--use-system-ca --use-openssl-ca --use-bundled-ca --cafile --linker --cpu --os --libc`)
	saves   = map[string][]string{
		"add":    words(`-d --dev -D --development --optional --peer --save-prod -E --exact --only-missing --catalog --trust`),
		"update": words(`-L --latest -r --recursive -d --dev -D --prod --no-optional --depth -E --exact`),
	}
)

func words(text string) []string { return strings.Fields(text) }

// Covers names the bun command the lane judges, or nothing.
func Covers(args []string) string {
	if line := parse(args); !line.global {
		return line.verb
	}
	return ""
}

func parse(args []string) (c commandLine) {
	c.window = -1
	refuse := func(what string) {
		if c.refused == "" {
			c.refused = what
		}
	}
	type option struct {
		name, value string
		has         bool
	}
	var options []option
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			c.specs = append(c.specs, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			if c.verb == "" {
				if c.verb = verbs[arg]; c.verb == "" {
					return c
				}
			} else {
				c.specs = append(c.specs, arg)
			}
			continue
		}
		name, value, has := strings.Cut(arg, "=")
		if !strings.HasPrefix(name, "--") && !has && len(name) > 2 {
			// Bun reads -DE as -D -E, and -Fname as -F name.
			if slices.Contains(valued, name[:2]) {
				name, value, has = name[:2], name[2:], true
			} else {
				for _, letter := range name[1:] {
					options = append(options, option{name: "-" + string(letter)})
				}
				continue
			}
		}
		if !has && slices.Contains(valued, name) {
			if i++; i == len(args) {
				refuse("the option " + name + " without its value")
				break
			}
			value, has = args[i], true
		}
		options = append(options, option{name, value, has})
	}
	if c.verb == "install" && len(c.specs) > 0 {
		c.verb = "add"
	}
	installs := c.verb == "install" || c.verb == "ci"
	c.frozen = c.verb == "ci"
	for _, o := range options {
		written := o.name
		if o.has {
			written += "=" + o.value
		}
		switch name := o.name; {
		case name == "-h" || name == "--help":
			// It installs nothing.
			return commandLine{window: -1}
		case name == "-g" || name == "--global":
			c.global = true
		case name == "--cwd":
			c.dir = o.value
		case name == "--registry":
			c.registry = o.value
		case slices.Contains(ignored, name):
		case name == "-f" || name == "--force":
			c.projected = append(c.projected, "--force")
		case name == "--lockfile-only":
			c.lockOnly = true
		case name == "--dry-run":
			c.dryRun = true
		case name == "--frozen-lockfile" && installs:
			c.frozen = true
		case name == "--no-frozen-lockfile" && c.verb == "install":
			c.frozen, c.thawed = false, true
		case name == "-p" || name == "--production":
			// Bun then keeps the lockfile too.
			c.without = append(c.without, "dev")
			c.frozen = c.frozen || installs
		case name == "--omit" && slices.Contains([]string{"dev", "optional", "peer"}, o.value):
			c.without = append(c.without, o.value)
		case name == "--filter" || name == "-F":
			if installs {
				c.widened = append(c.widened, "--filter="+o.value)
			} else {
				c.projected = append(c.projected, "--filter="+o.value)
			}
		case name == "--minimum-release-age":
			seconds, err := strconv.Atoi(o.value)
			if err != nil || seconds < 0 {
				refuse("the option " + written)
			}
			c.window = seconds
		case name == "--minimum-release-age-excludes":
			c.exempt = append(c.exempt, strings.Split(o.value, ",")...)
		case slices.Contains(carried, name):
			c.both = append(c.both, written)
			c.foreign = c.foreign || name == "--os" || name == "--cpu" || name == "--libc"
		case slices.Contains(saves[c.verb], name):
			c.projected = append(c.projected, written)
		default:
			refuse("the option " + name + ", which cannot be carried faithfully to the resolution and to the frozen installation")
		}
	}
	if c.verb == "ci" && len(c.specs) > 0 {
		refuse("naming packages to bun ci")
	}
	if c.verb == "" {
		return commandLine{window: -1}
	}
	return c
}

func (c commandLine) groups() groups {
	return groups{dev: !slices.Contains(c.without, "dev"), optional: !slices.Contains(c.without, "optional"), peer: !slices.Contains(c.without, "peer")}
}

func (c commandLine) omitted() (flags []string) {
	for _, group := range c.without {
		flags = append(flags, "--omit="+group)
	}
	return flags
}

// spec is a dependency as a manifest or a command writes it.
type spec struct{ where, name, value string }

// argument reads a package the command names: name, name@range or
// alias@npm:name@range.
func argument(arg string) (s spec, ok bool) {
	name, value := arg, "latest"
	if at := strings.IndexByte(arg[min(1, len(arg)):], '@') + 1; at > 0 {
		name, value = arg[:at], arg[at+1:]
	}
	return spec{"argument", name, value}, projectlane.ValidPackageName(name) && value != ""
}

// registry reports which registry packages a spec can bring. ok is false for a
// source that is no registry package or workspace.
func (s spec) registry() (names []string, ok bool) {
	value := strings.TrimSpace(s.value)
	if strings.HasPrefix(value, "workspace:") {
		return nil, true
	}
	if strings.HasPrefix(value, "catalog:") {
		return []string{s.name}, true
	}
	switch class := projectlane.ClassifySpec(value); {
	case class == projectlane.ClassAlias:
		target, ok := projectlane.AliasTargetOf(value)
		return []string{s.name, target.Name}, ok
	case projectlane.IsRegistry(class):
		return []string{s.name}, true
	}
	return nil, false
}
