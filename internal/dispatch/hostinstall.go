package dispatch

import (
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
)

// installWords is how each package manager is told to install: in the project,
// and for the whole account.
var installWords = map[string][2][]string{
	"npm":      {{"install"}, {"install", "-g"}},
	"pnpm":     {{"add"}, {"add", "-g"}},
	"yarn":     {{"add"}, {"global", "add"}},
	"bun":      {{"add"}, {"add", "-g"}},
	"composer": {{"require"}, {"global", "require"}},
}

// onHost audits the packages of the line, asks once whether to go on, and hands
// the command to the gate of its package manager. The gate reads the line again
// and does not ask again about a package that passed here.
func (line installLine) onHost(g *gate.Gate) int {
	h := g.Host
	h.MirrorStderr()
	defer h.FinishMirror()
	if h.CallerTool(line.manager) == "" {
		return fail(h, "safe install --host requires %s", line.manager)
	}
	if !host.Executable(h.Dir + "/safe-audit") {
		return fail(h, "safe install requires safe audit at %s/safe-audit", h.Dir)
	}
	at := 0
	if line.global {
		at = 1
	}
	words := append(slices.Clone(installWords[line.manager][at]), line.rest...)
	specs, everywhere, refusal := named(line.manager, words, line.rest)
	if refusal != "" {
		return h.Refuse(host.Policy, "%s", refusal)
	}
	if len(specs) == 0 {
		return fail(h, "usage: safe install --host [package-manager flags...] <pkg> [...]")
	}
	ecosystem, family := "npm", "npm"
	if line.manager == "composer" {
		ecosystem, family = "composer", "composer"
	}
	var exact []string
	if ecosystem == "npm" {
		exact = slices.DeleteFunc(slices.Clone(specs), func(spec string) bool { return !exactSpec(spec) })
	}
	if line.trust && len(exact) != len(specs) {
		loose := slices.IndexFunc(specs, func(spec string) bool { return !slices.Contains(exact, spec) })
		return fail(h, "--trust-host requires exact npm versions; refusing to trust %s", printable(specs[loose]))
	}

	g.Tool = line.manager
	g.Selectors = gate.ReadSelectors(family, words)
	if line.manager == "bun" {
		// bun installs npm packages from sources of its own.
		g.Selectors.Installer = "bun"
	}
	if line.manager == "npm" && !everywhere {
		// The sandbox installs with npm, in the project.
		g.Sandbox = shellWords("safe", append([]string{"run", "install", "-w", "-n"}, line.rest...))
	}
	if code := g.CheckMany(ecosystem, specs...); code != 0 {
		return code
	}
	if g.Session.Contained {
		return Run(h, append([]string{"install", "-w", "-n"}, line.rest...))
	}
	if !line.yes {
		if code := goOn(g, ecosystem, specs, shellWords(line.manager, words)); code != 0 {
			return code
		}
	}

	// A question about trust comes after the install, so the tool is waited for.
	trust := slices.DeleteFunc(exact, func(spec string) bool { return g.HostPinned("npm", spec) })
	g.Wait = len(trust) > 0 && (line.trust || !line.yes && h.OperatorTerminal())
	code := g.Dispatch(line.manager, words)
	if code != 0 || !g.Wait {
		return code
	}
	for _, spec := range trust {
		if line.trust || g.Ask("safe: trust %s for future safe run host execution? [y/N] ", spec) == gate.Yes {
			g.GrantHost(spec, "npm")
		}
	}
	return 0
}

// named reads the packages an install line names, as its package manager will.
// everywhere says that they are installed for the whole account.
func named(manager string, words, rest []string) (specs []string, everywhere bool, refusal string) {
	if manager == "npm" {
		// One reading decides what npm fetches: the one of its gate.
		if refused := npmgate.FrontDoor(words); refused != nil {
			return nil, false, refused.Line
		}
		reading := npmgate.Parse(words)
		for _, word := range reading.Remain[min(1, len(reading.Remain)):] {
			specs = append(specs, gate.NpmSpec(word))
		}
		return specs, reading.Global, ""
	}
	for i := 0; i < len(rest); i++ {
		switch word := rest[i]; {
		case word == "--" && manager != "composer":
			for _, word := range rest[i+1:] {
				specs = append(specs, gate.NpmSpec(word))
			}
			return specs, false, ""
		case slices.Contains(takesValue, word), strings.HasPrefix(word, "--@") && strings.HasSuffix(word, ":registry"):
			i++
		case strings.HasPrefix(word, "-"), word == "":
		case manager == "composer":
			name, version, _ := strings.Cut(word, ":")
			if version != "" && version != "latest" {
				name += "@" + version
			}
			specs = append(specs, name)
		default:
			specs = append(specs, gate.NpmSpec(word))
		}
	}
	return specs, false, ""
}

// takesValue are the options whose value is the next word.
var takesValue = strings.Fields("--tag --registry --cache --prefix --userconfig --globalconfig --workspace -w --filter --omit --include " +
	"--install-strategy --save-prefix --mode --cwd --dir -C --working-dir -d --repository")

var exactVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

func exactSpec(spec string) bool {
	name, version := gate.SplitSpec(spec)
	return name != "" && exactVersion.MatchString(version)
}

// goOn is the end of the audits: 0 to install. An install nobody watches goes
// on only when each package is clean or was accepted before, and the log says
// under which of these it did.
func goOn(g *gate.Gate, ecosystem string, specs []string, command string) int {
	green, unattended := true, true
	accepted := map[int]bool{}
	for _, passed := range g.Session.Passed {
		switch passed.Outcome {
		case gate.Clean:
		case gate.FollowedGrant, gate.FollowedInstall, gate.LocalApproval, gate.PrivateAllowed:
			green = false
			accepted[passed.Outcome] = true
		default:
			green, unattended = false, false
		}
	}
	operator := g.Host.OperatorTerminal()
	log := func(decision string) int {
		g.Log(ecosystem, strings.Join(specs, " "), decision, "")
		return 0
	}
	switch {
	case unattended && accepted[gate.LocalApproval]:
		return log("INSTALL_UNATTENDED_LOCAL_APPROVAL")
	case operator:
		if g.Ask("safe: install with `%s`? [y/N] ", command) != gate.Yes {
			return fail(g.Host, "install cancelled")
		}
		return 0
	case green:
		return log("INSTALL_UNATTENDED_GREEN")
	case unattended && accepted[gate.PrivateAllowed]:
		return log("INSTALL_UNATTENDED_PRIVATE_REGISTRY")
	case unattended && accepted[gate.FollowedInstall]:
		return log("INSTALL_UNATTENDED_FOLLOWED_INSTALL")
	case unattended:
		return log("INSTALL_UNATTENDED_FOLLOWED_GRANT")
	}
	return g.Host.Refuse(host.Operator, "safe: BLOCKED install — interactive confirmation required and this shell is non-interactive; to allow: ask the operator to run it interactively, or re-run with --yes after operator review; details: safe explain")
}

// shellWords is a command as a shell reads it.
func shellWords(name string, args []string) string {
	for _, arg := range args {
		name += " " + gate.ShellWord(arg)
	}
	return name
}
