package gate

import (
	"path/filepath"
	"slices"
	"strings"
)

// vp (Vite+) starts the package manager of the project from a copy of its
// own, which no wrapper stands in front of. These tables follow its published
// sources, 1.12.

var vpCreate = ExecGate{
	Label: "vp create", Ecosystem: "npm",
	Package: vpTemplate,
	Value:   words("--directory --agent --editor --package-manager"),
	Switch: words(`--interactive --no-interactive --no-agent --no-editor --list --verbose --git --no-git --hooks --no-hooks --keep-existing --approve-builds
		--transition --allow-dirty -h --help`),
}

var vpExec = ExecGate{
	Label: "vpx", Ecosystem: "npm", LocalBin: true,
	Package: vpProgram,
	From:    words("--package -p"),
	Value:   words("--tsconfig"),
	Switch:  words("-c --shell-mode -s --silent -h --help -v --version --watch --inspect --inspect-brk"),
	Unknown: func(string) string { return "run a script with Node.js options as 'vp node <options> <script>'" },
}

// vpTemplate is the package that "vp create <word>" fetches. Its own templates
// and those of the project are none.
func vpTemplate(word string) string {
	if strings.HasPrefix(word, "vite:") {
		// This one of its own templates runs Vite's.
		if word == "vite:application" {
			return "create-vite"
		}
		return ""
	}
	if strings.HasPrefix(word, "./") || strings.HasPrefix(word, "../") || strings.HasPrefix(word, "/") {
		return ""
	}
	if strings.HasPrefix(word, "@") {
		// "@org:entry" is an entry in the list that @org/create publishes.
		if org, _, listed := strings.Cut(word, ":"); listed && !strings.Contains(org, "/") {
			return org + "/create"
		}
	}
	name, version := SplitSpec(word)
	switch name {
	case "nitro":
		return joinSpec("create-nitro-app", version)
	case "svelte":
		return joinSpec("sv", version)
	case "@tanstack/start":
		return joinSpec("@tanstack/cli", version)
	}
	if base := name[strings.IndexByte(name, '/')+1:]; strings.HasPrefix(base, "create-") {
		return word
	}
	return Initializer(word)
}

var scriptEnds = words(".ts .mts .cts .tsx .js .mjs .cjs .jsx")

// vpProgram: vpx runs a script of this machine with Node.js.
func vpProgram(word string) string {
	if strings.HasPrefix(word, ".") || strings.HasPrefix(word, "/") {
		return ""
	}
	for _, end := range scriptEnds {
		if strings.HasSuffix(word, end) && !strings.HasPrefix(word, "@") {
			return ""
		}
	}
	return word
}

func vpx(g *Gate, args []string) int {
	g.Subcommand = "dlx"
	g.Selectors = jsTools["vp"].selectors(args)
	run := vpExec
	run.Package = func(word string) string {
		if BareName(word) && g.onVpPath(word) {
			return ""
		}
		return vpProgram(word)
	}
	rewritten, code := g.ExecGateRewrite(run, args)
	if code != 0 {
		return code
	}
	return g.Exec("vpx", rewritten...)
}

// onVpPath: vpx runs a program of PATH before it fetches one. The programs
// that vp itself put there do not count.
func (g *Gate) onVpPath(name string) bool {
	for _, dir := range strings.Split(g.Host.Caller.Get("PATH"), ":") {
		path := g.Path(or(dir, ".")) + "/" + name
		if !g.executable(path) {
			continue
		}
		if real, err := filepath.EvalSymlinks(path); err == nil && filepath.Base(real) != "vp" {
			return true
		}
	}
	return false
}

// vpOwn gates the commands of vp that are not those of a package manager. ok
// is false for any other.
func (g *Gate) vpOwn(after []string) (code int, ok bool) {
	switch g.Subcommand {
	case "create":
		return g.ExecGate(vpCreate, after), true
	case "upgrade":
		for _, word := range after {
			if word == "--check" || word == "--rollback" {
				return 0, true
			}
		}
		tag, _ := optionValue(after, "--tag")
		version := tag
		for _, word := range operands(after, words("--tag --registry")) {
			version = word
		}
		return g.CheckMany("npm", joinSpec("vite-plus", version)), true
	case "env":
		if len(after) == 0 || !slices.Contains(words("exec run install use pin default"), after[0]) {
			return 0, true
		}
		if after[0] != "exec" && after[0] != "run" {
			// The words are releases to fetch: a Node.js, or a manager by name.
			for _, word := range operands(after[1:], words("--target")) {
				if manager, version, named := strings.Cut(word, "@"); named && manager != "node" {
					if code := g.CheckMany("npm", managerRelease(manager, version)); code != 0 {
						return code, true
					}
				}
			}
			return 0, true
		}
		// It runs a command with a Node.js and a manager of its own.
		rest := after[1:]
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			option, value, attached := strings.Cut(rest[0], "=")
			rest = rest[1:]
			if option == "--" {
				break
			}
			if !attached && len(rest) > 0 {
				value, rest = rest[0], rest[1:]
			}
			if option == "--package-manager" || option == "--npm" {
				manager, version, _ := strings.Cut(value, "@")
				if option == "--npm" {
					manager, version = "npm", value
				}
				if code := g.CheckMany("npm", managerRelease(manager, or(version, "*"))); code != 0 {
					return code, true
				}
			}
		}
		if len(rest) > 0 && (g.Tools[rest[0]] != nil || aliases[rest[0]] != "") {
			return g.through("vp", rest[0], rest[1:]), true
		}
		return 0, true
	}
	return 0, false
}
