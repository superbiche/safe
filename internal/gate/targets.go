// Package gate interprets package manager arguments without executing a tool.
package gate

import "strings"

// Targets assigns a role to every argument after the subcommand. Keeping
// argv positions lets the caller take package names from the original
// command, including empty words, without reparsing a line protocol.
func Targets(mode string, args []string) ([]string, bool) {
	var classify func(string) string
	switch mode {
	case "go-run":
		classify = runArg
	case "go-install":
		classify = installArg
	case "cargo-install":
		classify = cargoArg
	default:
		return nil, false
	}
	roles := make([]string, len(args))
	next := ""
	for i, arg := range args {
		if next != "" {
			roles[i] = next
			if next != "rest" {
				next = ""
			}
			continue
		}
		role := classify(arg)
		roles[i] = role
		switch role {
		case "option":
			next = "value"
		case "version-option":
			next = "version"
		case "bad", "local":
			next = "rest"
		case "package":
			if mode == "go-run" {
				next = "rest"
			}
		}
	}
	return roles, true
}

// The first positional is the program. A space-form option of unknown
// arity could hide the program behind a flag value, so refuse it.
func runArg(arg string) string {
	if !strings.HasPrefix(arg, "-") {
		if !strings.Contains(arg, "@") || strings.HasPrefix(arg, ".") || strings.HasPrefix(arg, "/") {
			return "local"
		}
		return "package"
	}
	if strings.Contains(arg, "=") {
		return "flag"
	}
	switch arg {
	case "-C", "-p", "-asmflags", "-buildmode", "-compiler", "-covermode", "-coverpkg", "-gccgoflags", "-gcflags", "-installsuffix", "-ldflags", "-mod", "-modfile", "-overlay", "-pgo", "-pkgdir", "-tags", "-toolexec", "-exec":
		return "option"
	case "--", "-a", "-n", "-race", "-msan", "-asan", "-cover", "-v", "-work", "-x", "-i", "-linkshared", "-modcacherw", "-trimpath", "-buildvcs", "-json":
		return "flag"
	default:
		return "bad"
	}
}

// go install uses the existing module route for a local path. Its flag
// grammar is distinct from go run, which has a program argument tail.
func installArg(arg string) string {
	switch arg {
	case "-tags", "-modfile", "-overlay", "-p", "-gcflags", "-ldflags", "-asmflags", "-buildmode", "-compiler", "-gccgoflags":
		return "option"
	}
	if arg == "." || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") || strings.HasPrefix(arg, "/") {
		return "local"
	}
	return flagOrPackage(arg)
}

func cargoArg(arg string) string {
	switch arg {
	case "--version", "--vers":
		return "version-option"
	case "--index", "--registry", "--root", "--target", "--features", "--bin", "--example":
		return "option"
	}
	if strings.HasPrefix(arg, "--version=") || strings.HasPrefix(arg, "--vers=") {
		return "version-inline"
	}
	return flagOrPackage(arg)
}

func flagOrPackage(arg string) string {
	if strings.HasPrefix(arg, "-") {
		return "flag"
	}
	return "package"
}
