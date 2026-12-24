package main

import (
	"path/filepath"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/seam"
)

// One binary carries every program of safe. The name it was started under
// selects the program, as the installed links do. Any other name is
// safe-core, whose commands the programs and the suites call.
//
// argv0 is the caller's to choose, so the choice grants nothing: every
// program applies its own checks.
type program func(h *host.Host, argv0 string, args []string) int

// programs holds the programs that are Go in a release. A program that is not
// here yet is still the Bash file of that name beside this binary.
var programs = map[string]program{}

// A port is a program whose Go is being written while the Bash is still what
// a release installs. No release starts one. A test build does, for the
// commands covers accepts, and starts the Bash for the others: see
// programs_safetest.go. The last slice moves the program to programs, in the
// commit that deletes the Bash.
type port struct {
	start  program
	covers func(argv0 string, args []string) bool
}

var ports = map[string]port{}

// runnerNames are the names the package runner is started under.
var runnerNames = []string{
	"safe-run", "npx", "bunx", "uvx", "pipx", "pipx-run",
	"safe-npx", "safe-bunx", "safe-uvx", "safe-pipx", "safe-pipx-run",
}

func programFor(argv []string) (string, program) {
	name := filepath.Base(argv[0])
	for _, runner := range runnerNames {
		if name == runner {
			name = "safe-run"
			break
		}
	}
	if start := programs[name]; start != nil {
		return name, start
	}
	return name, portFor(name, argv)
}

func runProgram(name string, start program, argv []string) int {
	h, code := host.Start(name, release())
	if h == nil {
		return code
	}
	defer h.FinishMirror()
	return start(h, argv[0], argv[1:])
}

// release is the version of this build. A suite can name another one.
func release() string {
	if value, ok := seam.Value("version"); ok {
		return value
	}
	return version
}
