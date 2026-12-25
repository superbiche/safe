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

// programs holds the programs by their name. Test builds add some of their own.
var programs = map[string]program{}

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
	return name, programs[name]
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
