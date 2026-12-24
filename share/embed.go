// Package share carries the lists that the installed programs and the
// documentation read from one source, and the files safe installs.
package share

import (
	"embed"
	"io/fs"
)

//go:embed tools.list
var tools string

//go:embed env.list
var env string

//go:embed scanner.mjs
var scanner string

//go:embed completions/safe.bash
var completion string

//go:embed agent/skills
var skills embed.FS

// Tools is share/tools.list: safe's tools, their class and their packages.
func Tools() string { return tools }

// Env is share/env.list: what safe takes from its caller's environment.
func Env() string { return env }

// Scanner is share/scanner.mjs, the security scanner that bun and mise load.
func Scanner() string { return scanner }

// Completion is the bash completion of safe.
func Completion() string { return completion }

// Skills holds one directory per agent skill.
func Skills() fs.FS {
	dir, err := fs.Sub(skills, "agent/skills")
	if err != nil {
		panic(err) // the path is the one embedded above
	}
	return dir
}
