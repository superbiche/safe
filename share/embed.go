// Package share carries the lists that the installed programs and the
// documentation read from one source.
package share

import _ "embed"

//go:embed tools.list
var tools string

//go:embed env.list
var env string

// Tools is share/tools.list: safe's tools, their class and their packages.
func Tools() string { return tools }

// Env is share/env.list: what safe takes from its caller's environment.
func Env() string { return env }
