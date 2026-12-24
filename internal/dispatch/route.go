// Package dispatch selects a fixed Safe handler and the suffix of the
// original argument vector that belongs to it. It never names an executable.
package dispatch

import "strings"

type Route struct {
	Handler string
	Skip    int
}

// Reports is true for the commands that describe the installation: they run on
// a machine that lacks a tool, and say so.
func (r Route) Reports() bool {
	switch r.Handler {
	case "doctor", "status", "version", "explain", "help", "audit-help":
		return true
	}
	return false
}

// Select takes the basename and the first two arguments (empty if absent).
// Only audit help and release follow inspect the second argument.
func Select(name, first, second string) Route {
	if strings.HasPrefix(name, "safe-") && name != "safe-run" && name != "safe-audit" {
		return Route{"alias", 0}
	}
	switch first {
	case "run", "gate", "install", "vendor", "status", "setup", "doctor", "explain", "report-fp", "ref":
		return Route{first, 1}
	case "audit":
		if second == "help" {
			return Route{"audit-help", 2}
		}
		return Route{"audit", 1}
	case "release":
		if second == "follow" {
			return Route{"release-follow", 2}
		}
		return Route{"release-usage", 1}
	case "version", "--version", "-v":
		return Route{"version", 0}
	case "help", "--help", "-h", "":
		return Route{"help", 0}
	default:
		return Route{"implicit", 0}
	}
}
