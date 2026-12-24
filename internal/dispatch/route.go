// Package dispatch is the program safe: it selects what a command line asks
// for, and holds the commands that are not another program's.
package dispatch

import "slices"

type Route struct {
	Handler string
	Skip    int
}

// Reports is true for the commands that describe the installation: they run on
// a machine that lacks a tool, and say so. second is the word after the first.
func (r Route) Reports(second string) bool {
	switch r.Handler {
	case "doctor", "status", "version", "explain", "help", "audit-help":
		return true
	case "audit":
		return slices.Contains([]string{"", "tools-report", "-h", "--help", "-v", "-V", "--version", "version"}, second)
	}
	return false
}

// Select takes the first two arguments (empty if absent). Only audit help and
// release follow inspect the second argument.
func Select(first, second string) Route {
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
