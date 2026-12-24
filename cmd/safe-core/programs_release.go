//go:build !safetest

package main

// portFor is nil in a release: a port is not started before it is whole.
func portFor(string, []string) program { return nil }
