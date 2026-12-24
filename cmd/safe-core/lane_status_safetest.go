//go:build safetest

package main

// The statuses by which a suite that starts a project lane alone reads where
// the lane left the command.
const (
	laneUnresolved = 252
	laneHandOver   = 253
)
