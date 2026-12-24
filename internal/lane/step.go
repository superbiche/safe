//go:build linux && !safetest

package lane

import "github.com/superbiche/safe/internal/projectlane"

// step marks the places where a suite watches the lane or holds it still
// (step_safetest.go). It does nothing in a release.
func (*Run) step(name string, given ...string) {}

func bindWords(projectlane.BindRequest, bool) []string { return nil }
