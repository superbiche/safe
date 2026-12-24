//go:build linux && safetest

package projectlane

import (
	"syscall"

	"github.com/superbiche/safe/internal/seam"
)

// A suite kills a command at one stage of its publication (bind_kill_at).
func init() {
	if at, ok := seam.Value("bind_kill_at"); ok {
		bindHook = func(stage string) error {
			if stage == at {
				_ = syscall.Kill(syscall.Getpid(), syscall.SIGKILL)
			}
			return nil
		}
	}
}
