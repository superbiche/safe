//go:build !linux

package host

// MirrorCommand is the hidden command of the copying process.
const MirrorCommand = "stderr-mirror"

type mirror struct{}

// MirrorStderr does nothing where nobody is taken for the operator.
func (h *Host) MirrorStderr() {}

// FinishMirror matches MirrorStderr.
func (h *Host) FinishMirror() {}

// Mirror is never started on this system.
func Mirror() int { return 1 }
