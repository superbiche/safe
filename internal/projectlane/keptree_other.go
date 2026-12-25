//go:build !linux

package projectlane

// Only Linux has the lane, so there is no tree it installed elsewhere.
type KnownTree struct{}

func FindTree(string, string, string) *KnownTree { return nil }
func (*KnownTree) Copied(string, string) error   { return nil }
func (*KnownTree) Is(*KnownTree) bool            { return false }
