//go:build !linux

package projectlane

import "errors"

// DiscoverWorkspaces refuses on platforms without Linux descriptor-relative primitives.
func DiscoverWorkspaces(_, _ string, _ WorkspaceLimits) (WorkspaceDiscovery, error) {
	return WorkspaceDiscovery{}, errors.New("workspace discovery is only available on Linux")
}

// ProjectHasWorkspaces refuses on platforms without Linux descriptor-relative primitives.
func ProjectHasWorkspaces(_ string, _ WorkspaceLimits) (WorkspaceDiscovery, error) {
	return WorkspaceDiscovery{}, errors.New("workspace discovery is only available on Linux")
}

// DiscoverWorkspaceAncestor refuses on platforms without Linux descriptor-relative primitives.
func DiscoverWorkspaceAncestor(_, _ string, _ bool, _ WorkspaceLimits) (WorkspaceDiscovery, error) {
	return WorkspaceDiscovery{}, errors.New("workspace discovery is only available on Linux")
}
