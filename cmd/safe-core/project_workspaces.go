package main

import (
	"fmt"
	"io"

	"github.com/superbiche/safe/internal/projectlane"
)

const projectWorkspacesUsage = "safe-core: usage: safe-core project-workspaces --project <dir> [--snapshot-dir <dir>] [--ancestor | --strict-ancestor | --check-only]"

// projectWorkspaces validates root package.json's `workspaces` field and
// discovers candidate member manifests without following symlinks, within the
// lane's hard caps. With --ancestor / --strict-ancestor it inspects an ancestor
// directory (strict=false for N, strict=true for W); with --check-only it
// inspects only projectDir/package.json without walking members.
// Exits 0 when a document was written (ok=false names the refusal reason),
// 3 when inputs cannot be opened, 2 for usage.
func projectWorkspaces(args []string, stdout, stderr io.Writer) int {
	var projectDir, snapshotDir string
	var mode string // "", "ancestor", "strict-ancestor", "check-only"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--project", "--snapshot-dir":
			if i+1 >= len(args) || args[i+1] == "" {
				fmt.Fprintln(stderr, projectWorkspacesUsage)
				return 2
			}
			switch args[i] {
			case "--project":
				if projectDir != "" {
					fmt.Fprintln(stderr, projectWorkspacesUsage)
					return 2
				}
				projectDir = args[i+1]
			case "--snapshot-dir":
				if snapshotDir != "" {
					fmt.Fprintln(stderr, projectWorkspacesUsage)
					return 2
				}
				snapshotDir = args[i+1]
			}
			i++
		case "--ancestor", "--strict-ancestor", "--check-only":
			if mode != "" {
				fmt.Fprintln(stderr, projectWorkspacesUsage)
				return 2
			}
			mode = args[i][2:]
		default:
			fmt.Fprintln(stderr, projectWorkspacesUsage)
			return 2
		}
	}
	if projectDir == "" || (mode == "check-only" && snapshotDir != "") {
		fmt.Fprintln(stderr, projectWorkspacesUsage)
		return 2
	}
	var (
		doc projectlane.WorkspaceDiscovery
		err error
	)
	switch mode {
	case "ancestor":
		doc, err = projectlane.DiscoverWorkspaceAncestor(projectDir, snapshotDir, false, projectlane.WorkspaceLimits{})
	case "strict-ancestor":
		doc, err = projectlane.DiscoverWorkspaceAncestor(projectDir, snapshotDir, true, projectlane.WorkspaceLimits{})
	case "check-only":
		doc, err = projectlane.ProjectHasWorkspaces(projectDir, projectlane.WorkspaceLimits{})
	default:
		doc, err = projectlane.DiscoverWorkspaces(projectDir, snapshotDir, projectlane.WorkspaceLimits{})
	}
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-workspaces: %v\n", err)
		return 3
	}
	return printJSON(stdout, "project-workspaces", stderr, doc)
}
