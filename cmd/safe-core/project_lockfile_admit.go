package main

import (
	"fmt"
	"io"
	"os"

	"github.com/superbiche/safe/internal/projectlane"
)

// project-lockfile-admit <lockfile> runs the binder's own lockfile admission on a
// lockfile that has not been judged yet (the one on disk, before npm reads it): the
// lockfile reads strictly, every key is a chain of package segments inside the tree,
// and no entry is a link. Exits 0 (admitted), 30 (refused: EVERY reason, one "<reason>: <detail>"
// line each, on stderr; reason lockfile_unreadable means it cannot be read at all), 3 (unreadable
// input), 2 (usage).
const projectLockfileAdmitUsage = "safe-core: usage: safe-core project-lockfile-admit [--member <rel>]... <lockfile>"

func projectLockfileAdmit(args []string, _, stderr io.Writer) int {
	var members []string
	var positional []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--member" {
			if i+1 >= len(args) || args[i+1] == "" {
				fmt.Fprintln(stderr, projectLockfileAdmitUsage)
				return 2
			}
			members = append(members, args[i+1])
			i++
			continue
		}
		if len(args[i]) > 1 && args[i][0] == '-' {
			fmt.Fprintln(stderr, projectLockfileAdmitUsage)
			return 2
		}
		positional = append(positional, args[i])
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, projectLockfileAdmitUsage)
		return 2
	}
	for _, m := range members {
		if !projectlane.ValidWorkspaceRel(m) {
			fmt.Fprintf(stderr, "safe-core: project-lockfile-admit: invalid workspace member path %q\n", m)
			return 2
		}
	}
	info, err := os.Lstat(positional[0])
	if err != nil || !info.Mode().IsRegular() {
		fmt.Fprintln(stderr, "safe-core: project-lockfile-admit: not a regular file")
		return 3
	}
	raw, err := os.ReadFile(positional[0])
	if err != nil {
		fmt.Fprintf(stderr, "safe-core: project-lockfile-admit: %v\n", err)
		return 3
	}
	if findings := projectlane.AdmitLockfileFindingsWithMembers(raw, members); len(findings) > 0 {
		for _, finding := range findings {
			fmt.Fprintf(stderr, "%s: %s\n", finding.Reason, finding.Detail)
		}
		return 30
	}
	return 0
}
