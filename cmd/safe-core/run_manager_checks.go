package main

import (
	"fmt"
	"os"

	"github.com/superbiche/safe/internal/runconfig"
)

// Manager checks affect a whole installation. Neither an invoking project
// nor an unattended command can change the local operator's decision.
func (r *runner) managerChecks() int {
	if len(r.words) != 2 || (r.words[1] != "status" && r.words[1] != "warn" && r.words[1] != "enforce") {
		return r.fail("usage: safe run --manager-checks status|warn|enforce")
	}
	mode, file := r.words[1], r.config()+"/config.json"
	if mode == "status" {
		cfg, err := runconfig.Read(file)
		if err != nil {
			return r.fail("cannot read runner configuration; check %s", file)
		}
		install, _ := cfg["install"].(map[string]any)
		mode = "enforce"
		if install["manager_checks"] == "warn" {
			mode = "warn"
		}
		return r.print(mode+"\n", 0)
	}
	if !r.h.OperatorTerminal() {
		fmt.Fprintf(r.stderr, runError+"BLOCKED: safe run --manager-checks %s requires an operator terminal; details: safe explain\n", mode)
		return 102
	}
	if err := os.MkdirAll(r.config(), 0700); err != nil {
		return r.fail("cannot create runner configuration directory")
	}
	if err := runconfig.SetManagerChecks(file, mode); err != nil {
		return r.fail("cannot update manager checks; check %s and its writer lock, then retry", file)
	}
	fmt.Fprintf(r.stderr, runInfo+"pnpm store add, pip configuration requirements and uv script resolution: %s\n", mode)
	return 0
}
