package main

import (
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/treescan"
)

func init() {
	for _, name := range []string{"repo-audit", "machine-audit"} {
		auditCommands[name] = func(h *host.Host, args []string) int { return treescan.Scan(h, name, args) }
	}
	auditCommands["setup"] = treescan.Setup
	auditCommands["diff"] = treescan.Diff
	auditCommands["ioc"] = treescan.IOC
	auditCommands["lockfile-support"] = treescan.LockfileSupport
	auditCommands["tools-report"] = treescan.ToolsReport
	auditCommands["status"] = func(h *host.Host, _ []string) int { return treescan.Status(h, auditVersion) }
	auditCommands["tools-scan"] = func(h *host.Host, args []string) int {
		return toolsScan(append(treescan.ToolsScanArgs(h), args...), h.Stdout, h.Stderr)
	}
}
