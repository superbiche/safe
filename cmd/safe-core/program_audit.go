package main

import (
	"syscall"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
)

// A command is one word of a program: it gets the words after its own.
type command func(h *host.Host, args []string) int

// auditCommands are the ported commands of safe-audit, by their full name
// ("check" is package-audit). Each file that ports some of them adds its own
// from an init function.
var auditCommands = map[string]command{
	"help":         func(h *host.Host, _ []string) int { return auditText(h, auditEntry.Body) },
	"capabilities": func(h *host.Host, _ []string) int { return auditText(h, auditEntry.Body) },
	"--version":    func(h *host.Host, _ []string) int { return auditText(h, "safe audit "+auditVersion+"\n") },
}

// auditVersion is the auditor's own version, which its documents carry beside
// the release.
const auditVersion = "0.3.0"

// auditEntry is how this process was started: the options before the command.
// A command reads its Lead. It is written once, before the command runs.
var auditEntry auditcli.Entry

func init() {
	ports["safe-audit"] = port{start: startAudit, covers: coversAudit}
}

// coversAudit accepts what no command could start on too: the refusal is Go.
func coversAudit(_ string, args []string) bool {
	entry, err := auditcli.ParseEntry(args, auditVersion)
	return err != nil || auditCommands[entry.Command] != nil
}

func startAudit(h *host.Host, _ string, args []string) int {
	entry, err := auditcli.ParseEntry(args, auditVersion)
	if err != nil {
		return audittool.Fail(h, "%v", err)
	}
	auditEntry = entry
	if entry.SocketBudget > 0 {
		h.Lengthen("--socket-budget", "SAFE_AUDIT_SOCKET_TIMEOUT", entry.SocketBudget)
	}
	if entry.FreshBudget > 0 {
		h.Lengthen("--fresh-budget", "SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT", entry.FreshBudget)
	}
	if entry.Scratch != "" {
		h.UseScratch(entry.Scratch)
	}
	switch entry.Startup {
	case "scratch", "batch", "evidence":
		// Without scratch nothing can be read whole. That is a broken audit,
		// never a finding.
		if h.EnsureScratch() != nil || syscall.Access(h.Scratch(), 2) != nil {
			return h.Refuse(3, "safe audit: audit-infrastructure breakage, not a package finding: the scratch directory %s cannot be written; fix its permissions (it is under the cache root of the roots record)", h.Scratch())
		}
	}
	if entry.Stores != "skip" {
		config, data := h.Roots.Config+"/audit", h.Roots.Data+"/audit"
		cache, err := auditmachine.InitStores(config, data, entry.Stores == "all")
		if cache {
			return audittool.Fail(h, "scanner cache unusable (%s/tools.json) — audit-infrastructure breakage, not a package finding; repair or remove the file, then rerun", config)
		}
		if err != nil {
			return audittool.Fail(h, "cannot initialize audit stores; check %s and %s", config, data)
		}
	}
	return auditCommands[entry.Command](h, entry.Args)
}

func auditText(h *host.Host, text string) int {
	if _, err := h.Stdout.WriteString(text); err != nil {
		return 1
	}
	return 0
}
