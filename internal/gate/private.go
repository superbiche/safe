package gate

import (
	"context"
	"os"

	"github.com/superbiche/safe/internal/host"
)

// PrivateProject checks where a command that names no package takes the
// project's private packages from. kind is the auditor's question
// ("npm-project", "python-project", "go"), label the command for a refusal, and
// args the auditor's words after the question. Without a registered or
// followed private registry there is nothing to check.
func (g *Gate) PrivateProject(kind, ecosystem, label string, args ...string) int {
	any := false
	for _, store := range []string{"private-registries.json", "private-follow-state.json"} {
		if info, err := os.Stat(g.Store(store)); err == nil && info.Size() > 0 {
			any = true
		}
	}
	if !any || !host.Executable(g.Host.Dir+"/safe-audit") {
		return 0
	}
	result := &AuditResult{}
	if file, err := g.Host.CreateTemp("gate-result-"); err == nil {
		result.File = file.Name()
		file.Close()
	}
	defer result.Close()
	cmd := g.Auditor(context.Background(), append([]string{"--result-out", result.File, "private-" + kind, "--gate", "install"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = g.Host.Stdin, g.Host.Stdout, g.Host.Stderr
	result.Exit = Bounded(cmd, g.Leash(1))
	result.Document = ReadDocument(result.File)

	why := "the private-registry check could not run"
	switch result.Exit {
	case Clean:
		return 0
	case PrivateAllowed:
		for _, allowed := range result.Allowed {
			g.Log(ecosystem, allowed.Package, "ALLOWED_VIA_PRIVATE_REGISTRY", allowed.Extra)
		}
		if len(result.Allowed) > 0 {
			return 0
		}
		// The origin of what installs must be on record.
		why = "the private-registry decision carried no audit line"
	case PrivateDecision:
		return g.PrivateTerminus(PrivateDecision, or(result.Target(), "the project"), ecosystem, label, result.Document)
	case BlockedGate:
		return g.BlockTerminus(BlockedGate, or(result.Target(), "the project"), ecosystem, label, result)
	}
	g.Log(ecosystem, "project", "REFUSED_AUDIT_INFRA", "")
	return g.refuse(host.Policy, "safe: BLOCKED %s — %s (audit-infrastructure breakage, not a package finding); rerun install.sh or run safe doctor; details: safe explain", label, why)
}

// PrivateNpm is PrivateProject for a command of npm or of a tool that reads
// its configuration. class says what the command does with the lockfile (ci,
// install, update) and args are its words after the tool's name.
func (g *Gate) PrivateNpm(tool, class string, args []string) int {
	if info, err := os.Stat(g.ProjectDir() + "/package.json"); err != nil || !info.Mode().IsRegular() {
		return 0
	}
	question := []string{"--tool", tool, "--class", class, "--project-dir", or(g.Selectors.ProjectDir, ".")}
	if file := g.Selectors.UserConfig; file != "" {
		question = append(question, "--npm-userconfig", file)
	}
	if file := g.Selectors.GlobalConfig; file != "" {
		question = append(question, "--npm-globalconfig", file)
	}
	return g.PrivateProject("npm-project", "npm", tool+" "+g.Subcommand, append(append(question, "--"), args...)...)
}
