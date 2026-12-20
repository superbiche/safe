package runprobe

import (
	"context"
	"time"

	"github.com/superbiche/safe/internal/roots"
)

// SandboxAudit models the actual installer, including Bun's resolution of
// npm packages. Only the sibling auditor can supply a verdict.
func SandboxAudit(r roots.Roots, spec, installer string, timeout time.Duration) (string, int) {
	path, err := Auditor()
	if err != nil || !executable(path) {
		return "missing", 127
	}
	return sandboxAudit(r, path, spec, installer, timeout)
}

func sandboxAudit(r roots.Roots, path, spec, installer string, timeout time.Duration) (string, int) {
	eco := "npm"
	if installer == "uv" || installer == "pipx" {
		eco = "python"
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	raw, code := Audit(ctx, r, path, "--no-init", "package-audit", spec, "--ecosystem", eco, "--installer", installer, "--json")
	status, _ := classify(raw, code)
	return status, code
}
