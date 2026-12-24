package pkgaudit

import (
	"cmp"
	"io"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/audittool"
)

// Package is the "package-audit" command.
func (a *Auditor) Package(args []string) int {
	fail := func(format string, args ...any) int { return audittool.Fail(a.host, format, args...) }
	p, err := auditcli.BindPackageArgs("package-audit", args)
	switch {
	case err != nil:
		return fail("%v", err)
	case p.Progress != "" && !p.EvidenceOnly:
		return fail("--evidence-progress needs --evidence-only")
	case p.EvidenceOnly && p.Gate != "":
		return fail("--evidence-only takes no --gate")
	case p.Batch && (!p.EvidenceOnly || p.Spec != "" || p.Progress != ""):
		return fail("--batch goes with --evidence-only alone, and reads the packages from stdin")
	case p.EvidenceOnly && p.Spec == "":
		a.readOnly = true
		return a.facts(ecosystemName(cmp.Or(p.Ecosystem, "npm")), p.Progress, p.Batch)
	case p.Spec == "":
		return fail("usage: safe audit package-audit <pkg>[@<version>] [--ecosystem <name>] [--installer <name>] [--op install|update] [--gate install] [--dist-tag <t>] [--registry <url>] [--project-dir <dir>] [--json] [--evidence-only]")
	case p.Op != "install" && p.Op != "update":
		return fail("--op must be install or update")
	case p.Gate != "" && p.Gate != "install":
		return fail("--gate supports only: install")
	}
	q, err := a.ask(p)
	if err != nil {
		return fail("%v", err)
	}
	if !p.EvidenceOnly {
		return a.audit(q)
	}
	a.readOnly = true
	fact, err := a.fact(q)
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: %v", err)
	}
	return a.give(fact)
}

// Sources is the "effective-sources" command. It names where the package
// would come from, in the words the install store uses.
func (a *Auditor) Sources(args []string) int {
	p, err := auditcli.BindPackageArgs("effective-sources", args)
	if err != nil {
		return audittool.Fail(a.host, "%v", err)
	}
	if p.Spec == "" {
		return audittool.Fail(a.host, "usage: safe audit effective-sources <pkg> [--ecosystem <name>] [--installer <name>] [--registry <set>] [--project-dir <dir>]")
	}
	q, err := a.ask(p)
	if err != nil {
		return audittool.Fail(a.host, "%v", err)
	}
	if _, err := io.WriteString(a.host.Stdout, q.source()+"\n"); err != nil {
		return 1
	}
	return exitGO
}
