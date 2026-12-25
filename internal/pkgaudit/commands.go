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
	case p.EvidenceOnly && (p.Spec != "" || p.Gate != ""):
		return fail("--evidence-only reads the packages on stdin: it takes no package and no --gate")
	case p.EvidenceOnly:
		a.ownHelper = true
		return a.facts(ecosystemName(cmp.Or(p.Ecosystem, "npm")))
	case p.Spec == "":
		return fail("usage: safe audit package-audit <pkg>[@<version>] [--ecosystem <name>] [--installer <name>] [--op install|update] [--gate install] [--dist-tag <t>] [--registry <url>] [--project-dir <dir>] [--json]")
	case p.Op != "install" && p.Op != "update":
		return fail("--op must be install or update")
	case p.Gate != "" && p.Gate != "install":
		return fail("--gate supports only: install")
	}
	q, err := a.ask(p)
	if err != nil {
		return fail("%v", err)
	}
	return a.audit(q)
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
