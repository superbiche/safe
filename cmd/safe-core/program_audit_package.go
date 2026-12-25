package main

import (
	"fmt"
	"os"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/pkgaudit"
)

// The commands of safe-audit that judge packages, and those that keep what was
// decided of them.
func init() {
	add := func(name string, run func(a *pkgaudit.Auditor, args []string) int) {
		auditCommands[name] = func(h *host.Host, args []string) int {
			a := pkgaudit.New(h, auditEntry, installPeersOf(h))
			return a.Close(run(a, args))
		}
	}
	add("package-audit", (*pkgaudit.Auditor).Package)
	add("scanner-batch", (*pkgaudit.Auditor).Batch)
	add("effective-sources", (*pkgaudit.Auditor).Sources)
	add("record-installed", (*pkgaudit.Auditor).Record)
	add("socket-prefetch", (*pkgaudit.Auditor).Prefetch)
	add("approvals", (*pkgaudit.Auditor).Approvals)
	add("lane-acceptances", func(a *pkgaudit.Auditor, _ []string) int { return a.Acceptances() })
	add("lane-revoke", func(a *pkgaudit.Auditor, _ []string) int { return a.Revoke() })

	// The commands of the private lane take options, then the words of the
	// package manager after "--".
	addPrivate := func(name string, run func(a *pkgaudit.Auditor, options map[string]string, tail []string) int) {
		auditCommands[name] = func(h *host.Host, args []string) int {
			options, tail, err := auditcli.BindPairs(name, args)
			if err != nil {
				return audittool.Fail(h, "%v", err)
			}
			a := pkgaudit.New(h, auditEntry, installPeersOf(h))
			return a.Close(run(a, options, tail))
		}
	}
	addPrivate("private-npm-project", (*pkgaudit.Auditor).NpmProject)
	addPrivate("private-go", (*pkgaudit.Auditor).GoProject)
	addPrivate("private-python-project", (*pkgaudit.Auditor).PythonProject)
}

// installPeersOf connects the audit to the machines that share their install
// decisions with this one.
func installPeersOf(h *host.Host) pkgaudit.Peers {
	enrolled := func() bool {
		info, err := os.Stat(h.Roots.Config + "/run/install-peers.json")
		return err == nil && info.Mode().IsRegular()
	}
	return pkgaudit.Peers{
		Decisions: func() []pkgaudit.PeerDecision {
			if !enrolled() {
				return nil
			}
			self, err := shortHost()
			var rows []peerInstall
			if err == nil {
				rows, err = peerInstalls(h.Roots, self, h.Stderr)
			}
			if err != nil {
				audittool.Warnf(h, "could not verify install decisions; check install peers and the installed safe-core")
				return nil
			}
			var out []pkgaudit.PeerDecision
			for _, row := range rows {
				out = append(out, pkgaudit.PeerDecision{
					Ecosystem: row.Ecosystem, Name: row.Name, Version: row.Version, Advisories: row.Advisories,
					Closure: row.Closure, ClosureBlock: row.ClosureBlock, Wait: row.Wait, Source: row.Source,
					Origin: row.origin, Generation: fmt.Sprint(row.generation), Signer: row.signer,
				})
			}
			return out
		},
		Publish: func() {
			if enrolled() && !refreshInstalls(h.Roots, h.Stderr) {
				audittool.Warnf(h, "install decisions changed locally; sharing unconfirmed; inspect install peers and the sync directory")
			}
		},
	}
}
