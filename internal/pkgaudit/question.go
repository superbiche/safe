package pkgaudit

import (
	"fmt"
	"strings"

	"github.com/superbiche/safe/internal/auditcli"
)

// A question is what one command asks: a package, and what decides which
// version of it the package manager takes, and from where.
type question struct {
	spec      string
	name      string
	version   string // as written: exact, a range, a tag, "latest" or empty
	ecosystem string
	op        string
	distTag   string
	gate      bool // an install gate asks: the answer is its exit status
	json      bool
	selection selection
	// addressed: the spec holds an address, which no public service is asked
	// about. name is then the whole spec, and called the package's name beside
	// the address, when there is one.
	addressed bool
	called    string
	// sources are the places the package can come from, empty for the public
	// default of its ecosystem.
	sources []string

	// Facts of a Python command line that the private lane reads.
	findLinks, isolated, uvConfig bool
}

// ask makes the question of a command line. What the sources are is settled
// here, before anything is asked of a registry.
func (a *Auditor) ask(p auditcli.PackageArgs) (*question, error) {
	q := &question{
		spec: p.Spec, op: p.Op, distTag: p.DistTag, gate: p.Gate == "install", json: p.JSON,
		findLinks: p.FindLinks, isolated: p.PythonIsolated, uvConfig: p.UVConfigSet,
	}
	if p.Ecosystem == "" {
		p.Ecosystem = guessEcosystem(p.Spec)
	}
	q.ecosystem = ecosystemName(p.Ecosystem)
	q.name, q.version = splitSpec(p.Spec)
	if name, version, ok := strings.Cut(p.Spec, "=="); ok && q.ecosystem == "python" {
		// The way pip writes it. A name read with its version in it would be
		// neither the private one nor the blocked one.
		q.name, q.version = name, version
	}
	if name, ok := addressed(q.ecosystem, p.Spec); ok {
		q.addressed, q.called = true, name
		q.name, q.version = p.Spec, "latest"
	}
	if p.Installer == "" {
		p.Installer = defaultInstaller(q.ecosystem)
	} else if !installers[p.Installer] {
		return nil, fmt.Errorf("unknown --installer: %s", p.Installer)
	}
	q.selection = selection{
		caller: a.host.Caller, registry: p.Registry, installer: p.Installer, projectDir: p.ProjectDir,
		userConfig: p.UserConfig, globalConfig: p.GlobalConfig,
	}
	q.sources = q.selection.sources(q.ecosystem, q.name)
	return q, nil
}

func (q *question) source() string { return sourceIdentity(q.sources) }
