package pkgaudit

import (
	"cmp"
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
	// about. name is then the whole spec.
	addressed bool
	// called is the package's name where name holds more: an address beside it,
	// or a range of pip.
	called string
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
	if q.ecosystem == "python" {
		// The way pip writes a version. A name read with its version or its
		// extras in it would be no package that anyone knows, so no advisory
		// would name it and no list would block it.
		if name, version, ok := strings.Cut(p.Spec, "=="); ok {
			q.name, q.version = strings.TrimSpace(name), strings.TrimSpace(version)
		}
		q.name = pythonExtras.ReplaceAllString(q.name, "$1")
		if name := requirementName.FindString(q.name); name != q.name {
			q.called = name
		}
	}
	if name, ok := addressed(q.ecosystem, p.Spec); ok {
		q.addressed, q.called = true, name
		if q.ecosystem == "python" {
			q.called = requirementName.FindString(name)
		}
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

// listed is what the lists of the operator name: the blocklist and the
// private registrations.
func (q *question) listed() string { return cmp.Or(q.called, q.name) }
