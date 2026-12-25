//go:build linux

package lane

import (
	"os"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Elsewhere is a manager that installs outside the project: in a cache that
// every project of the user shares (Go, Cargo). The project gets the judged
// files alone, after what they name is in that cache and was held to the plan.
type Elsewhere interface {
	// Install fetches what the plan introduces, compares it with the plan, and
	// reports what is there. Present has each package at its path of the graph.
	Install(*Run) (projectlane.TreeReport, *Stop)
	// Settled runs once the project holds the judged files, while it is still
	// locked. The manager keeps there what lets its next command start at once.
	Settled(*Run)
}

// Several is a manager whose plan takes more than one file (go.mod and go.sum).
// The lane works on one document that holds them all.
type Several interface {
	// Document builds it from the files that read finds. dir is absolute.
	Document(read func(dir, name string) (Committed, error)) (Committed, error)
}

// committedLock is the lockfile at the head of the git work tree.
func (r *Run) committedLock() (Committed, error) {
	if m, ok := r.Manager.(Several); ok {
		return m.Document(func(dir, name string) (Committed, error) { return ReadCommitted(r.Gate.Host, dir, name) })
	}
	return ReadCommitted(r.Gate.Host, r.Project, r.Manager.Lockfile())
}

// FromDisk reads a file of the project for a document.
func FromDisk(dir, name string) (Committed, error) {
	raw, err := ReadFile(dir + "/" + name)
	if os.IsNotExist(err) {
		return Committed{}, nil
	}
	return Committed{Raw: raw, Found: err == nil}, err
}

// diskLock is the digest of the lockfile in the project.
func (r *Run) diskLock() string {
	if m, ok := r.Manager.(Several); ok {
		doc, err := m.Document(FromDisk)
		if err != nil || !doc.Found {
			return "absent"
		}
		return Digest(doc.Raw)
	}
	return digestOf(r.Project + "/" + r.Manager.Lockfile())
}

// Recorded reports whether the plan was judged on complete evidence and kept
// as judged.
func (r *Run) Recorded() bool { return r.recorded }

// Introduced reports whether the plan has an artifact that the baseline lacks.
func (r *Run) Introduced(name, version string) bool {
	for _, a := range r.decision.difference.Introduced {
		if a.Name == name && a.Version == version {
			return true
		}
	}
	return false
}

func (r *Run) publishElsewhere(m Elsewhere) *Stop {
	if r.Plan.DryRun {
		r.Say("nothing was written to the project, and nothing was fetched for it")
		return nil
	}
	if stop := r.recordPlan(); stop != nil {
		return stop
	}
	installed, stop := m.Install(r)
	if stop != nil {
		return stop
	}
	if len(installed.Problems) > 0 {
		var problems []string
		for _, p := range installed.Problems[:min(3, len(installed.Problems))] {
			problems = append(problems, p.Name+"@"+p.Version+": "+p.Problem+", "+p.Detail)
		}
		return Refuse(host.Policy, "what was fetched is not the judged plan ("+strings.Join(problems, "; ")+"); the project is as it was",
			"find out where the entry comes from; retry, and report it with safe doctor if it repeats")
	}
	if !r.Plan.Unchanged {
		r.Plan.LockOnly = true
		request, stop := r.Manager.Publication(r)
		if stop != nil {
			return stop
		}
		if stop := r.bindOutcome(request, r.bind(request)); stop != nil {
			r.deferred = false
			return stop
		}
		r.facts.published = "lockfile"
		r.step("scan")
		r.startScan(scanLimit)
	}
	r.logPrivate()
	m.Settled(r)
	installed.Ok, installed.PresentAll = true, installed.Present
	report := projectlane.BindReport{Verification: &installed}
	r.recordConfirmed(report)
	r.recordClosures(report)
	r.auditRoots(report)
	r.deferred = false
	r.checkpoint()
	if !r.Plan.Unchanged {
		r.Say("%s", laneredact.Text("the judged "+r.Manager.Manifest()+" and "+r.Manager.Lockfile()+" are in the project, and what they add is on this machine"))
	}
	return nil
}
