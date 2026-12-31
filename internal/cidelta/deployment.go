package cidelta

import (
	"errors"

	"github.com/superbiche/safe/internal/projectlane"
)

// Deployment selects exact lock paths. AbsentBase is measured. Before rollout
// AbsentHead can project unchanged optional absences from that measurement.
// Service verification always supplies fresh measurements for the head.
type Deployment struct {
	Production             bool
	AbsentBase, AbsentHead map[string]bool
}

// Presence records identities with at least one included occurrence. The
// evidence still covers all locked identities on both sides.
type Presence struct {
	Base, Head map[projectlane.Identity]bool
}

// Includes reports whether an occurrence is installed on the given side.
func (d Deployment) Includes(a Archive, head bool) bool {
	absent := d.AbsentBase
	if head {
		absent = d.AbsentHead
	}
	return !(d.Production && a.Dev) && !absent[a.Path]
}

// ObserveDeployment compares installed occurrences. An occurrence that
// becomes present is introduced even at the same version.
// Layout, digest and evidence checks still cover both full locks, including
// the occurrences left out of the comparison.
//
// Omitted occurrences have no change rows. Check the report for their origin
// and integrity findings and check all signed readings for coverage and malice.
func ObserveDeployment(opts Options, measured map[Archive]string, deployment Deployment) (Report, error) {
	return observe(opts, measured, &deployment)
}

// A location missing on either side cannot carry a row about its previous
// source. Check the original two entries before filtering either of them.
func (d Deployment) omittedChanges(base, head parsedLockfile) []string {
	if !d.Production && len(d.AbsentBase) == 0 && len(d.AbsentHead) == 0 {
		return nil
	}
	var problems []string
	changes, _ := diffOccurrences(base, head)
	for _, ch := range changes {
		if !ch.hasOld || d.Includes(ch.old.archive(), false) && d.Includes(ch.head.archive(), true) {
			continue
		}
		if problem := sameVersionProblem(ch.reason); problem != "" {
			problems = append(problems, problem)
		}
	}
	return problems
}

// check refuses an absence that cannot have been measured against these locks.
func (d Deployment) check(base, head parsedLockfile) error {
	for _, side := range []struct {
		absent map[string]bool
		lock   parsedLockfile
	}{{d.AbsentBase, base}, {d.AbsentHead, head}} {
		for path, absent := range side.absent {
			if !absent {
				continue
			}
			if side.lock.Ecosystem != EcosystemNPM {
				return errors.New("deployment: measured absences require npm")
			}
			if _, ok := side.lock.Occurrences[path]; !ok {
				return errors.New("deployment: absent path is not in its lockfile")
			}
		}
	}
	return nil
}

// deployed returns a filtered copy; the full inventory stays intact.
func (p parsedLockfile) deployed(d Deployment, head bool) parsedLockfile {
	full := p
	p.Occurrences = make(map[string]lockOccurrence, len(full.Occurrences))
	p.ByName = make(map[string][]lockOccurrence, len(full.ByName))
	for path, o := range full.Occurrences {
		if d.Includes(o.archive(), head) {
			p.Occurrences[path] = o
		}
	}
	for name, occurrences := range full.ByName {
		for _, o := range occurrences {
			if d.Includes(o.archive(), head) {
				p.ByName[name] = append(p.ByName[name], o)
			}
		}
	}
	return p
}

// omittedUnread finds an omitted occurrence without any evidence reading. No
// report row would otherwise reveal that gap.
func omittedUnread(full, compared parsedLockfile, evidence map[projectlane.Identity]*IdentityReading) bool {
	for path, o := range full.Occurrences {
		if _, ok := compared.Occurrences[path]; !ok && evidence[o.identity()] == nil {
			return true
		}
	}
	return false
}
