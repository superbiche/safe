package cidelta

import (
	"errors"

	"github.com/superbiche/safe/internal/projectlane"
)

// Deployment says which locked occurrences are physically installed on each
// side. The absence maps hold exact npm lock paths and come only from measured
// trees, never from lockfile flags or caller claims.
type Deployment struct {
	Production             bool
	AbsentBase, AbsentHead map[string]bool
}

// Includes reports whether an occurrence is installed on the given side.
func (d Deployment) Includes(a Archive, head bool) bool {
	absent := d.AbsentBase
	if head {
		absent = d.AbsentHead
	}
	return !(d.Production && a.Dev) && !absent[a.Path]
}

// ObserveDeployment compares what is installed rather than what is locked, so
// an occurrence that becomes present is introduced even at the same version.
// Layout, digest and evidence checks still cover both full locks, including
// the occurrences left out of the comparison.
//
// The rows do not describe omitted occurrences: the caller must enforce signal
// coverage, malice and same-version source or integrity changes for those.
func ObserveDeployment(opts Options, measured map[Archive]string, deployment Deployment) (Report, error) {
	return observe(opts, measured, &deployment)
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
