package maintenance

import (
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais/ranges"
	"github.com/superbiche/safe/internal/sas"
)

func resolverInput(eco string, requests []resolutionRequest) *resolution {
	if len(requests) == 0 {
		return nil
	}
	return &resolution{RecheckRequired: true, Requests: requests, Renovate: lookupRules(eco, requests)}
}

// For a self-hosted Renovate lookup only. Keep the bot's own age, grouping,
// eligibility, and execution policies. Never persist this in a repository.
// A lockfile-only request must not be turned into a new root dependency.
type renovateLookup struct {
	DryRun       string       `json:"dryRun"`
	PackageRules []lookupRule `json:"packageRules"`
}

type lookupRule struct {
	MatchManagers     []string `json:"matchManagers"`
	MatchFileNames    []string `json:"matchFileNames"`
	MatchPackageNames []string `json:"matchPackageNames"`
	MatchCurrentValue string   `json:"matchCurrentValue"`
	AllowedVersions   string   `json:"allowedVersions"`
}

// Only exact pins need a new manifest value. Both the current value and
// the selected version came through the stable numeric grammar. Composer
// may normalize a leading v during lookup. The actual lock still needs
// the exact signed tag and source at recheck.
func lookupRules(eco string, requests []resolutionRequest) *renovateLookup {
	out := &renovateLookup{DryRun: "lookup"}
	manifest := "package.json"
	if eco == cidelta.EcosystemComposer {
		manifest = "composer.json"
	}
	for _, request := range requests {
		for _, edit := range request.Edits {
			version := regexp.QuoteMeta(request.To)
			if eco == cidelta.EcosystemComposer {
				version = "v?" + strings.TrimPrefix(version, "v")
			}
			out.PackageRules = append(out.PackageRules, lookupRule{
				MatchManagers: []string{eco}, MatchFileNames: []string{manifest}, MatchPackageNames: []string{request.Name},
				MatchCurrentValue: "/^" + regexp.QuoteMeta(edit.From) + "$/", AllowedVersions: "/^" + version + "$/",
			})
		}
	}
	if len(out.PackageRules) == 0 {
		return nil
	}
	return out
}

// renovateReport describes the handoff, never the readiness of a service.
// Only policy targets are named, including when a mixed inventory cannot
// establish a baseline and produces no resolver requests.
type renovateReport struct {
	SelectionSHA256 string           `json:"selection_sha256"`
	Selection       string           `json:"selection"`
	Targets         []renovateTarget `json:"targets,omitempty"`
	OtherChanges    *lockChanges     `json:"other_changes,omitempty"`
	ScriptPackages  int              `json:"script_packages"`
}

type renovateTarget struct {
	Name        string   `json:"name"`
	Route       string   `json:"route"`
	Selected    string   `json:"selected,omitempty"`
	Locked      []string `json:"locked"`
	Occurrences int      `json:"occurrences"`
	Result      string   `json:"result"`
}

type lockChanges struct {
	Added   int `json:"added"`
	Changed int `json:"changed"`
	Removed int `json:"removed"`
}

// compareRenovate runs after fresh selection, before rechecking the lock.
// The saved output is only a comparison operand. Nothing from it is used
// as policy, a release, a path or a registry setting.
func (a *campaignRun) compareRenovate(file string, requests []resolutionRequest, scripts int) error {
	raw, err := read(file, sas.MaxDocument, false)
	var saved campaignReport
	if err != nil || sas.Decode(raw, &saved) != nil || saved.Stage != "selection" ||
		saved.Renovate != nil || saved.Authority != "none" || saved.Mode != "observer" {
		return errors.New("use the original Relais campaign selection JSON for --renovate-selection")
	}
	r := &renovateReport{SelectionSHA256: sas.Digest(raw), Selection: "unavailable", ScriptPackages: scripts}
	if len(a.Holds) != 0 {
		a.Renovate = r
		return nil
	}
	current := a.campaignReport
	current.Stage, current.HeadSHA256, current.HeadManifestSHA256 = "selection", "", ""
	current.Resolution = resolverInput(a.Ecosystem, requests)
	r.Selection = "reproduced"
	if !reflect.DeepEqual(saved, current) {
		r.Selection = "changed"
	}
	byName := make(map[string]resolutionRequest, len(requests))
	for _, req := range requests {
		byName[req.Name] = req
	}
	for _, t := range a.Targets {
		r.Targets = append(r.Targets, a.renovateTarget(t.Name, byName[t.Name]))
	}
	a.Renovate = r
	return nil
}

// Lock agreement is a version comparison only. Source, integrity, scripts,
// constraints and cooldown remain the responsibility of the normal recheck.
func (a *campaignRun) renovateTarget(name string, req resolutionRequest) renovateTarget {
	row := renovateTarget{Name: name, Selected: req.To, Locked: []string{}}
	switch {
	case req.To == "":
		row.Route = "no_request"
	case len(req.Edits) > 0:
		row.Route = "pin"
	case req.Direct:
		row.Route = "range"
	default:
		row.Route = "transitive"
	}
	entries := a.head.occurrences(name)
	row.Occurrences = len(entries)
	for _, entry := range entries {
		if entry.Name == name && ranges.Stable(a.Ecosystem, entry.Version) {
			row.Locked = append(row.Locked, entry.Version)
		}
	}
	unknown := len(row.Locked) != len(entries)
	slices.Sort(row.Locked)
	row.Locked = slices.Compact(row.Locked)
	switch {
	case req.To == "" && slices.Equal(a.base.occurrences(name), entries):
		row.Result = "unchanged"
	case req.To == "":
		row.Result = "changed_without_request"
	case len(entries) == 0:
		row.Result = "absent"
	case unknown:
		row.Result = "version_unknown"
	case len(row.Locked) == 1 && row.Locked[0] == req.To:
		row.Result = "selected_version"
	default:
		row.Result = "different_version"
	}
	return row
}

// Count physical changes even when no target has a plan. Never list
// unrelated or potentially private dependencies in the bot summary.
func (a *campaignRun) otherChanges(named map[string]bool) *lockChanges {
	selected := func(e cidelta.Archive) bool {
		return named[e.Name] || named[e.Alias]
	}
	before := make(map[string]cidelta.Archive, len(a.base.entries))
	for _, e := range a.base.entries {
		if !selected(e) {
			before[e.Path] = e
		}
	}
	var out lockChanges
	for _, e := range a.head.entries {
		if selected(e) {
			continue
		}
		old, found := before[e.Path]
		delete(before, e.Path)
		if !found {
			out.Added++
		} else if old != e {
			out.Changed++
		}
	}
	out.Removed = len(before)
	return &out
}
