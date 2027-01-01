package maintenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/relais/ranges"
	"github.com/superbiche/safe/internal/relais/requirements"
	"github.com/superbiche/safe/internal/sas"
)

// A campaign is one deployment, one signed observation and one script plan.
// Bound the work even when a caller supplies a large policy array. Each
// target requires an independent comparison with the installed bytes.
const maxTargets = 16

// The optional shortlist is private campaign input. It can narrow the
// authenticated releases but cannot add observations or name a registry.
func (a *campaignRun) limitTo(file string, policies []relais.Policy) error {
	var candidates []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	bad := errors.New("use a local array of up to 1024 distinct name and stable version pairs for campaign targets")
	raw, err := read(file, sas.MaxDocument, false)
	if err != nil || sas.Decode(raw, &candidates) != nil || candidates == nil || len(candidates) > 1024 {
		return bad
	}
	a.CandidatesSHA256 = sas.Digest(raw)
	a.shortlist = map[string]map[string]bool{}
	for _, p := range policies {
		a.shortlist[p.Name] = map[string]bool{}
	}
	for _, c := range candidates {
		if a.Ecosystem == cidelta.EcosystemComposer {
			c.Name = strings.ToLower(c.Name)
		}
		versions := a.shortlist[c.Name]
		if versions == nil || versions[c.Version] || !ranges.Stable(a.Ecosystem, c.Version) {
			return bad
		}
		versions[c.Version] = true
	}
	return nil
}

func (a *campaignRun) unobserved(name, from string) []string {
	missing := []string{}
	if a.shortlist == nil {
		for _, row := range a.feed.Snapshot.Results {
			q := row.Request
			if row.Artifact == nil && q.Name == name && q.Version != "" && q.Version != from && q.NPMOptionalOf == "" && a.release(name, q.Version) == nil {
				missing = append(missing, q.Version)
			}
		}
	} else {
		for version := range a.shortlist[name] {
			if version != from && a.release(name, version) == nil {
				missing = append(missing, version)
			}
		}
	}
	slices.Sort(missing)
	return missing
}

func (r Runner) campaignPolicies(o options) ([]relais.Policy, error) {
	raw, err := read(o["policy"], sas.MaxDocument, false)
	if err != nil {
		return nil, err
	}
	items := []json.RawMessage{raw}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		if json.Unmarshal(raw, &items) != nil || len(items) == 0 || len(items) > maxTargets {
			return nil, errors.New("use a policy or an array of 1 to 16 target policies")
		}
	}
	seen := map[string]bool{}
	var batch []relais.Policy
	for _, item := range items {
		p, err := r.parseResponsePolicy(item, o["candidate"] != "")
		if err != nil {
			return nil, err
		}
		if p.Ecosystem == cidelta.EcosystemComposer {
			p.Name = strings.ToLower(p.Name)
		}
		if p.Name == "" || p.To != "" || seen[p.Name] {
			return nil, errors.New("use a distinct installed target and from version for each policy, without a proposed to version")
		}
		seen[p.Name] = true
		// A missing number is not a request for zero days. The local policy
		// applied in parseResponsePolicy always supplies the lower bound.
		var fields map[string]json.RawMessage
		if json.Unmarshal(item, &fields) != nil {
			return nil, errors.New("invalid policy")
		}
		if fields["cooldown_days"] == nil {
			p.CooldownDays = max(7, p.CooldownDays)
		}
		slices.Sort(p.Scripts)
		if len(batch) > 0 && (p.Ecosystem != batch[0].Ecosystem || p.CooldownDays != batch[0].CooldownDays || !slices.Equal(p.Scripts, batch[0].Scripts)) {
			return nil, errors.New("one campaign requires one ecosystem, cooldown and script plan")
		}
		batch = append(batch, p)
	}
	if o["pins"] != "" && o["pins"] != "update" || o["scope"] != "" && o["scope"] != "subset" {
		return nil, errors.New("use --pins update for exact pins or --scope subset for mixed Composer projects")
	}
	if o["scope"] == "subset" && (o["archives"] == "" || o["baseline"] != "") {
		return nil, errors.New("a subset requires staged Composer archives instead of a deployment inventory")
	}
	if batch[0].Ecosystem != cidelta.EcosystemComposer && o["archives"] != "" {
		return nil, errors.New("staged archives require Composer")
	}
	return batch, nil
}

type campaignProject struct {
	manifest, lock []byte
	index          *requirements.Index
	entries        []cidelta.Archive
	gap            string
}

// Both inventory readers order physical occurrences by path. Retain the
// source, integrity, alias and location even if the version did not change.
func (p campaignProject) occurrences(name string) []cidelta.Archive {
	var matches []cidelta.Archive
	for _, entry := range p.entries {
		if entry.Name == name || entry.Alias == name {
			matches = append(matches, entry)
		}
	}
	return matches
}

func readProject(dir, eco string) campaignProject {
	var project campaignProject
	var err error
	project.lock, err = lock(dir, eco)
	if err != nil {
		project.gap = "lock_unavailable"
		return project
	}
	name := "package.json"
	if eco == cidelta.EcosystemComposer {
		name = "composer.json"
	}
	project.manifest, err = read(filepath.Join(dir, name), maxLock, false)
	if err != nil {
		project.gap = "manifest_unavailable"
		return project
	}
	project.index, err = requirements.Parse(eco, project.manifest, project.lock)
	switch err {
	case nil:
	case requirements.ErrLock:
		project.gap = "unsupported_lock"
	default:
		project.gap = "unsupported_manifest"
	}
	return project
}

func (p campaignProject) same(other campaignProject) bool {
	return bytes.Equal(p.lock, other.lock) && bytes.Equal(p.manifest, other.manifest)
}

// Keep the original root constraints, including the operator's choice
// between dev, optional and production. Only the exact edits proposed for
// this batch may differ. Never emit a project manifest (it may be private).
func manifestMatches(base, head []byte, requests []resolutionRequest) bool {
	decode := func(raw []byte) map[string]any {
		var doc map[string]any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if d.Decode(&doc) != nil {
			return nil
		}
		return doc
	}
	expected, actual := decode(base), decode(head)
	if expected == nil || actual == nil {
		return false
	}
	for _, request := range requests {
		for _, edit := range request.Edits {
			values, ok := expected[edit.Section].(map[string]any)
			if !ok || values[request.Name] != edit.From {
				return false
			}
			values[request.Name] = edit.To
		}
	}
	return reflect.DeepEqual(expected, actual)
}
