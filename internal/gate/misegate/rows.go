package misegate

import "strings"

// selectRows picks the configured requests an operation can fetch: mode 0
// those not installed; mode 1 also installed ones whose request is not an
// exact pin (mise moves 3, ranges and tags on upgrade); mode 2 every one
// (upgrade --bump, install --force).
func (r *run) selectRows(mode int) []row {
	var out []row
	for _, row := range r.rows {
		if mode == 2 || !row.installed || mode == 1 && !exactPin.MatchString(row.requested) {
			out = append(out, row)
		}
	}
	return out
}

// multiplicity counts the configured requests of a key, before any mode
// hides some of them: they all share the one option set mise reports.
func (r *run) multiplicity(key string) int {
	n := 0
	for _, row := range r.rows {
		if row.key == key {
			n++
		}
	}
	return n
}

// collect enumerates the configured tools an operation could fetch, with
// their options asked one key at a time. An entry whose options safe cannot
// model, or whose key has several requests, takes a notice and no audit.
func (r *run) collect(mode int, what string) ([]string, int) {
	if r.loadRows() != nil {
		return nil, r.infra("cannot enumerate configured tools (mise ls failed or returned malformed output) — %s would install unaudited", what)
	}
	var out []string
	for _, row := range r.selectRows(mode) {
		configured, err := r.optionOffender(row.key)
		if err != nil {
			return nil, r.infra("cannot read the configured tool options for '%s' (mise tool --json failed or returned no tool_options) — %s would install without knowing its source", row.key, what)
		}
		if r.multiplicity(row.key) > 1 {
			r.say("safe: mise %s: several configured versions share this tool and mise reports one option set for all of them — safe cannot tell which install carries which source; not audit-gated, review manually", row.key)
			continue
		}
		if configured != "" {
			r.say("safe: mise %s: configured tool option '%s' can change the install source or run installer arguments safe cannot model — not audit-gated; review manually", row.key, configured)
			continue
		}
		// upgrade --bump moves to the latest release, outside the request:
		// the bare name lets the audit resolve the same target. install
		// --force reinstalls the configured version and keeps it.
		switch {
		case r.cmd.bump || row.requested == "":
			out = append(out, row.key)
		default:
			out = append(out, row.key+"@"+row.requested)
		}
	}
	return out, 0
}

// configSpecFor is the one configured backend key whose tool is name. mise
// does not act on the bare form of a backend tool (it reads it as a
// registry shorthand), so this is only the hint of a refusal, never a
// resolution to audit.
func (r *run) configSpecFor(name string) (string, bool) {
	if r.loadRows() != nil {
		return "", false
	}
	match := ""
	for _, row := range r.rows {
		_, tool, ok := strings.Cut(row.key, ":")
		if !ok || tool != name {
			continue
		}
		if match != "" && match != row.key {
			return "", false
		}
		match = row.key
	}
	return match, match != ""
}

// bareRefuse refuses a bare name mise cannot resolve. When the
// configuration pins it under one backend the fix is the full spec, with
// the version and options as they were typed.
func (r *run) bareRefuse(name, typed, fallback string) int {
	hint, ok := r.configSpecFor(name)
	if !ok {
		return r.infra("%s", fallback)
	}
	rerun := hint
	if typed != "" && strings.HasPrefix(typed, name) {
		rerun = hint + typed[len(name):]
	}
	return r.refuse("safe: BLOCKED mise — '%s' is pinned in the mise config as '%s', but mise resolves bare names against its registry, not the config — rerun with the full spec '%s'; details: safe explain", name, hint, rerun)
}

// canonKey is the key of a spec: options stripped, version dropped, a bare
// name resolved. Targets and exclusions compare as keys, not as typed.
func (r *run) canonKey(spec string) (string, bool) {
	stripped, _, ok := stripOptions(spec)
	if !ok {
		return "", false
	}
	name := specName(stripped)
	if !strings.Contains(name, ":") {
		return r.resolveBare(name)
	}
	return name, true
}

// filterExcluded drops the targets --exclude names. A name that cannot be
// resolved refuses: guessing one could drop a real target.
func (r *run) filterExcluded(specs []string) ([]string, int) {
	if len(r.cmd.exclude) == 0 {
		return specs, 0
	}
	var kept []string
	for _, spec := range specs {
		key, ok := r.canonKey(spec)
		if !ok {
			return nil, r.infra("cannot resolve '%s' to its backend to compare it against --exclude (mise registry unavailable or unknown tool)", spec)
		}
		skip := false
		for _, ex := range r.cmd.exclude {
			exKey, ok := r.canonKey(ex)
			if !ok {
				return nil, r.infra("cannot resolve the --exclude target '%s' to its backend (mise registry unavailable or unknown tool); name it as <backend>:<tool>", ex)
			}
			if key == exKey || spec == ex {
				skip = true
				break
			}
		}
		if !skip {
			kept = append(kept, spec)
		}
	}
	return kept, 0
}

// pinUpgradeTargets replaces each unversioned upgrade target with the
// configured requests it can move within. Under --bump every target moves
// to its latest release, so the bare key is audited, and a version on the
// command line only filters.
func (r *run) pinUpgradeTargets(specs []string) ([]string, int) {
	need := r.cmd.bump
	for _, spec := range specs {
		if specName(spec) == spec {
			need = true
		}
	}
	if !need {
		return specs, 0
	}
	if r.loadRows() != nil {
		return nil, r.infra("cannot read the configured request for an upgrade target (mise ls failed or returned malformed output)")
	}
	var pinned []string
	for _, spec := range specs {
		stripped, off, ok := stripOptions(spec)
		if !ok || off != "" {
			// checkSpec refuses or notices these.
			pinned = append(pinned, spec)
			continue
		}
		name := specName(stripped)
		version := ""
		if stripped != name {
			version = strings.TrimPrefix(stripped, name+"@")
		}
		key := name
		if !strings.Contains(key, ":") {
			if key, ok = r.resolveBare(name); !ok {
				return nil, r.bareRefuse(name, spec, "cannot resolve '"+name+"' to its backend (mise registry unavailable or unknown tool); use an explicit backend spec")
			}
		}
		unconfigured := "safe: BLOCKED mise upgrade — '%s' has no configured version request to check against; name the exact version: mise upgrade %s@<version>; details: safe explain"
		if r.cmd.bump {
			// --bump moves a configured request; without one mise installs
			// nothing.
			if r.multiplicity(key) == 0 {
				return nil, r.refuse(unconfigured, spec, key)
			}
			pinned = append(pinned, key)
			continue
		}
		if version != "" {
			pinned = append(pinned, key+"@"+version)
			continue
		}
		// Every request of the key can move, except an exact pin.
		matched := false
		for _, row := range r.rows {
			if row.key != key {
				continue
			}
			matched = true
			switch {
			case exactPin.MatchString(row.requested):
			case row.requested != "":
				pinned = append(pinned, key+"@"+row.requested)
			default:
				pinned = append(pinned, key)
			}
		}
		if !matched {
			return nil, r.refuse(unconfigured, spec, key)
		}
	}
	return pinned, 0
}
