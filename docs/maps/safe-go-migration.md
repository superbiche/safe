# Safe Go Migration — wayfinder map (belt export)

Canonical map: [Safe Go Migration](https://superbiche.fibery.io/Superbiche/Tasks/119)
(Fibery is coordination only; this export means losing the tracker loses
frontier/blocking state, zero decisions. Re-export after each session that
closes a ticket.)

## Destination

`safe` ships as a single static Go binary: `bin/safe`, `bin/safe-run`,
`bin/safe-audit`, and `lib/gate-lib.sh` are retired; bash remains only as
trivial PATH shims and completions. This is the end state, not the present:
at 1.80.0 the three bash programs and `lib/gate-lib.sh` are the live gate,
and Go lives beside them in `cmd/safe-core` (State below).

## Notes

- The strangler start grew past its start: `cmd/safe-core` carries over
  thirty subcommands at 1.80.0, version-locked to `safe` by the gate — the
  original four (lockdiff, package-verdict, reify-candidates, tools-scan;
  tools-scan was born in Go: no bash implementation, no parity belt) plus
  the npm project lane's judging core (`internal/projectlane`:
  project-bind, project-tree, project-admit, project-workspaces,
  project-decide, project-diff, project-graph, project-releases,
  project-scan-summary, project-report, project-scripts, project-baseline,
  project-lockfile-admit, project-filter-lockfile, project-advisory-*,
  env-exec) and support packages (verdict, nodetree, laneredact, privtrust,
  roots, strictjson). The gate's orchestration is still bash
  (`lib/gate-lib.sh`). New capability grows in Go
  (`docs/architecture.md` § Direction: Go).
- Binary-audit lane RETIRED after 1.66.1: `release-review` and
  `internal/releasereview` are deleted with their only consumer
  (machine-setup's external-binary reviewer); release binaries moved to mise
  backends. The notes and decisions below about the lane are history.
- Standing constraint (`docs/architecture.md` § Direction: Go): binary-audit
  was built composite-first in Go — one `release-review` command, one report,
  one capability key.
- Test law (charting ruling 2026-08-21): each migrated lane ports its tests
  to Go in the same slice, AND the surface's existing bash suite must stay
  green run against the Go binary until that surface's bash implementation
  is deleted (the parity belt). Binary-audit variant (ruled at the composite
  ticket, 2026-08-23): the composite is a new surface the bash suites cannot
  exercise — parity evidence there is a fixture corpus (same releases through
  the bash sub-lanes and `release-review`, verdicts diffed) until the bash
  sub-lanes are deleted. Wired into the repo 2026-08-23 at the parity-belt
  ticket: `AGENTS.md` § Tests law text, `tests/run-all.sh` enumeration guard
  (every suite registered or explicitly excluded), `SAFE_TEST_STRICT=1`
  (missing Go toolchain is red under the aggregate runner).
- Dependency policy is ruled per lane in that lane's ticket; until a lane
  rules otherwise, the posture is subprocess (status quo).
- First bite (charting ruling 2026-08-21), history: the binary-audit lane —
  **SHIPPED at 1.34.0** (ticket #144, PR #105 → `5ad74f1`), then RETIRED
  after 1.66.1 (note above); its fixture-corpus parity gate went with it.
  This was the first Go lane, but it is no longer the frontier: the project
  lane's judging core grew in Go without a wayfinder lane of its own.

## Tickets (index at export time, 2026-08-25)

- [Binary-audit lane: native Go vs subprocess survey](https://superbiche.fibery.io/Superbiche/Tasks/120) — research, CLOSED at charting.
- [Composite release-review: spec, report schema, deps posture](https://superbiche.fibery.io/Superbiche/Tasks/121) — grilling, CLOSED 2026-08-23.
- [Parity belt: wire the bash-suite-against-Go rule into the repo](https://superbiche.fibery.io/Superbiche/Tasks/122) — task, CLOSED 2026-08-23.
- [Mixed-era binary shape: safe-core sidecar vs Go dispatcher](https://superbiche.fibery.io/Superbiche/Tasks/123) — grilling, CLOSED 2026-08-24.
- [End-state gate: what replaces gate-lib and the PATH wrappers](https://superbiche.fibery.io/Superbiche/Tasks/124) — grilling, CLOSED 2026-08-24.
- [Cutover: delete the six bash binary-audit sub-lanes (parity-belt final slice)](https://superbiche.fibery.io/Superbiche/Tasks/144) — build slice, DONE 2026-08-25 (shipped 1.34.0, PR #105).

## Decisions so far

- [Binary-audit lane: native Go vs subprocess survey](https://superbiche.fibery.io/Superbiche/Tasks/120) — subprocess-everywhere for the composite's v1, except GitHub REST which goes native stdlib (a straight port of the existing pinned-version curl contract); sigstore-go flagged as the future native candidate behind a fixture-corpus parity gate.
- [Composite release-review: spec, report schema, deps posture](https://superbiche.fibery.io/Superbiche/Tasks/121) — JSON spec file in (`--spec PATH|-`); one report `{schema_version, subject, verdict, checks[]}` with a redesigned reason taxonomy (old bash codes die with the bash sub-lanes); worst-of aggregation with spec-declared advisory checks and first-class ERROR for could-not-run; single capability key `binary-audit.release-review` + advertised schema_version, strict spec decoding as backstop; composite-only (no Go shims for the six sub-lanes, deleted after consumer swap; fixture-corpus parity variant); survey deps posture ratified as-is.
- [Parity belt: wire the bash-suite-against-Go rule into the repo](https://superbiche.fibery.io/Superbiche/Tasks/122) — landed (PR #97, `be4b240`): law text in `AGENTS.md` § Tests (SUITES-departure rule + fixture-corpus variant), `tests/run-all.sh` enumeration guard refusing unregistered suites, `SAFE_TEST_STRICT=1` making belt-not-run red; suite-to-surface mapping deliberately law-not-tooling until the mixed-era binary shape is ruled.
- [Mixed-era binary shape: safe-core sidecar vs Go dispatcher](https://superbiche.fibery.io/Superbiche/Tasks/123) — sidecar continues: one `safe-core` binary, lanes accrete as subcommands, bash dispatcher forwards via exec-passthrough (zero bash logic); exact `SAFE_VERSION` lockstep stays and extends to every migrated surface; capabilities stay statically advertised (lockstep makes them truthful); composite CLI path `safe audit binary-audit release-review`; a lane's migration slice replaces its bash implementation with the forward, so the parity belt holds through the unchanged CLI; Go dispatcher takeover deliberately left as fog.
- [End-state gate: what replaces gate-lib and the PATH wrappers](https://superbiche.fibery.io/Superbiche/Tasks/124) — the gate becomes a native `safe gate` subcommand (gate-lib migrates as its own lane under the sidecar rules, then dies); the executable PATH shim scripts and their `safe-gate-wrapper v1` marker convention stay into the end state; the refusal exit-code/stderr contract carries verbatim (100/102/104, 0/10/20, 127, single stderr line); `safe setup` owns wrapper install/repair with `install.sh` shrunk to bootstrap, and the zsh sourcing stub survives as the interactive absent-gating warner.

## State at 1.80.0 (2026-12-12)

Shipped:

- binary-audit as the first Go lane (1.34.0), retired with its only consumer
  after 1.66.1; release binaries moved to mise backends.
- `safe-core` in production, version-locked to `safe`: the lockdiff
  differential path for `npm dedupe`/`npm prune`, the package verdict,
  tools-scan (born in Go), and the npm project lane's judging core. The
  lane shipped behind `install.project_lane` (off) at 1.76.0 and went on by
  default at 1.78.0 (ticket 1641); `docs/maps/safe-lanes.md` tracks it as
  slice 1 of the lane model.
- The parity belt wired into the repo (2026-08-23): `AGENTS.md` § Tests, the
  `tests/run-all.sh` enumeration guard, `SAFE_TEST_STRICT=1`.

Future (the Destination above):

- gate-lib as its own migration lane under the sidecar rules, then its death
  (ticket 124 ruling); the Go dispatcher takeover (deliberate fog, ticket
  123); the single static Go binary; the end-state install and distribution
  story.

## Not yet specified

- Which slice migrates next, and in which order. Since the 2026-08-25 export
  the frontier moved without new wayfinder lanes: the project lane grew its
  judging core in Go while its orchestration stayed in `lib/gate-lib.sh`, so
  the gate-lib lane (ruled to come) is the natural next surface. (The
  standalone safe tickets #145/#146/#147 named at the export were feature
  work, not migration lanes; their status is not re-checked here.)
- Interactive/TTY surfaces in Go (safe-run prompts, exit-102 semantics,
  interactive host-allow adds) — ports with the first lane that hits prompts.
- Go package layout conventions as lanes multiply — mostly settled at
  1.80.0 (one `internal/` package per concern: lockdiff, verdict,
  projectlane, toolscan, nodetree, laneredact, privtrust, roots,
  strictjson); what stays open is where a future gate orchestration port
  lives.
- End-state install/distribution story, minus the settled shell-hook part:
  completions and fleet rollout via machine-setup.
- Contract/docs regeneration (`docs/contract/agent-contract.json` render
  pipeline) in the Go world.

## Out of scope

(none yet)
