# Safe Go Migration — wayfinder map (belt export)

Canonical map: [Safe Go Migration](https://superbiche.fibery.io/Superbiche/Tasks/119)
(Fibery is coordination only; this export means losing the tracker loses
frontier/blocking state, zero decisions. Re-export after each session that
closes a ticket.)

## Destination

The target is one static Go binary. Shell code will remain only for PATH
shims and completions, and in an `install.sh` that builds the binary.

## Porting the four programs (from 2026-12-24)

Every program of safe is Go: the dispatcher, the installer, the runner, the auditor and the gates. What stays in shell: the PATH wrappers (one small file per
tool, with the `safe-gate-wrapper v1` marker that package managers and the health checks read), the completions, and an `install.sh` that only builds the binary and starts its installer.

### The binary

One static binary carries every program. `safe`, `safe-run`, `safe-audit`, `safe-core` and the runner names are links to it, and the name it was started under selects the program
(`cmd/safe-core/programs.go`). An unknown name is `safe-core`. Programs still start each other as processes (`host.Sibling`): the auditor and the runner keep their own exit
statuses and time limits, and the suites replace them with stubs.

A program gets a `*host.Host` (`internal/host`). `host.Start` sets the caller's environment aside, empties the environment of the process and loads the roots record. After that:

| Need | Use | Not |
| --- | --- | --- |
| a variable of the caller | `h.Caller.Lookup`; a `SAFE_*` name must be on `share/env.list` | `os.Getenv`, `os.Environ` (`tests/contract/env_lint.sh` refuses them) |
| a tool of safe's own (jq, curl, git, a scanner) | `h.Tool` and `h.Command`: the system path and the tools' environment | `exec.LookPath` |
| another program of safe | `h.Sibling` | a path or a variable |
| the real package manager | `h.ExecDelegate`, with the caller's environment as it came | the tools' environment |
| scratch files | `h.MkdirTemp`, `h.CreateTemp` | `os.MkdirTemp("")` |
| a deadline | `h.Deadline` | a constant in the command |
| a question to the operator | `h.OperatorTerminal`, `h.Printf`, `h.Answer`, `h.Confirm` | stdin, or a test of stdout |
| a refusal | `h.Refuse(host.Policy \| host.Operator \| host.Blocked, ...)`, one last line on stderr | a bare exit |

`strictjson` reads JSON that safe did not just write itself. Values from a package, a registry or a project are cleaned before they are printed.

### How a slice is written

1. Read the Bash, its callers and its suites, and look for the Go that exists: most decisions are already in `internal/` or in a `safe-core` command, and the Bash around them only
   carried their arguments. Call the package directly; delete the framed exchange and its checks once nothing reads it.
2. Write the behaviour, not the Bash. The contract is what an operator or an agent sees: exit statuses, the last stderr line, prompts, receipts, stores and their formats, the
   audit log. The structure is free.
3. A standalone mode (a checkout without its compiled sibling), a version check between Bash and `safe-core`, and a second implementation kept as an oracle all go away with the Bash.
4. A feature nobody uses is reported, not ported and not silently dropped.
5. Port the suite's cases to Go tests in the same slice. A black-box suite (it starts the program) stays as it is and runs against the Go. A suite that sources the Bash tests its
   functions: its cases move to Go tests, and the file is deleted with the Bash it sources.

### What became of the Bash

| Surface | Files | From |
| --- | --- | --- |
| runner | `cmd/safe-core/program_run*.go`, `run_*.go`, `internal/run*` | `bin/safe-run` |
| package audits | `internal/pkgaudit`, `cmd/safe-core/program_audit_package*.go` | `bin/safe-audit`: package-audit, scanner-batch, evidence, effective sources, private namespaces, install records |
| scans | `internal/treescan`, `cmd/safe-core/program_audit_scan*.go` | `bin/safe-audit`: repo-audit, machine-audit, setup, ioc, diff, tools-scan, tools-report, status, cache commands, usage |
| gate core | `internal/gate`, `cmd/safe-core/program_gate*.go` | `lib/gate-lib.sh`: delegate resolution, audit call, terminus and prompts, check, project scan, every tool but npm and mise |
| npm gate | `internal/gate/npmgate` | `lib/gate-lib.sh`: npm option parsing, front door, script policy |
| npm project lane | `internal/lane` | `lib/gate-lib.sh`: the project lane; its decisions are in `internal/projectlane` |
| mise gate | `internal/gate/misegate` | `lib/gate-lib.sh`: mise |
| dispatcher | `internal/dispatch`, `cmd/safe-core/program_safe*.go` | `bin/safe`: install, reuse, vendor, status, doctor, explain, report-fp, release follow |
| installer | `internal/setup` | `install.sh`, `uninstall.sh` |

### What is retired with the Bash

- The older differential route of npm (two lockfiles compared for `npm dedupe` and `npm prune`, and the lockfile-only repair). It was reached only with the project lane off or in a one-shot project. Both now
  take the ordinary gate, which scans the project.
- The remote scan's copied shell helpers: the remote machine runs the same static binary, copied for the run.

## Production code in 1.80.0

- The installer builds `cmd/safe-core` at the same version as the dispatcher.
  Go handles package verdicts, tool scans, npm graph comparison, install
  decisions and tree verification. See the [architecture](../architecture.md).
- The npm project lane shipped behind `install.project_lane` in 1.76.0 and
  became the default in 1.78.0. Bash still orchestrated the commands. See
  [Safe Lanes](safe-lanes.md).
- The first Go feature, `binary-audit`, shipped in 1.34.0 and was retired
  after 1.66.1 when its only consumer moved to mise backends.

## Changes since 1.80.0

- Runner linking no longer migrates Volta settings. Saved Volta executables remain excluded. Check actual use before each port and retire confirmed obsolete behavior. Ask Michel before removing anything uncertain.

- `safe-run` is a Go program (`cmd/safe-core/program_run.go`). `bin/safe-run` is deleted, and so are the commands of `safe-core` that only it called: `run`, `run-dispatch`, `run-launch`, `run-package`, `run-install`, `run-refuse`, `run-notice`, `run-report`, `run-present`, `run-history`, `run-change`, `run-change-check`, `run-transfer`, `run-transfer-check`, `run-refresh`, `run-link-check`, `run-link-plan` and `run-link-aliases`. Their frames, receipts and confirmations are gone with them: one process decides and acts. `run-config signers` stays until the release follower is Go.

- `safe report-fp` is Go. It checks the sibling auditor response, renders a complete note and handles optional tracker submission. Neither the command nor release checkout advancement manages capture notes.

`safe explain` renders the embedded `docs/contract/agent-contract.json`
as text or JSON with no external commands or sibling files.
The Go suite checks the Linux amd64 and arm64 executables for an ELF
interpreter and dynamic linkage.

`internal/dispatch` is the dispatcher: the routes and every command that is not
another program's.

The npm project lane uses `safe-core env-exec` to check the environment
entry count, enter the probe or staging directory and execute the selected
runtime. Bash releases the child copy of the project lock before opening
the environment pipe. The parent keeps its lock.

`safe-core gate-confirm` reads fresh-release, rate-limit, pending and
tolerated answers from the operator terminal. Bash passes the package on
descriptor 3, checks the question, package and completion status in the
reply, and applies the decision. Missing answers stop the install. Direct
host installs share the fresh-release prompt with the wrappers and mise.

`safe-core gate-targets` reads arguments after `go run`, `go install` and
`cargo install` over a NUL-delimited pipe. `internal/gate` identifies option
values, Cargo version selectors, packages, local targets and the tail passed
to a Go program. The shell checks the reply against the original arguments
and retains private routing, auditing and delegation. These paths require
the sibling core. They do not reconstruct an argument vector from output.

`safe-core gpg-status` reads key listings for `export` and `subkey` and
signature records for `follow` and `release`. The latter also rejects
key-level expiry and revocation. Release follow compares the result with
awk. The runner calls the same parsers directly. The subkey lookup is diagnostic only.

`safe-core release-tag select` finds the highest newer stable tag in the
completed Git listing. `release-tag metadata` binds the annotated tag to
its ref name and peeled commit and locates the first OpenPGP signature.
The dispatcher checks both answers with the standalone awk filters. It
keeps Git access, ancestry checks, the byte split, GPG verification and
installation of the verified archive.

`safe-core release-state record` projects the selected checkout and the
ordered installer arguments from one local snapshot. `union` calculates
the installer component union. `compose` prepares the last-pass JSON and
`report` calculates the status line and doctor warning at one supplied
instant. Bash retains the checkout override, independent checks, atomic
rename and the original status object for doctor. Release signer loading
uses `run-config signers`.

`release-state fetch` classifies the first rejected ref and renders
the repair hint or transport diagnostic. Bash runs Git under the existing
timeout, checks the complete diagnostic against its standalone awk and
shell calculation, and owns the refusal, audit and operator instructions.
The fetch transcript travels to the core over stdin.

`release-state archive` checks the extracted `VERSION` against the selected
tag and looks for `.gitattributes` at any depth in the signed tree. Bash
checks Git's status and NUL framing, computes its own decision from the
same bytes and requires the core to agree on the version and decision.
Standalone checkouts use the Bash result. Extraction, the independent
tree hash comparison and installer invocation stay in Bash.

For `add --accept-block`, Go requires an advisory-only verdict for the
requested package, registry and exact version from the sibling auditor.
The operator types that exact target on the terminal.

Go builds the portable v1 export from one snapshot per store, preserving
pin order and selecting install and closure allowances. For signed host
exports it projects v2, derives the origin locally and publishes the exact
bytes signed by GPG. Private statements share the Go publisher and its
directory lock.

The follower verifies the signed v2 statement and binds
its digest to the exact bytes. It checks freshness before registry I/O,
then reads the ledger again under the host lock. It checks for timestamp
collisions and local pin conflicts, records each identity before writing
its pin and restores the mark on a reported write failure. Preview makes
the same decisions without publishing.

`scripts-allow add` runs the sibling auditor and fetches one exact npm
document through system curl. Go displays the lifecycle hooks, reads
the operator's decision from the controlling terminal and saves the
reviewed hooks with that document's integrity. Both add and remove use
`internal/jsonfile.EditSnapshot` and the existing ordered store edits.

`safe run block` reads the complete input before locking `blocked.json.lock`,
preserves file order and checks the snapshot before replacing the store.

For `host-allow review`, Go takes one store snapshot, computes age,
runs and classifies sibling audit probes and joins usage in
one pass per log, computes the summary, renders text, JSON and Markdown,
and publishes the optional digest. The Go writer calls
`runhistory.Drop` after a successful removal without probing. Both use the same directory
lock and staged renames in `internal/auditfiles`.

Go now reads the private scan result for all three install paths.
`safe-core project-scan-verdict` computes the legacy preflight counts,
checks scanner coverage for projected npm lockfiles and renders the
audit-only project summary. The npm project lane uses the same count
and coverage rules for its report.

`safe-audit` is a program of the core. `internal/auditcli` parses its arguments and holds its help and
capabilities, and `internal/pkgaudit` holds the package audits, the lane's readers and the install records.
`internal/treescan` holds the scans: `repo-audit`, `machine-audit`, `setup`, `ioc`, `diff`,
`status`, `tools-scan`, `tools-report` and `lockfile-support`. It calls the packages that read, stage, normalize,
cache and report (`discovery`, `staging`, `ecoaudit`, `scancache`, `scanreport`, `auditmachine`, `auditremote`).
A remote scan runs `safe-core scan-agent`, a copy of this program that is removed at the end.

The [install lanes](safe-lanes.md) describe which commands use each path.
The [architecture](../architecture.md) describes the current implementation.

## Migration rules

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

- The runner and the auditor as programs of the binary, then the deletion of
  their Bash; the end-state distribution story.

## Not yet specified

- The remaining runner prompts and the recovery path for unbuilt checkouts.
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
