# Safe Go Migration — wayfinder map (belt export)

Canonical map: [Safe Go Migration](https://superbiche.fibery.io/Superbiche/Tasks/119)
(Fibery is coordination only; this export means losing the tracker loses
frontier/blocking state, zero decisions. Re-export after each session that
closes a ticket.)

## Destination

The target is one static Go binary. Shell code will remain only for PATH
shims and completions. The dispatcher, runner, auditor and gate library
still use Bash in 1.80.0.

## Porting the four programs (from 2026-12-24)

What is left of the Bash is `bin/safe`, `bin/safe-run`, `bin/safe-audit` and `lib/gate-lib.sh`. They go away whole. What stays in shell: the PATH wrappers (one small file per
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

`SAFE_TEST_PORT="safe-audit"` (one or more program names) makes the suites' layouts start the compiled program for the commands it covers, and the Bash for the others. Without it a
suite tests what a release installs. A port registers itself in `ports`, through `auditCommands`, `safeCommands` or `gateTools`; no release build starts a port. The last slice of a
program moves it from `ports` to `programs` and deletes the Bash, its lines in the installer and the suites that source it.

### Who writes what

| Surface | Files | From |
| --- | --- | --- |
| runner | `cmd/safe-core/program_run*.go` | `bin/safe-run` |
| package audits | `internal/pkgaudit`, `cmd/safe-core/program_audit_package*.go` | `bin/safe-audit`: package-audit, scanner-batch, evidence, effective sources, private namespaces, install records |
| scans | `internal/treescan`, `cmd/safe-core/program_audit_scan*.go` | `bin/safe-audit`: repo-audit, machine-audit, setup, ioc, diff, tools-scan, tools-report, status, cache commands, usage |
| gate core | `internal/gate`, `cmd/safe-core/program_gate*.go` | `lib/gate-lib.sh`: delegate resolution, audit call, terminus and prompts, check, project scan, every tool but npm and mise |
| npm gate | `internal/gate/npmgate` | `lib/gate-lib.sh`: npm option parsing, front door, script policy |
| npm project lane | `internal/lane` | `lib/gate-lib.sh`: the project lane; its decisions are in `internal/projectlane` |
| mise gate | `internal/gate/misegate` | `lib/gate-lib.sh`: mise |
| dispatcher | `internal/dispatch`, `cmd/safe-core/program_safe*.go` | `bin/safe`: install, reuse, vendor, status, doctor, explain, report-fp, release follow |
| installer | `internal/setup` | `install.sh`, `uninstall.sh` |

### What is retired with the Bash

- The older differential route of npm (`safe_gate_npm_lockdiff_*` and `safe_gate_npm_lock_only_route*`). It is reached only with the project lane off or in a one-shot project. Both now
  take the ordinary gate, which scans the project.
- The remote scan's copied shell helpers: the remote machine runs the same static binary, copied for the run.

## Production code in 1.80.0

- The installer builds `cmd/safe-core` at the same version as the dispatcher.
  Go handles package verdicts, tool scans, npm graph comparison, install
  decisions and tree verification. See the [architecture](../architecture.md).
- The npm project lane shipped behind `install.project_lane` in 1.76.0 and
  became the default in 1.78.0. Bash still orchestrates the commands in
  `lib/gate-lib.sh`. See [Safe Lanes](safe-lanes.md).
- The first Go feature, `binary-audit`, shipped in 1.34.0 and was retired
  after 1.66.1 when its only consumer moved to mise backends.

## Changes since 1.80.0

- Runner linking no longer migrates Volta settings. Saved Volta executables remain excluded. Check actual use before each port and retire confirmed obsolete behavior. Ask Michel before removing anything uncertain.

- The installed shell checks the operator terminal before asking Go to report a denied host, script, signer or private registry change or signed export. A `run-refusal/1` receipt binds the runner kind, fixed action and status 102. Only the diagnostic pipe carries the leading operand. The reporter shares the native writers’ message formatter and cannot call a writer. Standalone Bash keeps its own diagnostics.

- Go reports missing trust operands, unknown subcommands and invalid trust options through `run-refuse`. The shell checks the plan first and sends the original words for the failing stage over the private pipe. The reporter checks the command family or option key again. Dispatch plans and receipts omit operand values. Operator checks stay ahead of protected options. The standalone shell retains its own messages.

- Go reports invalid `block`, `audit` and `link` syntax through `run-refuse`. The dispatch reply still carries only `invalid`. After startup, the installed shell sends the original command words over a private pipe. Go checks the verb and syntax again without opening stores and confirms the diagnostic with `run-refusal/1`. The standalone shell keeps its own messages.

- Go selects local files or explicit URLs for both block import commands. It buffers a successful system curl transfer before taking the writer lock. The installed shell passes the original operand and checks the existing change receipt.

- After a confirmed local trust edit the installed runner asks `safe-core run-refresh` to check automatic publication for that family. The direct CLI calls the same Go code after unlocking. The `run-refresh/1` receipt confirms that Go handled the request, including an opt-out, skip or warning. Missing confirmation leaves the local change intact and never triggers a retry.

- For package requests, `safe-core run-notice` reports a disabled proxy before parsing the spec and a skipped host pin after route selection. Only the pin notice takes context and operands on a private pipe and writes an audit entry. Bash checks the `run-notice/1` receipt before continuing and never retries a lost reply. The standalone shell retains both notices.

- For a rejected runner flag, path, package spec or package route, Bash sends the reason and runner kind to `safe-core run-refuse`. A private pipe carries the context and operands, including caller attribution only for invalid names and non-interactive unknown packages. Go emits the diagnostic and appends the applicable audit entry. The `run-refusal/1` receipt confirms the kind, reason and refusal code. It never authorizes a launch. The standalone shell retains its own reporting path.

- Go selects gate delegation for exact bare tool names unless the runner requested local-only execution. The installed shell checks that decision and sends the tool name, runner kind, sandbox flag indicator and arguments to `safe-core run-launch gate`. Go resolves and checks the first executable on the caller's PATH, logs the decision and replaces the process.

- Go selects the package route. Bash checks the reply against the request, sends the delegate environment over a private pipe and replaces itself with `safe-core run-launch` for local and host commands. Go derives the route again, executes local binaries directly and resolves npx for exact npm pins. A change to the selected runner, pin or blocklist during mise lookup can stop execution. The standalone shell retains its own launch path.
- The installed runner calls `safe-core run-package` for the sandbox tier. Go checks eligibility, audits unknown packages, asks the operator, updates remembered usage, creates and starts the container, runs Syft and Grype, logs the outcome and removes the container. Bash checks the completion receipt separately from package output. The separate post-preflight `run-sandbox` entry was retired before release.

- `safe-core run install` owns sandbox installs, including the project mount check, image selection, limits, Podman environment, audit and child exit status. The installed runner uses the same launcher and reads its completion receipt separately from container output.

- `safe-core run link [--force]` and `unlink` handle writable runner directories. Go locks the configuration, stages runner and alias changes, rolls back failed links and commits each restore independently. After the writer exits, `run-link-check` verifies the exact operation and completion. Only a fresh read-only preflight confirming a system directory can hand off to Bash for sudo. The writer requires `--checked-aliases` and returns `run-link/2`. Bare requests and the intermediate `--checked` selector stop before any move.

- `safe-core run private-registry` lists effective trust, edits local policy and forgets individual followed origins. The shell checks the operator terminal and the Go writer checks again. It waits for the edit receipt before requesting automatic signing.
- `safe-core run private-registry export` builds the local v2 document. Explicit signing and automatic republication use the same Go signer and directory lock as host exports. Go checks the origin and the automatic export setting.

- `safe-core run private-registry follow` restricts verification to private statements. `safe-core run host-allow follow-signer` verifies local primary keys on add and edits the signer list under the configuration lock. The installed runner uses the same Go paths.

- `safe-core run host-allow export --sign` signs with GPG. Native `host-allow follow` verifies pinned public keys, follows host and private-registry statements, and shares the host lock and generation ledger with the public runner. The installed runner now delegates both signed commands to Go. The shell checks the receipt and never retries a lost reply.

- `safe-core run host-allow export` now reads both stores and selects local closure confirmations without Bash. The public runner uses the Go implementation for unsigned export and manual import. It validates the receipt and export checksum before returning.

- `safe-core run host-allow add` and `update` handle operator review, sibling audit, registry verification and publication. The shell uses the same writer through `run-change`.
- `safe-core run host-allow remove` and `safe run host-allow rm` share a Go writer. It serializes revocation with follow, keeps the signed generation and updates the audit log and digest under the same lock.

- `safe run` and `safe-core run` now share the Go writers for script grants and standing project decisions. The writer checks the operator terminal for additions and for project removal. Go checks the `run-change` receipt. Bash never retries a write. Go appends project audit records only after commit.

- `safe run` uses the same Go implementation as `safe-core run` for the four lists, history, status and grant reviews. Bash checks report replies, validates options and runs startup.

- `safe report-fp` calls the Go command directly. Go checks the sibling auditor response, renders a complete note and handles optional tracker submission. Neither the command nor release checkout advancement manages capture notes.

- Native `safe-core run host-allow review` reads the ordered grant store and runs the sibling auditor. Both front ends share Go usage counts, report formats and digest publication. With `--no-audit` the native command needs only the binary and roots record.

`safe-core run status` collects Podman and mise observations in Go. Both
entries use the same report renderer. The native collector constructs the
probe environment and ignores paths returned by failed probes. Host execution
shares the manager lookup and provider checks but passes the caller's
environment to mise.

`safe-core run audit` shares the runner argument parser and streams the
same log records as `safe run audit`. The native reader computes ordinary
time filters in Go and retains GNU date for extended calendar syntax.

`safe-core run` lists host grants, script grants, blocks and one-shot
projects using `internal/runcli`, the roots record and the same Go readers
as `safe run`. The one-shot table no longer needs a jq pipeline. Go checks
the complete reply before printing it. The JSON interface for
`one-shot-store list` remains available. The native entry cannot execute packages.

`safe-core explain` renders the embedded `docs/contract/agent-contract.json`
as text or JSON with no external commands or sibling files. The dispatcher
uses this renderer only when the contract it found matches the embedded
bytes. Its jq fallback keeps diagnostics available during a partial upgrade.
The Go suite checks the Linux amd64 and arm64 executables for an ELF
interpreter and dynamic linkage. The dispatcher, gate, runner and auditor
still depend on Bash.

`internal/dispatch` selects the top-level handler and argument boundary.
`bin/safe` still owns startup, sibling lookup, the independent routing
check, the unbuilt checkout path and handler execution. The direct
`safe-run` and `safe-audit` entry points keep their own parsers.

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

`safe-core run-dispatch` selects the runner kind, startup behavior, command
and flag boundaries. For runner invocations, `--target` classifies the
original operand as a command path, gate tool or package before any name
normalization. It returns the effective runner options in order and the one-based position of the first child
separator to omit. Zero preserves all child arguments, including when a
leading `--` was already consumed. Bash checks the entire `runner/2` reply
against the original words before initialization and slices the caller's
arguments in place. The standalone checkout uses the same checks to build
its own plan. Each action requires its matching dispatch mode. The
development-only bare, `--commands`, `--invocation` and `--package`
requests were retired before release.

For version, help and missing packages, `run-dispatch --info` returns the
action and a short `info/1` field bound to the runner version. The shell
checks the plan before startup. After startup, `run-present` writes the
compiled response directly on fd 3 and returns the delivery status. This
path needs no report producer. `internal/runcli/help.txt` supplies the compiled help.
Run `scripts/render-run-help` to refresh the standalone copy.

The runner requests `run-dispatch --trust` for the management operation,
including the selected `audit --since` position and the subcommand for
`host-allow`, `private-registry`, `scripts-allow` and `one-shot-project`.
Handlers with trust options request `run-dispatch --options` at their
existing parsing point, preserving the order of terminal checks and
diagnostics. The reply contains option roles only. Bash verifies each
role against the original arguments and binds the caller's own values.

After delegation and path checks the installed runner sends the original
package word to `--spec`. Go splits it with the same parser used for sandbox
installs. It returns the role, normalized name and raw name length in bytes.
Bash checks the boundary, role and name against the original word and keeps
the caller's exact version bytes. The standalone shell retains its parser.
The `--decision` reply binds the runner, normalized name,
version, explicit-version flag and no-install flag to the selected tier.
For local execution Bash independently locates the nearest binary. For
host execution Go resolves the configured runner or asks mise. Both paths
require a matching fresh `--confirm` reply before starting the program.
The installed runner sends the original install arguments to `run-install`
and package launches to `run-package`. Both select the image and build
Podman arguments in Go. Each operation has its own completion receipt on
a separate pipe. A standalone runner without a core uses Bash.
The development-only `run-dispatch --install` and `run-dispatch --sandbox`
plans are retired.

`safe-core run-config start` checks the shell's run directories against
the sibling roots record and seeds missing files. Once the writer exits,
`run-config verify` independently checks the record and the complete file
list, following links to regular files without reading their contents.
The shell matches both receipts to the requested step and directories.
The standalone runner creates and checks its own stores. The development
command `run-config init` was retired before release.

Installed launches, signing, automatic refresh and runner restores
read their settings directly through `runconfig.Config.Setting`.
The system unlink path uses the restore targets from the verified Go
plan. Only standalone commands use the shell setting reader. The
development requests `run-config setting` and `run-config-check setting`
were retired before release.

Installed sandbox launches validate all five limits and emit fallback
warnings from a single Go snapshot. Standalone launches retain their jq
reader and Bash checks. The development requests `run-config limits`
and `run-config-check limits` were retired before release.

The project lane switch retains the shared jq expression checked by the
contract suite. Older runners and the sudo path use `run-config edit`
to change runner paths in a private copy. On the sudo path a fresh
`run-config verify-edit` process reads the recorded configuration and
the proposal, checks the requested field and compares all other settings.
Bash checks both receipts and both file digests and keeps the lock,
file moves and rollback. Under that lock, `run-link-plan` selects the
executables or prepares the restores with the same Go preflight as the
writable path. A second invocation independently recomputes the plan and
checks the exact operation, recorded paths and ordered moves. The version
2 plan requires a matching shell and core. Once runner moves finish,
`run-link-aliases` shares the writable path's Go alias transaction.
The shell checks its receipt without replay. Standalone Bash retains
its own selection, jq edits and alias creation.
The embedded `internal/runconfig/default.json` matches first use in
the standalone runner. The installer retains its separate seed.

The installed runner uses `run-transfer` for follow and signer management.
The development-only `run-config signer-edit` proposal was retired. Go edits
signers under the same lock as `link` and `unlink`. Release follow still uses
`run-config signers` to read a snapshot. For signed statements, Go verifies
the signature, checks the signer again
under the ledger lock and handles publication. Both entry points require
an operator terminal for signer changes. Standalone checkouts retain
their shell and jq paths.

`safe-core gpg-status` reads key listings for `export` and `subkey` and
signature records for `follow` and `release`. The latter also rejects
key-level expiry and revocation. Release follow and older shell runners
compare the result with awk. Native follow and signer management use
the same Go parsers directly. The subkey lookup is diagnostic only.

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
uses `run-config signers` with the same jq filter as the runner.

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

Go summarizes both follow operations directly. The standalone runner
counts outcomes in Bash. Neither needs the former `run-history follow`
request.

`run-package` holds the sandbox usage lock while checking policy and editing
the current snapshot. Only an operator's decision to remember a package
can insert a name. The runner no longer sends lookup, remember or refresh
requests through the retired `run-config sandbox` protocol. A standalone
checkout uses jq under the same lock for writes.

`safe-core run-history append` writes one audit decision or host execution
from the runner's private pipe. Bash supplies the timestamp and never
retries an uncertain write. The install gate retains its own log writer.
`safe-core run-report` connects the shell to native reports after startup.
Go selects the time cutoff and runs the Podman and mise probes. For `audit-stream`, the
shell passes the checked blocked flag and time expression. Go writes
the log to the caller's output on descriptor 3 and closes it before
returning `run-audit/1`, the blocked flag and status on the receipt pipe.
The shell checks that receipt and the producer exit status. The old
`run-report audit` command, which shared one output for the header and
the log, was retired before release. For status, lists and host reviews,
Bash pipes the original `run-report/1` reply and the
producer's exit status to `safe-core run-present`. Go checks the kind,
header or JSON shape, diagnostic and status before sending the report to
descriptor 3 and diagnostics to stderr. Bash checks only the
`run-present/1` completion receipt and process status. It never retries
publication. Older shells still consume the original reply directly.

Status, audit history, lists and host reviews require a built
sibling even in a checkout. Without it, the runner exits 100 before
initialization or probes and prints the build command. Only `append`
remains under `run-history`. Go now selects audit records, probes
status and reads lists directly. Native review publishes the digest and
revocation removes entries from it. The intermediate `since`, `audit`,
`status`, `list`, `review` and `drop` requests were retired before release.

For all five edit families, `run-change` requires `checked-interactive`
or `checked-non-tty` and returns a `run-change/2` receipt. The label grants
no authority. Unprefixed labels stop before the writer reads the roots.
The shell appends the writer exit status to the pipe. A separate
`run-change-check` process checks the complete frame, family, verb and
allowed status without reading stores or caller input. Only project edits
can report uncertain durability (4). A block edit or a host or script
revocation cannot request an operator terminal (102).

For host additions, updates and revocations, Bash requests the Go refresh
check only after confirmed success. An unconfirmed write is never
retried. A checkout without a core retains emergency removal through jq.
The native command calls GPG after unlocking. Like explicit native
`export --sign` it requires the operator terminal, signs the prepared v2
bytes with the recorded home and verifies both files after publication.
Additions and updates compare the reviewed row or its absence with the locked snapshot. Go checks private
registry policy before the audit, before fetching npm or PyPI metadata and
again under the lock. Each write replaces only the selected pin and leaves
the signed follow ledger unchanged.

For `add --accept-block`, Go requires an advisory-only verdict for the
requested package, registry and exact version from the sibling auditor.
The operator types that exact target on the terminal.

The development requests `run-host-integrity public` and
`run-host-integrity verify` were retired before release. Installed imports
and signed follows check public registry policy and verify raw npm and
PyPI responses in Go. Without a core, Bash can report existing pins
but skips new ones without contacting a registry.

`safe-core run host-allow import <file> [--dry-run]` runs independently
of Bash. It checks the operator terminal for writes, snapshots the input,
checks private policy before using the registry and rechecks policy and
the reviewed pin under the host lock. It logs each committed pin, skips
conflicts and leaves the follow ledger untouched. Preview creates no stores.

The development-only staging commands `run-host-allow`, `run-host-import`,
`run-host-export` and `run-signed-export` have been retired. The core
rejects them before reading input, staging a candidate or publishing files.
Installed runners use `run-change` for local grants and `run-transfer`
for transfers. It binds a reply to export, import,
signing, combined or private-only preview and apply, or signer addition or removal.
Private registry exports use distinct `private-export` and `private-sign`
receipts. Only the unsigned operation returns a document in its receipt.
For either unsigned export the shell pipes the receipt and producer exit
status to `run-present`. Go checks the operation, checksum and JSON envelope
and sends the original document to the caller on fd 3. Bash reads only the
completion receipt. Only these two exports use `run-transfer/1` with
the original `init` and `skip` selectors.

Operations without a document require `checked-init` or `checked-skip`
and return `run-transfer/2`. Unprefixed requests for these operations
stop before startup. Go checks the import mode against the
parsed options before dispatch. The shell pipes the reply and producer
exit status to `run-transfer-check`. This read-only process checks the
exact verb, allowed status, empty body and checksum before returning
a short confirmation. Only the producer inherits caller stdin.

Go builds the portable v1 export from one snapshot per store, preserving
pin order and selecting install and closure allowances. For signed host
exports it projects v2, derives the origin locally and publishes the exact
bytes signed by GPG. Private statements share the Go publisher and its
directory lock.

An unbuilt checkout uses jq for portable exports and manual imports.
It checks the operator terminal for writes, queries the registry outside
the lock and compares the reviewed pin again under the shared host lock
before publishing each edit. It can revoke a local pin. Its signed host
export takes the directory lock around both renames.

The installed follower verifies the signed v2 statement in Go and binds
its digest to the exact bytes. It checks freshness before registry I/O,
then reads the ledger again under the host lock. It checks for timestamp
collisions and local pin conflicts, records each identity before writing
its pin and restores the mark on a reported write failure. Preview makes
the same decisions without publishing. The intermediate `run-host-statement`
and six `run-follow-*` commands were retired before release.

Standalone Bash uses jq to collect observations, select generations and
render the report. It checks the observed bytes before replacing the
ledger and uses a no-replace link for first publication. It omits closure
confirmations because jq cannot establish unique JSON keys.

`scripts-allow add` runs the sibling auditor and fetches one exact npm
document through system curl. Go displays the lifecycle hooks, reads
the operator's decision from the controlling terminal and saves the
reviewed hooks with that document's integrity. Both add and remove use
`internal/jsonfile.EditSnapshot` and the existing ordered store edits.

`safe run block` and `safe-core run block` share the same Go writer for
add, remove and import. Go reads the complete input before locking `blocked.json.lock`,
preserves file order and checks the snapshot before replacing the store.
The Go checker validates the `run-change` receipt without retrying.
Both block and script edits use this path. The earlier `run-block` and
`run-scripts-allow` proposal commands were retired before release.

For `host-allow review`, Go takes one store snapshot, computes age,
runs and classifies sibling audit probes and joins usage in
one pass per log, computes the summary, renders text, JSON and Markdown,
and publishes the optional digest. The Go writer calls
`runhistory.Drop` after a successful removal without probing. Both use the same directory
lock and staged renames in `internal/auditfiles`. A missing reporter after removal
leaves any saved digest in place and warns that it is stale.

Go now reads the private scan result for all three install paths.
`safe-core project-scan-verdict` computes the legacy preflight counts,
checks scanner coverage for projected npm lockfiles and renders the
audit-only project summary. The npm project lane uses the same count
and coverage rules for its report.

`safe-core audit-dispatch --entry` parses leading options, resolves the
command and its aliases, checks report arguments, chooses startup steps
and renders help and capabilities. Bash checks each option against the
original arguments, applies shared deadline floors, checks the literal
handler list and reserves the original stdin for the handler. The development-only
three-field reply was retired. A request without `--entry` and a nonempty
version exits 2 before reading the argument pipe.
`safe-core audit-stores` initializes missing files without replacing
operator state and skips the tool cache for batch requests.
An unbuilt checkout keeps standalone commands and their diagnostics.
After editing `internal/auditcli/help.txt` or `internal/auditcli/capabilities.txt`,
run `scripts/render-audit-help` to update the standalone copies. Go tests
compare both copies with their sources.

`safe-core audit-command` parses `setup`, `diff`, `repo-audit` and
`machine-audit`. It returns options and the selected machines together.
Bundle creation skips machine lookup. For scans, Go resolves project
requirements and checks the output path. Bash validates each reply and
the host spellings. A shared scan loop prints progress and returns the
first failed target's exit status.

`safe-core audit-command ioc` returns the ordered option and identifier
roles. Bash checks these against the original arguments, binds the original
operands and keeps machine selection after parsing. An update without a
selector skips machine lookup. With no executable core the standalone
parser still handles the arguments. `audit-dispatch` checks the optional
`--json` flags for `lockfile-support` before the shell's compatibility
guard. `tools-scan` uses the parser in `internal/auditcli` on the combined
defaults and caller arguments after the existing version check.

`package-audit` and `effective-sources` share argument parsing in
`internal/auditcli`. Startup uses the same option list to skip operands
when looking for `--evidence-only`. After startup, `audit-command` returns
the ordered flags and positional roles. The shell checks them against the
original words and assigns values in one shared function. This keeps
stdin available for batches and preserves the standalone checkout path.
Operation, gate and installer checks stay in the individual handlers.

`private-npm-project`, `private-python-project` and `private-go` share a
prefix parser in `internal/auditcli`. Each option consumes one value, even
when the value is `--`. Only a separator in option position ends parsing.
The Go reply carries the option names and that separator. A shared Bash
binder checks them against the original arguments and passes the untouched
remainder to the existing manager or requirements-file handler. The binder
also supports standalone checkouts without a built core.

`record-installed` uses the same Go option-pair parser without a separator.
The operator-terminal check still runs first in Bash. `safe-core
audit-lane-request` parses the JSON input for `lane-acceptances` and
`lane-revoke` and returns a row count followed by NUL-delimited fields.
The shell checks the full batch before calling the existing store functions.
The Go parser has no access to the stores. A checkout without a built core
keeps a jq reader for these two commands.

`safe-core audit-command scanner-batch` reads the arguments over the
existing pipe and the JSON request from a private file. The two batch
modes share a Go parser and the same sorted, deduplicated package list.
Bash checks the returned mode against the original arguments, supplies
the optional state directory and owns scratch cleanup. The standalone
checkout keeps one jq input parser for both modes.

`safe-core scan-discover` walks a local or staged
tree once. It groups manifests and lockfiles by project, selects files
for source staging, and composes Syft exclusions. The auditor receives
NUL-delimited paths and checks the final record before using any list.
Discovery and `safe-core audit-project` share the local `.safe-audit`
parser. Go selects the ordered per-root adapters and the deduplicated
tool requirements. Bash still dispatches adapters.
The standalone SSH helpers keep their own walks for remote machines
without `safe-core`.

`safe-core scan-inputs` selects local lockfile replacements, private npm
filter candidates and Python targets. It preserves the original inventory
for cache keys. `safe-core scan-stage` copies selected local files with
filtered npm replacements. The same staging package receives remote
project and result archives. It publishes each private tree by rename.

`safe-core audit-remote` runs SSH and SCP, checks the sender's exit
status, validates result archive membership and handles upload cleanup.
`audit-machines` selects targets in configuration order. `audit-tools`
resolves names by class, detects local tools, renders availability reports
and updates the shared cache under a writer lock. Earlier Bash copies can
still pass adapter names to `audit-tools required` during an upgrade.
`audit-tools absent` resolves the selected project commands together.
`audit-missing` decides when to continue, ask, skip or fail and prepares
the guidance for setup and both scan checks. Bash checks the terminal,
quotes the rerun command's arguments, prints the messages and reads the
answer. Go interprets that answer.
Bash still checks bootstrap dependencies before the core is available and
classifies wrappers and version-manager shims for the report.
`audit-bundle` builds v1 archives, stages local installs and prepares the
checked files for upload. It refuses a scanner that is not a standalone
executable. Bash runs version probes in the operator context and follows a
mise shim to its program.
`audit-strategy` chooses each action from the last result. Bash runs the
requested probes and actions, supplies the helper text and consumes the
completed results. The remote host still uses Bash and tar.

`safe-core audit-normalize` reads finished npm,
Composer, Cargo, pip and govulncheck output. `audit-rows` labels each
root's records and `audit-workspaces` checks the root count and npm
member coverage. The standalone SSH helper retains its Bash and jq
normalizers because the remote host can lack `safe-core`. The ecosystem
suite compares their output with the local Go path on shared fixtures.

`safe-core scan-report` combines finished scanner
artifacts, computes totals and the previous-scan delta, and renders both
fresh and cached reports. `safe-core scan-cache` derives the dependency key,
checks eligibility and freshness, writes entries atomically and replays
the stored snapshot. Bash resolves tool paths, passes discovery results and
private npm mappings to Go, and compares the before and after fingerprints.
The Go report builder selects the previous daily result and SBOM,
excluding today's paths literally. `safe-core audit-history` reads and
renders `status` and `diff`, comparing host-allow timestamps as instants.
`safe-core audit-files` owns local scan scratch until the parent pipe
closes and publishes daily and caller files by atomic rename.
`safe-core audit-history since` expands compact durations for `diff` and
`ioc`. Bash calls GNU `date` at each comparison, requests a first scan
only on an explicit empty history, and handles scanner execution, timeouts,
signals, terminal I/O and the final exit status. Standalone remote helpers
and commands that must work without the core retain their own scratch.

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

- gate-lib as its own migration lane under the sidecar rules, then its death
  (ticket 124 ruling); the Go dispatcher takeover (deliberate fog, ticket
  123); the single static Go binary; the end-state install and distribution
  story.

## Not yet specified

- The remaining order of migration for the gate library and dispatcher.
  Each step keeps the existing CLI and the Bash suites that exercise it.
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
