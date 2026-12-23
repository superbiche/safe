# safe run

`safe run` is the sandboxed package runner:

```bash
safe run cowsay@1.6.0
```

Compatibility binaries and runner-shaped symlinks remain installed for scripts
and command interception:

```text
safe-run
safe-npx
safe-bunx
safe-uvx
safe-pipx-run
```

`install.sh` links `npx`, `bunx`, and `uvx` in `~/.local/bin` to `safe-run`,
and `safe run link` can route copies found elsewhere on PATH through
`safe run`. `pipx` is not auto-linked; use `safe-pipx-run`.

## Commands and runner flags

Only the direct entry treats a leading command name such as `help`, `status`
or `install` as a management command. Runner symlinks treat these words as
package names. Use `--help` or `--version` before the package on either entry.

Runner flags apply in order until the package or the first `--`. For example,
`safe run -w --strict cowsay@1.6.0 -- --help` restores the strict sandbox
and sends `--help` to cowsay. The runner consumes only the first `--`, even
when it comes after other package arguments. Further separators reach the
package unchanged. Before initializing any stores, the installed runner
checks Go's choice of command path, gate tool or package, along with the
options and separator position, against the original arguments.
If the two components disagree, it exits 100. Rerun `install.sh`
to update both components together.

A bare tool name such as `npm` or `mise` selects the gate wrapper. With
`--no-install` the runner looks for a local project binary instead.
A versioned spec such as `npm@11.6.2` stays on the package path.
The runner refuses command paths such as `./npm` and `tools/npm` with
exit 100. Scoped names such as `@org/npm` go to the package parser.

The installed runner and sandbox installer share a Go parser. For a scoped
name such as `@org/tool@1.2.3`, the first `@` belongs to the scope. The
separator after the name must have a nonempty version after it. The runner
keeps that suffix byte for byte, including any further `@` characters.
An inconsistent parser reply stops execution with exit 100 before routing.

For delegation the installed runner passes the caller's environment to
Go over the same private pipe used for local execution. Go checks the
first executable on the caller's PATH, following symlinks. Its second
line must carry the exact v1 marker for the requested tool. The marker
must fit in the first 4096 bytes without a truncated line. A mise shim
named `npm`, an unmarked executable or a link back to `safe-run` stops
the command with exit 100. Restore the wrappers with `install.sh --wrappers`
and check their PATH order. The runner records the decision, then checks
the path and marker again before exec. A failed audit append stops the
launch. Sandbox options produce one notice and do not reach the wrapper.

An executable `safe-core` beside `safe-run` supplies the dispatch plan.
If it fails or its reply disagrees with the invocation, the runner exits
100 before initializing stores or starting a command. Rerun `install.sh`
to restore matching components. A checkout without a compiled sibling
retains standalone argument handling and the same help text.

`safe run version`, `-v` and `--version` print the runner version used in
`safe run status`. The native command `safe-core run [--no-init] --version`
prints the same line without opening stores. Use `safe-core --version` for
the release version. With a compiled sibling, Go writes the runner version
and help directly to stdout. Requesting help succeeds. Omitting a package
after runner flags prints help and exits 1. A write failure exits 1 and
an unconfirmed response exits 100 without repeating the output.

For edits to `host-allow`, `scripts-allow`, `one-shot-project`,
`private-registry` and `block`, a second Go process checks the writer's
reply and exit status. Only the writer receives caller input. A missing
or inconsistent confirmation stops the command with exit 100, without
repeating the edit or refreshing a signed export. The change may already
be on disk. Inspect the affected store before retrying and run
`install.sh` to update both components together. An older core rejects
the new request before editing.

Runner reports require the sibling `safe-core`. This covers `safe run status`,
`safe run audit`, lists for `host-allow`, `scripts-allow`, `block`,
`one-shot-project` and `private-registry`, and `host-allow review` with or without a digest.
If the core is missing, these commands exit 100 before startup writes or
probes. In a source checkout,
run `go build -o bin/safe-core ./cmd/safe-core` from the repository root.
For an installed copy, rerun `install.sh`.

For status, lists and host reviews, Go checks the complete report and the
producer's exit status before displaying any output. A failed digest can
still leave a complete review on stdout. A registry conflict still lists
the affected registries. If the runner cannot confirm delivery, it exits
100 without running the report again, even if output has already appeared.
Update `safe-run` and `safe-core` together with `install.sh`.

`safe run audit` streams log bytes directly from Go. Unfiltered reads
use fixed-size chunks. `--blocked` and `--since` select whole records.
A final record without a newline still gets one. A reader that closes
the pipe early (for example `head`) can cause exit 1. If the shell cannot
confirm completion it exits 100, even when some output has reached the
reader. It never repeats a stream. Update `safe-run` and `safe-core`
together with `install.sh`.

Changes to `block`, `scripts-allow` and `one-shot-project`, as well as
`host-allow add` and `host-allow update`, also require a matching sibling. The same operations are available through `safe-core run`. Both
entries check for an operator terminal in the writer itself when a decision
requires one. If the shell reports an unconfirmed change (exit 100), inspect
the corresponding list before retrying. Publication may have completed.

### Runner configuration and first use

The runner creates missing state only at its normal initialization point.
It publishes each complete file without replacing an existing file or
another process's first write. New directories use mode 0700 and new
files use 0600. A symlink to a regular file is preserved. A dangling
symlink, directory or FIFO at a file location stops initialization.
Fix the affected path and retry. Existing contents and modes stay intact.

The installed runner checks the configuration and data directories against
`safe-roots` before writing. After the writer exits, a separate Go process
checks those directories again and verifies all seven files without opening
or recreating them. A changed path, missing file or unconfirmed step stops
the command with exit 1. Check the recorded directories and update both
`safe-run` and `safe-core` with `install.sh` if their versions differ.

The installed runner reads a single UTF-8 JSON object with unique keys
from the run configuration. A missing file on a read-only path uses
defaults. An unreadable or malformed file stops a dependent operation
with exit 100. An automatic export that cannot read its setting warns
and leaves the completed grant intact. The standalone checkout uses
jq's JSON parsing conventions. Both paths preserve the existing warning
for secret-like files even with a boolean `warn_env_files: false`.

For sandbox installs and package runs, the Go launcher reads all five
resource limits from one configuration snapshot. It validates the values
and warns about fallbacks before looking up the image. Standalone
checkouts validate the limits in Bash.

When the shell requests a runner path, signing selector, automatic export
switch or warning setting, a second Go process checks the answer against
a fresh read of the configuration. A change to the requested setting
stops that operation. Unrelated edits do not invalidate the answer.
Update the shell and core together with `install.sh`. A missing confirmation
never triggers a retry or a switch to the standalone reader.

The installed `safe run` reports syntax errors for `block`, `audit`, `link`,
`host-allow`, `scripts-allow` and `private-registry` through Go. This also
covers unknown `one-shot-project` subcommands. The runner keeps each
command’s startup order and `--no-init` still skips initialization. For
`host-allow add` and `update`, `scripts-allow add` and `private-registry add`,
a missing required leading operand gives usage and exit 1. Once that
operand is present, the operator check comes before the remaining options.
An unattended invocation then exits 102 even if a later option is invalid.

Syntax errors exit 1 without an audit entry. If the Go helper cannot
confirm a diagnostic, the runner exits 100 without repeating it. Run
`install.sh` to update the shell and core together.

When the installed shell refuses a trust edit or signed export because
there is no operator terminal, Go prints the operator command and confirms
exit 102. The shell sends only the leading package, registry id, origin or
signer fingerprint over a private pipe. Signing sends no destination.
The reporter never opens a store or prompts. If confirmation is missing
or inconsistent, the shell stops with exit 100 without retrying. Update
both components with `install.sh`. The standalone shell keeps its own
messages. The writers still check the operator terminal independently.

### Log and configuration writes

The runner appends decisions to `run/audit.log` and host executions to
`audit/host-allow-log.jsonl` under the data root. A decision stays on one
physical line. An execution retains its timestamp, package, version and
runner as JSON strings. New logs use mode 0600. A symlink must point to a
regular file. If the installed writer fails to confirm an append, the
runner reports the failure without retrying a possibly completed write.

The installed runner uses Go to report flag, path and package refusals and
write their existing audit entries. If the log is unwritable, the runner
reports the write failure and keeps the original refusal code. If the
helper does not confirm the refusal, the runner exits 100 without retrying.
Check the log before rerunning the command and use `install.sh` to update
the shell and core together.

`safe run` and `safe-core run` share the Go implementation of `link [--force]`
and `unlink` for writable runner directories. The writer takes the same
ten-second configuration lock as `follow-signer`. It checks the original
configuration bytes again before publishing by rename with mode 0600.
Publication replaces a configuration symlink at its own path and leaves
its target unchanged. JSON key order and whitespace may change.

`link` takes the first executable on the caller's PATH for each of
`npx`, `bunx` and `uvx`. It saves absolute paths even for relative PATH
entries. It reserves each `.original` backup with a hard link on the same
filesystem. An existing backup requires `--force` and must resolve to an
executable file, unless the runner already points to Safe. Go keeps the
displaced executable and convenience aliases until all links are ready
and the configuration commits. On failure it restores the prior entries.
If rollback encounters a concurrent replacement, inspect the reported
paths before retrying. `unlink` restores only links to Safe, then clears
each saved path separately. A later failure leaves earlier restores in place.

Neither command performs a Volta migration. Unrelated settings, including
`npx-volta_real` and `pipx_real`, stay intact. Status and host execution
still ignore saved paths under `/.volta/`. Remove a stale setting from
`run/config.json` if you see the warning. A link or restore that changes
no runner settings leaves the configuration file in place.

If a runner directory needs elevated privileges, Go stops before moving
anything. Use `safe run` for these operations. After the writer exits, a
second Go process checks its exit status and the receipt for the exact
operation (`link`, `link --force` or `unlink`). Before handing control to
Bash, it checks again that a selected directory requires privileges, using
the caller's PATH for linking and the configured backups for unlinking.
An unconfirmed result stops with exit 100 without repeating the operation.
Inspect the links and `.original` backups before retrying.

Bash takes the configuration lock and keeps it through the system-directory
operation. Under that lock, Go selects the executables or prepares the
restores. Relative PATH entries yield absolute backup paths so you can
unlink from a different working directory. A second Go process checks the
entire list, including which backups to preserve, before any move. An
unconfirmed plan stops with exit 100. Inspect the runner paths and backups
and update both components with `install.sh` before retrying.

Bash handles sudo and the narrower rollback of newly created backups
and configuration. Before each move a separate Go process checks that
the proposed configuration changes only the requested runner setting.
Bash checks both files against the digests returned by that process.
A failed check stops the operation with exit 1. Check the configuration
and update both components with `install.sh` before retrying. Standalone
Bash retains its jq implementation.

After the system runner moves, Go updates `safe-npx`, `safe-bunx`,
`safe-uvx` and `safe-pipx-run` in the recorded bin directory without sudo.
If one alias fails, Go rolls back the earlier aliases and Bash rolls back
the runner changes. If confirmation is lost after the alias transaction
commits, the aliases may remain. Exit 100 means you should inspect the
links before retrying. Update the shell and core together. A mismatched
system plan stops before any move.

### Management arguments

`safe-core run [--no-init] audit [--blocked] [--since <duration>]` reads
the same audit log without Bash or jq. It needs the installed `safe-roots`
record. Go handles ordinary durations, with days and weeks based on
`/etc/localtime`. Free-form expressions, unusually large amounts and
ambiguous or skipped local times use the system GNU `date`. An unavailable
parser for such a request fails the filter instead of showing the entire log.

`safe-core run [--no-init] status` uses the same record, counters and digest
as `safe run status`. It checks the runner settings before starting probes.
It asks system Podman for its version and local images, then checks linked
runners and asks mise for missing paths. It never starts a runner or image.

Both status commands use the recorded home and the system PATH. The caller's
PATH locates mise only. A relative candidate stops the lookup. Status omits custom
`MISE_*` settings, so a host run can resolve a different tool. Each probe
has a ten-second timeout. Failed, multiline or oversized answers (over 64 KiB) cannot establish a runner path.
This report does not select the executable for a host run.

The static binary supports `safe-core run [--no-init] <store> [list|ls]`
for `host-allow`, `scripts-allow`, `block` and `one-shot-project`. These
commands need only the binary and the `safe-roots` record beside it in
an installed layout. They use the same tables and exit codes as `safe run`.
The first three initialize missing runner stores unless given `--no-init`.
The project list never initializes anything and returns 3 for an untrusted
store. For blocklist edits, see [Blocklist](#blocklist). Unsupported commands and extra
list operands exit 2 before the native entry loads the record.

- `host-allow list`, `scripts-allow list` and `block list` print entries in
  store order. The scripts column sorts script names and never prints their
  commands. With `--no-init`, missing grant files give empty lists and a
  missing block file exits 2. A broken link, a non-regular file, an invalid
  store or a displayed field containing a tab, line break or NUL stops the
  list with exit 1 and no partial table. The reader also rejects
  duplicate JSON keys and invalid UTF-8. Listing never changes a grant or block.
- `block` defaults to `list`. The aliases `ls` and `rm` select `list` and
  `remove`. The `add` command requires exactly one package. The `remove`
  and `import` commands use their first operand.
- `audit --blocked` filters the log. Each `--since` consumes the next word
  literally, even if it looks like an option. The last value wins. An empty
  value clears the time filter. A missing value exits 1.
  Use a decimal duration such as `24h`, `30m` or `7d` (units `s m h d w`),
  or a GNU date quantity such as `'2 hours'`. Both commands use the
  local calendar. The reader compares instants at or after that
  second using each record's UTC offset, retaining append order and the
  original timestamps. Lines without a valid timestamp remain visible
  without a time filter. The blocked filter still looks for `BLOCKED`,
  `REFUSED` or `VERSION_MISMATCH` anywhere in the line.
- `status` counts the package keys in the host, sandbox, install and block
  stores. A missing store counts as zero. A malformed or unreadable store
  shows `?(unreadable/malformed)`. A broken link or a non-regular file
  also shows an error marker when read. The reader marks
  duplicate JSON keys in stores and the review digest as unreadable. Normal
  startup can refuse invalid paths before the report runs.
- `link` accepts only `--force`. Repeating it has the same effect as using it
  once. As before, `status`, `unlink` and `block list` ignore trailing words.
- `host-allow`, `private-registry`, `scripts-allow` and `one-shot-project`
  default to `list` and accept `ls` and `rm` for `list` and `remove`.
  One-shot project paths are passed through in order, including paths
  starting with a dash.
- For `host-allow add`, `scripts-allow add` and `private-registry add`,
  the initial package or registry ID check comes first. The runner checks
  the operator terminal before parsing the remaining options. A missing
  option value at that point exits 1. Repeated registry namespaces retain
  their order. A value that looks like a flag still belongs to the option
  preceding it.

## Sandbox Defaults

Strict mode is the default:

- no package network access;
- read-only project mount;
- dropped capabilities;
- no-new-privileges;
- resource limits from config;
- secret-like project files block non-TTY execution unless allowed.

Relaxations are explicit:

```bash
safe run --write eslint@9.0.0 -- --fix .
safe run --network create-vite@9.3.4 -- my-app
safe run --allow-secrets some-tool@1.2.3
safe run --proxy --network package-that-needs-proxy@1.0.0
```

Use alternate runtime images:

```bash
safe run --node22 eslint@9.0.0 -- --version
safe run --py312 ruff@0.17.5 -- --version
```

## Decision Order

On a package request, `--proxy` with network access disabled produces one warning before package validation. The runner clears proxy forwarding for that request. Gate tools and command paths have their own diagnostics.

`safe run` evaluates package requests in this order:

1. `blocked`: refuse and log.
2. `local bin`: a bare, unversioned name backed by `node_modules/.bin` in
   the current **or a parent** directory (npm's own bin resolution, so
   hoisted monorepo workspaces resolve their tools) runs the
   already-installed local binary directly with the caller's environment
   restored and that `.bin` directory prepended to `PATH` (matching
   `npm run`) — nothing is fetched. Versioned or scoped specs never use
   this tier. With `--no-install` a miss stops here with exit 100.
3. `host-allow`: only npx executes on the host, with `--ignore-scripts`.
   A bare name uses the exact pinned version. A different requested
   version stops with exit 101. A matching row must contain an exact npm
   version and belong to npm or Bun. Legacy pins without an ecosystem
   count as npm. A Python pin cannot authorize npm execution.
4. `sandbox-known`: run in Podman without another prompt.
5. `unknown`: require an operator terminal for sandbox approval.

When Bun, uv or pipx reaches the sandbox tiers with a matching host pin, the runner logs `HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS` and explains why it ignored the pin. A failed log write stops the request with exit 1. The installed shell requires Go to confirm each notice. If confirmation is lost, it exits 100 without retrying. Check the audit log and run `install.sh` to update both components.

The installed runner asks Go for this decision. An unreadable or malformed
blocklist stops every route. An invalid host store stops npm only when the
request reaches that tier. Both failures return 100. Before launching a
local or host command Go checks that the same route and local binary
path or pinned version still apply. The shell passes the restored delegate
environment through a private pipe. Go checks the completion marker and
closes the pipe before starting mise or the package. A local command replaces the runner process.
Executables need a valid binary format or an interpreter line.

For host execution, `runners.npx_real` must be an absolute path when set.
Run `safe run link` to repair it. If there is no executable linked runner,
the installed launcher skips Safe wrappers and asks the first real mise
on the caller's PATH for `npx` from Node. The lookup inherits the delegate
environment, reads no caller input and has a ten-second timeout. A failed
lookup cannot supply a runner, even if it printed a path. A successful
answer must be an absolute executable path resolving under `installs/node/`.
The launcher checks the configured runner and package decision again
after lookup. A change stops the run with exit 100.

Both routes require the decision log write before execution. Go records
host execution after npx finishes, including a nonzero exit. If that
second write fails, the runner warns that the command already ran and
returns the child failure code or 1 for a successful child. It never
replays the command.

### Unknown packages and sandbox usage

Unknown packages require terminal input and output and no agent marker.
Otherwise the runner exits 102 before the audit, even with `--yes` or
`--force`. The installed runner calls the sibling `safe-audit` with the
requested installer. `SAFE_RUN_PREFLIGHT_TIMEOUT` defaults to 90 seconds
and can extend the deadline. A WARN or missing signal is reported and
the sandbox decision continues. A failure to log the preflight stops
the run.

The prompt reads from `/dev/tty`, leaving caller input for the package.
Choose `y` to run once, `a` to remember the name, or press Enter to decline.
`--yes` remembers the name without asking. A BLOCK exits 104 unless the
operator explicitly supplies `--force`. That override applies only to this
sandbox run, even with `a` or `--yes`.

`sandbox-known.json` records names exactly as the runner supplies them.
The version is usage history. A later version of the same name still
uses the sandbox. Each remembered run updates `last_version`, the local
date in `last_used` and `times_used` before starting Podman. The counter
therefore includes attempts. A missing file during a `--no-init` lookup
is a miss and creates no files.

Writers wait up to ten seconds on `sandbox-known.json.lock` and replace
the file in one rename with mode 0600. The runner announces a known
package's Podman run only after refreshing its entry. A symlink to a regular store is
replaced at the link path. A refresh cannot recreate a removed entry.
An invalid store or failed edit stops the run with exit 100. Check the
file and retry. The store must contain a `packages` object with object
entries. Missing, null and false entries count as absent. Use nonnegative
integer counters below 9007199254740991 for exact increments in both
layouts. The Go reader rejects duplicate keys, invalid UTF-8 and counters
written in fractional or exponent notation. Standalone checkouts use jq.

### Running a package in Podman

After the runner selects the sandbox, the installed Go launcher checks
the blocklist, npm host pins and sandbox membership again. It uses the
system Podman and a local image (`--pull=never`). Use a project path
without a colon because Podman treats it as a volume separator. The
launcher passes each package argument as a separate word, including
empty arguments and line breaks. The pipx bootstrap uses a fixed shell
command with the package and arguments in positional parameters.

The launcher attaches to the container and preserves the package exit
status. Syft and Grype have five minutes together to scan the stopped
container. The audit entry records `sbom_vulns=0` for a completed scan
with no critical matches, `N:critical` for N critical matches and
`skipped` for a missing or unusable result. Findings go to stderr and
do not change the exit status. A failed audit append turns a successful
run into exit 1. The launcher removes its temporary SBOM and requests
removal of the container by its full ID, including on interruption.

The installed runner checks completion on a separate pipe. If it cannot
confirm the reply, it returns 100 without rerunning the package. Check
the audit log and any writable project files before retrying. Standalone
copies without a sibling core retain the Bash launcher.

## Runner-Native Flags

When invoked as `npx`/`bunx`/`uvx`, flags that belong to the replaced runner
are handled explicitly instead of being mistaken for the package name:

- `--no-install` / `--no` — npx/bunx only, honored strictly: run the local
  `node_modules/.bin` binary (current or parent directory), or refuse with
  exit 100 if it is not installed. (Modern npx maps `--no-install` to a prompt setting and still
  resolves against the registry; `safe run` restores the flag's original
  never-fetch meaning.) This keeps husky-era `npx --no-install lint-staged`
  pre-commit hooks working. Via `uvx`/`pipx` the flag is refused through the
  unrecognized-flag path.
- `-q` / `--quiet` / `--silent` — accepted and dropped.
- `--package`, `-p`, `-c`/`--call`, `--workspace`, `--workspaces`,
  `--include-workspace-root` — refused with exit 100: they change what would
  execute, and the shim cannot honor them safely. Use the wrapped `npm exec`
  or `safe run <pkg> [-- args]` instead.
- Any other flag before the package name fails closed with a legible exit-100
  refusal — never a misleading exit-103 "invalid package name".

## Host Allowlist

Use host allow for pinned, reviewed tools that must execute outside the sandbox:

```bash
safe run host-allow add pnpm@10.11.0
safe run host-allow update pnpm@10.12.0
safe run host-allow list
safe run host-allow remove pnpm
```

`host-allow add` and `host-allow update` are operator-only trust escalations: they require an interactive terminal and refuse in non-TTY shells with exit 102, so a cooperative agent can suggest the command verbatim but not execute it. (The TTY check is a cooperative-agent boundary, not proof of operator presence — a process that allocates a pseudo-terminal can satisfy it; see the residual-risk note in `install-wrappers.md`.) Grants carry no reason field (removed 2026-10-13: the operator owes no justification to themselves; attribution is the append-only audit log). Each exact version is verified against its public registry before the trust-store writer runs; unknown or unreachable versions fail closed.

`safe-core run [--no-init] host-allow add <pkg>@<version>` and `update`
use the same Go writer as `safe run`. The writer shows findings on the
operator terminal even when a parent captures stderr. An adverse or
ambiguous WARN or a BLOCK requires confirmation. An infrastructure-only
WARN is reported as a missing signal. With `add --accept-block` the operator
must type the exact target. The writer accepts only the advisory IDs from
one advisory-only BLOCK for that package, ecosystem and exact version.

The writer checks private registry policy before the audit, before the
registry lookup and again under the lock. If the name is private or the
policy cannot be read, check the registry and signer settings before
retrying. The npm or PyPI response must identify the same package and
exact version as the request. PyPI names use normalized spelling.
The new local pin carries no earlier advisory override or followed origin.
The signed follow ledger stays unchanged.

After review, local `add`, `update` and `remove`
use the same ten-second writer lock as import and follow. An add or update stops
if the reviewed entry appeared, changed or disappeared before the lock was acquired.
Check the current pin and retry. A change to another entry is preserved.

The writer checks the complete proposed store and package order before a
single rename with mode 0600. A symlink to a regular store is replaced at
the link path. Invalid store structure or a failed edit stops publication
and automatic export. The installed reader also rejects duplicate keys
and invalid UTF-8. Removal tries the exact key first, then its normalized
spelling. Removing from an absent store does nothing. A dangling symlink
counts as a broken store and stops the edit.

`safe-core run [--no-init] host-allow remove <pkg>` (alias `rm`) and
`safe run host-allow remove <pkg>` share a Go writer. Revocation needs
no terminal. It changes only the local store and leaves the signed follow
ledger intact. Replaying a statement at the recorded generation cannot
restore the pin. A newer signed statement can grant it again.

A checkout without a built core can still revoke through Bash. If the
core runs but its reply is missing or inconsistent, the shell exits 100
without retrying or signing. Inspect `host-allow list` before retrying and
refresh the signed export manually on an origin.

The audit log is appended after publication. If the append cannot be
confirmed, the local edit remains in place. An add or update returns 1
before automatic export. Check the pin and log before refreshing the
export. A removal still clears the digest entry and attempts export so
the revocation can propagate.

### Staleness review

`safe-core run host-allow review [--json] [--no-audit] [--digest]`
works from the recorded roots without initializing stores or changing pins.
With `--no-audit` it runs without Bash or jq. Otherwise it calls the sibling
`safe-audit` with the recorded home and system PATH. Both commands allow
90 seconds per pin by default. A missing auditor, duplicate JSON key or disagreement between verdict and exit
status gives `unknown`. For age, Go reads calendar dates and RFC 3339
timestamps. Both front ends keep the foreground report available if
digest publication fails and return 1 in that case.

Entries outlive their occasion: a pin added to override a WARN keeps granting host
execution long after the pinned version audits clean on its own.

```bash
safe run host-allow review            # human table
safe run host-allow review --json     # machine-readable report
safe run host-allow review --digest   # + machine-local digest read by safe status
safe run host-allow review --no-audit # age/usage only, no re-audit probes
```

Per entry the review reports age, observed usage (host executions,
install-gate overrides and followed-grant installs, joined from the audit
logs), and a status from
re-auditing the pinned version:

- `removable` — audits GO on its own; the entry is dead weight.
- `keep` — still overriding a real WARN finding.
- `review-urgent` — the pinned version now audits BLOCK; standing host trust
  contradicts current knowledge.
- `unknown` — audit infrastructure failure (Socket/OSV outage, timeout). This
  is breakage to fix, never evidence of staleness; retry later.

Usage is counted by package name across versions. The runner reads
each log once after the probes. It counts executions from the host execution
log and only the three install decisions `HOST_ALLOW_OVERRIDE`,
`ALLOWED_VIA_FOLLOWED_GRANT` and `RECORDED_BLOCK_OVERRIDE_TTY` from the
`GATE` tier of the runner log. An execution also logged under `HOST_ALLOW`
counts once. `last_used` is the latest timestamp by instant, with the original
UTC offset preserved. Equal seconds keep the first execution, then the
first gate record if there was no execution at that second. A matching
event without a usable timestamp still counts. The reader expects
the RFC 3339 timestamps written by safe. Counts reflect available logs only. As before, a malformed
JSON stream contributes no execution counts.

Only an operator at a terminal can remove a grant. With `safe run`,
`SAFE_HOST_ALLOW_REVIEW_TIMEOUT` can extend the per-pin deadline.
`--digest` writes the report to `~/.config/safe/audit/host-allow-digest.json`
and renders it beside as `host-allow-digest.md`. Both are replaced on every
run, including a run that finds nothing actionable: the digest is a status
surface reflecting the latest review, not a queue of notes — a review that
found nothing has to clear yesterday's findings. Each file is staged beside its
target and renamed, so a concurrent reader never sees a half-written digest.
The writer serializes publication and removal updates in the
digest directory. It stages both files before replacing either and refuses
symlink or non-regular destinations. A preparation failure leaves both
previous files intact. Each rename is atomic separately. A reader can
span two generations and a failed second rename has no rollback.
Publication failure still prints the foreground report and exits 1.
A failed digest refresh after removal warns without undoing the removal.
If the reporter is missing, the removal succeeds with the previous digest intact.

`safe run status` (and `safe status`, which includes it) reports the digest:
the removable and review-urgent counts with the review date when there is
something to act on, a one-liner with the date when there is not, and a line
saying no review has run yet when the file is absent. `safe run host-allow
remove <pkg>` drops that entry from the digest and recomputes the counts, so a
handled decision stops being reported without waiting for the next review — a
mechanical edit, with no re-audit and no network.

`install.sh --review-timer` installs a weekly systemd user timer
(`safe-host-allow-review.timer`) that runs `review --digest`.

### Fleet replication with export and import

The allow set is per-machine by design — that boundary is a feature, not a gap.
But bringing up a second machine otherwise means rediscovering the first
machine's whole WARN-verdict allow set one failed install at a time. `export`
and `import` replace that discover-by-failure loop with one reviewed apply,
without weakening the boundary:

```bash
# On machine 1: dump the allow set as a portable, reviewable document.
safe run host-allow export > allow.json

# On machine 2: preview what a reviewed apply would change (read-only, no TTY).
safe run host-allow import allow.json --dry-run

# Then apply it in one explicit operator-run action (interactive terminal).
safe run host-allow import allow.json
```

The exported document (`schema: safe-host-allow-export/1`) carries only
`name@version`, ecosystem, the public registry integrity hash, and the
add date, any recorded advisory override, and `install_allowances` — the exact versions
safe allowed to install on this machine (see Followed install allowances,
below) — and `closure_allowances`, the operator's confirmations in the npm
project lane for dependencies the command did not name (see Closure
confirmations, below). There are no secrets in it. Unsigned `import` applies the packages
and ignores the allowances; they gain authority only through a verified
signed statement.

The installed runner delegates host exports, manual imports and signed
follow to `safe-core`. It checks the operation, status and response checksum.
For unsigned host and private registry exports, a second Go process waits
for the producer to finish and checks the JSON envelope before writing the
original bytes to stdout. Duplicate keys at any depth, invalid UTF-8, extra
top-level fields and invalid export dates stop publication. This check
reads the reply alone, so it cannot mix in a newer store snapshot.
For signing, signer changes, imports and follow, the command keeps the
caller's stdin for operator checks. A separate Go process checks the
completed reply without reading the terminal or opening the stores.
Import and follow each have separate receipts for preview and apply.
Update `safe-run` and `safe-core` together with `install.sh`. An older core
refuses the new request before running the operation.

A missing or inconsistent receipt stops the command with exit 100, even
if the output already reached the caller. Discard unconfirmed output and
inspect any affected files before retrying. The runner never repeats a
transfer automatically. A checkout without a built core retains its Bash
implementation.

For an unsigned export with only the binary and its `safe-roots` record,
run `safe-core run host-allow export [--json]`. It writes the same v1 fields
without creating stores or reading stdin. At an operator terminal,
`safe-core run host-allow export --sign [--out <dir>]` signs the v2
statement using `/usr/bin/gpg` and the keyring in the recorded home.
The caller cannot supply the origin or document. The public command checks the operator terminal
before starting the core, which checks it again before signing.

Export reads each store once. Both allowance lists use the same
`install-known.json` snapshot, even if another writer replaces the file
during export. The two stores are read separately. Package pins keep file
order. Allowances are sorted by ecosystem, name and version.

An absent store contributes no entries. A broken link, a non-regular
file, a failed read or a malformed store stops export before publication.
The installed Go reader also rejects duplicate JSON keys and invalid UTF-8.
Check the stores and retry. The runner checks the entire document before
printing or signing it. Large exports no longer have to fit in a command-line
argument.

`export --sign [--out <dir>]` requires an operator TTY and GPG. It writes
`host-allow.<hostname -s>.json` and its detached armored `.json.asc` signature
under `~/Sync/state/safe/` by default. Signed documents use schema
`safe-host-allow-export/2`, adding `host` and `exported_at`; unsigned stdout
exports stay at `/1`. Import accepts both schemas. `follow.signing_key` in
the run config selects the GPG signing key. Otherwise GPG selects its
default key. Signing uses the one run store of the roots record, like a
grant. Go signs the complete v2 document built from those snapshots.

For [private registry statements](private-registries.md#fleet-propagation),
`safe-core run private-registry export [--sign [--out <dir>]]` uses the same
signing key and publication code. Plain and signed exports both use the v2
schema. Only local registry policy goes into the statement.

Both host and private-registry exports lock the output directory after
signing. Writers wait up to ten seconds and check both destinations before
replacing either. A symlink, directory or other non-regular destination
stops publication. Both files are written with mode `0600`. Each rename
is atomic separately, with the signature first. Readers must reject mixed
generations. If the second rename fails, check both paths and rerun the
signed export to repair the pair.

The installed runner compares both files with the signed bytes before
reporting success. A concurrent export can supersede them after the lock
is released. An inconsistent core reply exits 100 without retrying.
Inspect both files before retrying because publication may have succeeded.

On an origin — a host whose own signed export already exists in
`~/Sync/state/safe/` — `host-allow add`, `update` and `remove` (including the
install gate's `[a]` grant and `--accept-block`) republish the signed export
in the same gesture, so a grant, its export and the followers' `follow` form
one flow. The trust change is written first: a declined or failed signature,
or a change made without an operator terminal, keeps the change and warns that
followers hold the previous grants until `safe run host-allow export --sign`
runs. Set `follow.auto_export` to `false` to keep the export manual. A host
without its own export never starts publishing one.

After an add, update or revocation, the writer releases the local lock
before signing. Both installed entry points use Go to check the origin,
setting and operator terminal. An operator can capture stdout. Agent
sessions cannot sign. The installed shell requests this check only after
confirming the edit. If the refresh reply is missing, the local edit
still succeeds. Check the statement, signature and audit log before
retrying `safe run host-allow export --sign` at an operator terminal.

Run `safe-core run host-allow import <file> [--dry-run]` for the same manual
import with the static binary, its `safe-roots` record and `/usr/bin/curl`.
Both v1 and v2 exports supply package pins only. Import does not verify a
signature, advance the follow ledger or sign a new export. With `--no-init`
before `host-allow`, applying pins requires an existing host store.

Each manual import applies these checks.

- Applying an import requires terminal stdin and excludes recognized agent
  sessions (exit 102). Capturing stdout is fine. The runner initializes no
  state before this check. An agent can use `--dry-run` to show the same
  registry checks and proposed changes without initializing or writing stores.
- Both modes read one regular file once and prepare all rows in package-key
  order before contacting the registry. A broken link, a malformed envelope
  or a second JSON document stops the import. The installed Go reader also
  rejects duplicate keys and invalid UTF-8. Standalone checkouts use jq.
- The runner checks each entry as it would for `add`. It skips malformed
  entries, including names, versions, ecosystems and hashes containing NUL,
  CR or LF. A recorded override requires a real acceptance date. An invalid
  optional `added` date falls back to the day of import. Legacy reasons,
  origin metadata and follower allowances grant nothing through import.
- Only an **exact** version pin is accepted — never a range (`^1`, `1.x`), a
  dist-tag (`latest`, `next`), or an npm source spec (`file:`, `git+…`, a URL or
  path). This is what stops a tampered export from turning `victim@file:/…` into
  a host-execution grant.
- Both `import` and `follow` need a matching `safe-core` for new registry
  checks. The runner checks private registry policy and signer settings
  before the lookup. The npm or PyPI response must identify the requested
  package and exact version, even if the digest matches. If verification
  fails, check the installed components and registry settings, then retry.
- Integrity is **re-fetched from the registry**, not trusted from the file. An
  entry is written only if its exact version resolves in the registry (returns
  an integrity); an unverifiable version is skipped, and a present-but-divergent
  hash (a mutated export, or a registry change) is skipped loudly.
- A local entry whose version is missing, null, empty, or otherwise not a
  non-empty string is reported as `@invalid`; valid sibling entries continue
  through the same follow operation.
- A package already pinned locally to a *different* version is never silently
  overwritten — the conflict is reported and left for an explicit
  `host-allow update`.
- Registry checks run outside the writer lock. Before each write the runner
  compares the whole local entry with the one it saw before the lookup.
  If that key appeared, changed or disappeared, it reports `CONFLICT`,
  skips the entry and continues. Changes to other packages survive.
  Review the affected pin and rerun the import if needed.
- The installed Go writer prepares each edit from the locked store. Both
  layouts verify the proposed contents and package order before publishing
  by rename with mode 0600. A malformed local store stops the write.
  Each successful write gets one audit append attempt. If that append
  fails, import stops with an error and the published pin remains in place.
- The original grant date rides along, so a replicated pin keeps its true age in
  the staleness review rather than looking freshly added.

#### Signed follower import

For unattended followers, the operator can delegate acceptance to specific GPG
**primary-key fingerprints**. Import the operator's public key into the follower's
GPG keyring, verify its full fingerprint through a trusted channel, then at an
operator terminal run:

```bash
safe run host-allow follow-signer add <full-primary-fingerprint>
# Origin (operator TTY; optional --out selects another directory):
safe run host-allow export --sign
# Follower (no TTY required; optional --from selects another directory):
safe run host-allow follow --dry-run
safe run host-allow follow
# Revoke future acceptance (operator TTY):
safe run host-allow follow-signer remove <full-primary-fingerprint>
```

`follow-signer` is the TTY-gated setter for `follow.signers` in
`~/.config/safe/run/config.json`; there is no generic config setter. It accepts
full 40- or 64-hex primary fingerprints, requires the public key locally on add,
and never fetches keys. Signing subkeys certified by that primary are accepted.
A signing-subkey fingerprint passed to `follow-signer add` is refused, but the
command identifies the matching primary fingerprint to use instead.
Revoked or expired primary keys cannot be pinned. The two signer-management
operations and signed export refuse non-TTY callers
with exit 102. There is no `--yes` or `-y` override.

The installed runner and `safe-core run host-allow follow-signer` use the same
Go writer. Removal works even if the public key has left the local keyring.
Both signer commands uppercase fingerprints. Adding sorts and deduplicates
the list. Removing deletes every match and keeps the order and repetitions
of other fingerprints. A missing list or a null list starts empty. Repair a
malformed list at an operator terminal before editing it. The installed
reader also rejects duplicate JSON keys and invalid UTF-8.

After the local GPG check on add, both commands take `config.json.lock`
for up to ten seconds and read the configuration again. This preserves
edits made during verification. All writers should use this same lock,
as `link` and `unlink` do. The runner checks the snapshot again before
replacing the file atomically with mode `0600`. A symlink to a regular file
is replaced at the link path. Its target stays untouched. First publication
refuses to overwrite a file created in the meantime. A malformed configuration
or a conflicting change exits 1. If the installed runner cannot confirm
the reply it exits 100 without retrying. The write may have completed.
Inspect `follow.signers` before repeating the command.

Run `safe-core run host-allow follow [--dry-run] [--from <dir>]` to verify and
apply both host and private-registry statements without Bash or jq. It uses
`/usr/bin/gpg`, the public keys in the recorded home and a temporary verification
keyring. It reads each document into memory and verifies those same bytes.
The initial signer list bounds the entire run. The native reader checks that
the signer is still pinned after verification and again under the relevant ledger or host lock.
It fetches registry documents before locking, then checks the observed pin and
private-registry policy before writing. A concurrent change can leave a pin
unapplied. Run the same command again to retry missing entries. Replaying a
generation never restores a pin already applied and then removed locally.
The installed `safe run host-allow follow` uses this same engine. One call
handles both families, including when a host statement fails verification.
Use `safe run private-registry follow` or `safe-core run private-registry follow`
with the same options to process only private statements. Both skip host pins,
host ledgers and public registry lookups. A preview takes no ledger lock.

`follow` reads `host-allow.*.json` in `~/Sync/state/safe/` (or `--from`),
ignoring its own short-hostname file. GPG receives the document on stdin
and a private copy of the detached signature.
It never downloads a key. Revocation and expiry are honoured: revoked/expired
primary keys are excluded from the verifier keyring, and verification requires
`GOODSIG` alongside the pinned-primary `VALIDSIG`, rejecting revoked-key,
expired-key and expired-signature status (`REVKEYSIG`, `EXPKEYSIG`, `EXPSIG`)
even when GPG exits successfully. `KEYEXPIRED`/`KEYREVOKED` are key-level
bookkeeping: they may concern unrelated subkeys and do not invalidate a good
signature. A healthy primary can therefore sign while an unrelated subkey has
expired; an expired signing subkey still cannot authorize a grant.

Both follow commands and signer management read GPG records in Go.
Release follow checks `safe-core gpg-status` against awk on the same bytes.
A standalone checkout without a core uses awk directly.
Each exported key must
have one primary with its own full fingerprint before any subkey. A subkey
lookup in `follow-signer add` only supplies a hint. Verification requires
exactly one `VALIDSIG`, even if a second record is truncated. The verifier
uses its primary fingerprint or, on older records without that field, the
signing fingerprint. A missing or inconsistent parser reply stops the
runner operation with exit 100. Release follow refuses with exit 1 and
prints the manual update command.

Import revocation certificates and updated public keys into each follower's
local GPG keyring; there is no automatic keyserver refresh.
Unknown/unavailable signers, missing signatures, invalid signatures, and invalid
signer configuration produce one WARN per file
and increment the signature-skip count. Signed `/2` metadata must identify the
host in the filename. The default directory being absent is a successful no-op.

Each follow command reads the signer list from one snapshot of `config.json`.
A missing file, missing list or null list means no pinned keys. Both layouts
require one JSON object and reject the entire list if any fingerprint contains
anything other than exactly 40 or 64 hexadecimal characters. Case variants
of the same fingerprint count once. The installed reader also rejects
duplicate JSON keys and invalid UTF-8. Removing a signer during a run can
prevent a statement from being applied. Adding one takes effect on the next run.

The host summary counts a verified signature even if metadata, freshness or
a later operation prevents the file from being applied. Signature skips,
freshness skips and failed files make the command return 1. When every file
is current, each family prints one short line. Otherwise private registries
keep their per-file messages without a final count.

The digest covers the verified statement including trailing newlines.
The installed reader rejects invalid UTF-8. Both layouts skip entries
containing NUL, CR or LF in identity or integrity fields. A malformed
entry counts as a validation error while valid siblings remain eligible.
Preview the result with `host-allow follow --dry-run`.

An already-applied identity stays in the signed set without another registry
request. Only identities also marked as applied in the ledger can become
followed grants. A failed registry lookup or an integrity mismatch produces
no candidate and leaves other eligible pins available for processing.

The merge is **UNION**: missing grants pass the same name, ecosystem,
exact-version and registry-integrity validator as `import`. A matching pin
keeps its local ownership. The same origin can refresh a changed BLOCK override
on its own matching pin. A different local pin is replaced by the signed pin when
the statement's generation is newer than the generation recorded on that
entry. Entries without a recorded generation yield to a signed statement. The
newest signed statement wins across origins. A host-set pin yields to any signed
statement. The replacement is recorded in the append-only run audit log and in the origin's
`replaced` ledger array; follow prints `followed <pkg>@<new> from <host> (replaced local pin @<old>)`.
No local grants are removed. Unsigned `import` keeps its current `CONFLICT`
behavior and requires an explicit update. Grant writes and
`host-allow remove` share one lock. Follow collects validated entries and performs
registry requests outside the lock, then rechecks its ledger and local pins under
the lock before writing. Each registry request has a 10-second timeout; each
lock acquisition waits at most 10 seconds and reports another writer is running
on timeout. When a matching pin disappears during registry checks, follow
marks that identity as applied without restoring the pin. Replaying the
generation therefore respects the removal. Other changes to an observed
pin cause a conflict that leaves the new local value in place. New entries retain the origin's valid `added` date and record
`followed_from: <host>` and `followed_generation: <exported_at>`; invalid dates
fall back to today, as in import. The generation is the authority stamp for
cross-origin replacement ordering.
Neither import nor follow runs add's interactive audit preflight: the operator
review/signature authorizes the statement, while import validation rechecks the
exact registry identity. Missing local grants with invalid field types or
unverifiable integrity are skipped. `--dry-run` verifies and validates everything,
including replacement plans across source files, without changing persistent state.

A local `follow-state.json` beside the guard-selected trust store records each
origin's highest accepted `exported_at`, the verified primary fingerprint that
signed it, and the identities already applied:

```json
{"origins":{"rainbow":{"accepted":"2026-09-16T14:00:00Z","applied":["fresh-pkg@1.2.3"],"replaced":["fresh-pkg@1.0.0->1.2.3"],"refused":["other-pkg@2.0.0"],"signer":"<40-or-64-hex primary fingerprint>","granted":["npm:fresh-pkg@1.2.3"],"block_overrides":{"npm:fresh-pkg@1.2.3":["GHSA-xxxx-xxxx-xxxx"]},"statement_sha256":"<sha256 of the accepted statement>"}}}
```

Timestamps are real ISO-8601 whole-second instants with an explicit timezone;
equivalent timezone spellings compare equal. **Older** documents warn, increment
the freshness-skip count and return non-zero. An **equal** generation retries
only identities not in `applied`; applied identities stay skipped even if an
operator subsequently removed their local grants. Registry outages and invalid
entries are not marked applied, so an unchanged signed export can be retried
when the registry recovers. Successful siblings remain recorded. A local re-pin
survives an equal generation; a newer signed generation re-aligns it to the
publishing host's signed pin. A stale cross-origin statement is refused per
identity with a WARN, counted as a failure, and left retryable until that origin
publishes a newer generation. The refusal is remembered in the origin's optional
`refused` array. When the local entry carries no generation (an operator TTY
re-pin or a removed grant), a same-generation retry prints a quiet INFO skip and
remains non-zero without replacing that re-pin. When the local entry carries a
generation, the refusal is re-derived against the incoming generation and WARNed
on every run. A hinted
`host-allow update` to the refused version makes the entry present and clears
that refusal. A newer signed generation starts fresh applied and refused sets
and can authorize grants again. After upgrading from a release that recorded
followed entries without `followed_generation`, the first follow derives the
generation from the entry's `followed_from` origin and matching `applied`
identity before comparing it. Entries without that evidence — TTY entries,
and followed entries whose origin has since published a newer generation
without that package — are generation-less and yield once to a signed
statement, after which they carry its generation.

Once all entries of an equal generation are applied, repeated timer runs and
previews return 0 with one quiet info line and no import hint or registry fetch.
Signatures are still verified on every run. `--dry-run` never creates or changes
the ledger or its lock file. Keep the ledger local and preserve it across
restarts/removal. Malformed records, including earlier experimental string-only
generation records, fail closed: an operator must review/migrate the applied
identities, including previously applied grants now removed, or use manual import.

The installed runner validates all origins before registry checks
and repeats selection under the writer lock before publication.
A missing ledger starts empty. Both layouts reject dangling links, non-regular
files, raw NUL bytes and non-string digests other than null. The Go reader
also rejects duplicate JSON members and invalid UTF-8. Repair malformed
state before retrying. The core keeps the collections in memory,
so ledger size is independent of the command-line argument limit.

Preview uses the same decisions and includes earlier planned
replacements without taking the lock. Both layouts refuse a dangling link,
non-regular file or multiple JSON documents in the host store.

Go compares the signed sets for the selected origin against the ledger
from before the generation reset.
Preview shows override, install and closure changes, including replacements
that leave counts unchanged. A real run announces closure changes only
after confirming the final snapshot. A report failure stops that snapshot
without undoing earlier successful entries.

The runner publishes each ledger change atomically under the shared lock.
Both layouts stage a private file (0600), check the exact ledger bytes before
replacement and refuse to overwrite a file that appeared during first use.
A symlink to a regular ledger is replaced at the link path. The installed
runner checks the receipt after processing both families. An unconfirmed transfer
stops host follow with exit 100. The rename may have succeeded. Inspect
`follow-state.json` and the host store before retrying.

Each mark is written immediately before its local grant. Before renaming
the staged grant, follow checks the host store against the bytes it read.
On a detected change or a reported grant-write failure, it restores the
exact pre-mark ledger and exits 1. If the ledger has also changed, rollback
preserves the intervening edit and warns that operator repair is required.
All writers should still take the shared lock. A process interruption between
the two file renames may conservatively leave that one identity marked without
its grant. Use operator-TTY import or a newer signed generation for that rare
recovery; unrelated identities and registry failures remain retryable. Store and
ledger are individually atomic, not a transactional two-file update.

Exit 0 means eligible files were handled (including current-generation no-ops),
or none existed. Exit 1 reports signature/older-generation skips, validation
failures, conflicts or operational errors; valid siblings can still apply.
Import writes only the run store of the roots record. An operator can
review any skipped file and deliberately apply it with the existing
`safe run host-allow import <file>` at a TTY; import still validates entries and
never overwrites a different pin. Resolve those pins with `host-allow update`.

Synchronize only signed exports and signatures, **not** the live trust store or
signer configuration. A timer may run `follow` unattended; export stays an
operator gesture at a TTY — the first `export --sign` makes a host an origin,
and its later `host-allow add|update|remove` republish it (see above). Removing a signer stops future imports but does not
remove grants already accepted; it does withdraw their unattended install pass
(see below). The freshness ledger prevents replay of accepted
generations, not cross-origin withdrawal: a newer statement or a statement from
another authorized origin may still include a removed grant. Retire those
exports or unpin their signer when withdrawing trust across the fleet. Existing
installs have no historical ledger until their first accepted follow; protect
and retain the local state file.
Protect the signing key (for example with a hardware token requiring touch).
TTY checks and user-writable configuration retain safe's existing cooperative
agent boundary; they are not an OS-level defense against a hostile same-user
process.

#### Followed grants at the install gate

A package accepted on a machine that signs an export is accepted fleet-wide
(operator direction 2026-09-29). Once `follow` has taken a grant, the install
gate treats it as the operator's own confirmation for that exact
`name@version`: the install proceeds unattended (gate exit 16) where a plain
host-allow pass, a fresh-release consent ask or a pending Socket score would
ask for a terminal (exits 15, 13, 14). Every WARN cause is covered — advisory
findings, cooldown, 0-day release, Socket states, audit-tier outages. No
Socket call is spent on the consent path.

The pin alone is not the grant. The gate requires all of:

- the local host-allow entry matches every version the pass covers — each
  warned version, or every resolved version for a consent ask or a pending
  score (removing the
  local pin withdraws the grant, even though the ledger keeps the identity);
- `follow-state.json` lists `name@version` in an origin's `applied` array and
  `<ecosystem>:name@version` in its `granted` array. Each verified `follow`
  run rewrites `granted` and `signer` from that run's own statement: only
  identities the statement carries, in the ecosystem it names, under the key
  that signed it. A Python grant never covers an npm pin of the same
  name@version, and a statement from another pinned key does not inherit
  identities it does not carry;
- the `signer` recorded for that origin (the verified primary fingerprint of
  the statement that granted the identity) is still pinned in
  `follow.signers`.

Anything else keeps the terminal requirement: another version, a pin typed at
this machine's terminal, a pin in another ecosystem, a package the origin
dropped from a newer generation,
an unrecorded signer, or a signer removed with `follow-signer remove` — which
therefore withdraws unattended passes for grants already taken, not only future
imports. A BLOCK is cleared only by an override the origin recorded (below).
The `followed_from` field in the store is a label for reports, not authority.

Ledgers written before signers were recorded gain one on the next verified
`follow` run of the same generation; until then their grants keep asking for a
terminal. The pass is never green: the gate logs `ALLOWED_VIA_FOLLOWED_GRANT`
(`INSTALL_UNATTENDED_FOLLOWED_GRANT` for the `safe install` command), the
receipt carries that verdict with `followed_grant:<origin>` and
`followed_signer:<fingerprint>`, and the verdict log gains a `followed_grant`
event with origin, generation and signer. `host-allow review` counts these
passes as usage of the entry.

The exporting machine gains nothing from its own export: its pins were typed
at its terminal and keep the terminal requirement there.

#### Closure confirmations (the npm project lane)

When the operator answers `[y]` or `[a]` for a dependency an `npm install` did not name, the lane records the answer after a
verified publication (`safe audit record-installed`, `CLOSURE_TTY_OVERRIDE`, operator terminal only) as
`closure_confirmed["npm:<name>@<version>"]` in the origin's `install-known.json`: the exact advisory identifiers shown (at most
64) and whether a cooldown wait was answered, default registry only. `export --sign` reads that member unless the lane is switched off
(`install.project_lane` is `false`; with it off the member is empty), writes one `closure_allowances` entry per exact artifact
(`{ecosystem, name, version, advisories, wait, allowed}`) and says how many the statement carries. An entry is exported only when it is
exactly what `record-installed` writes (the members `advisories, ecosystem, first_allowed, last_used, name, source, version, wait`, no
more and no fewer, `source` `implicit-default`, the advisories sorted with none repeated, both dates in the formats the writer prints and naming a day
and a time that exist, the key agreeing with the fields); any other entry is skipped with one line, which prints the key redacted like
the lane's lines, or, for a key that is not an `npm:<name>@<version>` key, only a count. A store whose member is not an object stops the
export. `record-installed` merges an earlier entry only when it is of that shape; any other entry under the key is replaced by the
answer alone, with one fixed line.
`follow` validates each entry strictly (npm only, the exact grammar of names, versions and identifiers, no duplicate, no
repeated key, not empty; every entry of an artifact that appears twice is dropped, valid or not, whatever else is wrong with it; a refused
entry is named by its position in the statement and a fixed reason, never by its content) and rewrites the ledger's per-origin
`closure_allowances`, bound to the verifying signer, from each verified statement (`followed N closure confirmation(s) from
<host> (M before; used by the project lane only)`). A refused entry warns, grants nothing and makes the follow exit 1 while the
valid ones commit; with no core beside the runner the member grants nothing and one line says so. A follower never
re-exports a followed confirmation. The project lane alone reads the ledger: for the exact version named, under a still-pinned
signer, it clears the listed adverse advisories and the wait (with several followed origins, each advisory, and the wait, is cleared by any
origin whose record lists it for that exact artifact; an advisory no origin lists is not), never an advisory outside the list, a blocking advisory,
malice, a blocklist hit, missing evidence or a Socket outcome, and never a package the command names. It is not an install
allowance (never exit 21) and grants no host execution. An older follower ignores the member.

#### Followed install allowances at the install gate

A grant needs a deliberate `host-allow` decision on the origin, but most
fleet friction was simpler: the origin installed a package cleanly (a GO,
perhaps after a terminal confirmation), no grant was ever minted, and every
follower re-asked the same question from scratch — for a fast-moving tool,
forever. Since 2026-10-13 the signed statement therefore also carries
`install_allowances`: the exact versions safe allowed to install on the
origin, derived at signing time from the origin's install-known record
(verdicts GO, WARN_TOLERATED, and the gate-confirmed outcomes the gates
record through `safe audit record-installed` — a Socket-consent decline, a
confirmed pending score, a WARN the operator overrode at the terminal;
default-registry-source entries only). Operator-confirmed installs are
recorded by the gates at the moment of confirmation; unattended green
installs are already in the record. Allowances refresh whenever the export
is re-signed — `export --sign`, or in the same gesture as any host-allow
change on an origin host — and the signing output states how many the
statement carries.

`follow` validates each entry (exact version, a locally-decided verdict) and
rewrites the ledger's per-origin `installed`
(`<ecosystem>:name@version`) from every verified statement, bound to the
verifying signer like `granted`. At the gate, an exact resolved version in
`installed`, under a still-pinned signer, installs unattended (gate exit 21)
in place of a consent ask (13), a pending score (14), a tolerated pass (15)
or a WARN (10) attached to that one version. Three deliberate differences
from a followed grant: it needs no local host-allow pin, it grants no
host-execution trust (install scripts and host execution keep their own
grants), and it never clears a BLOCK — the follower still runs its own
audit, and fresh blocking evidence blocks. It is never green: the gate logs
`ALLOWED_VIA_FOLLOWED_INSTALL` (`INSTALL_UNATTENDED_FOLLOWED_INSTALL` for
`safe install`), and the verdict log gains a `followed_install` event with
origin, generation and signer. Withdrawing works like grants: an origin's
newer statement replaces its set, and `follow-signer remove` unpins the
authority. An allowance taken on a follower is never re-exported as that
machine's own — only locally-decided verdicts become allowances. Unsigned
`import` ignores the field: allowances gain authority only through verified
signed statements.

#### Install peers

A separate, optional channel shares **installation only**. An origin
publishes the new set after a local receipt or approval changes, including
the last install in a batch, and after confirmed host or registry edits.
It needs no later host grant, terminal, or access to the operator's GPG
key. Existing signed exports and GPG follower configuration are unchanged.

Each machine reads `run/install-peers.json` under its recorded
configuration root. This local JSON object maps short hostnames to distinct
base64 Ed25519 public keys. It is absent by default. A publishing host
needs its own entry and the matching 32-byte seed in the recorded data
root at `run/install-identity`, mode 0600. Keep both files out of Sync.
Anyone who can read the seed or change the source stores can speak for
that origin on this channel. Only enroll machines trusted for this purpose.
There is no enrollment from a received file. Provisioning uses
`safe-core install-sync identity`, which creates the seed once and prints
only its public key. An already enrolled host with a missing seed refuses
to rotate silently. After exchanging public pins over a trusted channel,
`safe-core install-sync publish` publishes the initial snapshot and emits
a NUL-delimited completion receipt. Later writes refresh it automatically.

A later answer about a warning or quota keeps the advisory IDs explicitly
accepted for the same source and version. An answer about an unnamed npm
dependency stays scoped to unnamed dependencies on peers. Its typed BLOCK
override covers only the accepted IDs. Wait and high-advisory answers
travel separately as soon as the operator gives them, even if a different
answer in the same command prevents a post-install GPG record. They grant
no right to install that dependency by name. A decision outside the closure
format (including over 64 IDs in a class) warns and stays local.

The origin atomically replaces one signed snapshot in
`~/Sync/state/safe/install-decisions.<host>.json`. A peer checks the
current file at install time, after file synchronization, without waiting
for a scheduled follow. It checks the origin, pinned key, generation and
exact artifact. A local watermark prevents replay of older statements.
Missing or invalid statements provide no permission. A failed publication
warns without retrying the local change. Other machines can still see the
previous snapshot until a replacement arrives. Remove a peer's pin locally
to withdraw its authority immediately. Setting `follow.auto_export` to
`false` stops publication and leaves the previous file in place.

Only exact public artifacts qualify. Local host pins, GO,
policy-tolerated WARN and confirmed install choices can cover an install
ask (exit 21) or an npm project allowance. Explicit source selectors
must match by SHA-256 of their source identity. The snapshot contains no
selector values. The npm project lane accepts only its default registry.
Closure answers apply only to unnamed dependencies and retain their IDs
and wait flag. Private names, unclassified old approvals, followed decisions,
and per-command outage and rate-limit overrides are excluded.

The consumer still audits. An advisory-only exception must cover every
blocking ID on this artifact in one verified statement. An ordinary
allowance cannot clear a BLOCK. Malware, supply-chain, blocklist, private
origin and integrity checks still apply. This channel cannot grant host execution,
lifecycle scripts or registry authority.

#### BLOCK overrides

A BLOCK has an operator override too (operator rulings 2026-09-30). At an
operator terminal, when the audit resolved one exact version, the install gate
names the evidence and asks the operator to type `<pkg>@<version>`; that
accepts an advisory-only artifact for later source-bound install reuse.
Malware, blocklist and integrity BLOCK overrides install once and record nothing. A BLOCK without one exact version (an
unresolved or ranged spec) still refuses 104 with a hint to pin one. Off a
terminal, an unapproved BLOCK refuses 104. Prior exact local approval can
cover advisory-only BLOCKs; malware, blocklist and integrity BLOCKs stay enforced.

An advisory-only BLOCK — critical advisories on the resolved version, no
malware record, no Socket critical supply-chain alert, no blocklist entry —
can also be recorded. At the gate prompt, type `record <pkg>@<version>`, or
run:

```bash
safe run host-allow add <pkg>@<version> --accept-block
```

`--accept-block` re-audits the exact version, refuses anything but an
advisory-only BLOCK on that version, shows the blocking advisories, and asks
the operator to type `<pkg>@<version>`. The entry then carries
`block_override: {advisories: [...], accepted: "YYYY-MM-DD"}`. The override
covers an install only while every blocking advisory is one it accepted: a new
advisory, another version, or a malware or blocklist signal asks again.
`host-allow update` drops it, and `host-allow list` shows it.

`host-allow add` and `update` ask at the operator's terminal even when a parent
process captures their output: the audit warnings are copied to `/dev/tty` (the
parent keeps them on its stderr) and the question itself is written there only.

On the host that recorded it, current auditors resolve the approval to gate
exit 22 (`ALLOWED_VIA_LOCAL_APPROVAL`), without another terminal prompt.
Prior exact local host-allow or source-bound gate consent also covers new
advisory-only findings on that identity; it never covers malware or blocklist
signals. The narrower accepted-advisory list remains the signed override's scope. Signed exports carry the override as an optional per-entry field
(schema unchanged), and a follower pinned at that version from that origin
takes changes to it — added, widened or dropped — on the next `follow`. On a
follower the covered BLOCK installs unattended as a followed grant (exit 16,
receipt `covered:block_override` plus one `block_advisory:<id>` per accepted
advisory), under the same ledger and signer conditions as above. The accepted
advisories it trusts are the follow ledger's `block_overrides` for that
origin and `<ecosystem>:name@version`, rewritten from every verified
statement like `granted` — never the store entry's copy — and only for a pin
this host took from that origin (`followed_from`). A newer statement without
the override withdraws it. The ledger records the SHA-256 of the accepted
statement (`statement_sha256`); a different signed statement carrying the
same `exported_at` instant is a collision, refused without changing the ledger,
so an older statement of that second cannot be replayed to restore a withdrawn
override. `follow --dry-run` prints the `would-set-block-override` /
`would-drop-block-override` changes. An override present only in the store (a
local pin, or a stale copy) can authorize a local install as exit 22; it
never claims a followed decision (16). Followers on
an older safe ignore the field and keep refusing.

Malware and blocklist BLOCKs are overridable per install only. They are never
recorded, so they never reach an export.

## Private registries

`safe run private-registry` and `safe-core run private-registry` share the
Go implementation. `list [--json]` reads effective trust without creating
stores. `add` and `remove` edit local policy. `forget-origin` removes one
followed statement from the ledger. All three edits require an operator
terminal even when called directly, and allow captured output.
An origin republishes `private-registries.<host>.json` after confirmed
local changes when automatic export is enabled. Either a host export or a
private statement for this machine identifies an origin. Removing a followed
origin never triggers publication. `safe run host-allow
follow` follows those statements too: a newer statement replaces the origin's
previous one, so removals propagate. `host-allow add|update` of a private
name is refused: its origin is trusted already, and the public registry's
integrity would describe another artifact. See [private registries](private-registries.md).

## Safe release follow

Each follower can update `safe` from its own checkout without a TTY, prompt, or
sudo:

```bash
safe release follow --dry-run
safe release follow
```

`install.sh` records its absolute source checkout and the selected install
components in the local `<config>/release-follow.json` file (`~/.config/safe/release-follow.json` with the default roots). The file
must be a regular local file; it is not a synced trust artifact. A missing,
malformed, or non-git checkout refuses with the manual `git pull --ff-only &&
./install.sh --all` recovery path. `--checkout <dir>` is an explicit source
override and is useful when repairing a missing record; it does not change the
record during a dry run.

The installed dispatcher checks the checkout and flag list returned by Go
against jq on the same document. Order and repeated flags are preserved.
An explicit checkout replaces only the path in an existing record. With
no record it defaults to `--all`. An invalid flag, a second JSON document
or a mismatched reply stops the update before Git runs. The release
follower now checks the same full primary fingerprints as statement
follow, including rejection of trailing newlines. Go also rejects invalid
UTF-8 and duplicate JSON members. Standalone checkouts retain jq's input
rules. The release follower still ignores a symlinked signer file.

Follow fetches tags from the checkout's existing `origin` with a 30-second
timeout. It considers only strict, non-pre-release `vX.Y.Z` tags newer than the
installed version. The selected tag must be an annotated tag whose embedded
name equals its ref, points directly to a commit descended from the installed
version's tag commit, and carries a valid OpenPGP signature from a primary
fingerprint already pinned in `follow.signers`. The verifier extracts the tag
payload and signature from the tag object, uses an isolated keyring containing
only the pinned public keys, and ignores ambient Git signing configuration and
the user keyring. Lightweight tags, non-OpenPGP signatures, revoked or expired
key/signature status, bad signatures, and unpinned signers refuse.

Follow selects the highest eligible version before verifying it. Each
component is compared as a decimal integer of arbitrary length, without
leading zeroes. If that tag fails verification, follow refuses the update
without trying an older tag. A failed Git listing also refuses the update.

The follower resolves the selected ref once and uses that object ID to
obtain both the commit and the signed tag bytes. The first three headers
must name the same commit, its type and the selected tag, in that order.
A blank line must separate the headers from the message and signature.
The installed dispatcher checks the Go selection and signature start line
against awk on the same files. Standalone copies use awk directly.
A missing or inconsistent parser response exits 1 with the manual update
command. The payload and signature sent to GPG retain their original bytes.

The origin must be fetchable without an agent or credentials. Use an
anonymous HTTPS fetch URL and a separate SSH push URL if needed.

On a failed fetch, the first Git ref-status line marked `[rejected]`
determines the repair hint. Only a `v` followed by three decimal components
separated by dots can appear in the tag-specific command. Other rejected
refs get a generic repair hint. Remote commentary is ignored. Transport
errors, including timeouts, retain a simple local path when available.
They omit remote URLs from both stderr and the refusal log. Inspect the
checkout's `remote.origin.url` locally to diagnose connectivity.

A NUL in the fetch output or an inconsistent parser reply stops the
update with the manual recovery path. A successful fetch otherwise
continues without interpreting its messages.

The verified commit is archived into a private temporary directory, its
`VERSION` is checked against the tag, and that tree's `install.sh` is run with
the recorded component flags. The working tree is never the install source.
The archive must contain a regular `VERSION` file (no symlink or NUL
bytes). As before, ASCII whitespace is ignored. The follower reads the
complete NUL-delimited path list from the signed tree, so tabs, newlines
and quoting cannot hide a nested `.gitattributes`. A failed listing, an
unterminated name, a missing root `VERSION` or a disagreement with
`safe-core` stops the update and prints the manual recovery path.
Before installation, the follower computes the extracted archive tree in a
throwaway Git repository with checkout attributes and hooks disabled and
requires it to equal the verified commit tree. Checkout-local attributes that
filter the archive therefore refuse; a signed `.gitattributes` in the release
also refuses because its archive transformations are not treated as a safe
tree-hash input.
After a successful version check, the checkout's default branch advances to
the release when the checkout is clean; a dirty checkout produces a WARN after
installation. A default branch checked out in the recorded checkout moves with
its index and working tree (`git reset --keep`); one checked out in another
worktree is left in place with a WARN. The branch must be an ancestor
of the verified release. If it already contains that release it stays put.
Diverging local commits, including old capture notes, remain intact with
a WARN. The follower never replays or drops those commits. `install.sh` currently replaces some live files with
direct writes, so the lock serializes passes but cannot make a killed install
an all-files transaction; the installed surface may be mixed until the normal
manual repair path is run.
The ancestry check still uses the installed version tag in the writable
checkout; a canonical run-store lineage anchor is outside this lane's scope.

Each non-dry pass atomically records its UTC time, installed-before version,
candidate, and verdict in the local
`<config>/release-follow-status.json`. `safe status` adds one line such
as `release follow: installed 2h ago`, or `release follow: never run`. A
refusal or a state older than three days appears as
`.environment.release_follow.warning` in `safe doctor --json`.

The refusal warning takes precedence. Exactly three days is still current
and a future timestamp displays zero seconds. Missing or malformed records
yield `never run` and a null last pass. A broken core reply makes the status
unavailable and gives a repair warning in doctor. A status write failure
warns without changing the release result. The writer stages a private
file beside its destination and refuses directories, symlinks and other
non-regular targets.

Every non-dry refusal returns non-zero, prints the manual operator path, and
records a refusal in `~/.local/share/safe/run/audit.log`. A confirmed update
records `RELEASE_FOLLOWED from=<old> to=<new> signer=<primary-fingerprint>
tag_object=<sha>`. No newer tag is a quiet exit-0 no-op. Removing a signer at a
TTY stops future release acceptance; it does not roll back an already installed
release.

## One-shot projects

The npm project lane judges `install`, `update`, `ci`, `dedupe` and `prune` before they run. The operator can turn the lane OFF for a
project (one it cannot drive: an npm older than 11.17.0, an environment it refuses, a graph it cannot bind): its npm commands then take
today's gate with the one-shot line, and the closure is not judged on that route (`dedupe` and `prune` go to the older differential path).

```bash
safe run one-shot-project add [<dir>…]            # default: the current directory (operator TTY)
safe run one-shot-project remove [<dir>…|<key>]   # operator TTY; by the exact stored path or by a directory
safe run one-shot-project list                    # read-only; exit 3: the store cannot be trusted
```

`add` and `remove` are operator-only: the program that writes the store checks the terminal itself (stdin a terminal, none of the four
agent markers; 102 otherwise, before the store is touched, even if `safe-core` is called directly), shows the identity it will commit,
asks, and commits under a lock. A failed terminal read is 102, never a cancellation. Both `safe run` and `safe-core run` record each
committed path in the audit log. A log failure produces a warning and leaves the decision in force. Exit 4
means the decision is visible but the directory sync failed. The entry is the physical path of the directory with
its device and inode, in `one-shot-projects.json` under the run store of the roots record (`~/.config/safe/run` by default), with no reason: the audit log
(`ONE_SHOT_PROJECT_ADD` / `ONE_SHOT_PROJECT_REMOVE`, written after the commit) records who and when. `list` creates nothing. It matters unless the operator switched the lane off (`install.project_lane` is `false`, where every project is already on today's gate). The pin serves plain project commands: not served are a command that selects a workspace, a pin on a
workspace member where npm acts on the root above, a command under `mise exec`, and a global command. The lane asks the npm that will run
(`npm prefix` and `npm root`, with a cache and a logs directory of safe's own in a scratch directory, the caller's environment and files untouched, under one deadline); the only anchor of the store is `HOME`. Accepted residuals: a remount at the same path with the same device and inode, or a reused inode, cannot be told from the
pinned directory; a process allowed to write files as the operator can write the store.

## Scripts Allowlist

`~/.npmrc` keeps `ignore-scripts=true` globally, so a package whose
functioning requires its install scripts (platform-binary postinstalls)
installs "successfully" but broken. A scripts-allow entry is an
operator-reviewed grant for one exact identity:

```bash
safe run scripts-allow add opencode-ai@0.5.0
safe run scripts-allow list
safe run scripts-allow remove opencode-ai
```

`add` requires terminal stdin and refuses recognized agent sessions with
exit 102. It shows the review and question on the operator terminal even
when a parent captures output, and reads the answer from `/dev/tty`.
It requires an exact version (never names, ranges, or tags), then fetches
and **displays the package's
install-time lifecycle scripts** for review before asking for confirmation —
the grant is a statement that these scripts were seen. A registry fetch
failure refuses the grant. The Go writer checks private registry policy
before calling the sibling auditor, before contacting npm and again before
publication. An unreadable configuration or malformed `follow.signers`
stops the grant. A valid list still honors only the signers it names. A BLOCK or a WARN with a package finding needs an extra
confirmation. An ambiguous WARN also needs confirmation. An infrastructure-only
WARN is reported and the operator still reviews the scripts.

The writer calls system curl with the recorded network settings. It takes
the reviewed hooks and integrity (or legacy shasum) from one document
matching both the npm name and exact version. It rejects duplicate keys,
malformed hooks and missing integrity. Control characters in commands are
shown escaped. Only the original lifecycle commands go into the entry.

After review and integrity lookup, `add` takes the same writer lock as
`remove` (`scripts-allow.json.lock`, ten-second wait). The writer reads
the store under the lock, checks the entire proposed change, and replaces
the file by one rename with mode 0600. A symlink to a regular file is
replaced at the link path. Updating a name keeps its position in `list`.
Removal tries the exact stored name first, then its normalized spelling.
Removing from an absent file is a no-op.

If the store is malformed, the reviewed scripts are not an object of
lifecycle command strings, or the update fails, the command exits 1.
Check the file and retry. Both runner entries reject duplicate JSON keys
and invalid UTF-8. Revocation requires no operator prompt. The native
`scripts-allow remove` accepts exactly one name. The shell still uses the
first operand for compatibility.

Consumption: on a gated `npm install -g <pkg>@<granted-version>` (npm ≥ 12),
the gate injects npm's per-command policy for that one invocation —
`ignore-scripts=false`, `allow-scripts=<every source-verified granted
identity>`, `strict-allow-scripts=true` — so exactly the reviewed scripts
run and any script-bearing dependency outside the grant list fails the
install. Every identity entering the list is verified to resolve from the
default public registry (the source the add-time review fetched from);
identities bound elsewhere are excluded, and if the requested package
itself fails that binding, no injection happens at all. The global
`ignore-scripts` default never changes. With npm < 12 (no per-command
policy) the gate states the manual fallback and installs script-less as
before. An unpinned install of a granted package gets a hint naming the
pinned grant.

`safe audit package-audit --gate install` prints a hint when a resolved version
declares install scripts and no grant exists (`has_install_script` is also
recorded in the check receipt), so "installed but broken" has a visible
cause and the exact operator command to fix it.

## Blocklist

```bash
safe run block add bad-package
safe run block remove bad-package
safe run block list
safe run block import ./blocked-packages.txt
```

`safe-core run block` supports `add <pkg>`, `remove <pkg>` (or `rm`) and
`import <url-or-file>`. Each takes exactly one operand. Both entry points
use the same Go writer. With `--no-init` the store must already exist.

For remote lists, give an explicit URL such as `https://example.org/blocked.txt`.
A local file takes precedence, and a dangling symlink or a missing path without
a URL scheme fails locally. Only URL imports require `/usr/bin/curl`. Go uses
the proxy and CA settings from `install.network`, disables curl configuration
files and URL globbing, and waits for a successful transfer before locking
the blocklist. A failed transfer discards even a valid-looking partial list.

The blocklist supports JSON or newline-list imports and is shared with
`safe audit package-audit`.

Use one name per line (LF or CRLF), or a JSON object such as
`{"packages":{"@org/*":{"added":"2026-03-01"},"example":{}}}`.
Imports trim and lowercase names, warn and skip invalid names, and ignore
legacy text after `|`. An imported entry replaces the date at its existing
position or appends a new name. The last spelling of a normalized name wins
in JSON. Missing dates default to today. Removal looks for an exact legacy
key before trying the normalized name.

An initial UTF-8 BOM is accepted. For compatibility a single JSON number,
string or `true` contributes no entries. A line containing only `false` or
`null` still names a package. Use the JSON object form for ambiguous names.

The writer waits up to ten seconds on `blocked.json.lock`. Imports
fetch the input before taking the lock. Each edit checks a complete snapshot
and replaces `blocked.json` in one rename with mode 0600. A symlink to a
regular file is replaced at the link path. Invalid store structure, malformed
imports starting with `{` or `[`, and failed fetches leave the store intact.
Both JSON inputs require an object of package objects under `packages`.
The Go reader also rejects duplicate JSON keys and invalid UTF-8.

## Host and Sandboxed Installs

`safe install -g` audits explicit npm package specs with `safe audit package-audit`,
asks for confirmation, then delegates to `npm install -g` with the original npm
flags preserved:

```bash
safe install -g cowsay@1.6.0
safe install --trust-host -g cowsay@1.6.0
safe install --host --yes --registry https://registry.example left-pad@1.3.0
```

After a successful install of an exact npm version, interactive runs offer to add
that exact package version to `safe run` host-allow. `--trust-host` performs that
step without a second prompt after install. `latest`, omitted versions, dist-tags,
and ranges are not trusted.

For other supported global package managers, select the manager explicitly and
`safe install` translates `-g` to the manager's native global command:

```bash
safe install --pnpm -g cowsay@1.6.0
safe install --yarn -g typescript@5.0.0
safe install --bun -g cowsay@1.6.0
safe install --composer -g vendor/pkg:^1
```

`safe install --sandbox` routes to `safe run install` for isolated install
workflows:

```bash
safe install --sandbox --allow-scripts cowsay@1.6.0
safe run install --write --network native-addon@1.0.0
```

Persistent package-manager commands typed directly in zsh are still covered by
the install wrappers.

Unlike the runner flags before a command, `install` switches can appear
between packages. They apply to the whole install in the order given.
`--strict` resets write and network access. It leaves `--allow-scripts` and
`--allow-secrets` unchanged. The runner warns and ignores `--proxy` if
network access is still off after the last switch. Other words, including
`--`, are checked as package specs.

The runner trims surrounding ASCII whitespace from names and lowercases
npm and Bun names. Python names retain their case. Explicit versions stay
attached to the original operand. For sandbox installs the installed
runner and `safe-core run install` use the same Go launcher. It checks
secret-like files before mounting the project and rejects paths containing
a colon because Podman uses it as a volume separator. A confirmation
requires an operator terminal on stdin, even when output is captured.
Resource limits are checked before the local image lookup, so an invalid
setting can produce a warning even when the image is missing.

The launcher requires the selected Node image locally (`--pull=never`).
It records the install in the runner audit log before starting the
container and passes each package directly to npm as one argument.
Container output streams to the caller. A separate pipe carries the
completion status, including a nonzero Podman exit. If the installed
runner cannot verify that reply it exits 100 without retrying. Inspect
the project before retrying a writable install. The standalone script
without a sibling core retains its Bash launcher.

## Arguments of the gate

`safe run --no-init <command>` skips first-run initialisation (a read-only report must not create
stores), and the wrappers `install.sh` writes for the runner names start `safe-run --runner-name
<runner> ...` with the runner `npx`, `bunx` or `uvx` (ticket 1682, B3: no variable carries either).
`podman` runs under the environment the gate builds for it: the record's home, a runtime directory
built from the user id, and, only when the run asked for `--proxy`, the proxy names the caller holds.
The post-run scan of the sandbox starts `syft` and `grype` (the probed class) under the same record's home and runtime directory: a version manager behind a scanner's shim keeps its trust state under the home.
