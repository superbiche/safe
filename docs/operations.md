# Operations

## Readiness Checks

Human-readable:

```bash
safe doctor
```

Machine-readable:

```bash
safe doctor --json
```

`doctor` checks dispatcher parity, installed component paths, core tools, verifier dependencies, the path each tool of the tools list resolved to (and what is still looked up on the caller's PATH), sandbox readiness, installed wrappers, completions, linked runner state, and whether each fetch-and-execute runner (`npx`, `bunx`, `uvx`) resolves to the gate on the current PATH. It reports with a plain tool missing (and says which); only `jq`, `mkdir`, `basename`, `touch`, `cat` (the rows the list marks `needs`: the reports cannot be made without them) and `readlink` (which locates the program's own siblings) are a refusal (one line, no output). It does not create config or data directories.

## Status

```bash
safe status
```

Status combines:

- top-level `safe` version;
- `safe run status`;
- `safe audit status`;
- install-wrapper installation state.

## Scanner Setup

Detect scanners on the local default machine:

```bash
safe audit setup
```

Configured machine:

```bash
safe audit setup remote-a
safe audit setup --machine remote-a,local
safe audit setup --all
```

`safe audit setup` does not download scanners or run upstream installer scripts.
Install scanner binaries manually after verification, or install from an audited
local bundle. See [External Dependencies](dependencies.md) for upstream project
links and the bootstrap policy.

Create a scanner bundle from an audited machine:

```bash
safe audit setup --create-bundle
safe audit setup --create-bundle ./scanners.tar.gz
safe audit setup --machine remote-a --bundle ./scanners.tar.gz
```

## Host Allowlist Replication

Bringing up a new machine also means reconciling its host-allow set — the pinned,
reviewed tools that run outside the sandbox. That set is per-machine by design;
rather than rediscovering the first machine's set one failed install at a time,
export it and apply it once, under review:

```bash
safe run host-allow export > allow.json        # machine 1: portable, no secrets
safe run host-allow import allow.json --dry-run # machine 2: preview the delta
safe run host-allow import allow.json           # machine 2: reviewed apply (TTY)
```

`add` and `update` verify the exact requested version and fetch its integrity
from the public registry before writing. `import` re-validates and re-fetches integrity for every entry, never overwrites
a divergent local pin, and refuses in non-TTY shells (exit 102) unless
`--dry-run`. For unattended fleet followers, opt in to signed UNION replication:

```bash
# Follower provisioning: import and independently verify the operator's public
# GPG key, then pin its full primary fingerprint at an operator terminal.
safe run host-allow follow-signer add <full-primary-fingerprint>

# rainbow: operator terminal (GPG key/passphrase or hardware-token touch).
# Once this export exists, every later host-allow add/update/remove on
# rainbow republishes it in the same gesture (follow.auto_export).
safe run host-allow export --sign

# agent-dev: unattended preview, then apply (no TTY required).
safe run host-allow follow --dry-run
safe run host-allow follow
```

Signed exports are `~/Sync/state/safe/host-allow.<short-hostname>.json` with
`.json.asc` signatures. Synchronize these two files, not `host-allow.json` or
`config.json`. Use `export --sign --out <dir>` and `follow --from <dir>` for a
custom transport directory. Optional `follow.signing_key` selects the origin's
GPG key; `follow.signers` is maintained by the TTY-only `follow-signer add|remove`
commands. Provision public keys locally first; follow never retrieves keys.
Revocation and expiry are honoured, including revoked/expired signature statuses
that GPG can report with exit 0. Key-level warnings about unrelated expired or
revoked subkeys do not reject a good signature. A signature actually made by an
expired/revoked key is still rejected. Revoked or expired primary keys cannot be pinned.
Distribute revocation certificates and updated public keys to every follower's
local keyring; there is no automatic keyserver refresh.

A user timer can invoke `safe run host-allow follow` daily. This change does not
install a timer or automatically sign after add. Own-host files are ignored;
verified statements add absent grants or replace a different local pin after
import validation when their generation is newer than the generation recorded
on that entry, retaining the signed entry's `added` date and recording
`followed_from` and `followed_generation`. Entries without a recorded generation
yield to a signed statement. The newest signed statement wins across origins; a
host-set pin yields to any signed statement. Replacements are recorded in the
run audit log and the origin's `replaced` ledger array. Dry-run validates the
whole plan without changing persistent state. A machine-local `follow-state.json` beside the
guard-selected trust store records each origin as
`{"accepted":"<exported_at>","applied":["<pkg>@<version>"],"replaced":["<pkg>@<old>-><new>"],"refused":["<pkg>@<version>"],"signer":"<fingerprint>","granted":["<ecosystem>:<pkg>@<version>"],"block_overrides":{"<ecosystem>:<pkg>@<version>":["<advisory id>"]},"statement_sha256":"<sha256>"}`. Older timestamps
warn, increment the freshness-skip count and return non-zero. Equal timestamps
retry only identities that never applied; successful entries stay skipped even
after operator removal. A local re-pin survives an equal generation and a newer
signed generation re-aligns it to the origin's pin. Generation-less refusals
are WARNed once, recorded in `refused`, and remain non-zero; same-generation
retries are quiet INFO skips that cannot replace a later TTY re-pin. A
generation-bearing refusal is re-derived against the incoming generation and
WARNed on every run. A hinted update to the refused version makes it present
and clears the refusal. A
registry outage is therefore retryable with the same signed file. Once complete, unchanged daily
runs return 0 with one quiet info line, no registry calls and no import
prescription. Verification still runs.
Generation-bearing refused identities are re-evaluated against the incoming
generation on every run; refusal memory short-circuits only entries whose local
generation is absent and cannot be compared.
A newer signed generation starts fresh applied and refused sets. After upgrading,
the first follow derives a missing `followed_generation` when `followed_from`
and the matching applied identity identify a prior followed entry. An entry
without that evidence yields once to a signed statement, then carries its
generation: TTY entries, and followed entries whose origin has since published
a newer generation without that package (the ledger no longer lists them). Timestamp comparisons normalize
timezone offsets.

Add/update/import/follow and removal share the host-store writer lock. Follow
fetches registry evidence outside it (10 seconds maximum per request), then
rechecks the generation, applied identities and local pins during its locked
commit. Lock waits are bounded to 10 seconds with a writer-busy recovery hint.
Valid files and entries can still apply alongside failures. A mismatched
JSON/signature pair during transport is safely rejected; retry after both arrive.

For an actual skip/error, the operator can review the file and run
`safe run host-allow import <file>` at a TTY. Unsigned imports keep their
conflict behavior and need the usual `safe run host-allow update
<pkg>@<version>`; signed follow replaces a different local pin
when its generation is newer. A stale signed statement is warned, counted as a
failure, and remains retryable for that identity until its origin publishes a
newer generation.
Signature and older
replay failures/counts are emitted by follow; there is no persistent doctor
status in this slice. Dry-run never creates or changes freshness state or its
lock file. Keep the ledger local and preserve it across restarts/removal.
Malformed records (including the earlier experimental generation-only format)
need operator review/migration; do not erase history to force a retry.

Each applied identity is marked immediately before publishing its grant, and a
reported write failure rolls back that mark. Interruption between the separate
atomic ledger/store renames may conservatively consume that one identity without
its grant; recover it with deliberate TTY import or a newer signed generation.
Registry failures and other unapplied entries remain retryable unattended.

Unpinning/revoking a signer stops future acceptance, not existing grants. It
does end their unattended install pass: a followed grant installs without a
terminal (gate exit 16) only while the signer recorded for its origin stays
pinned, the identity is in that origin's accepted generation and the local pin
exists. The same signer condition governs followed install allowances (gate
exit 21): the origin's signed statement lists the exact versions safe allowed
to install there; a newer statement replaces the set, and unpinning the signer
ends the pass. Allowances refresh whenever the origin re-signs its export —
after installing something new on the origin, run
`safe run host-allow export --sign` there to publish it fleet-wide. The statement also carries, under the same signer
condition, the npm project lane's closure confirmations (`closure_allowances`): the origin operator's answers for
dependencies a project command did not name, which a follower's project lane uses for the advisories or the wait that were
answered and for nothing else, never as an install allowance (see
[Closure confirmations](safe-run.md#closure-confirmations-the-npm-project-lane)). After upgrading a follower, run `safe run host-allow follow` once so the
ledger records the signer; until then followed grants keep asking for a
terminal. The same conditions govern a BLOCK override the origin recorded
(`host-allow add --accept-block`): the next `follow` carries it to pins taken
from that origin, and the follower then installs the accepted version
unattended while no new blocking advisory appears. Hosts still on an older
safe ignore the override and keep refusing.
Freshness prevents replay only for generations this machine already accepted:
initial bootstrap, a newer signed statement, or another authorized origin can
still authorize a previously removed grant. Retire those exports or revoke the
signer when withdrawing fleet-wide trust. Protect the signing key and provision
signer configuration through a trusted operator session;
TTY gating retains the existing cooperative-agent boundary.

See [Host Allowlist › Fleet replication](safe-run.md#fleet-replication-with-export-and-import)
for validation, signature-keyring and operator-override details.

The same follow also takes each origin's signed private-registry statement
(`private-registries.<host>.json`); see [private registries](private-registries.md#fleet-propagation).

## Safe release follow

`safe release follow` owns L7 release verification and installation. A user
timer can invoke it unattended. The command fetches the existing origin, selects the highest strict
`vX.Y.Z` descendant newer than the installed version, verifies its annotated
OpenPGP tag against the TTY-pinned `follow.signers`, installs the verified
archive with the recorded installer flags, and checks `safe --version` after
installation. It never pulls from another host, adds a remote, uses sudo, or
falls back to the ambient keyring.

If the signed build needs newer Go than the system provides, use a
[local toolchain pin](installation.md#pinning-go-for-signed-release-updates)
and keep the service PATH unchanged. A dry run skips the build. After a
real update, check `safe --version` and the release line in `safe status`.

The origin must be fetchable with no agent and no credentials (anonymous HTTPS url, SSH pushurl is fine).

Signer rotation means adding the new primary fingerprint at a TTY before
publishing tags signed by it, then removing the old fingerprint after every
follower has received the new public key and has completed a successful follow.
Removing the old signer prevents future acceptance; it does not undo the
release already installed under that signer. Hosts with no pinned signer refuse
and print the bootstrap command. The release-follow audit line records the
verified tag object and primary fingerprint, and refusal lines remain visible
to a failed systemd unit.

The install source record is local at
`<config>/release-follow.json` (`~/.config/safe/release-follow.json` with the default roots). It contains the absolute checkout path
and the union of normalized `install.sh` component flags from successive
installs. The release pass installs from a
private archive of the verified commit, then advances the recorded checkout's
default branch, replaying local inbox-capture commits on the release; it warns
instead when the checkout is dirty or the branch carries other local commits. The pass lock is bounded to 10 seconds. Because
the current installer still direct-writes some binaries and wrappers, a killed
install can expose mixed live files; this is an installer atomicity residual,
not a reason to install from the unverified working tree.
`--no-wrappers` records the run and audit components when the union has no
wrappers yet. It never removes wrappers already in the union; a later
`--wrappers` invocation adds them when needed and re-enables them for future
follows.
Before `install.sh` runs, the extracted archive tree is compared with the
verified commit tree in a throwaway Git repository with checkout attributes and
hooks disabled. Checkout-local attribute filtering and signed `.gitattributes`
are fail-closed refusals. The ancestry anchor remains the installed version tag
in the writable checkout; a canonical lineage anchor is not part of this lane.

The companion `<config>/release-follow-status.json` is a regular,
atomically replaced local file containing the last non-dry pass time,
installed-before version, candidate, and verdict. `safe status` prints its
single release-follow line; `safe doctor --json` warns when the verdict is a
refusal or the pass is more than three days old.

## Scan Modes

Default scans use `source` mode:

```bash
safe audit repo-audit .
safe audit machine-audit --machine remote-a
```

This scans dependency evidence plus first-party source and skips installed
dependency trees and generated output.

For a faster dependency-only pass:

```bash
safe audit repo-audit . --deps-only
```

For a deep scan that includes installed dependency trees:

```bash
safe audit repo-audit . --full
```

When validating scan scope, use verbose mode:

```bash
safe audit repo-audit . --verbose
```

## Diff Recent Results

```bash
safe audit diff --machine local --since 30d
safe audit diff --all --since 7d
```

## Logs And Evidence

Runner decisions:

```text
~/.local/share/safe/run/audit.log
```

Host-allow executions:

```text
~/.local/share/safe/audit/host-allow-log.jsonl
```

Audit check outputs:

```text
~/.local/share/safe/audit/checks/
```

Scan results and SBOMs:

```text
~/.local/share/safe/audit/results/<machine>/
~/.local/share/safe/audit/sbom/<machine>/
```

## Maintenance Checks

### Running Tests

Run the contributor and release gate with:

```sh
bash tests/run-all.sh
```

The runner creates and removes a temporary HOME, XDG config/data/state/cache
roots, GnuPG home, and safe config/data/run/cache directories before starting
any suite. Every standalone suite applies the same setup through
`tests/lib/test-isolation.sh`; a contract check fails if a suite loses that
helper, marker, or call. The four live npm/Composer/shim probes stay in this
aggregate and set `SAFE_TEST_ISOLATION_KEEP_TOOLS=1` themselves so they retain
the real installed tools and mise shims on the original PATH. The npm probes
need a real npm (and the abbreviation probe needs its matching Node and global
npm command map), the Composer probe needs a real Composer, and the shim probe
needs the operator's gate-bound npm, Go, and mise targets. They are read-only
probes and may need network only where the real tool requires it. The opt
preserves those tool paths and mise roots only; HOME, XDG, SAFE state,
package-manager caches, and user/global config files remain scratch-isolated.
The programs a suite runs are copies a layout lays out; `safe_test_layout` hands a fixture program its parameters through the environment (the copy keeps every non-`SAFE_*` name and `SAFE_TEST_*`), `--seam NAME` brings back one name a program no longer reads, and `--strict-env` asks for the entry exactly as installed (`tests/contract/env_inherit.sh`). An inherited npm prefix may remain so npm can identify its installed tree; it
is not a cache or config write target. The socket-envelope and syft probes
remain opt-in because they require their own live services or installed tools.
On a machine whose only npm is a gate-bound target, both npm oracles skip under
the isolated gate: the config oracle has no real non-wrapper npm, and the
abbreviation oracle cannot obtain a usable global prefix. This is a known
live-coverage gap.

For a before/after sentinel run, hash the real `MISE_CONFIG_DIR`,
`MISE_DATA_DIR`, and `MISE_CACHE_DIR` trees as well as the safe config/data
files. The four live probes inspect those real tool roots for discovery, so a
clean sentinel requires the mise hashes to remain identical.

To run one suite, invoke it directly; it creates its own temporary environment
before any fixture code runs:

```sh
bash tests/audit/smoke.sh
```

The runtime guard aborts with a `safe-test: FATAL` message if a safe config,
data, state, or guarded SAFE path resolves below the HOME that invoked the
suite.

Before committing documentation or shell changes, run the smoke checks that match the touched area:

```bash
bash -n bin/safe bin/safe-run bin/safe-audit install.sh uninstall.sh
zsh -n lib/install-wrappers.zsh lib/completions/_safe
bash tests/integration/dispatcher.sh
bash tests/install/run.sh
bash tests/audit/smoke.sh
bash tests/run/safe_audit_integration.sh
git diff --check
```

Some tests require optional tools such as `zsh`, `curl`, `tar`, `sha256sum`, or `timeout`. `safe doctor` reports feature readiness for the same operational dependencies.
