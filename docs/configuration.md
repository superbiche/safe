# Configuration

Unified config lives under:

```text
~/.config/safe/
  run/
    host-allow.json
    private-registries.json
    private-follow-state.json
    blocked.json
    sandbox-known.json
    install-known.json
    config.json
  audit/
    machines.json
    tools.json
    host-allow-digest.json
    host-allow-digest.md
```

Generated data lives under:

```text
~/.local/share/safe/
  run/
    audit.log
  audit/
    results/
    sbom/
    checks/
    ioc/
    host-allow-log.jsonl
    tool-bundles/
```

## The roots

Where safe keeps configuration, stores, receipts, logs, caches and state is named by **one file**, the record `safe-roots` that `install.sh` writes beside the programs
(see [installation](installation.md#the-roots)): the home, the configuration root (`~/.config/safe`), the data root (`~/.local/share/safe`), the bin directory,
the completions directory, the cache root (`~/.cache/safe`) and the `.zshrc` that lines of earlier releases are removed from. `run/`, `audit/`, `project-lane/`, `install/`, `vendor/` and `skills/`
stay sub-directories of the configuration and data roots; the audit log, the host-allow log and the Socket cache are fixed names under them. Every program reads the record
beside its own resolved location. **No environment variable, no `HOME` and no `XDG_*` variable names a root**; the old selectors (`SAFE_CONFIG_DIR`, `SAFE_DATA_DIR`,
`SAFE_RUN_CONFIG_DIR`, `SAFE_RUN_DATA_DIR`, `SAFE_AUDIT_CONFIG_DIR`, `SAFE_AUDIT_DATA_DIR`, `SAFE_AUDIT_BIN_DIR`, `SAFE_BIN_DIR`, `SAFE_ZSH_COMPLETION_DIR`, `SAFE_ZSHRC`,
`SAFE_AUDIT_AUDIT_LOG`, `SAFE_AUDIT_HOST_ALLOW_LOG`, `SAFE_AUDIT_SOCKET_CACHE_DIR`, `SAFE_RUN_SEED_DIR`, `SAFE_RUN_TRUST_OVERRIDE`) are not read. To relocate an installation, run the
installer again at your terminal with the layout as arguments (`--config-dir`, `--data-dir`, `--bin-dir`, ...): it asks for a typed confirmation that names the old and the new roots,
and moves nothing. A record that is unreadable, malformed, a symbolic link, or that names a relative path is a refusal (exit 100, one line): a program never falls back to another
location. A program installed without its record is broken (exit 100: re-run the installer); a development checkout with no record keeps its roots in the git-ignored directory
`.safe-dev-roots` inside the checkout (or in a git-ignored `bin/safe-roots`), never in the home of the user.

The Socket cache is a fixed name under the cache root, `<cache root>/socket`, unless the configuration key `install.socket.cache_dir` names another directory (a synced one, for instance; a leading `~/` is the
record's home): the key is the way to share the cache between machines now that `SAFE_AUDIT_SOCKET_CACHE_DIR` is not read.

### safe's own components come from where the installer put them

safe is one program. `safe`, `safe-run` and `safe-audit` are links to `safe-core` in the bin directory of the record (default
`~/.local/bin`), and the name a program is started under selects what it does. A program that starts another one starts it from the
**directory its own file resolves to**, and from nowhere else. The tool list, the environment list and the agent contract are built into the program;
`safe explain` prints that contract. The one other file safe reads beside itself is the Bun scanner adapter (`safe-scanner.mjs`), into which the installer
wrote the absolute path of the auditor.

A development checkout runs what `go build -o bin/safe-core ./cmd/safe-core` puts in `bin/`, with links of the same names beside it. It has no
adapter (`share/scanner.mjs` is a template), so there the gate hands an aube host no scanner.

**The environment does not choose them.** No environment variable, no directory under `HOME` or the configuration root and no
lookup through `PATH` names a component: a value in `SAFE_AUDIT_BIN`, `SAFE_AUDIT_PATH`, `SAFE_GATE_AUDIT_BIN`,
`SAFE_GATE_LIB`, `SAFE_CORE_BIN` or `SAFE_RUN_PATH` is not read at all, an adapter or a contract in a directory a project can ship and a
project file can name is not looked for, and the wrappers reach the dispatcher by the absolute path the installer wrote, so a
`safe` ahead of the real one on `PATH` is not the gate. The state the gate keeps for itself (`SAFE_GATE_*`, `SAFE_REUSE_*`,
`SAFE_INSTALL_*`) is not read from the environment either.
`tests/contract/gate_components.sh` holds it, with one case per bypass on a real
installation. The directories of configuration and stores are not the environment's either: they are the record's (above).

### What the gate looks up, and where

The programs run under a PATH of their own, `/usr/bin:/bin`, and the PATH the caller had is kept aside: it is read by
what looks for the operator's own tools (a delegate, the project's `node`) and by nothing else. `share/tools.list` (built into the program) is the one list of the tools
safe runs, each with a class:

| class | looked up | tools |
|---|---|---|
| `plain` | `/usr/bin` and `/bin` only | `bash`, `curl`, `git`, `gpg`, `ssh`, `podman`, `systemctl`, … ([dependencies](dependencies.md#the-tools-of-the-system) says what needs each) |
| `delegate` | the caller's PATH, first non-wrapper | `npm pnpm pn pnpx pnx yarn yarnpkg corepack bun vp vpx pip pip3 uv cargo go composer mise`: the tool the gate fronts is the operator's own installation of it, and it runs with the PATH the caller had |
| `project` | the caller's PATH, beside `npm` | `node`: the project's own version |
| `probed` | the tool cache, then the install directories; never the caller's PATH | `socket`, `osv-scanner`, `syft`, `grype`, `govulncheck`, `cargo-audit`, `pip-audit`, `bw-env-run` |

safe starts, reports and reads its stores without any plain tool. A feature that needs a missing one refuses and names the tool, the two directories
and the package that provides it (the Fedora name, and the Debian one where it differs). A scan refuses with exit 100. An audit without `curl` has no
answer to read: it ends as it does without a network (102 with no operator at the terminal) and says that `curl` is what is missing. `install.sh` refuses,
installing nothing, only without `bash`, which the wrappers run under (the list's `start` row). It warns for each tool a feature needs, and names the
feature. `status`, `doctor`, `tools-report` and `--version` say on one stderr line which plain tools are missing. `safe status` prints one line on them, `safe doctor` the
path each tool resolved to and what is still looked up on the caller's PATH, and `safe doctor --json` carries, under `tools`, per
tool its name, class, resolved path, package, Debian package, when it is needed, the feature that needs it and whether it is present. A `podman` or `curl`
that is only on the caller's PATH is not used: they are plain tools.

Deadlines are accepted from 5 to 99999 seconds (`SAFE_AUDIT_SOCKET_TIMEOUT`, `SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT`,
`SAFE_INSTALL_TIMEOUT_SECONDS`, `SAFE_RUN_PREFLIGHT_TIMEOUT`, `SAFE_HOST_ALLOW_REVIEW_TIMEOUT`, `SAFE_AUDIT_SSH_CONNECT_TIMEOUT`; the
scanner adapter's `SAFE_SCANNER_TIMEOUT_MS` is accepted from 5000 to 25000 milliseconds, the range it really runs in: it never ran longer than 25 s, so a larger value would have
been accepted and silently capped): a value outside gives the default and one line on stderr.

### One root, one trust store

The trust decisions — host-allow host execution, `scripts-allow` lifecycle scripts, the trust-store writes (`host-allow add`/`update`/`import`, `scripts-allow add`), the install
approvals and the blocklist — are read from, and written to, the run directory under the record's configuration root, and nowhere else. Because there is one root there is nothing to
compare a "redirected" store with and nothing to bless: `SAFE_RUN_TRUST_OVERRIDE` and the canonical-versus-redirected checks are gone with the redirect they guarded. A process that can run
package managers only through `safe` cannot point it at a store it wrote itself, because no variable names one; a grant written in some other directory is not honoured; a block in the
record's store is always consulted. The bash-level limits stay what they were: this does not defend against a process that can write the operator's own files, and it is not a substitute for
a non-forgeable operator check or a root-owned store.

## Run Config

`host-allow.json` stores pinned package versions allowed to execute on the host.
Existing entries with retired metadata are ignored; newly written entries use
only the current pinned-version schema. `host-allow add` and `update` verify the
package name and exact version in one registry response before writing.
`host-allow import` and `follow` use the same check when fetching integrity.
Unreadable private policy or malformed signer settings stop the lookup.

`private-registries.json` and `private-follow-state.json` hold the
operator-managed trust for owner-controlled private registries (trusted
origins): the local registry policy and the statements followed from fleet
origins. `safe run private-registry` uses the recorded roots. Local edits and forgetting an origin require an
operator terminal. Signed follow checks the pinned signer. See
[private registries](private-registries.md).

`blocked.json` stores package names or patterns that should never run.
Each check reads it once and answers from what it read. A file that is there and cannot be read as one
blocklist (malformed, not a regular file, a link that leads nowhere) is reported
as breakage and never taken for "not blocked". A file that names a member twice in
one object, at any depth, is malformed too: most JSON tools keep the last of the
two and say nothing, so a second `packages` would empty the list.
`safe-core repeated-members < blocked.json` prints the path of each repeated
member.

`sandbox-known.json` stores packages accepted for future sandbox execution.

Install receipt writers take the same exclusive lock on the run directory for
up to ten seconds before reading and replacing the file. This covers parallel
checks, confirmations, and both direct and project revocations. The lock
stays on the directory when the file is replaced.

`install-known.json` is machine-written by `safe audit package-audit --gate install`
and `safe audit record-installed`. It keeps two kinds of record apart.

**Evidence** is what the last check of a package gave: one `packages` entry per
`ecosystem:name`, with the resolved version, the verdict, the reasons, the
source and a pointer to the check receipt. The next check replaces it, and a
check that finds something adverse removes it. Only a `GO` entry serves the
offline/timeout fallback, within `install.auto_allow_ttl_days`. No
`safe run` exec path consults it. With
[install peers](safe-run.md#install-peers) configured, `install_versions` also
keeps every source-bound version that passed, so accepting another version does
not withdraw the first one.

**A decision** is what the operator accepted at a terminal: one `approvals` row
per exact ecosystem, name, version and source, with the kind of confirmation
and, for a typed override, the advisories it accepted. Later audits still run,
but reuse that consent without another terminal prompt. Another version, a clean
check or an adverse check never replaces or removes it. For sharing, an
unnamed project dependency has a separate `closure` scope, even when the same
version has a named install decision. An approval recorded without its kind (an
older release) stays local.

A decision of a kind that travels (`WARN_TTY_OVERRIDE`, `GO_SOCKET_DECLINED`,
`GO_PENDING_CONFIRMED`, a confirmed tolerated WARN) has an `allowed` date while
the artifact passes here. The signed export states those that have it. A
`BLOCK` or an unreadable blocklist takes the date away, and the next check that
lets the artifact pass gives it back. So a follower may install what the origin
installs on its approval, and nothing else.

To see the approvals of this machine, and to take one back at your terminal:

```bash
safe audit approvals
safe audit approvals remove npm:left-pad@1.3.0
```

The removal takes the exact ecosystem, name, version and source (`--source`,
as the list prints it, when it is not the default registry). It also removes
the evidence of that artifact, and the next install is judged again. Followers
keep the allowance until they read the next signed statement. An operator who
lost a decision restates it the same way: remove the approval, then install
again at the terminal.

Source identity binds the effective registry selectors, not a content digest:
replaced bytes under the same registry version are not detected by this store.
Package-manager integrity checks remain responsible for artifact integrity. A
`packages` entry never proves operator presence and grants no install consent. Operator
host-execution trust stays in `host-allow.json`, which is TTY-gated and
unchanged.

`follow.signing_key` in `run/config.json` optionally selects the GPG key for
operator-only `safe run host-allow export --sign`; absent, GPG uses its default.
`follow.auto_export` (default `true`) republishes that signed export after each
`host-allow add|update|remove` on a host that already publishes one; `false`
keeps the export manual. The same setting controls private registry
publication after local additions and removals. Signing requires an
operator terminal, including when stdout is captured.
`follow.signers` is a list of full GPG primary-key fingerprints. Manage it at an
operator TTY using `safe run host-allow follow-signer add|remove <fingerprint>`;
add requires that public key in the local GPG keyring. `follow` verifies signed
exports in an isolated keyring containing only these authorities (including
their certified signing subkeys), honouring key revocation/expiry and signature
expiry. Update revocation information in the follower's local GPG keyring;
verification never fetches keys. Unrelated expired/revoked subkeys do not
invalidate a good signature. A subkey fingerprint passed to `follow-signer add`
is refused with the matching primary fingerprint to use instead. `follow-state.json`, beside the guard-selected
host-allow store, records per-origin `{accepted, applied:["pkg@version"],
replaced:["pkg@old->new"], refused:["pkg@version"], signer:"<fingerprint>", granted:["ecosystem:pkg@version"], installed:["ecosystem:pkg@version"], closure_allowances:{"npm:pkg@version":{"advisories":["advisory id"],"wait":false}}, block_overrides:{"ecosystem:pkg@version":["advisory id"]}}` and must remain local. `installed` holds the origin's install allowances (exact versions safe allowed to install there), rewritten from each verified statement like `granted`; under a still-pinned signer the gate installs them unattended (exit 21; see [followed install allowances](safe-run.md#followed-install-allowances-at-the-install-gate)). `signer` is
the verified primary fingerprint of the accepted generation: while it stays in
`follow.signers`, the install gate lets an applied identity with a matching
local pin install unattended. `granted` binds that pass to the canonical
ecosystem the signed statement named; each verified run rewrites both fields
from its own statement, so a key never inherits identities another key
signed (gate exit 16; see
[followed grants at the install gate](safe-run.md#followed-grants-at-the-install-gate)),
so `follow-signer remove` also withdraws that pass. An entry may also carry
`block_override: {advisories, accepted}`, written only by
`host-allow add --accept-block` or taken from a signed export; see
[BLOCK overrides](safe-run.md#block-overrides). Followed store entries also
carry `followed_from` and `followed_generation` so the newest signed statement
wins across origins; a host-set pin yields to any signed statement. Preserve it
grants: equal generations skip
applied identities and retry pending ones; older generations are refused and
remembered per identity for that generation. After an upgrade, the first follow
derives a missing generation for a previously followed entry from its origin
ledger; a newer origin generation clears refused identities.
An equal generation with nothing pending returns 0 with one info line. Legacy
string-only records require operator review/migration, never silent reset.
There is one run store, the record's (no variable names another), so there is no redirected store to guard. See [signed follower import](safe-run.md#signed-follower-import).

`release-follow.json` is a machine-local regular file written by `install.sh`.
It records the absolute source checkout and the union of normalized installer
component flags from successful `install.sh` invocations:

```json
{"schema":"safe-release-follow/1","checkout":"/absolute/path/to/safe","install_flags":["--run"]}
```

Do not synchronize this file or replace it with a symlink. `safe release follow`
reads the checkout and flags from one snapshot. An explicit `--checkout`
supplies the directory and uses `--all` if the record is absent. An existing
record still needs a nonempty array of supported flags. An override may
repair a missing or invalid checkout field. The reader accepts a legacy
record without a schema and rejects an unknown schema. The recorded path
must be absolute and contain no NUL, CR or LF. Release trust remains solely
in the TTY-managed `follow.signers` list. `--no-wrappers` keeps wrappers out of
the recorded union when none were previously installed; it does not remove
wrappers already present in that union.

`release-follow-go` is an optional machine-local file next to
`release-follow.json`. It selects the [exact mise Go version for signed
updates](installation.md#pinning-go-for-signed-release-updates). The installer
never creates or syncs this file. It has no effect on signer trust.

`release-follow-status.json` is a machine-local regular file written after
each non-dry release-follow pass. It is atomically replaced and has this
shape:

```json
{"schema":"safe-release-follow/1","time":"2026-09-18T12:00:00Z","installed_before":"1.64.1","candidate":"v1.64.2","verdict":"installed"}
```

The candidate is `null` when there was no candidate or the pass refused before
selecting one. Verdicts are `installed`, `nothing-newer`, or
`refused`. Dry runs do not write this file. `safe status` reads
it for the release-follow age line, and `safe doctor --json` exposes its last
pass and warnings under `environment.release_follow`.

`config.json` stores runtime defaults, linked runner paths, sandbox limits, warning behavior, and the install-gate policy:

```json
{
  "install": {
    "auto_allow": true,
    "manager_checks": "enforce",
    "auto_allow_tolerate": [],
    "trusted_registries": [],
    "auto_allow_ttl_days": 30,
    "block_severities": ["critical"],
    "cooldown_days": 3,
    "cooldown_security_fix": "exempt",
    "reuse": { "enabled": false },
    "socket": {
      "mode": "auto",
      "cache_ttl_days": 7,
      "cache_dir": "~/.cache/safe/socket",
      "ecosystems": ["npm", "python"],
      "fresh_window_days": 7,
      "prefetch_daily_units": 300,
      "sas_reserve_units": 0
    }
  }
}
```

- `auto_allow`: record clean checks in `install-known.json` (GO still
  proceeds either way).
- `manager_checks` defaults to `enforce`. At an operator terminal,
  `safe run --manager-checks warn` immediately switches three checks to
  warnings on this machine. These cover `pnpm store add`, requirements
  supplied by pip configuration and script resolution during `uv lock`,
  `uv export` and `uv tree`. Other gates keep working, including explicit
  requirements, `uv run` and `uv sync`. Read the mode with
  `safe run --manager-checks status` and restore enforcement with
  `safe run --manager-checks enforce`. Only the exact value `warn` in a
  valid configuration selects warning mode. The switch records no trust.
- `auto_allow_tolerate`: opt-in WARN causes (e.g. `socket_unavailable`) that
  may proceed when no advisory affects the resolved version. Default: none.
- `trusted_registries`: package sources (URL prefixes) the operator trusts
  like the default public registry. Any other custom source
  (`--registry`, `--index-url`, `--find-links`, `--no-index`,
  `--repository`, env selectors like `CARGO_REGISTRY_DEFAULT` or
  `BUN_CONFIG_REGISTRY`, and composer's global `config.json` repositories)
  floors the verdict at WARN — public advisory data cannot vouch for a
  private artifact of the same name@version. Non-URL identities are
  trusted verbatim: a cargo registry whose index URL safe cannot see is
  `cargo-registry:<name>`, and a disabled packagist is
  `local:packagist-disabled`. This list says "audit it like the public
  registry"; it is not private-registry trust. An owner-controlled private
  registry belongs in `safe run private-registry add`, whose lane decides
  its namespace whatever this list says ([private registries](private-registries.md)).
- `auto_allow_ttl_days`: freshness window for the offline/timeout fallback.
- `project_lane`: the operator's off-switch of the npm project lane. **The lane is on unless the operator's run config,
  `<config root>/run/config.json` (`~/.config/safe/run/config.json`), is exactly one JSON document, an object, whose
  `install.project_lane` is the boolean `false`.** No file, no key, a file that does not parse, several documents,
  `"false"`, `0` or `null` leave it on: only the plain `false` of one object turns it off, and only that file counts (no
  variable names another and the caller's home is not read; a link at that path is followed, as for every other key of the
  file: whoever can write the configuration root can write the switch). `safe-run` and `safe doctor` read the same rule; `safe doctor`
  says the state and, when the lane is on, runs its offline readiness reading for this machine and this session (see
  [The npm project lane: machine readiness](#the-npm-project-lane-machine-readiness-safe-doctor)). With the lane off, an npm project command takes today's gate and says so on stderr, once for each pass of the gate. A command
  passes the gate once; under `mise exec -- npm …` too, where mise starts the gate of npm:
  `safe: project lane: npm <verb> [lane: one-shot, the operator turned the project lane off in the configuration …] — the closure
  is not judged on this route`. On (the default), `npm
  install` (bare or with exact `name@version` registry specs), `npm update`, `npm ci`, `npm dedupe` and
  `npm prune` in a project are judged on what they introduce over an established baseline (see
  below) and installed exactly as judged: the
  lane takes an exclusive lock on the project directory, works on one snapshot of
  the manifest, lockfile and `.npmrc`, projects the command in a scratch copy
  with one npm (the one the gate's delegate would run, reached without passing
  through the gate again, with Node's start-up options removed), decides, and
  hands the judged files to `safe-core project-bind`, which stages the tree,
  verifies it strictly and publishes it ([architecture](architecture.md)). Until
  publication the project is untouched; the user's own verb is never run. In a
  session with no operator every class at stake refuses (104 malice or a blocking
  advisory, 100 a high-severity advisory, 102 missing evidence or a graph safe
  cannot bind). At the operator's terminal each class that has a confirmation is
  asked with today's prompts, and no record of an answer is written before a
  verified publication (**The operator's terminal** and **Closure
  confirmations**, below). The lane runs no install-time script (**Scripts**). Any
  command or project it does not cover goes one of three ways (**routing**).
  **Private origins.** When private npm registries are registered (`safe run private-registry add`, or followed with a pinned signer), the lane admits `@scope:registry` mappings in project `.npmrc` to the registered canonical origin (default `registry` stays `https://registry.npmjs.org/`), checks npm's effective registry config directly via `@npmcli/config` across the snapshot, projection, frozen check and staging (stripping inline credentials inside Node), enforces ruling a43 (104 before projection if a registered scope is unmapped or mismapped), excludes registered private namespaces from npm's `--min-release-age` filter and asserts them back, keeps all private artifacts and what they cover out of public evidence requests (advisories, Socket, publish dates) and out of the post-publication scan copy, blocks private-origin violations (104, `private_origin` malice) before writing, asks on conflicting origins or bundled private packages (102, `private_origin_review`), and logs `ALLOWED_VIA_PRIVATE_REGISTRY` after verified publication ([private registries](private-registries.md)).
  **Scripts.** The lane runs no lifecycle script: not a dependency's, not a bundled member's, not the project's own, and no implicit
  native build (the frozen installation carries `--ignore-scripts`, as does every npm the lane starts, the `npm pack` that fetches the
  tarball of a package that bundles others included; it never starts `rebuild`, and never reads
  `allowScripts`, and the config audit verifies that `ignore-scripts` is set). A separate step that runs them afterwards was tried on npm 11.20.0 and 12.2.1: it
  runs the same set of dependency scripts as a plain install, but not the project's own, not in npm's order and not with npm's handling
  of a failure, so it cannot be shown to run exactly what today's policy runs. On a host that follows the operator's standing policy
  (`ignore-scripts=true`) today's gate runs none either. After a verified publication the lane says which scripts did not run, from
  data only (`safe-core project-scripts`: the judged lockfile and the published tree, never npm's messages, never a question to npm),
  and it says what is on disk and nothing about what npm would do with it. **What it prints**, for the packages the command put into the
  tree (new or changed against the previous tree's own record, `node_modules/.package-lock.json`; every package for `ci`, which builds a
  whole new tree and is given no record): `install scripts did not run (the lane installs with scripts off): N introduced package(s)
  have install-time scripts or a binding.gyp on disk: name@version (events; binding.gyp; bundled in host@version; not declared by its
  lockfile entry), …`. A package is listed when its own files hold a `preinstall`, `install` or `postinstall` script or a `binding.gyp`
  that is a file (a link to one included; a directory of that name is not); `gypfile`, the scripts beside the file and the lockfile flag
  decide nothing about whether it is listed, and nothing is called a "native build". "Not declared by its lockfile entry" is a fact about
  the entry (`hasInstallScript` is not true), printed next to the package. A package whose directory or `package.json` cannot be read is
  named apart ("M introduced package(s) could not be read, so nothing is said about their scripts and no command is given for them").
  A bundled member has no resolved location and no integrity of its own, its bytes come from its outermost host's tarball: it is
  introduced when that host's artifact is (version, resolved, integrity) or when its own entry is, and it is named with that host.
  **The command** is `npm rebuild` with the path of every listed package, each once (a bundled member through its outermost host's path:
  measured, it is rebuilt through the host's path, also when the host has no script, and not by its own), followed by one sentence:
  npm decides what it runs, its own script policy applies, and it can skip a script that a lockfile entry does not declare. That last
  clause is the one measure every party made (npm 11.20.0 and 12.2.1, on the tree the lane publishes: `npm ci` and `npm rebuild <path>`
  with scripts on run nothing for a package whose only install-time script is a script that its lockfile entry does not declare); the
  live suite holds it. A script-policy option on `rebuild` is confirmed at the operator's terminal and refused
  anywhere else; the gate reads the operator's own
  `ignore-scripts` as described in `docs/install-wrappers.md` (npm script-policy hold). **The project's own scripts**, for a bare `install` and for `ci` and not for an install that names packages: one
  `npm run <event> --ignore-scripts` per defined event in npm's order (measured on both versions, also with `ignore-scripts=true` in the
  user configuration: an explicitly named script runs whatever npm's script policy says, and its pre- and post- scripts do not run,
  which a plain `npm run <event>` would). **The project's own `binding.gyp`** is stated as a fact ("this project has a binding.gyp file,
  which the lane did not build"), with no command: `npm rebuild .` runs the build but also the project's `postinstall` when it has one,
  and on npm 12 nothing unless the policy allows it (measured, live suite). **The lines are built from tokens held to a grammar** (a
  package name, a version, an install path of `node_modules/<name>` steps, an event of a closed list, a host as `name@version`, booleans
  for the flags), checked once in the core and again where the text is made, anchored on the whole string (a final newline would split
  a printed command); the document must be exactly one, of this schema version. One token outside its grammar, an unreadable document,
  none or two, a version of another schema, or a reader that fails gives the line "the report ... could not be read: <what failed>" and
  none of the document's text. The lines are printed as they are: the lane's diagnostic cleaner is not applied, because it reads `basic`,
  `token` or `bearer` followed by text as a credential and would turn a pasted `npm rebuild ./node_modules/basic ./node_modules/x` into a
  wildcard. When the previous tree's record cannot be read (unparseable, a link, past the bound, a copy that does not end in time) the
  line says every package of the tree is counted as introduced. `--dry-run` and `--package-lock-only` publish no tree: the report is the
  lockfile's `hasInstallScript` alone, without a command and without the project's own scripts: "the lockfile declares install scripts
  for N package(s)", followed, when the installed tree's record was read, by "that are new or changed against the installed tree's
  record"; it does not say what the command would introduce (a selection such as `--omit=dev` is not applied to the lockfile). At most
  25 packages are listed per list, with the count of the rest (the full list is the differential document's, ticket 1639), and the
  command then says that `npm rebuild` with no argument rebuilds every package of the tree, those already present included. A command
  that introduced nothing with scripts says nothing about scripts. The copy of the previous tree's record is bounded in time and takes
  one byte more than the reader's bound, so that an oversized record is refused by the reader; it is not made for `ci`. Accepted limit:
  the previous tree's record is the project's own file (a forged one can only make the report smaller, never the lane run anything).
  **How each verb yields its plan.** `install` and `update`: the original arguments resolved in the
  scratch copy, lockfile only. `dedupe` and `prune`: the same, with the verb's own arguments (npm writes
  a changed plan for `dedupe` on a project that needs it, and `prune` drops from the lockfile the entries
  nothing needs; when `prune` only has a tree to prune, the plan is the lockfile unchanged and nothing is
  introduced); the frozen installation of the judged lockfile is what yields the deduplicated or pruned
  tree. Nothing stands in for npm's own `dedupe`. npm's `dedupe` saves nothing in lockfile-only mode when no
  package name is duplicated, so: when npm's run wrote a lockfile that differs from the snapshot's, that
  lockfile is the plan; when it wrote none (or left the bytes as they were), the plan is the lockfile on disk,
  byte for byte, provided npm's own frozen check (the one `ci` runs) accepts it. A lockfile out of step with
  the manifest refuses with npm's diagnostic and status (the way out is `npm install` first). With no
  lockfile, `dedupe` and `prune` refuse 100: npm would work from the installed tree, which the lane does not
  read (a lockfile-only run in the scratch copy would resolve a newer version than the resident one).
  **Cooldown.** `install.cooldown_days` (3 by default, 0 disables, at most 36500) and `install.cooldown_security_fix`
  apply on the lane on what a command introduces. The days are read by value before any arithmetic: a JSON number is a
  whole number of days when it equals its integer part (`4e3` is 4000, `36500.0` is 36500), a digit string is read as
  decimal; a negative or fractional number, a string that is not digits and any other type read as 3 (the auditor
  reads the key the same way); a value above 36500 (`4e4`, `1e50`, 19 digits) refuses 100 with a configuration error naming the key, and is
  never capped or wrapped. npm's release-age filter is set to the same window, on the command line of every npm run of
  the lane (`--min-release-age`), with the exact versions the command names excluded by name
  (`--min-release-age-exclude`; npm refuses an exact version inside the window with its own error, which would hide the
  wait): a selection aid, so that `npm update` resolves nothing younger than the window. npm's effective configuration
  is read back, positively and typed (an absent or mistyped field refuses), and must hold exactly that window and
  those exclusions and no absolute `before` date (absent or null: `false` refuses), so no configuration file or
  environment variable can widen the cooldown (a project `.npmrc` that sets any of the three is not on the
  allow-list: the command takes the one-shot route). The decision is safe's own reading: the publish time of every
  introduced registry version of a public host, read from the registry the artifact is bound to over a transport the
  caller does not steer (no proxy, no redirect, the system's TLS roots only). **There is no publish time the lane lets
  pass unread.** One complete answer is accepted: the registry's full metadata document, read to its end with
  nothing after it, whose name is the package asked and which lists the version asked; the version's time is its own
  (`time[version]`), or, when the document lists the version without one, the document's last-modified time
  (`time.modified`), which no publish time in the document can exceed (measured on the public registry for seven
  packages of different ages: left-pad, semver, express, typescript, lodash, react, ms; the abbreviated document has no
  `time` at all, only a top-level `modified`, so it is not accepted) - older than the cooldown means old enough, younger
  means the version waits until the bound is old enough. Everything else is missing evidence, 102, naming how many
  readings are missing (registry unreachable, an error status or a redirect, a time or size limit, a reading not
  attempted, an abbreviated or truncated answer, another package's answer, a version the answer does not list, no
  last-modified time), after what the evidence already establishes: a blocklist hit or a blocking advisory is decided
  first (104) and **before any publish time is read**, so no network wait is spent under the project lock on a command
  that ends there; a lockfile judged on missing evidence is refused, so nothing is recorded as a baseline. The answer is
  read as a stream and only the name, the versions' names and times and the last-modified time are kept, so an answer's
  size does not set the memory a reading takes. Measured on the public registry: the largest full documents are `next`
  (30 MiB), `npm` (25 MiB), `gatsby` (23 MiB), `react-native` (15 MiB) and `typescript` (15 MiB); 1,300 identities
  (1,188 packuments, 8 at a time) of a real 2,640-entry lockfile took 18 s cold with a peak of 143 MB (0.08 s and 14 MB
  from the cache). The limits follow: one answer at most 256 MiB (eight times the largest) and 60 s, and 5 minutes for
  all the readings of a command (sixteen times the cold run). Publish times safe read are cached per exact version and
  per source in the lane's own store (`project-lane/state/publish-times/<source>/<entry>`), under the checks the
  recorded lockfiles get (a chain of private directories held by descriptor, entries that are regular files of mode
  0600 owned by the user, opened without following a link, and read with the repository's exact-object validator:
  repeated members, a second spelling of a field or trailing data make the entry ignored); an entry that fails a check
  is ignored and read again, and a reading bounded by the last-modified time is never cached. **The advisory reading
  keeps one thing between two commands** (ticket 1671): which advisories each identity carries is asked of the service
  on EVERY command, in calls of at most 1,000 identities (the service's limit; 1,000 queries took 1.6 s, the cap is 30 s),
  so a known-malware record or a new advisory on a version already read is seen by the next command; the blocklist is
  read on every command, once for all names. What is kept is the classified reading of one advisory record, per
  (advisory, the modification stamp the service gave with that answer, the package it was read for), under
  `project-lane/state/advisory-records/` with the same checks as the publish times; nothing else, in particular no
  decision, no label the policy gave, no coverage and no hit list. A stamp is one line of printable text of at most 512 bytes (the core's unit, the reader's too: a key the store cannot hold is left out of the question, it does not void it), and a withdrawal date is a timestamp that existed (29 February 2025 is not one). A package name longer than 214 characters or a version longer than 256, the bounds of the registry (validate-npm-package-name, node-semver), is malformed input. A reading is trusted for one day at most whatever its
  stamp (a constant: 86,400 s, the bound the scan cache sets for a reading) and never when it is dated in the future; the
  store holds 10,000 entries: the writers of every project share it, so a writer takes the store's lock (the lane's way: a non-blocking flock of the directory it holds, tried for at most ten seconds; one that cannot take it writes nothing and the command does not fail) for the count, the room and the writes; room is made BEFORE it writes (the oldest go), for the keys that are NEW (a refresh takes none, and is never the one evicted), and only leftovers of its own name pattern are removed; a hit writes nothing. Every document at its boundaries (an entry, the two commands' input, the reader's reading of the store's answer) is read strictly: one document, every member present and typed, nothing null, no member twice, one hit at most per key asked. What the store's checks hold, and what they do not: an entry is the local user's (owner, mode, no link, a document naming its own key), not proven to be the lane's; a process of the same user can write a reading for a non-malware advisory, as it can write a publish time; the store can neither create nor hide a membership, a known-malware record or a blocklist entry, which are asked of the service and read from the blocklist on every command. The gate binds the reader to the core it verified (never one the caller's environment names). Nothing is stored for a record
  that could not be fetched, read or classified. The reader is given the state directory as an argument by the gate
  and has no cache without it. Measured (1,291 identities of a public lockfile, 117 advisories): the reading took 40 s cold
  of which 24 s were the record fetches and 11 s local work (7 s of it the blocklist read name by name). A second command
  fetches no record. A new advisory on the same version is therefore never delayed, and the cost of the bound
  is that a record re-scored without a new stamp is read again within a day. A version the caller
  named exactly is waived under `exempt` (and waits under `enforce`, which says so) only when it REPLACES, at the same
  place in the graph, a baseline version of the same package that an advisory affects and that advisory is gone from
  the result, as the lane's own advisory evidence shows (aliases are matched by registry identity); when several
  versions of the package are involved and that relation cannot be told, it waits; so does a young version of a
  package the project does not have yet, another young version of the same name, and a young fix nobody named. This
  is narrower than today's gate on purpose. The advisory evidence comes from the auditor installed beside safe's own
  dispatcher, never from one the environment or `PATH` names, and an advisory whose
  record carries a withdrawal date is removed before it can count as present, introduced or fixed. A version already
  in the baseline is not judged for its age, whoever locked it (the spec's open question 1; one predicate,
  `CooldownCandidates`, holds the choice); an entry the lockfile on disk carries that the baseline does not is
  introduced, and is judged. **Translating `@latest`** (ticket 4338): when `npm install` names a public registry
  package as `<name>@latest`, the lane reads the full packument via `internal/releases` after npm's effective registry
  configuration is verified (`registry.npmjs.org` only; registered private namespaces and non-canonical registries are
  refused without contacting the public registry), picks the newest non-prerelease, non-deprecated exact version
  `<= dist-tags.latest` by semver order whose publish time is outside `install.cooldown_days` (checking eligibility of
  `dist-tags.latest` itself even when mature or when `install.cooldown_days` is `0`), prints the selected `name@version`
  on stderr, warms the publish-time cache, and rewrites the argument to exact `name@version` before admission,
  agreement, projection, and frozen installation. It refuses 100 without downgrading whenever the project already holds
  a newer version than the selected one (including when a mature tag rolled back or `install.cooldown_days` is `0`),
  refuses 100 when no stable non-deprecated version exists (prerelease-only or all-deprecated) or when every eligible
  version is inside the window (naming the earliest installable date and exact operator override), refuses 100 on HTTP
  404 from the public registry, refuses 102 when other metadata or publish times cannot be read, and never silently
  skips past an advisory or malice refusal on the translated version. The npm must define `min-release-age-exclude` (npm 11.17.0 or later, which the
  capability probe checks on top of the 11.12.1 floor).
  **The operator's terminal.** At the operator's terminal (stdin is a terminal and no recognized agent marker is set:
  today's predicate, never loosened; an answer is never read from stdin and `--yes` reaches no prompt), and only there, each
  class the decision leaves at stake is resolved on its own, in the decision's own order, with today's prompts (the lane calls
  the install gate's functions: it has no prompt reader of its own). **Malice:** a typed `name@version` per artifact, for this
  command, never recorded. A known-malware record is named with its identifier and the public page of its advisory
  (`https://osv.dev/vulnerability/<identifier>`): at the terminal on a line of its own before the question, and in the final
  line of a refusal with no terminal. A blocklist entry is the operator's own and has no page to link; an identifier that is
  not a plain one (letters, digits, hyphens) is printed without a link. **Blocking advisory:** a typed `name@version` per artifact (the acceptance is recorded as today's
  gate records it: a local approval of that exact artifact and source), or `record name@version`, which also records the
  advisory override on the host-allow entry (advisory-only, through `safe-run host-allow add --accept-block`, which asks
  again). **Graph not bound:** no confirmation for one command (it is decided after the evidence is read, so it ends as it does unattended, with its line); its way out is the standing decision per project (`safe run one-shot-project add`, below). **Adverse advisory:** ONE prompt
  lists every artifact and advisory; `[y]` accepts the listed exact artifacts (each recorded as an acceptance), `[a]` also
  records a host-allow grant (npm and python, as today), `[N]` declines. **Wait:** today's adverse override. **Socket:** no question; what it says is in the report.
  **Missing evidence:** the deliberate confirmation of the infrastructure ruling, for this command, recording nothing, never
  `[a]`; the lockfile is then not recorded as judged, so what could not be judged is judged again the next time and is never
  read as already present. A decline ends the command with the exit of the class left (104, 102 or 100). An acceptance is
  recorded when it is given, in today's stores by today's writers (`safe audit record-installed`, `safe-run host-allow`),
  in the run store of the roots record (`<config root>/run`, `~/.config/safe/run` by default: never a directory the environment names) and with the programs
  beside the dispatcher (the auditor inside `safe-run` included; a missing sibling `safe-run` refuses, it is never looked up on
  the `PATH`), so the standing acceptances clear the same command the next time without a prompt. **A read from the terminal
  that fails (end of input) authorises nothing**: it ends the command 102 before anything is written, apart from an explicit no.
  **Each class is shown within one command:** an answer clears its own class for this command and is recorded when given, so
  the next command reuses it; the other classes at stake on the same artifact (an advisory, then a wait)
  are still asked. Each prompt lists only the unresolved items of its class (an advisory over two versions with one
  accepted lists the other); known malware that Socket names is malice and is asked there only, once per artifact with all its signals; a block
  that is also malice is never recordable. A named root whose outcome the operator confirmed (an adverse
  override) is recorded after a verified publication through the same `record-installed`
  (`WARN_TTY_OVERRIDE`: exportable), as the FINAL decision leaves it eligible:
  under the SAME eligibility as an ordinary record, over the root and every byte it carries: the root was introduced by the
  command, no advisory at high or above stands on its bytes (an inherited one, a bundled member's) except one the operator
  accepted in this command, it relies on no followed authority for any of them, Socket gave it a clear
  score (nobody was asked about another result), and nothing excludes the command as a whole (confirmed missing evidence,
  a malice or block override record nothing). New adverse evidence revokes the receipts it supersedes at once,
  after every reading (which ones: **Revocation**, below). A routing refusal and a baseline from history that cannot be read have their one-command confirmation (see **The one-shot route, by the operator**); a graph the lane cannot bind has no confirmation for one command, and its way out is the operator's standing decision for the project (**The standing decision per project**, below). A cancellation (TERM, INT) at a prompt, or while the `[a]` grant is being reconfirmed, ends the prompt and the writer and frees the project lock; the acceptance already given stays, nothing is granted or published. A dry run, by argument or by npm's configuration, is never prompted. When
  the prompts end the evidence may not be older than 15 minutes counted from BEFORE the first evidence read
  (`install.lane_evidence_window_seconds` in the operator's configuration may shorten it), checked immediately before the
  baseline is recorded and again immediately before the binder starts: otherwise the command is refused, and what was accepted stays recorded, so the
  rerun asks nothing again. An agent session is never prompted: it ends as it does unattended.

  **The one-shot route, by the operator.** For ONE command, at the operator's terminal only. Every refusal of the lane *records*
  itself and returns; the final line is printed once, at the lane's top level, after the lane's lock and scratch are freed. A refusal
  is **confirmable** only when the site gives it an explicit kind from a closed list, and only in the routing phase (before the first
  evidence reading); there is no default. The kinds, which are what the lane loses by not judging the closure: *command form* (a spelling
  of global mode, an option or a workspace selection the lane does not carry, a combination
  the lane does not carry, a package named to `ci`, `dedupe` or `prune`, a name with a glob character, a version that is not
  exact); *project shape* (an unsupported source or a legacy lockfile in uncommitted changes or outside git, a regular
  `npm-shrinkwrap.json` (the question says npm would use it), no lockfile, a plan that is not lockfile version 2 or 3, an unrecognised
  lockfile version); *npm capability* (an npm that lacks what the lane needs); *baseline history* (the
  lockfile committed at the head cannot be read, when it is not the file on disk); *npm setting* (an ordinary setting the lane cannot
  carry). **Never confirmable**, whatever names it (an option, the environment, an effective configuration): an input npm or Node would
  load at start-up or a storage destination, which are the configuration keys `node-options`, `script-shell`, `onload-script`, `extension-file`,
  `userconfig`, `globalconfig`, `cache` and `logs-dir` and the environment's `NODE_OPTIONS`, `PREFIX` and `DESTDIR` (every other key is an
  ordinary setting; a key in doubt is on the list), a project `.npmrc` setting, a launcher the lane cannot identify; a link or special
  file where the lane needs a regular one; a live lockfile that is unsafe (a key outside the tree, an unsafe link) or not completely
  decoded (an entry that does not decode never hides an unsafe key: the core's admission reports every finding by code and the shell
  branches on the code, an unsafe one first); a project that a workspace root above it selects as a member, a workspace root under
  another workspace root, an ancestor `package.json` the lane cannot read as npm would; the lane's own safety (its project, storage, lock and
  programs), the reused guards, npm's own errors, and everything at or after the first evidence reading, after a decision or in the bind
  phase. Their way out is to remove the cause, and their line names no confirmation. At the operator's terminal the lane asks once
  (through the same outcome handler as every prompt: a failed read is 102 and no answer, an agent session is never asked) what is not
  judged and whether to run the command on the one-shot route. The question writes nothing and hands the command to today's gate as
  written, so it is asked whether or not the command is a dry run. Yes ends the lane at once (nothing is projected, read, recorded or
  published) and today's gate runs the command as it does on its own, its own receipts included, after the line `[lane:
  one-shot, …] — the closure is not judged on this route`. A confirmable refusal's final line says the operator can confirm at
  their terminal. A graph the lane cannot bind has no confirmation for one command: its way out is the standing decision below.

  **The standing decision per project.** `safe run one-shot-project add [dir…] | remove [dir…|key] | list`: the lane is OFF for a
  project, so a command npm will run on it goes to today's gate before the lane looks at anything, with the one-shot line (the
  closure is not judged on that route). It is for what the lane cannot drive
  (an npm older than 11.17.0, an environment it refuses, a graph it cannot bind), worked on by agents who cannot confirm anything.
  It gives no approval, no receipt and no baseline. The writer shared by `safe run one-shot-project` and `safe-core one-shot-store` checks terminal stdin and the four agent markers
  before touching the store. A failed check exits 102. The writer resolves and shows the identities, asks on the
  terminal and commits under a lock in one invocation. The runner appends audit records after commit. The store,
  `one-shot-projects.json` under the run store of the roots record (`<config root>/run`, `~/.config/safe/run` by default; never a directory the environment names), is one strict,
  bounded (64 KiB) document read and written only by the core, through verified directories and one descriptor (no link, each
  directory the user's and closed to group and others, a file of mode 0600 with one link, a lock file checked the same way); the
  staged file is created with its final mode; a failure before the rename says "not recorded" and a failed directory sync after it
  says "committed and visible, durability uncertain" (exit 4). An entry is the physical path of the project directory (its bytes,
  resolved by the kernel: `link/..` is the parent of what the link leads to) with its device and inode and the time it was added; it
  carries no reason (the audit log attributes it). `list` is read-only and creates nothing; exit 3 means the store cannot be trusted
  (told apart from an empty list). **How the lane reads it:** in one place, right after it captured its project directory and BEFORE
  any lane-specific refusal (a spelled `--location=project` on a pinned project reaches today's gate; a plain `-g` command is handed
  over first and never consults a pin), with two kinds of question. First, on data alone: is the directory the command runs in, or one
  of its ancestors, a stored pin by identity? If none is, nothing more happens and no npm is run. Then npm, two read-only answers
  from the npm that will run the command (the command's own arguments, the command word replaced, everything else in place): `npm
  prefix` and `npm root`. The question never asks npm to keep no logs and never touches the caller's environment: it gives npm a cache
  and a logs directory of safe's own, in a private scratch directory made for the two questions and removed whatever ends them (a
  normal end, a failed question, the deadline), and keeps the update check off. These are the FIRST arguments npm gets, each with its
  value attached (`npm --cache=<scratch> --logs-dir=<scratch>/_logs --update-notifier=false <the command's arguments, the command word
  replaced>`): nothing precedes them, so no option of the command can take one as its value and no terminator (`--`, `---`) can
  turn them into operands, and no argument boundary is computed. An option of the command later on the line still wins, as it does for the
  command itself: when the command's own line names a cache or a logs directory, npm writes there as the command itself would (an
  environment variable naming one loses to the question's options and receives nothing). The update check is the exception (ticket
  3632): the question comes before the configuration audit, so `--update-notifier=false` is repeated right after each word of the
  command that names that option, and the check stays off whatever the command says. `--logs-dir` is harmless where a version does
  not define it (npm 8.1.0 keeps its logs under the cache). The question runs in the environment the delegate gets: the same scrub of
  the caller's script policy and the same preparation of the delegate's environment (one function, shared with the exec), in a
  subshell. What only becomes known after today's gate has judged the command is the accepted window: the scripts-allow injection
  (`npm_config_ignore_scripts`, `npm_config_allow_scripts`, `npm_config_strict_allow_scripts`) is not in the question's environment. The pin is honoured only when both exit 0 and print exactly one line, the root is exactly `<prefix>/node_modules`, the
  prefix names a pinned directory by identity (opened by the core, never taken as text) and that directory's `node_modules` is not a
  link. The prefix is what tells global mode from project mode: a project named `lib` under a global prefix prints the same root as
  the global tree. ONE deadline (10 s) covers the whole route: the core's version check, the delegate's resolution, both questions and the verification; when
  it expires nothing is pinned and the lane goes on. An undetermined answer is no pin. The window between the question and the command
  is the ordinary one of any check made before a command (a directory replaced in it is the accepted residual below). **Accepted limits:** a command that
  selects a workspace (`-w`, `--workspaces`, or `workspace`/`workspaces` set in a file) is not served by a pin (npm gives no answer
  for it); a pin on a workspace member is not honoured where npm acts on the root above (npm 10 and later search across a git
  boundary; npm 8.1.0 does not search); the question runs npm's start-up twice for a command under a pinned directory even when the
  pin is then not honoured, and a caller who controls npm's start-up controls the answer (the same boundary as today's gate); a
  remount at the same path with the same device and inode, or a reused inode, cannot be told from the pinned directory; a process
  allowed to write files as the operator can write the store. What the real npm prints on 8.1.0, 10.9.2, 11.20.0 and 12.2.1 is held
  by `tests/live/standing_pin_npm_oracle.sh`. On a home that holds a debug log, an
  update-check stamp and a cache, the home is byte-identical and time-stamp-identical after both questions on all four, for a plain
  command, a failing question (a workspace selection), a trailing value-taking option with no value, `---` and a terminator; on a fresh
  home the question writes no file and opens no internet connection. The pin serves plain project
  commands, not workspace selections, and a command that selects a workspace is not served.

  **Standing acceptances.** The decision takes the operator's standing acceptances as a document of its own, read by safe's
  own reader (`safe audit lane-acceptances`, which calls the functions today's install gate calls and has no store, format or
  rule of its own) for exactly the artifacts a first decision leaves outstanding, from the stores where the lane reads its
  switch (a store root the caller names is never read), and the decision is made again with
  them. A reader that fails gives no acceptance: nothing is cleared. What clears what: a **local exact approval** (the
  source-bound gate consent, or an exact local host-allow pin that is not a followed copy) clears a blocking advisory, an
  adverse advisory and a wait of that artifact; a **followed advisory override** (signer, generation,
  ecosystem and source checks of the follow ledger) clears a blocking advisory only when it covers every blocking advisory
  of the artifact; a **followed grant** and a **followed install allowance** clear an adverse advisory and a wait,
  never a blocking advisory; a **followed closure confirmation** (below) clears only the listed adverse advisory identifiers and the cooldown wait of the exact version it names, never a blocking advisory, malice, missing evidence or an artifact the command names; the standing **tolerance** (`install.auto_allow_tolerate`) clears a wait
  only when its cause is listed and the artifact has no affecting advisory at all, on the artifact or on a member its bytes carry (today's
  predicate), never an advisory. Bundled bytes are judged under their covering
  artifact: an acceptance is for the artifact whose bytes carry the advisory, and a followed override must cover every
  blocking advisory the evidence shows under those bytes, inherited or new, once one is introduced (the trigger stays
  differential). The tolerance's veto covers the artifact and every member its bytes carry.
  Nothing clears malice, a graph that cannot be bound or missing evidence. What nothing clears ends the command with its
  own exit, in the decision's order. At the operator's terminal each of these classes has its prompt (above); an agent
  session is never prompted.

  **Install records.** The lane writes no record itself and takes no verdict from its caller: no command turns a caller's
  statement into a receipt. After the binder reports a verified, published tree, and only then (a refusal, a failed
  materialisation, `--dry-run` and `--package-lock-only` audit and record nothing), the lane asks today's auditor to audit,
  by its ordinary path (`package-audit <name>@<version> --gate install`, stdin closed, no consent carried, under the gate's
  leash), each **named root** that the decision left eligible and that the published tree holds (a root the tree does not
  hold, deselected by `--omit` or a platform, is not audited). That audit records, or does not, by its own evidence and its
  own rules, exactly as today's gate does for a named install: `install.auto_allow=false` writes no clean receipt; a Socket
  reading that was not made is recorded as today's reasons say (`socket_out_of_scope`), and a Socket reading switched off is a
  WARN that records nothing; a tolerance applies with today's own predicate (`WARN_TOLERATED`); a root a followed authority
  clears is not audited, and a followed pass would carry a token the export never takes. The decision's eligibility
  (`records` in the report) is a filter, necessary and not sufficient: a named root, with its own complete advisory reading,
  nothing at high or above in the bytes it carries (a bundled member's included, introduced or already present) and a clear
  Socket result. Never audited for a record: an introduced artifact nobody named (a bare install, update, ci, dedupe
  or prune names no root), a root cleared by a local approval, a followed grant or a followed install allowance, one that
  passed only because its advisories were already present, anything after missing evidence, a block override or the one-shot
  route. At most 16 roots are audited per command; the lane reads back what the store holds and says what was recorded.
  **Closure confirmations (unnamed dependencies).** An answer `[y]` or `[a]` at the adverse-advisory or the wait prompt is for
  every artifact the prompt lists. For a dependency the command did not name, the prompt says first that the answer is
  shared when given with configured [install peers](safe-run.md#install-peers). This covers only the listed advisories or that
  wait on an unnamed dependency, never installation by name. The separate GPG export uses the post-install record.
  After a verified, published tree (never for `--package-lock-only`,
  a dry run, a refusal or a failed install; never after confirmed missing evidence or a block or
  malice override in the same command), each such dependency whose advisories at high or above were all shown at the prompt,
  and that relies on no followed authority, is recorded through `safe audit record-installed` (`CLOSURE_TTY_OVERRIDE`, the
  operator terminal only) as `closure_confirmed["npm:<name>@<version>"]` in `install-known.json`: the advisory identifiers
  shown, and whether the wait was answered. A bundled member is recorded under its covering artifact. An earlier entry under the
  same key is merged only when it is exactly what `record-installed` writes; any other is replaced by this answer alone (one fixed
  line says so), and the removal of `lane-revoke` keeps only such an entry, and only while the operator's own approval clears the artifact. The record is
  never a receipt, a host-allow pin or an install allowance, and no other command reads it as one. A dependency whose
  identifier or count is outside the record's grammar (at most 64 advisories) gets no record: the answer stands for this
  command, the line after the publication says why, and the command is unchanged. The line for each record says what was
  recorded (`recorded your confirmation of <name>@<version> (<what>) for followers' project installs only`) or that it could
  not be (`the answer stays local`). With the lane switched off (`install.project_lane` is `false`), the export carries no closure confirmation. The local
  record is kept by `lane-revoke` while the operator's own approval of that exact artifact still clears everything adverse on
  it, and removed when it does not (malice, a blocking advisory, an uncleared signal): it only ever removes. Limits: an
  advisory published after the answer is not covered (the origin keeps passing on its local approval without a question; a
  follower stops and asks its own operator); a follower on 1.77 or older ignores the member and keeps refusing; an install of
  that artifact by name is covered neither in the follower's lane nor at today's gate; and the record enters the statement
  the next time the operator signs one.
  **Revocation:** when the decision establishes adverse evidence on an artifact (malice, a blocking or adverse advisory, a
  Socket finding, a young version), the exact identity the evidence is on and the artifact whose bytes carry it (a bundled
  member's covering artifact) are sent to `safe audit lane-revoke`, bound to the exact version and the default registry
  source. A receipt that states clean evidence (`GO`, which the timeout fallback reads as clean evidence) is always removed
  when evidence on its artifact is adverse, whoever clears it; a receipt that records the operator's own decision
  (`WARN_TTY_OVERRIDE`, `GO_SOCKET_DECLINED`, `GO_PENDING_CONFIRMED`, `WARN_TOLERATED`) is kept while every adverse signal on
  that exact artifact and the bytes it covers is an adverse advisory, an adverse Socket outcome or a cooldown wait that the
  operator's own local approval or tolerance clears (it is judged for the one artifact: another version of the same package
  that nothing clears stops the command and does not count against the approved one), and is removed on malice, a blocking
  advisory, a signal nothing clears or one only a followed authority clears. (If a confirmation receipt is later overwritten by a clean `GO` install and the artifact turns adverse
  again while the local approval still stands, the `GO` receipt is removed and nothing re-writes a confirmation receipt
  without a terminal; that case is tracked separately.) `lane-revoke` is a local operation that only removes: it never audits,
  never reaches the network and cannot create, promote or refresh a receipt (it deletes through the function today's audit
  uses when its evidence supersedes one); it has no limit on the number of receipts, and operator approvals are not receipts
  and are untouched. It runs whatever the command's end (a refusal, a dry run). The audits that can WRITE (the ordinary audit of a named root) run only after a verified
  publication, for the named roots the binder reported present among the direct packages of the tree it published
  (`verification.present_direct`; the lane does not look at the tree again), at most 16 per command. With `install.cooldown_days`
  set, a root is submitted only on an exact reading of its publish time; with the cooldown off (0) it is as eligible as today's
  gate makes it. The lane compares the receipt before and after and says whether the audit wrote, left unchanged or removed
  it, and a block or an adverse result the audit sees on a root that was just installed is printed as a finding of its own
  (`FINDING: <package> is installed, and today's audit now reports a BLOCK`), the command's exit unchanged. The signed export
  takes the receipts as it takes today's. The signed export takes the receipts as it takes today's. A named root whose outcome the
  operator confirmed at a terminal is the third eligible kind and comes with the operator terminal.

  **Socket.** Socket scores, in one call for up to 1,024 of them, the public artifacts the command introduces or names and that
  have no score in the cache. The call goes through the auditor beside safe's dispatcher
  (`package-audit --evidence-only`), and each score goes into the cache the other commands read. An artifact of a private
  origin is never asked about. A named operand is tied to its direct occurrence in the projected lockfile (npm resolves
  `pkg@1.0.0+build.1` to `1.0.0`); one that cannot be tied is a coverage gap of the command, not a Socket state (102: nothing is
  published; an established block still decides 104 first).
  What Socket says informs. The report counts the scores and names up to five findings, the worst first, each with its page on
  socket.dev. A score that is missing (Socket has not read the version, a rate limit, an outage, an answer that is not whole, a
  deadline that passed) is one line and holds nothing back. **Known malware is the exception:** an artifact with Socket's `malware` alert is
  malice (104), whether this call found it or the cache already held it for any public artifact of the target graph, bundled members included. Socket's
  other critical alerts are findings: a suspicion of a model or of a heuristic is not proof.
  The auditor takes the Socket tool from the operator's tool configuration (`tools.json`, then the standard install directories),
  never from `PATH`. Its answer is one document with no member repeated at any level, and exactly one consistent row for each
  artifact asked about; a row that is not counts as a missing score, and never as a clear one. A call may take 90 seconds, and
  120 for the cache reading; `SAFE_INSTALL_TIMEOUT_SECONDS` can lengthen both, never shorten them. A named root's own advisories gate only when the command introduces them.
  **Bundled entries are held to the tarball (ticket 2601).** A lockfile entry with `inBundle: true` and no location of its own
  says what a package carries in its tarball. npm unpacks the tarball without comparing the two, while the advisories, the
  blocklist, the Socket cache and the scan all go by the entry, so an entry that names another version than the tarball's would
  hide what is installed. (The binder's check of the installed tree refuses such a tree too, once npm has unpacked it in staging and
  with no word of the tarball; a `--package-lock-only` command installs no tree to check.) For every package of the judged lockfile that covers such an entry, introduced or already there, the
  lane has its npm fetch the tarball (`npm pack name@version`, scripts off, one at a time, into its scratch directory), and
  safe compares the tarball's bytes with the lockfile's integrity, then the `name` and `version` of the
  `package.json` at each entry's place, nested ones included, with the entry. An entry the tarball does not hold as stated
  (`bundled_identity_mismatch`), one with no `package.json` there (`bundled_manifest_missing`) or one that cannot be read
  (`bundled_manifest_unusable`), and a package whose registry serves other bytes than the lockfile's integrity
  (`bundled_parent_mismatch`), is a graph the lane cannot bind: 102, naming the entry and what the tarball holds. A tarball npm
  did not deliver, or one past the bounds (1 GiB, or 4 GiB unpacked), is missing evidence: 102, or the operator's confirmation
  for that command. The reading comes after the early decision, as the publish times do, so an established block ends the command
  before any tarball is fetched, and a decision that is clear on a reading that was not made is refused. A private name is asked
  of no registry unless its entry is on its registered origin. A lockfile with no bundled entry starts no npm for it. Held with
  npm's own `pack` by case G1 of `tests/live/project_lane_private_origins.sh`, and case by case by `internal/projectlane/bundles_test.go`.
  Limits: what a tarball holds and the lockfile does not list is not reported, and the comparison covers the name and version, not
  the other files of a bundled package, which are the ones the covering package's publisher put there.
  A lockfile entry the frozen installation does not build (one nothing in the manifest needs) is caught by the
  binder's tree verification before anything is published, and the refusal says to run `npm install` first.
  The exception is the entry npm itself writes with `extraneous: true`: when an optional peer conflicts with a
  version the graph already holds, npm's projection writes the peer it resolved, and what only that peer needs,
  flagged so, and a frozen installation installs neither (a project with jest 30 and `webpack-cli` has two,
  `js-yaml` 5 and `argparse` 3). The verifier excuses the absence of an entry that carries the flag **and** that
  no dependency of the root or of a workspace member reaches other than through optional peers, computed from the
  judged lockfile alone; the flag alone excuses nothing, and neither does being unreachable without the flag (the
  stale lockfile above). Such an entry is still judged like every entry of the graph (evidence, the cooldown, the
  decision), so a finding on it stops the command although npm will not install it; the published lockfile
  carries it as npm wrote it. When the lockfile holds the artifact a finding names only in such entries, the line
  of the finding says it, at the refusal and at the operator's prompt: `(the lockfile holds it only in extraneous
  entries, which npm will not install; the lane judges every entry)`. A single other entry of the same version
  takes the note away. The note changes no answer and no exit status.
  npm's `prune` writes its lockfile in every case where one exists. Every npm run whose output the lane reads
  (the frozen check, the projections) carries its own heading, no colour and a log level that shows errors
  (the selected npm must define them), so the caller's presentation settings cannot hide npm's error; when no
  error line can be read the cleaned end of npm's output is shown and the final line says so. An option before
  the verb refuses before npm is asked about the token (safe's and npm's readings of which word is the command
  can differ there). The lane substitutes a canonical verb only when the selected npm itself
  resolves the caller's token to it: a token the gate's conservative classifier takes for one of the
  lane's verbs and npm does not resolve (`clean`, `install-c`, an ambiguous prefix) is left to npm
  (today's gate, which delegates it for npm's own rejection); the lane
  does nothing with the project and refuses nothing in npm's place. That holds only for a token npm
  resolves to no command: a token npm resolves to another command than safe's table does refuses (the
  table does not match that npm, and nothing says npm would reject the command; none does on the npm
  the table was taken from). `ci`: no projection; the plan is the lockfile on disk, checked against the manifest by npm's own
  frozen check (`npm ci --dry-run` in the scratch copy: whatever npm refuses, a lockfile out of step with
  the manifest, a missing one, a platform error, is npm's own error: npm's code and message, taken from
  wherever they are in its output, are shown without its log noise or usage text, the exit status is
  npm's, and the final line says only that npm's own frozen check failed, with npm's code), judged against the baseline (a lockfile
  on disk identical to the committed or to a recorded one introduces nothing, so its advisories are
  reported and never gate; any other is judged against the committed one, else empty). Malice is read over
  the WHOLE graph every time (blocklist by name, known-malware records), entries the command would not
  materialise included, and every entry must be bound; the advisory request therefore covers every
  identity of the lockfile. The binder then runs one frozen `npm ci` in staging, verifies the tree and
  publishes it, replacing an existing tree. `ci` says how many entries of the lockfile it checked for malice
  (or only submitted for the check, when some identities could not be read completely), which baseline it
  used, and how many advisories are already present, with their severities. `ci
  --package-lock-only` refuses (npm does not define it), and so does `prune --package-lock-only` (the
  lockfile-only caller mode belongs to `install`, `update` and `dedupe`); `--dry-run` decides, reports and writes nothing.
  A clear `ci` records its lockfile as judged, like the other verbs. `dedupe` and `prune` name no
  packages (that refuses). Their one-shot route is today's gate, as for `install` and `ci`: an established shape the lane cannot
  judge, a confirmed command, a project the operator put on the one-shot lane and the switched-off lane send them there. It scans
  the project and starts npm, and does not judge what the command introduces (held by
  `case_project_lane_routing_ci_dedupe_and_prune_follow_the_routing_rule` and
  `case_project_lane_oneshot_dedupe_and_prune_go_to_the_ordinary_gate`).
  **Condition of the default:** the host's npm configuration (the operator's user and global
  configuration, the environment) must be one the lane supports (the canonical public registry, no
  install strategy other than hoisted, no workspaces, no cache or log destination
  inside a project, and so on). An ordinary npm setting the lane cannot carry **refuses, naming the setting**, when a
  variable or the command line sets it; from the committed `.npmrc` or from the user or global configuration it is one more
  established shape, which takes the one-shot route below.
  **Options.** What the command line may say beside the packages: the `--save…` options, `--omit`, `--include` and npm's older
  words for them (`--production`, `--only=prod`, `--no-optional`), `--os`, `--cpu`, `--libc`, `--legacy-peer-deps`,
  `--strict-peer-deps`, `--force`, `--prefer-offline`, `--prefer-online`, `--prefer-dedupe`, `--install-links`, `--bin-links`,
  `--engine-strict`, `--foreground-scripts`, `--format-package-lock`, `--lockfile-version` (2 or 3), `--registry`, `--tag`, the
  `--fetch-…` options, `--maxsockets`, `--progress`, `--color`, `--yes`, the log level (`--loglevel`, `--silent`, `--quiet`,
  `--verbose`, `-d`), `--ignore-scripts`, `--audit`, `--fund`, the workspace selection, `--package-lock-only` and `--dry-run`. A
  switch may be written with `=true` or `=false`, before the verb as well, and `--` may stand before the packages. `npm update`
  takes the names of packages. The plan and the frozen install both get what changes the tree; only the install gets the log
  level. With `legacy-peer-deps` the check of the tree reads no peer dependency, as npm does.
  **Which project.** The one npm works on: the directory of `--prefix` or `-C`; without one, the nearest directory up with a
  `package.json` or a `node_modules`, and the workspace root above it when it is a member there, for that member
  (`-w <member>`). `--no-workspaces` in a member keeps the command to that member alone.
  **The checks.** The caller's arguments and environment, special files, the admission of the project's
  `.npmrc`, manifest and lockfile (a lockfile with ANY unsafe finding refuses whatever else it holds,
  committed or not: a key outside the tree, a link leaving the project, an identity that cannot stand in a
  URL; every reason of every entry is reported, a link target is judged on the path it resolves to on the
  filesystem, and none of this depends on the declared lockfile version; a lockfile that declares version 2
  or 3 and has no package map cannot be decoded: 102), the
  private-registry stores (read the strict way; every registered scope must map to its registered origin) and,
  when the project's `.npmrc` was admitted, the effective npm configuration, the
  capability and parser probes and the guards of the lane's own invocation. A refusal from any of them ends
  the command. A cause that is only *unsupported* is accumulated with its own text and its own source
  files. **One decision after all of them:** the **one-shot route** is for an *established project shape*
  only: every file a cause comes from (`package.json`, `package-lock.json` or `.npmrc`) is committed at the head of the project's git work tree and byte for byte what is on
  disk (the bounded git reader). The causes: a *recognised legacy* lockfile (version 1, or no version declared
  with the legacy dependency map and no package map; any other version is refused), lockfile entries the
  lane cannot bind (a source that is not a registry package, no integrity, another host, an in-project
  link that is not a workspace member's, an entry with its own shrinkwrap), committed dependencies or overrides that are not registry
  packages (an alias on an installed lockfile entry that names a registry package is one: see Admission below) and a committed `.npmrc` setting outside the allow-list. With an admitted `.npmrc` the decision
  is taken after every configuration probe (effective, parity, frozen, platform selection) has refused
  nothing. **A few shapes are found before that decision** and take the same route when `package.json`, `package-lock.json`
  and the file they come from are committed and unchanged: an `npm-shrinkwrap.json`, a lockfile version npm does not define,
  `dedupe` or `prune` without a lockfile, a workspace pattern the lane does not read, a workspace root under another
  workspace root (the manifest above is held to the same rule), and an npm without the capabilities the lane needs, which
  says nothing about the project and is no word of the command. Capability metadata that is
  malformed (a version that is not a semantic version, definitions that are not a map of options) is a
  failed probe: a refusal. When the project's `.npmrc` was not admitted no npm of the lane reads that project: the decision
  is taken at once and today's gate applies its own checks. The command then goes to today's gate as
  it runs on its own, after ONE stderr line `safe: project lane: npm <verb> [lane: one-shot, <reason>]
  — the closure is not judged on this route`; the lane ran in a subshell, so nothing it set, exported or
  trapped reaches the delegate (the lane's parent acts only on its exit status, one reserved value of which,
  253, means "hand this command to today's gate"). The `install-test` families (`install-test`,
  `install-ci-test`, their aliases and prefixes: `it`, `cit`, `sit`, ...) are classified apart from
  `install` and `ci` and always take the one-shot route, with the reason "its test phase runs project code".
  **Refusals** (`safe: BLOCKED npm <verb> [lane: project] — … ; details: safe explain`, one final line
  naming the cause and the way out; none suggests turning the lane off): a command-line or environment
  setting (the environment variables `PREFIX` and `DESTDIR`, which select where npm's configuration loader
  reads its files from, refuse by name before the environment is replaced); an npm configuration the lane
  cannot carry, global mode set by configuration included; a failed guard; the same shapes when one of the
  files they come from exists only in uncommitted changes (mixed causes included) or the project is not in
  a git work tree; an unsupported option; a workspace selection or a workspace shape the lane does not carry, and a
  command run from a member of a workspace root above it, or under an ancestor
  `package.json` the lane cannot read as npm would ([architecture](architecture.md#workspaces-in-the-project-lane));
  a launcher the lane cannot follow; a failed probe;
  `npm ci --package-lock-only`; and naming packages to `ci`, `dedupe` or `prune`. **Not the lane's**: a global command ([what it brings with it is
  judged apart](install-wrappers.md#what-a-global-package-brings-with-it)), which is only a command whose
  arguments say so in the plain form (`-g` or `--global`, with no value; no npm run decides the route, and
  any other spelling that selects or negates global mode, `--global=…`, a separate boolean value,
  `--no-global`, `--location…`, refuses with the plain form as the way out), `npm exec`, `npm uninstall`, every other verb and every other manager.
  `mise exec -- npm <lane command>` goes through the lane like the command typed
  in the project: mise starts npm's gate in its own environment. A plain-form
  global command, an inner command that is not a lane command (`npm view`,
  `npm install-test`, `npm uninstall`) and every other tool mise wraps behave
  exactly as without the lane.
  `--dry-run` runs the decision
  and the report and writes nothing. `--package-lock-only` judges as usual, then
  publishes the judged `package.json` and `package-lock.json` (the binder's
  files-only mode: the same checks on the live inputs, the same atomic exchange of
  each file, no staged tree, no tree exchange, no install command) and installs
  nothing. Spec: Safe Lanes slice 1.
  **The report document** (ticket 1639): one document per command, written once, by ONE path every end the lane handles goes through
  (the lock is released, the scan runs when a publication was verified, the document is written, the scratch is removed). A document is
  written from the moment the decision is VALIDATED (before the receipts the decision supersedes are revoked) for every end after it: a
  pass (a lockfile-only one included), a dry run, a refusal, a declined prompt, an answer that could not be read, a failed installation,
  and a command ended by INT, TERM or HUP. It is NOT written for a command that ended before its decision was validated (a refusal by a
  guard or a configuration, a hand-over to today's gate, a signal before then), for one killed outright (SIGKILL, a power cut), or when the
  writer cannot write (one line says so). **What a signal does**: before the decision is validated it ends the command, with no document;
  while the binder runs it is forwarded to the binder (the deferral that protects the binder ends when the binder returns, after the
  install records of a publication are written, and a signal that came in meanwhile and that the binder did not carry ends the command
  then); from there to the scan it ends the command at once, with a document saying `interrupted` (no scan, the write bounded to two
  seconds); during the scan it stops the scan and every process of it, the scan is recorded as not completed because it was interrupted,
  and the command ends with the signal's status (the write bounded to two seconds there too); and **the command's status is settled when
  the document's writing starts**: a signal that arrives during the writing or the scratch removal changes neither the document nor the
  process. The process always ends with the status the document holds. A signal that ends the command AFTER a verified publication says
  so in one line (`safe: project lane: interrupted after publication: the judged tree, package.json and package-lock.json are in the
  project`, or its lockfile-only wording): the status is the signal's, and the project holds what was judged. The gate never creates, names, reads, lists or removes the reports directory (a lane lint rule): an unusable one
  gates nothing, a clean install still exits 0 with one line and a refusal keeps its status and its last line. The
  writer (`BuildReportDocument`, `internal/projectlane`) builds the document from the pieces the run left (the decision report, the binder's result, the prompts, the
  scripts, the scan's summary, the digests of the judged lockfiles) and from nothing else, establishes its directories itself and writes
  `<data>/project-lane/reports/<key>/<UTC time to the microsecond>-<pid>-<random>.json`, where `<key>` is the digest of the project's
  physical path (the key is the directory's name and is no member of any document). The data directory is opened by the path it is given,
  as the other stores open their root; the no-link chain starts below it: each directory under it is opened one name at a time, never
  through a link, owned by the user and closed to others (0700). The file is created 0600, synced and renamed into place without
  replacing anything; the names sort in the order of the writes (a write is stamped after the newest report of the project), so the 51st
  write removes the oldest, and **a writer never removes its own file**. The last 50 of a project are kept: only regular files of the
  report's own name and owned by the user, by name below the held project directory, never through a link, never outside the project's
  directory; a pruning that fails is one line. A document is never cut short: past 8 MiB (measured: a command that introduces 1000
  packages, each with an advisory, a cooldown wait and scripts, is 607 KB) it is not written and one line says so. Every failure to write,
  a missing writer or an unreadable decision piece included, is one line before the lane's own last line and never changes the status.
  A piece of the run that could not be read is named in `pieces_unread` (`graph`, `judged`, `binder`, `scripts`, `scan`), and what came from
  it is null or `unreadable`, never a value that looks like a reading (`entries` is null, not 0, when the graph was lost). A document whose
  year is 9999 is not treated.
  Members (schema 1): `schema_version`, `written_at` (UTC), `safe_version`, `command` (`verb`, `dry_run`, `package_lock_only`; the
  arguments are not kept), `end` (one of `published`, `published_lockfile`, `unchanged` (the tree in place was already the judged one),
  `dry_run`, `refused`, `declined`, `unread_answer`,
  `stopped`, `bind_refused`, `install_failed`, `verification_failed`, `inputs_changed`, `interrupted`, `publication_failed`,
  `install_unsettled`, `bind_unreadable`; `interrupted` is also a signal that came in after the publication, while the
  scripts were read), `status` (the command's PUBLIC status, the reserved statuses already normalised; an end that
  reads as a pass, `published`, `published_lockfile`, `unchanged` or `dry_run`, exists only with status 0, and every other end only with a status
  that is not 0: a dry run that ends in a refusal is `refused`), `passed` (true only for a publication or an unchanged tree, with status 0), `lockfiles` (the
  digests of the judged target and of the baseline, taken from the pieces the decision was made from while the lane held them),
  `decision` (the baseline source, the outcome, each class of the decision table and what it came to, `entries`, the differential as
  identities — added, removed and changed with their versions, and what was introduced with name, version, the host its bytes come
  from and, for a bundled member, the artifact (`covered_by`) whose tarball supplies them; the dropped artifacts are counted — or counts only
  for `ci`, the advisories fixed, already present with whether the exposure changed and the count by severity,
  and introduced, the malice facts, the missing evidence per cause with a count and the first identities, the cooldown with each wait
  and waiver, their dates and the advisories they remediate, and the number of versions whose publish time was not asked for (`skipped`:
  an established block ended the command first; not judged, not missing), the Socket outcome of each named root and each finding on another introduced artifact, how many introduced artifacts have no Socket result, the artifacts the evidence is on, and the counts of what a grammar
  left out), `prompts` (one entry per class the operator was asked about, the typed malice override and the missing-evidence
  confirmation included, and how it ended: accepted, declined or unread), `binder`, `scripts` (one reading, the whole list: the packages
  with install-time scripts by identity and closed event; no path), `scan` (what the command said of the project scan: the summary of the last one, `earlier`, when
  it began (`read_at`) and whether the lockfile it read is still the project's; or `not_completed` with its reason, `started` when
  the first one runs since this command; not its full result: `safe audit repo-audit .` shows the detail). `decision.refused` holds the versions that can take the place of a refused one (below). Every string is a member of a closed list or
  has passed a grammar (an identity the lane admitted is an identity the document keeps); what does not is counted in an `*_other`
  member and never kept. No text of npm, of the scanner, of a registry or of the environment is in it, and a source is shown as its host
  alone, never as a location.
  **The versions that pass** (ticket 1502): when a command is refused because of a version (inside the cooldown, a critical or high
  advisory it introduces, malice on that version), the lane judges the other versions of that package by the same rules and prints, before
  the last line, those that pass: at most five, the newest first, each with its publish date, why it passes, whether it crosses a major
  version and the exact command that asks for it. The last line names the command to run. An agent runs it without the operator. When no
  version passes, the first that will and its date take the place of the table. Four lines say what to do about a major version, only when
  one is proposed. Nothing older than the version the project has is proposed, no prerelease unless one was refused, no version its author
  deprecated or withdrew. A package that the project does not name is said to come with the ones that bring it, and with the version of
  those that was without it, when the project had one: npm, pnpm and Yarn have no command that sets the version of such a package. The
  table costs one request to the registry for each refused package and one advisory reading, after the refusal only; it asks nothing of
  Socket but its cache. It has 45 seconds, and a registry that does not answer costs the table alone. A version of the table is
  judged alone: the command that asks for it is judged again, with what it brings.
  **The project scan is a report, and no command waits for it** (tickets 1639 and 2328). It decides nothing: what a command introduces is
  judged without it, and its findings never change an exit status. After a publication (a lockfile-only one included; not after a
  refusal, a dry run, a build whose lockfile did not change or a hand-over to today's gate, which runs its own), once the project's lock
  is released, the command prints one line with what is known: when the last scan of the project was, its critical findings by ecosystem
  (npm included, and those the scan could not attribute), whether the lockfile changed since, and `detail: safe audit repo-audit .`. The
  first command after a scan also says which scanners did not give their whole coverage, by the producer's own rule (a scanner whose
  status is neither `ok` nor, on an ecosystem audit row, `covered` — an enclosing workspace root's `ok` audit covers that member — is a
  gap; no note is read), for example `scanner coverage: osv-scanner partial, syft skipped; that coverage is missing`, or that the
  coverage could not be read, and how many private entries were left out.
  A project is scanned **at most once a day**. When the last complete scan (no scanner failed) began more than 24 hours ago, an earlier
  command's or a `safe audit repo-audit` the operator ran on that directory, the command starts a new one and ends. The scan
  (`safe audit repo-audit . --deps-only`, the auditor beside the gate, never one an environment variable names) then runs on its own:
  its own session without a terminal, the lowest priority, 30 minutes at most, one at a time for a project. Neither the end of the
  command nor a closed terminal ends it. It writes `<data>/project-lane/scans/<key>.json` and nothing else, with the same `<key>` as the
  reports, and the next command says what it found. Its record says that it did not complete from the moment it starts, so one that was
  killed is known: the next command says so with a fixed reason (it failed, left no readable result, ran past its bound, was
  interrupted), `safe status` lists the projects whose last scan did not complete, and a command tries again after an hour. The record of
  a project without a command for 30 days is removed. Nothing the scanner wrote is printed. What it reads is the project as it is when it
  runs, or a copy of its lockfiles and manifests without the packages whose names no public service may have (`scans/<key>.tree`, removed
  when it ends).
  **The baseline** is what the differential is taken against, and what decides which
  advisories are "already present" and never gate. It is the lockfile committed at the
  head of the project's git work tree, or one safe itself judged clear and recorded (below);
  the report says how many entries added on disk (and still in the judged target) were judged as introduced and
  `safe: project lane: baseline: …` names which baseline was used: committed, recorded or
  empty. With no lockfile on disk and nothing established the baseline is empty and the whole
  resolved graph is introduced. A *committed* lockfile that exists but cannot be read or
  decoded is missing evidence (exit 102), never an empty baseline; a recorded one that cannot
  be trusted is ignored. A project outside a git work tree has only the recorded baselines, or
  none. **The recorded baselines.** safe keeps, per canonical project path, the lockfiles it
  judged clear on complete evidence, each under its own digest:
  `project-lane/state/project-baseline/<sha256 of the project path>/<lockfile name>/<sha256
  of the bytes>` in safe's data directory, outside the project. A record is the lockfile's
  bytes. At most 16 records are kept per project and name: when one is written the older ones
  (by modification time, the entry being written counted so the bound holds) are pruned, best
  effort; a pruning that fails or goes wrong is not an error and only makes more be judged. A lockfile is recorded right
  after a decision that is clear on complete evidence and **before** the binder runs, full
  or files-only; if it cannot be recorded the command refuses (102, "cannot be recorded")
  and nothing is published. A dry run, a refusal and a command with missing evidence record
  nothing; recording a lockfile that is already recorded only refreshes its time. A record is
  trusted only when the bytes read hash to the digest it is stored under and it is a regular
  file of mode exactly `0600` owned by the user; anything else (corrupted, truncated, linked,
  another mode) is **ignored**, named once on stderr as an ignored record, and never an error:
  ignoring a record only makes more of the graph be judged. The directories of the chain
  belong to the user, are not writable by group or others and are never links, and are held by
  descriptor. Whether a publication completed does not matter to the baseline: if it did, the
  lockfile on disk is the recorded one; if it did not, the lockfile on disk is still the
  previous one, which is recorded or committed too. A recorded lockfile is a baseline whenever
  and however it comes to be on disk: restoring a judged lockfile by hand is the same as
  checking out an old commit. Two path names for one directory are two stores, and a missing
  record only makes more be judged.
  **The rule of choice.** The committed lockfile is read first, with three outcomes (below);
  a present one must decode (it does not: missing evidence, 102, whatever the lockfile on
  disk holds). The lockfile on disk is the baseline (`committed`) when it is byte-identical to
  the committed one, or (`recorded`) when its digest names a trusted record. Otherwise the
  baseline is the committed lockfile, else empty, and the entries the lockfile on disk adds are
  introduced. **A record is a baseline only when the lockfile on disk is byte-identical to it:**
  nothing falls back to "the most recent record", because that could be a plan judged clear whose
  installation failed, and an advisory disclosed in between would count as already present on a
  package the project never carried. The cost, accepted: in a project with no committed lockfile
  a lockfile edited by hand is judged whole. A record that cannot be trusted is ignored (named
  once: it is no match, and the baseline used instead is said).
  **The committed lockfile** is read with three outcomes: present, *established absent*
  (no git work tree, an unborn branch, or no `package-lock.json` in the head commit's tree)
  and unreadable (102: a git that cannot be bound to local reads, a repository that cannot be
  probed or that git does not select where the `.git` is, a `HEAD` that does not name a commit,
  a reference whose lookup fails, a missing or corrupt commit, tree or blob, a blob whose hash
  is not its name, a tree entry that is not a regular file). The lane **requires a git that can
  disable lazy fetches** (git 2.45.0 or newer; 2.44.0 lacks the option; the lane does not trust the version alone: every
  git call passes `--no-lazy-fetch`, and a probe with that very invocation, on a command that
  cannot fetch, must succeed, else the committed lockfile is unreadable). The workspace probe
  uses the same bounded invocation. git discovers the repository once, from the project
  directory, in one git process, and every later command names that git directory and work
  tree explicitly; every path handed to git is literal (`--literal-pathspecs`), the project's
  directory must come back as exactly one NUL-delimited entry of the path asked for, and the
  raw tree reader validates the mode and the framing of every entry it walks and refuses a
  tree it could not read whole (never an absence). A project path with a newline in it cannot
  be captured exactly by the shell and refuses before anything is opened. None of the
  caller's `GIT_*` variables reaches git; replacement objects are disabled. Reference absence is
  decided by git's own `show-ref --exists` (missing is distinct from a failed lookup). The raw
  tree-entry mode is read from the raw tree (git shows `100664` as `100644`): accepted are
  `100644`, `100664` and `100755`; `120000`, `160000` and anything else are unreadable. Object
  identifiers along the tree path are not re-verified (whoever can forge an object in the
  repository can also make a commit, which is a baseline by ruling). Only an established absence
  lets the empty baseline apply. Every lockfile on disk, the baseline or not,
  gets the binding and link checks and the binder's own lockfile admission (every key a chain
  of package segments inside the tree, no link entry but a workspace member's, whether or not anything references it)
  before npm uses it. No private-registry name goes to the public advisory service: the matcher
  runs, case-folded for the purpose of refusing only (no grant is widened), over the evidence
  request itself, the baseline side included, and every identity in it must have an exact
  version (a bundled member's included).
  **The project's own `.npmrc`** is read by safe, as text, before any npm runs in
  the project's context (a special file or a link there refuses first). It is
  admitted against a short allow-list, and anything else refuses naming the
  setting (never its value): `save-exact`, `engine-strict`, `fund`, `audit`
  and `progress` (`true` or `false`), `save-prefix` (`^`, `~` or
  empty), `loglevel` (npm's levels), `registry` (exactly
  `https://registry.npmjs.org/`, or the same without its trailing slash, `https://registry.npmjs.org`:
  npm adds the slash, and the lane treats the two as one registry in every later comparison; nothing
  else that resembles it, not another host, path, port, scheme or userinfo) and `@scope:registry` (either value, or the registered origin of a scope
  registered as private, with or without one trailing slash). The reader takes the ini subset npm writes (one
  `key=value` per line, `;` and `#` comments, blank lines): a section,
  interpolation (`${`), a continuation, a quote or an inline comment, a repeated
  setting, a byte-order mark or a line it cannot parse refuses. Not admitted, among
  others: cache, logs, prefix, location, global, any other registry, authentication,
  proxy and certificate settings, script and git settings, release-age settings,
  workspaces, and the package-lock and dry-run switches.
  **One runtime, one environment.** The lane resolves, once and in the project's
  context, the npm the gate's delegate would run there (behind a version manager's
  shim, the real manager is asked, `mise which npm`). Two forms are supported and
  anything else refuses: (a) the launcher a version manager names, inside its own
  installation directory with its Node beside it, **executed as it is** in every phase (it
  picks its own Node, so the npm that runs is the one the manager chose), the
  sibling Node serving only the lane's own Node runs (probes); (b) npm's own CLI
  file, or a link to it, run by the Node beside the link. Behind a shim (ticket 2883),
  what the `PATH` entry where the shim was found decides is decided before the manager
  is asked: the entry must be absolute (an empty or relative `PATH` entry resolves in
  the project), hold no `..` component (through a link, the directory `..` names is not
  the one the spelling shows), and end in `shims` (trailing slashes ignored); the
  `installs` directory beside it, canonicalized, establishes the manager's installation
  directory from the caller's `PATH` alone, without reading any environment variable
  or project file (a linked `shims`, `installs` or data directory works). The manager
  the gate asks is the first `mise` on the caller's `PATH` that is not safe's wrapper,
  and it must have been found through an absolute entry (ticket 2888): with an empty, `.`
  or relative entry before the manager's directory, that `mise` is the project's own
  file, which the caller's shim, bound to its manager, would never have started (an
  empty entry is the current directory wherever it stands, the last one included, and
  so is an empty `PATH`: the lookup reads every entry as a shell does). It
  refuses before anything runs (`a version manager found through a relative PATH entry
  (mise)`, the same in `safe doctor` and in the configuration audit below; a command the
  gate lets through to a delegate behind the shim refuses with exit 100); the way out
  is to put the manager's directory on `PATH` as an absolute entry before any empty or
  relative one, or to drop that entry. The rule is the same wherever safe itself looks
  the manager up by name: the `mise` wrapper's dispatch for a shim of a tool the gate
  does not gate (`node`, say) refuses with one line and exit 100; `safe run`, when no
  real runner is linked and it would ask the manager for one, refuses with exit 100
  (`safe run status` says the runner was not asked of mise); and the auditor never
  starts that file: the private-registry lane's question to the npm or go behind a
  shim asks (19) with this reason instead of "rerun install.sh", and `safe audit
  tools-report`, which `safe doctor` and `safe status` read, names the tools it did
  not look up (`manager_on_relative_path`, `NOT LOOKED UP`). The manager's
  answer must be an executable regular file whose canonical directory, canonical file
  target, sibling `node` target, and `lib/node_modules/npm` directory all lie strictly
  inside that installation directory, and the lane executes the launcher at its
  canonical directory, never at the spelling the manager gave. What stands inside the
  installation directory is taken as the operator's: the checks hold where the files
  are, not what they contain. Any other answer — a `path:` target in a trusted project
  file, a `..` or symlink escape, an ambient `MISE_*` redirection outside the
  installations, a `mise link` to a directory outside the installations — and any other
  entry — `shims` and `installs` not side by side, a `shims` directory under another
  name, an entry spelled with `..` — refuses through the existing unsupported-launcher
  refusal (shared by the project lane and `safe doctor`). Three ways out hold for every command: keep `shims` and `installs`
  together under one data directory, use a Node installation the manager manages, or
  put the Node installation's `bin` directly on `PATH`. `safe run one-shot-project add`
  and `install.project_lane: false` lead out for every command of the lane.
  **Limit:** the manager runs what a project's configuration tells it to (`[env]
  _.source`, Tera `exec(...)` in `[env]`, `[tools]` or `[vars]`) before it answers, in
  a project it trusts (mise ties its default non-paranoid trust to the file's path, not
  its content, and a linked git worktree inherits the main checkout's trust), under an
  environment that tells it to trust (such as `MISE_YES=1`, which also leaves the
  project trusted afterwards, or `MISE_TRUSTED_CONFIG_PATHS`), or under one that names
  a project file as its global configuration (`MISE_GLOBAL_CONFIG_FILE`). The gate asks
  it as the caller's own shim would, with the caller's environment: in those cases a
  project's code still runs when an npm command goes through the gate. What this check
  holds is that the manager's answer is then run only inside the manager's installation
  directory. `safe doctor` says when the manager trusts wider than file by file (ticket
  2884): in its `environment:` section, one `NOT HELD` line when its `yes` setting is on
  (`MISE_YES` in the session, or its settings), and one that names every trusted path when
  its `trusted_config_paths` is not empty (`MISE_TRUSTED_CONFIG_PATHS` in the session, or its
  settings), each saying where it comes from (the line names 16 paths and counts the rest;
  `safe doctor --json` lists them all in `.environment.unheld.version_manager_trust`). A
  path is the manager's own string in the JSON, not one character removed or replaced; the
  line shows it as a JSON string whose DEL, C1, zero-width and direction characters are
  escapes too, so nothing of a path acts on the terminal.
  No path is judged for its width: a path that names one project still trusts a clone
  placed under it. The facts are the manager's own effective answer (`mise settings get
  yes`, `mise settings get trusted_config_paths`; a non-empty environment value wins over
  its configuration files, and `mise settings ls` does not show that); the session's two
  names only say where it comes from. The manager asked is the one the gate starts (found
  as above: one found through an empty or relative entry is not started), with the
  caller's environment and stdin closed, from `/` and never from the current directory,
  under a 5-second deadline. Measured with mise 2026.12.5
  (`tests/live/lane_manager_answer.sh`, which asserts the first two): these questions start
  no program of any project, trusted and tracked ones included, attempt no network
  connection, and write nothing in the manager's directories. A manager that fails, does
  not answer in time, or answers what cannot be read gives one `NOT READ` line with the
  reason, never silence and never "nothing is trusted"; so does a `mise` candidate on
  `PATH` that cannot be read to check whether it is safe's own wrapper (the line names
  that file, and nothing is started). No manager on `PATH`, no line. Not
  reported, on purpose: files trusted one by one (`mise trust`, each a decision of the
  operator's), a trusted file edited afterwards, a linked git worktree, and
  `MISE_GLOBAL_CONFIG_FILE`. The lines change no exit status, refusal or prompt.
  In a project the manager does not trust, the question runs nothing of the
  project and installs nothing, but it is not without effect (ticket 2888, measured with
  mise 2026.12.5 by `tests/live/lane_manager_answer.sh`): it writes a link to the
  project's configuration file under `tracked-configs/` in the manager's state directory
  (the record `mise prune` reads), and when that file names a version the installations
  do not settle (`lts`, `sub-…`, a `prefix:` no installation matches, a `github:` tool at
  `latest`) it looks the version list up over the network: `nodejs.org` for Node,
  `mise-versions.jdx.dev` then `api.github.com` for a GitHub tool. The caller's own shim
  does both, the same way, in the same project, with no gate involved: the gate adds
  neither. For `api.github.com` the manager takes the caller's GitHub token (measured: it
  names `GITHUB_TOKEN` as its source; its documentation, not measured, says it looks at
  `MISE_GITHUB_TOKEN`, `GITHUB_API_TOKEN`, `GITHUB_TOKEN` and then its own stores, and
  sends a github.com token only to `api.github.com` and `raw.githubusercontent.com`).
  No setting of the manager confines the question without changing what it answers: its
  offline mode stops the lookups but not the link, and where no version list is cached
  it finds no version where the shim would fetch one, so the gate does not set it. The
  ways out are the manager's own: pin exact versions in the project, or put a Node
  installation's `bin` directly on `PATH`. Form (a) is also reached
  without a shim (ticket 2829: `mise activate` puts the installation's own `bin`
  directory on `PATH`, and its `npm` is the manager's launcher script): when the
  `npm` found is neither the shim nor form (b), the real manager, if one is on
  `PATH` (found as above: one found through an empty or relative entry refuses), is
  asked once in the project which npm it runs there. Its answer only
  confirms that the file found on `PATH` is its launcher: it must be an absolute
  path to that same file (same device and inode), and nothing of its spelling is
  used after that comparison. The lane then runs the file found on `PATH`, at the
  path it was found, with the Node beside that path (as form (b) takes its Node)
  and the npm directory of that path (`lib/node_modules/npm` of its installation,
  where form (b) reads it from the resolved CLI file); a link to the launcher placed elsewhere (inside the project,
  say) brings no Node or npm of its own. A project cannot move the lane to another
  npm this way: an answer naming another file, a relative one, none, or a failing
  or absent manager keeps the refusal. That one npm is used for
  every probe, the projection and the frozen install, from the project, a scratch
  directory and the binder's staging directory alike; nothing is resolved again.
  Every one of those runs gets exactly this environment and nothing else of the
  caller's: `PATH` (the Node's directory, then `/usr/local/bin:/usr/bin:/bin`);
  `HOME`, `USER`, `LOGNAME`, `LANG`, `LANGUAGE`, `LC_*`, `TZ`, `TMPDIR` (where npm
  finds its configuration, and the locale); `NODE_ENV` (npm's default omission of
  development dependencies follows it); `SSL_CERT_FILE`, `SSL_CERT_DIR`,
  `NODE_EXTRA_CA_CERTS`; `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY` and
  their lower-case spellings (how npm reaches the registry); every `npm_config_*`
  setting except the script policy, `git`, `allow-git` and `node-options`, which the
  lane sets itself (so npm reads the same configuration in every phase, and the
  parity probes compare it); and `NODE_OPTIONS` only when it carries
  `--max-old-space-size`, `--max-http-header-size`, `--stack-trace-limit` or
  `--no-warnings`. A Node option that would load code (`--require`, `--import`, a
  loader, an inspector) cannot be carried, and the command refuses. The lane
  drops other variables unless the operator's configuration references can
  carry them under the rules below.
  The lock descriptor is closed in every npm and Node child.

  **No update check (ticket 3632).** npm looks for its own update beside every
  command it runs, `npm config list` included, at the registry of the
  configuration it has just loaded. The configuration probes run before the audit
  can refuse, so on npm 12 a project's `registry=https://host/${NAME}` sent the
  value of the caller's variable to that host. Every configuration probe now ends
  with `--update-notifier=false`, after the command's own arguments, so that no
  argument, environment variable or npmrc turns the check on again; an option
  terminator in any spelling (`--`, `---`) is refused before npm runs. The
  projection, and the two questions
  about a project on the one-shot route (`npm prefix`, `npm root`), carry the setting before the command's arguments and
  once more right after each word that names the option (`--update-notifier=true`,
  `--update-notifier true`, a negated or shortened spelling). npm keeps the last
  setting of an option, and at that place no other option can take safe's as its
  value; at the end of the line, a `--fetch-retries` given no value would. No other
  argument moves. The setting is an argument and never a variable of npm's
  environment, which a configuration file could expand. The auditor's own npm runs
  (`npm config get` for a private scope, the project scan's `npm audit`) carry it
  as well.

  **`NODE_OPTIONS` of the gate's own steps (ticket 2906).** For the npm runs the gate
  makes outside the lane (the project scan's `npm audit`, the private-registry
  question `npm config get`, the standing-pin `prefix` and `root` questions, the
  `scripts-allow` `npm --version` check), the same list filters `NODE_OPTIONS`
  instead of refusing: `--max-old-space-size`, `--max-http-header-size`,
  `--stack-trace-limit` and `--no-warnings` are carried, any other token and every
  spelling of `npm_config_node_options` are dropped for those steps, and the
  delegated command keeps the caller's environment as it came. The Socket CLI and
  the scanners are started without `NODE_OPTIONS` at all.

  **Environment-backed operator npm settings.** The lane can use a user or
  global npmrc setting such as `//registry.example/:_authToken=${CORP_REGISTRY_TOKEN}`.
  Export the variable before running safe. Safe uses the selected npm's loader
  to learn which variable names the default user and global configuration
  files actually expand, then adds their set values to the lane environment.
  npm finds the user configuration from the session's `HOME` and the global
  configuration from the selected Node's installation. Files selected through
  `userconfig`, `globalconfig` or `prefix` outside the installation's own
  configuration cannot grant variable names. A `globalconfig` or `userconfig`
  line in a user, global or project npmrc refuses as a startup setting.
  The lane supports credential and transport settings, including proxy and CA
  settings. A setting that could copy a value into a lockfile, a registry
  mapping or the binding command's arguments refuses.
  An empty value is carried as empty. An unset value stays unset in every
  phase, so the same configuration can serve an unrelated public project
  when a vault has not injected a private token. Caller-selected config paths
  cannot grant variables. Only POSIX variable names are eligible. References
  to control variables refuse by key and variable name. The matching is
  case-insensitive for shell, dynamic loader, Node, npm, transport, version
  manager, locale and agent controls. This includes individual names such
  as `PWD`, `HOME` and `PATH`, the suffixes `_PROXY` and `_CI`, and the
  prefixes `BASH`, `ZSH_`, `KSH_`, `LD_`, `DYLD_`, `MALLOC_`, `NODE_`,
  `UV_`, `V8_`, `OPENSSL_`, `SSL_`, `CURL_`, `GIT_`, `SSH_`, `NPM_`,
  `SAFE_`, `MISE_`, `ASDF_`, `COREPACK_`, `NVM_`, `VOLTA_`, `FNM_`,
  `NODENV_`, `LC_`, `CI_`, and `CODEX_`. Exactly `NPM_TOKEN`
  and `NODE_AUTH_TOKEN` can be carried when eligible. Other names under the
  control prefixes need renaming. Expansion from project
  configuration, command-line options or `npm_config_*` settings also refuses.
  The lane carries this environment through anonymous pipes and process
  environments. It keeps values out of the transport arguments and scratch
  files, and filters exact carried values from npm's captured output.
  For Node probes, npm projection and frozen checks, the Go launcher
  checks the number of environment entries before entering the working
  directory. An incomplete pipe stops the launch even when it ends at
  a whole entry. Npm still handles credentials and makes the registry requests.

  The loader audit compares the complete effective configuration, including
  keys npm omits from its public config listing. It checks the lane's setting
  policy, requires absolute paths for nonempty `certfile` and `keyfile`
  settings, and compares readings with and without a shell-synthesized
  `PWD`. Staging rechecks the configuration before running npm.

  **Nothing is written into the project before publication.** Every npm command of
  the lane carries an explicit cache and log destination in safe's own private
  directory (`project-lane/npm-cache`, `npm-logs`, under the data directory) and
  `--replace-registry-host=never` and `--update-notifier=false` (forced, so it is not a
  project choice), so a resolved location is fetched as written. No file the
  project controls is read as configuration before the project is admitted: the
  caller's own arguments may not select a configuration file or a destination
  (`--userconfig`, `--globalconfig`, `--prefix`, `-C`, `--cache`, `--logs-dir`,
  refused at the shell before any npm runs); the route is decided from the arguments alone, with no npm probe. The operator-level destinations found
  in the environment (`npm_config_cache`, logs, prefix, user and global
  configuration, in either case) are read the way npm reads a path setting
  (trimmed, nothing else interpolated): one that is not a plain absolute path
  after that (blank, `~`, `${…}`, relative, a control character) or that lies inside
  the project refuses; the storage paths of the lane are made canonical and absolute
  once, and a link in them is judged by where it leads. The directories above the
  project are read up to the filesystem root, whatever git says. A project that
  declares no `workspaces` is served under them unless one of them is a workspace
  root that selects it as a member, or holds a `package.json` the lane cannot read
  as npm would (the line names that directory). Every npm command of the lane carries
  `--no-workspaces` for such a project, with or without a `package.json` above it. A workspace root keeps the stricter rule: any
  ancestor whose `package.json` declares `workspaces` or cannot be read refuses.
  In both cases `null`, `false`, `""` and `0` declare no workspaces, as for npm;
  any other value that is not a workspace list refuses.
  An ancestor entry that the lane's listing and its reading do not see alike
  (gone, a link whose target is away, no longer regular or readable) refuses in
  both cases, and the way out is to retry. The content is read once: a regular
  `package.json` that appears or is rewritten above the project while the command
  runs is not read again. A project that declares no `workspaces` is not affected,
  because it is always pinned to itself. For a workspace root, npm's own configuration
  is read again before the installation, and a new root above it refuses there. safe's data directory
  and the temporary directory must not overlap the project in either direction, the
  lane's directories are private and not links before they are used, the committed
  lockfile comparison reads the git objects with replacement refs disabled, and
  every copy is verified. **Remote sources (ticket 2330).** The projection (`npm install --package-lock-only`, which also
  serves `update`, `dedupe` and `prune`) carries `--allow-remote=all` when the selected npm defines the option: the capability
  probe reads the npm's own definitions, never its version. Every npm the lane serves today defines it (the lane's working floor
  is 11.17.0, the first npm that defines every option the probe requires, and 11.17.0 defines `allow-remote`); its default is
  `all` in npm 11 and `none` from npm 12. The projection needs it because npm 12 builds a complete ideal tree for a lockfile-only
  run and opens the tarball of every package that declares bundled dependencies with its `pacote` on the bare tarball URL, which
  it reads as a remote source and refuses (`EALLOWREMOTE`); the install path exempts a registry tarball itself. No other npm call
  of the lane is given a value: the configuration probes, npm's own frozen check (`npm ci --dry-run`) and the binder's frozen
  installation build no complete tree; they run with whatever the caller's environment and user or global configuration say
  (`npm_config_allow_remote`, which the lane carries to every run), which changes nothing there, since an admitted graph holds
  no remote entry. For the projection the value is on the command line, which outranks the environment and every configuration
  file, so the caller's value does not decide it; the caller's own `--allow-remote` option is refused as one the lane cannot carry
  to the frozen installation, and a project `.npmrc` that sets it is refused by its allow-list. **What the projection does
  before the graph is admitted, and what follows.** For every package that declares bundled dependencies, npm requests the
  tarball its packument names, keeps it in the lane's own npm cache, unpacks it in a temporary directory of that cache, reads its
  bundled members and removes the directory; no script runs. Three outcomes follow. *The tarball is the registry artifact the
  binding expects* (the canonical tarball of its name and version on the public registry, or one strictly under a registered
  private origin): the graph is admitted and bound like any other, the bundled members covered by their parent's integrity and
  held to what its tarball contains (**Bundled entries are held to the tarball**, above), and
  the frozen installation installs the package with them; this is what the argument is for (held live, under npm 11.20.0, 12.2.1
  and 12.2.3: case G1 of `tests/live/project_lane_private_origins.sh`). *A remote tarball that a registry package depends on* (a
  URL dependency found by resolution), which the same permission lets npm request and cache: the graph is refused by the lane's
  own line, `kind_not_admitted`, exit 102, with nothing written (held live: cases G2 and G3). *A packument that names its tarball
  somewhere else*: requested before the admission too, then refused by the binding with nothing written, `kind_not_admitted`
  when its host is not an expected registry's, `origin_not_canonical` or `private_origin_mismatch` when it is on one and not at
  the artifact's own place (held by the binding's own tests and one case of the install suite; no live case requests such a
  tarball). Of a refused tarball nothing is unpacked into the project, written to the lockfile the lane publishes, recorded or
  run. These are requests as well as bytes: one to a registered private registry carries
  its token, as that registry's packument requests in the same projection do, and npm keeps the token on a redirect to another
  port or scheme of the same hostname (it drops it only when the hostname changes). That is npm's standing policy for every
  authenticated request, the frozen installation's included, and only the registered origin's own server can send such a
  redirect: it is inside the [trust perimeter](private-registries.md#trust-perimeter) of a registered origin, which covers every
  URL the origin directs the client to. Read from npm's source and not measured here (ticket 2757). Which
  call carries the argument is decided in one place, `lines.projection` in `internal/lane/npm/config.go`, which the live suites ask
  instead of keeping a copy (`tests/lib/lane-npm-args.sh`). **Admission** is npm's own classification: in Go
  (`safe-core project-admit`, checked against npm's classifier by
  `tests/live/npm_spec_oracle.sh`) and then again by the selected npm's own
  `npm-package-arg` and `validate-npm-package-name`, over the same strings: command
  arguments (`name@x.y.z` exactly), manifest ranges, typed overrides (a `$name`
  reference is resolved against the root's own declared dependencies as npm
  resolves it, and refuses when the root does not declare it), and the dependency
  edges of the committed lockfile must be registry packages, or the command
  refuses. **An npm alias is a registry package under another directory name**
  (`"string-width-cjs": "npm:string-width@^4.2.0"`, as `@isaacs/cliui` and jest 30's
  `pretty-format` write it), and a dependency edge of an *installed* lockfile entry
  (a path with a `node_modules/` segment) is admitted when its target is one valid
  package name with a registry version, range or tag, or none. A nested alias
  (`npm:npm:x@1`), a target that is a file, a URL or git, an invalid name and a
  spelling npm would reject refuse with that reason. The entry the edge resolves to
  (npm's lookup upward through the `node_modules` chain) must be the target package:
  an entry that is another package, or a link, under that directory refuses (npm
  itself checks only the version there, so a package published under the name of an
  alias directory could take the alias's place); a
  directory that is not installed (an optional dependency npm left out) is not an
  edge to judge. **Both names** enter the set the registry rules apply to (private
  namespaces, case folding included, the blocklist), and everything after
  admission judges, binds, installs and verifies the real identity: the occurrence is
  `string-width@4.2.3` with the alias `string-width-cjs`, bound on the canonical
  tarball of `string-width` and its integrity; advisories, publish date, the Socket
  cache and the difference are read for `string-width@4.2.3`, so an alias added over
  a package already present under its own name introduces nothing; the tree
  verifier accepts the real package's `package.json` under the alias directory and
  follows the edge by the directory's name (the optional set, the workspace
  selection); the report lists the artifact once, with the directories it is
  installed as (`installed_as`), and a refusal on an alias entry says
  `string-width@4.2.3 installed as string-width-cjs`; a blocklist entry on either
  name stops the command (104), and one on the directory's name says which
  package the directory is. **Not covered, as before:** an alias in the root
  manifest, in a workspace member's manifest (and the root's and members' own
  lockfile entries, which mirror them), in an override, or on the command line.
  A committed project whose manifest (or whose overrides) holds one takes the
  one-shot route with its line (`manifest.dependencies.<name>: … (alias)`); an alias
  on the command line refuses. The agreement is asked again on the **final** admission (the
  projection's manifest), before a dry run returns and before binding. A committed
  lockfile that safe's core cannot decode (a wrong shape, a repeated member) is
  missing evidence (exit 102); one it reads but cannot support stays a policy
  refusal (100). A scope mapped to the canonical public registry is accepted; a
  scope (or the configured default scope) mapped elsewhere refuses when a package of
  the judged graph, one first found by the projection included, belongs to it.
  **Capability:** the npm must be at least 11.12.1, compared with npm's own semver
  (the oldest release found to define `allow-git`) and its own definitions module must define every option the
  lane passes (`allow-git`, `git`, `replace-registry-host`, `cache`, `logs-dir`,
  `logs-max`); an npm that merely echoes an option in its configuration listing
  (10.9.2 does) refuses. **Selection:** omissions, os, cpu and libc are computed
  once, by the selected Node with npm's own modules over npm's effective settings
  (libc judged against the effective os), and passed as one checked document. A
  platform value carrying a NUL refuses. The lane runs no auditor of its own for the
  private-registry store: it reads the store, the followed statements and
  `follow.signers` itself, the strict way (one that cannot be read ends 100 before npm
  runs, never as an empty store), and one matcher (the store's namespace rules) is
  applied to every name the lane knows (manifest names and ranges, the paths and legacy
  identities of the committed lockfile, the names the projection adds). A package of a
  registered namespace is decided on its origin (**Private origins**, above). Before any
  public evidence is requested the same matcher runs over the request: a private name
  found there is a defect of the lane and refuses (100), with nothing asked. Everything npm, the
  binder, the caller's arguments or the project prints is cleaned by
  `internal/laneredact` (control characters and Unicode format characters removed, then
  credentials redacted: headers ending in `authorization`
  with any prefix in any case with no exception, space-separated scheme words
  `bearer`/`basic`/`token`, credentials in URL userinfo/query/fragment, `key=value`
  and `key: value` settings, quoted JSON/object credential keys, and
  credential-carrying CLI options including separate-word values and `--otp`) at the
  lane's boundary without redacting ordinary package names, the last partial line
  included. After a package-shaped name (an all-lower-case keyword preceded
  by a lower-case letter or digit, or `-`, `.`, `/` preceded by a lower-case letter
  or digit) or a bare lower-case scheme word (`bearer`, `basic`, `token`), only
  values containing a credential-shaped run (at least 6 characters of
  `[A-Za-z0-9._~+/=-]` with an upper-case letter, or at least 16 with both a letter
  and a digit) are redacted: a short lower-case secret after such a word is printed,
  and conversely a word with an upper-case letter or a word of 16 characters or more
  with both a letter and a digit — such as a long version (`1.2.3-beta.123456`) or a
  long lower-case package name with digits (`longpackage1234567`) — is still shown as
  `***` there (for example, `node_modules/jsonwebtoken: ENOENT` prints `***`). Lines
  the lane builds from tokens already constrained to a character set (validated
  `name@version` labels and closed-set option kinds) get control-character and
  one-line cleaning only; npm's exit status is kept; a signal to the shell,
  from before the binder starts until its report is delivered, is forwarded to it,
  and a binder that dies of it before it produced a document is an interruption
  (128 plus the signal), not a refusal.
- `reuse.enabled`: per-host rule for `safe install --reuse` (default `false`).
  `true` lets the reuse of an installed `vendor/` or `node_modules/` from
  another checkout of the same repository run unattended, agents included; reuse runs no audit, and its
  receipt says so. `false` keeps each
  reuse an operator decision at an interactive terminal (exit 102 otherwise).
  Only the JSON boolean `true` enables it, and only from the run store of the
  roots record. See
  [reuse of installed dependencies](command-reference.md#reuse-of-installed-dependencies).
- `block_severities`: affecting-advisory severities that hard-BLOCK instead
  of WARN. Values use the severity ladder's vocabulary (`critical`, `high`,
  `moderate`, `low`); spelling is normalized (case-insensitive, `medium`
  reads as `moderate`), so write the ladder words.
- `cooldown_days`: WARN when any resolved version was published fewer than
  this many days ago (the compromised-release window; malicious versions are
  usually caught and yanked within days). Default: `3`; `0` disables; at most
  `36500`. The WARN is overridable (exact host-allow pin, or `release_too_new` in
  `auto_allow_tolerate`); a failed publish-date lookup skips the check with
  a disclosed note, never a refusal. The auditor and the project lane read the
  value one way, before any arithmetic: a JSON number by value (`4e3` is 4000,
  `36500.0` is 36500), a digit string as decimal (`"08"` is 8); a negative or
  fractional number, a string that is not digits and any other type read as 3.
  A value above 36500 (19 digits included, which shell arithmetic would wrap)
  is a configuration error naming the key — `safe audit package-audit` exits 30
  and decides nothing, the lane refuses 100 — never a cooldown capped, wrapped or
  silently turned off.
  On the public default source, `safe audit` reads publish times for `npm`,
  `python`, `rust` (crates.io sparse index), `go` (`proxy.golang.org` when
  `GOPROXY` uses the public proxy), and `php` (Packagist v2).
  **Translating `@latest` on ordinary and global gates** (ticket 4338): when an
  ordinary or global install/exec command names a public-registry package
  explicitly with `@latest` (or `:latest` for Composer) — `npm install -g` /
  `update -g` / `exec`, `pnpm add -g` / `dlx` / `pnpx`, `yarn global add` /
  Yarn Classic / `yarn dlx`, `bun add -g` / `bun x`, `vp` / `vpx`, `mise`
  CLI targets (`use`/`install`/`upgrade`/`exec`), `go install` / `run` / `get`
  / `mod download`, `cargo install`, `uv tool install` / `run`, `composer
  global require`, and `safe run` (`npx`/`bunx`/`uvx`) — safe translates it
  before auditing and execution to the newest non-prerelease, non-deprecated,
  non-yanked version `<= latest` outside `install.cooldown_days` (never
  selecting a prerelease or deprecated/yanked tag automatically even when
  `cooldown_days` is `0`), prints the selected version on stderr,
  and rewrites the delegated command's arguments so the exact audited version
  is what installs or runs. If no eligible stable version exists or every
  eligible version is inside the cooldown, the command refuses (exit 100) with
  an exact pinned command (and the next installable date when waiting); missing
  registry metadata refuses with exit 102 (exit 100 on HTTP 404). Registered
  private namespaces and custom registries are never queried against public
  registries.
- `cooldown_security_fix`: `exempt` (default) or `enforce`. A cooldown that
  blocks the release fixing a published CVE recreates the catch-22 this gate
  was built to end. When the resolved version IS the remediation — an
  advisory's `fixed` version equals it — `exempt` waives the cooldown and
  names the advisories it remediates, on the verdict line and in the
  receipt (`release.cooldown_waived`, `release.remediates`). `enforce`
  keeps the wait, on the reasoning that a compromised-maintainer release
  can carry a genuine fix as cover; the refusal then says the version does
  remediate and that this setting caused the refusal. The exemption only
  applies to advisories fixed AT a resolved version — it never waives the
  cooldown for an ordinary feature release.
- `socket.mode`: Socket is the primary behavioral tier. `auto` (default)
  scopes it per the fresh-window rule below and asks the operator before any
  live call; `always` keeps the pre-scope behavior — an unconditional call on
  every in-scope check, no consent prompt; `never` is the sole intentional
  skip. The skip is free — no request, no timeout — and is recorded as
  `socket_disabled`, distinct from the causes that mean the service failed.
  Because Socket is the only behavioral tier, a check that skipped it has no
  behavioral evidence, so `never` warns rather than passing on its own:
  advisories, blocklist, and release age still apply, and the result reflects
  what was actually gathered.
  If that posture is deliberate — an offline host, an exhausted quota, or a
  curated internal registry where advisories plus blocklist plus cooldown is
  the accepted policy — add `socket_disabled` to `auto_allow_tolerate`. The
  gate then passes and records `WARN_TOLERATED` rather than `GO`, so a
  tolerated skip is never later mistaken for a completed check.
- `socket.ecosystems`: the ecosystems Socket is consulted for. Default:
  `["npm", "python"]` — the two where Socket's behavioral scoring has real
  coverage; for go, cargo, php and others it almost always answers "no
  record" while still consuming rate limit. Audits outside the list skip
  silently (disclosed as an `out_of_scope` state, no warn) and decide on
  advisories, blocklist and release age. `java` is additionally always
  skipped by capability (Socket has no Maven tier).
- `socket.fresh_window_days`: the fresh-release window for the scope rule
  (operator ruling 2026-09-22). Under `mode: auto`, a release younger than
  this many days is NOT scored automatically: the audit stays decidable on
  advisories/blocklist/release-age, and the install gate asks the operator
  whether to spend the live Socket call (TTY, default Y; `n` proceeds
  without it). A release at or beyond the window never triggers a call or a
  prompt. An unknown release age (failed publish-date lookup) fails closed
  into the consent branch — an unknown state never widens the skip. A valid
  cached score replays without prompting: a cache hit is not a call.
  Default: `7`.
- `socket.cache_ttl_days`: cache a validated successful Socket envelope for
  the exact ecosystem, package name, and resolved version. Default: `7`; `0`
  disables caching. Entries live under the cache dir (see `socket.cache_dir`),
  are private (`0700` directory, `0600` files), and are atomically replaced. On
  expiry, safe queries Socket again; if that query fails, the WARN line may
  disclose the last complete score and its age, but stale data never supplies a
  verdict.
- `socket.cache_dir`: the Socket cache root. Default: `<cache root>/socket` (`~/.cache/safe/socket`); a
  leading `~/` is the record's home, and the value is used only when it is an absolute path after that expansion: a relative value is refused (the default applies; `safe status`, `safe doctor` and
  `safe doctor --json` say so), because a relative directory would be the caller's current directory. Point it at a shared/synced location (e.g.
  `~/Sync/config/safe/socket-cache/`) to pay Socket's per-package scoring once
  across machines instead of on every host. An entry holds only the score and
  the name, severity and category of each alert, never the rest of Socket's
  answer. safe notes in its own cache (`<cache root>/socket-own`) which entries
  it wrote. An entry that another machine or program wrote can make a verdict
  worse, never better: it is used when it is adverse and this machine has no
  score of its own, and otherwise Socket is asked as if it were not there. An entry
  dated in the future is not used. This key is the only way to name the cache
  directory: `SAFE_AUDIT_SOCKET_CACHE_DIR` is not read.
- `socket.prefetch_daily_units`: the Socket quota that
  [`safe audit socket-prefetch`](safe-audit.md#scores-ahead-of-the-installs) may
  use in one day. A call takes 100 units, whether it scores one package or
  1,024. Default: `300`, for 3,072 packages a day; `0` turns the prefetch off.
  Socket gives 500 units and fills them up again in an hour, for all the
  machines of one account together: a run therefore also stops when a call would
  leave less than 200 units for the commands of that hour.
- `socket.sas_reserve_units` holds part of `socket.prefetch_daily_units`
  for explicit Sas `--socket prefetch` runs. Use a JSON integer written
  with decimal digits only. Larger values stop at the daily limit.
  Missing and invalid values use `0`. With a daily limit of `300` and a
  reserve of `100`, ordinary prefetch can make two calls whether it runs
  before or after one Sas call. Sas can use any remaining daily units.
  Both keep the 200-unit hourly reserve.

Common sandbox settings include:

```json
{
  "sandbox": {
    "pids_limit": 256,
    "memory": "2g",
    "cpus": "2",
    "ulimit_nofile": "1024:1024",
    "timeout_seconds": 300
  }
}
```

The runner checks these settings before looking up the sandbox image.
An invalid limit produces a warning and falls back independently.
Integer strings use decimal notation even with leading zeros.

| Setting | Accepted range | Fallback |
|---|---|---|
| `pids_limit` | 16 through 4096 | 256 |
| `memory` | 256–16384 MiB with suffix `m`, or 1–16 GiB with suffix `g`, either case | `2g` |
| `cpus` | 0.5 through the available CPU count | 2, capped at the available count |
| `ulimit_nofile` | 64 through 65536, as one number or `soft:hard` with soft ≤ hard | `1024:1024` |
| `timeout_seconds` | 30 through 3600 | 300 |

### The npm project lane: where each refusal leaves the operator

Every end of the project lane that is not a pass is a refusal on one final line, `safe: BLOCKED npm <verb> [lane: project] — <what is
at stake>; <what to do>; details: safe explain`, with exit 100, 102 or 104 (130 for a command interrupted before publication). The 2026-09-07 ruling asks that no refusal leave the operator
without a way out. **The last way out of every lane-specific refusal below is the operator's off-switch**, `install.project_lane` set to
`false` in the run configuration (machine-wide, so it is the last one, and refusal lines never suggest it to an agent). The table
groups the refusals by what they are, not by site (most have their own wording); `TestTheRefusalTableNamesTheKindsOfTheLane`
(`internal/lane`) holds that every confirmable kind of the code has a row here and that the table names no other; what a row says of its
exit, of the terminal and of the way out is held by the case named in its last column (`tests/install/run.sh`). "Confirm" is the operator's deliberate confirmation at their terminal (stdin a terminal and
no agent marker): never asked of an agent session, never recorded as an approval. "Pin" is `safe run one-shot-project add` for the project,
which serves plain project commands, not a workspace selection or a global command.

| Refusal | Exit | At the operator's terminal | Way out (besides the off-switch) | Case |
| --- | --- | --- | --- | --- |
| **`command_form`**: a form of the command the lane does not cover (an option it does not carry, a workspace selection it cannot read, naming packages to `ci`, `dedupe` or `prune`, a spelling of global mode other than `-g`) | 100 | confirm, once, in the routing phase: the command runs on the one-shot route (today's gate; the closure is not judged) | change the command to a covered form; pin, for a plain project command only (the standing decision serves no workspace selection or global spelling) | `case_project_lane_oneshot_each_confirmable_kind_hands_the_command_over` |
| **`project_shape`**: a project shape the lane cannot bind that is not established (an unsupported entry or a shape only in uncommitted changes; an established one takes the one-shot route) | 100 | confirm | commit or remove the cause; pin | same |
| **`npm_capability`**: the selected npm lacks what the lane needs (it needs 11.17.0 or later), and the project is not established | 100 | confirm | use an npm the lane can drive; pin | same |
| **`npm_setting`**: an ordinary npm setting the lane cannot carry, set by a variable or the command line, or on a project that is not established | 100 | confirm | remove the setting; pin | same |
| **`baseline_history`**: the lockfile committed at the head of the git work tree cannot be read or decoded | 102 | confirm | repair the repository or the lockfile | same |
| a start-up input or a storage destination named by an option, the environment or the configuration (`NODE_OPTIONS`, `--userconfig`, `--cache`, `--logs-dir`, `--script-shell`, `--onload-script`, and the like) | 100 | never | remove it; pin | `case_project_lane_oneshot_a_start_up_input_or_a_destination_is_never_confirmable_however_it_is_named` |
| a live lockfile or project file that is unsafe or cannot be decoded completely, a link or a special file where a regular one is needed | 100, 102 | never | repair the file; pin | `case_project_lane_oneshot_a_live_input_that_is_unsafe_or_not_completely_decoded_is_never_confirmable` |
| a workspace shape the lane does not carry, or an ancestor `package.json` it cannot read as npm would | 100 | never | fix the workspace configuration, run from the workspace root, or move the project; pin (not for a workspace selection) | `case_section_a_routing_and_member_paths` (tests/install/project_lane_workspaces.sh) |
| the lane's own safety: its lock held by another command, its storage, its programs (`safe-core` missing or of another version), an evidence read older than its window | 100, 102 | never | fix the cause and run again (`safe doctor`, `install.sh` for a missing or mismatched `safe-core`, wait for the other command); pin, but not while `safe-core` is missing or of another version (the standing decision is read through it) | `case_project_lane_oneshot_a_refusal_that_is_never_confirmable_is_never_asked` |
| a private-origin finding (a scope not mapped to its registered origin, a name that differs by case, a registry the stores cannot read) | 100, 102, 104 | per [private registries](private-registries.md) | fix the mapping or the store | `tests/install/project_lane_private_origins.sh` |
| **missing evidence** about what the command introduces (the advisory reading, the baseline, a publish time), or the tarball of a package that bundles others | 102 | confirm for this command: nothing is recorded, the lockfile is not recorded as judged | fix the audit infrastructure and run again (breakage, not a package finding) | `case_project_lane_tty_missing_evidence_is_confirmed_for_this_command_only_and_unjudged_advisories_stay_unjudged` |
| a **malice signal** in the graph (blocklist, malware advisory, known malware that Socket names) | 104 | typed override per artifact, per install, never recorded | none for an agent; choose another package | `case_project_lane_tty_an_agent_session_is_never_prompted_at_any_class` |
| an introduced **blocking advisory** (critical, or `install.block_severities`) | 104 | typed `name@version`, may be recorded as an advisory override | run the command of a version that passes; a local exact approval or a followed advisory override clears it | same |
| an introduced **adverse advisory** (high or unreadable severity) | 100 | one prompt lists every artifact and advisory: `[y]`, `[a]` (npm and python), `[N]` | run the command of a version that passes | `case_project_lane_tty_a_declined_adverse_prompt_ends_with_the_adverse_exit_and_records_nothing` |
| a **wait**: an introduced version inside the cooldown | 100 | today's adverse override | run the command of a version that passes, or retry on or after the date the refusal names | `case_project_lane_tty_a_wait_is_answered_with_todays_adverse_override` |
| a **graph the lane cannot bind** (an entry without integrity, another host, an in-project link outside the project, a bundled entry its tarball does not hold as stated) | 102 | none for one command | pin (the standing decision for the project) | `case_project_lane_tty_an_unbound_graph_ends_at_the_terminal_as_it_does_unattended` |
| a **signal** (INT, TERM, HUP) before publication | 130 | not asked | rerun the command: the project is as it was | `case_project_lane_report_an_interruption_is_its_own_end_and_a_command_before_the_decision_leaves_none` |

An agent session gets the same exits and the same line and is never asked. **Refusals of today's gate** (the one-shot route, the lane
switched off, every other tool) keep their own words and their own ways out ([install wrappers](install-wrappers.md)).

### The Composer project lane

`composer install`, `update`, `require`, `remove` and `reinstall` in a project go through the project lane, on the same switch as npm's
(`install.project_lane`). They are judged by what they introduce: `composer update` is not stopped by the critical advisory it repairs, nor by
one that was there before and stays. The report names both. The baseline, the evidence, the cooldown, the questions at the operator's terminal
and the standing decision per project (`safe run one-shot-project add`) are the ones described above.

**Plan and installation.** Composer writes the plan in a copy of the project, with `--no-install`, `--no-plugins` and `--no-scripts`. `composer
install` with a lockfile keeps that lockfile, byte for byte. The judged plan is then installed in a staging directory and the whole `vendor/`
takes the place of the old one, with `composer.lock` and `composer.json`. PHP and Composer are found once, by absolute path; a Composer that lies
in the project, or that is not a PHP file, is not followed. The archives go in a cache of safe's own.

Composer 2.9 and later can leave out versions with an advisory, and 2.11 versions of the last days. The lane keeps both on. When Composer makes no
plan with them, it tries again without, says so, and judges the result. On `composer require` against Packagist alone (when no custom repository is configured and the package is not registered private), explicit `vendor/pkg:latest` / `vendor/pkg@latest` and bare `vendor/pkg` (not already constrained in `composer.json`) whose newest stable release is inside `install.cooldown_days` are translated before resolution to the newest exact `vendor/pkg:<version>` outside the cooldown, clearly noting on stderr that an exact pin is selected for `composer.json` (leaving existing manifest constraints and already-mature bare names untouched, treating Composer's `-stable` suffix as stable, never auto-selecting a prerelease, never downgrading a newer baseline, and refusing with exit 100 when no eligible stable release passes).

**What holds `vendor/` to the plan.** A `composer.lock` names a commit, and almost never a digest. So before the tree is published:

- every entry of Packagist that is not in the baseline is compared with Packagist's own record: address, commit and digest for a release, the
  repository for a branch;
- `vendor/composer/installed.json` must list exactly the packages of the plan, each with its version, address and commit, and `vendor/` must have
  no other package;
- every file of a package must be the one in the archive Composer fetched;
- the content of an archive is recorded the first time it is installed on this machine (`project-lane/composer-archives` in the data directory). The
  same version and commit with another content is refused, and the refusal names the record.

Not proved: that the archive the forge served the first time holds that commit, since that rests on TLS and on the forge; and the files Composer
generates (the autoloader, `vendor/bin`).

**Packages without a public record.** No advisory and no publish time speaks for a package that is not a release of Packagist. The lane names each
one in its report (`not judged: ...`) and holds it to its source:

| The package | What the lane does |
| --- | --- |
| a branch on Packagist (`dev-main`, `1.x-dev`) | The commit is the version. Only records of malware are asked for: advisories name releases. |
| from another repository (`composer`, `vcs`, `package`) | Its name goes to no public service, neither for evidence nor in the project scan. Its archive is held to the content recorded the first time. |
| cloned, because it has no archive | The clone must be at the commit of `composer.lock`, with no other and no changed file. |
| from a directory of the project (`path`) | It is the project's own code and is not judged. What it requires is. |

What the project already takes from the same repository, at any commit, does not gate, and neither does a package of a repository that the
committed `composer.json` declares. A package from a new source is missing evidence: 102 in a session without an operator, one question at the
operator's terminal. So is an entry that only an uncommitted `composer.lock` has: a forge serves the commits of any fork under the address of the
repository. An origin registered with `safe run private-registry add <id> --ecosystem composer` is trusted like a private npm registry, and a registered name from
another origin is blocked ([private registries](private-registries.md)).

**Scripts and plugins.** No script and no plugin runs during the command. The report ends with what to run for them (`composer dump-autoload`,
`composer run-script post-update-cmd`). A project whose active plugins are all on this list stays on the lane. Their sources were read:

| Plugin | Condition |
| --- | --- |
| `pestphp/pest-plugin`, `phpstan/extension-installer`, `dealerdirect/phpcodesniffer-composer-installer`, `composer/package-versions-deprecated`, `tbachert/spi`, `symfony/runtime`, `ergebnis/composer-normalize` | none |
| `neronmoon/scriptsdev` | none; the scripts of its section are named with the others |
| `php-http/discovery` | it has nothing to add to the plan |
| `composer/installers` | no package is installed outside `vendor/` by its type or by `extra.installer-paths` |
| `wikimedia/composer-merge-plugin` | it has no configuration, or the command installs the lockfile there is |
| `bamarni/composer-bin-plugin` | it does not forward the command |
| `cweagans/composer-patches` | it has no patch, or it is 2.0 and every patch of `patches.lock.json` is a file of the project |

The lane puts such patches in itself, as the plugin does. The package is compared with its archive before, and what the patches make of it is
recorded and must be the same every time. When a patch adds, removes or renames a file, the report names `composer dump-autoload`.

**Not covered.** These take today's gate when the shape is committed, after one line that says why:

- another active plugin, or one of the list whose condition does not hold;
- a repository of another type, without TLS or SSH, or a `path` repository outside the project;
- another `vendor-dir`, or a setting the lane does not know;
- a `composer` that is not a PHP file (a shell wrapper), a Composer before 2.2, or a `vendor` that is a link.

When only an uncommitted change brings the shape, the command is refused, and the operator can confirm that one command at their terminal. So can they for an option
the lane cannot carry (`--prefer-source`, `--repository`), which never chooses the weaker route by itself. `composer global`, `create-project` and
`bump` are not project installs of the lane.

**Credentials.** `auth.json` of the project and of the operator, and `COMPOSER_AUTH`, are carried to Composer and never printed.

### The pnpm project lane

`internal/lane/pnpm` is the project lane for pnpm 11 and 12, on the same engine and the same rules as npm's: a command is judged on what it
introduces, an advisory already there is reported, malice gates wherever it is. It is on by default, in front of the pnpm gate, under the same `install.project_lane` switch. The suite is
`tests/install/project_lane_pnpm.sh`, which runs the real pnpm 11 and 12 of the machine.

**What it judges.** `install`, `add`, `update`, `remove`, `dedupe`, `prune` and `ci`, with their aliases, in a project or a workspace, with
`--filter` (by what changed in git too), `-r`, `-w` and `-C`. A range or a tag is accepted: the version it resolves to is judged, and that one is
installed. An `add`, `update` or `remove` of a selection installs the whole workspace, a selection of an `install` that selection.
`pnpm import`, `fetch`, `deploy`, a global command and one that asks for help are not the lane's, and `pnpm install-test` takes the one-shot route.

**Options and settings.** An option that changes what is resolved or from where is given to pnpm in the lane, and what comes out is judged: `--registry`,
`--config.<setting>=<value>` for the settings the lane follows, `--allow-build`, `--interactive`. One that says only where or how packages are put
down, or which part of the lockfile, does not take the command out of the judgement either: the lane judges and publishes the
lockfile, and then **pnpm itself installs that lockfile** (`--frozen-lockfile`, with scripts and hooks off), and
the output says so. No check of the tree follows on that route. It is the one for `--store-dir`, `--virtual-store-dir`, `--modules-dir`, `--offline`, `--cpu`, `--os`,
`--libc`, `--filter` on an install, the settings of the same names, `enableGlobalVirtualStore`, `nodeLinker: pnp`, `symlink: false`, and a
`node_modules` that is a symbolic link. `pnpm remove` is never refused for its form: what the lane cannot carry goes to the ordinary gate.
`--ignore-workspace` in a committed workspace takes the one-shot route.

The lane refuses these, and says why: `--lockfile-dir`, `--no-lockfile`, `--env-file`, `--pnpr-server`, `--workspace-packages`,
`--merge-git-branch-lockfiles`, `--changeset`, `--include-github-actions`, `add --config`, an `add` of a crate or a Python package, and an option or a variable for a setting it does not know. Each can
change what is installed with nothing to judge it by. At their terminal the operator can confirm the one-shot route.

**How.** pnpm resolves in a copy of the manifests with `--lockfile-only`, with scripts and hooks off and an environment built from nothing.
The judged lockfile is then installed with `--frozen-lockfile` in a staging directory. A lockfile that fits the manifests keeps its bytes.
An `install` keeps the tree that the lane installed for the same lockfile, manifests, settings and pnpm: the lockfile is judged as always, the
lane looks every package up, and the output says that the tree was kept. `--force` installs anew. A tree that pnpm or anything else made is
replaced once.

**What the installed tree is held to.** pnpm takes a file of its store by its date, not by its content, so the lane has a store that only it writes to
and copies out of it; an archive enters it against the hash of the judged lockfile. Before the tree is published, every package is looked up
as Node would, and its name and version compared with the lockfile. Not proved: the bytes of each file after the copy, the commands in
`.bin`, and the packages that another one bundles in its archive (their number is said). The version of pnpm that a lockfile records for itself is
not judged either: the lane never fetches a pnpm, and runs the one at hand, or the pinned one when pnpm fetched it before.

**Scripts** do not run while packages are installed. The report names the packages that have some, and the command that runs them
(`pnpm rebuild <name>`; pnpm runs only the ones `allowBuilds` has as true). With `--ignore-scripts=false` the lane runs that rebuild itself, on the
tree it has checked, unless the user's own pnpm configuration has `ignoreScripts: true`.

**What leaves the lane.** These take the one-shot route from a committed state, and are refused from an uncommitted one: a `.pnpmfile.cjs` or
`.pnpmfile.mjs`, `configDependencies`, injected workspaces, a dependency installed as a tool, a runtime that pnpm installs, approved agent skills,
Python or Cargo projects, a source that is no registry package, a lockfile that is not of version 9, another package manager or major
version, a setting of the project's `.npmrc` that npm's lane does not allow either (one that pnpm no longer takes from that file is ignored), a workspace with an `.npmrc` of its own, a directory of a workspace that is no member of it, and any setting of `pnpm-workspace.yaml` or of the
user's own pnpm configuration that the lane does not know. The first two are code that pnpm loads to resolve: with one of them, no pnpm of the lane runs.

**Release age.** The project's own `minimumReleaseAge` is pnpm's to enforce and stays in force. `install.cooldown_days` is judged by safe on what
the command introduces. Explicit public `<pkg>@latest` arguments on `pnpm add` and `pnpm update` are translated before resolution to the newest exact version `<= dist-tags.latest` outside the longer of `install.cooldown_days` and `minimumReleaseAge`, printing the chosen `name@version` on stderr (bare package names stay untouched so `package.json` keeps pnpm's caret range; registered private packages and non-canonical registries are never sent to the public registry).

**Credentials.** A `${NAME}` reaches pnpm when the user's own `~/.npmrc`, `pnpm/auth.ini` or `pnpm/rc` takes a registry credential from it, through
the environment of pnpm alone. A project file never makes a variable carried, nor does a file that `--userconfig`, `--npmrc-auth-file` or
`npm_config_userconfig` names: such a file is read as pnpm reads it, and refused when it takes a variable or names a `tokenHelper`. An option of `NODE_OPTIONS` that
can load code does not reach the pnpm of the lane, which says so.

### The Yarn Berry project lane

`internal/lane/yarn` is the project lane for Yarn 3.3 to 4, on the same engine, rules and exits as npm's. It is on by default,
in front of the yarn gate, under the same `install.project_lane` switch. It covers `yarn` alone, `install`, `add`, `up`, `remove`, `dedupe` and `workspaces focus`. Yarn Classic
writes no lockfile without installing, so it keeps the ordinary gate. The suite is `tests/install/project_lane_yarn.sh`, with the real Yarn
of the machine.

- **What is judged.** Yarn resolves in a private copy of the project's manifests, lockfile, patches and settings, with
  `--mode=update-lockfile`. The lane judges the difference between the two lockfiles, and then installs with the judged lockfile
  and `--immutable` in a staged tree, which it checks package by package before it replaces `node_modules`.
- **Code of the project.** A `yarnPath` runs only when its file and the setting are the ones in the head commit; another one is refused.
  Constraints, scripts and build steps do not run in the lane, and of the plugins only Yarn 3's `workspace-tools`, committed, for the
  install of `workspaces focus`. A plugin that can change what is resolved puts the project
  on the one-shot route when it is committed, and is refused when it is not. The report names the commands for the scripts
  that were left out (`yarn rebuild <package>`, `yarn run <script>`).
- **Checksums.** The checksum in a `yarn.lock` is of the archive Yarn makes, not the registry's integrity hash. The lane installs
  from a cache that only it writes to, with `checksumBehavior: throw`, so the installed archive is the one of the judged
  lockfile. That the first archive of a version is the one the registry published rests on TLS. A package for one platform
  can have no checksum.
- **A tree that is already there.** Advisories, the blocklist and private origins are read for every install. The installation itself
  is skipped when the lane installed this `node_modules` for the same lockfile, manifests and settings, and every package is
  still in its place: the output says that the tree was kept. Another change starts from a copy of that tree. Like
  Yarn, the lane does not read the files of a kept tree again, so one that was edited in place stays as it is; remove `node_modules`
  to have everything installed anew. A tree that `safe install --reuse` copied from such a checkout counts as installed by the lane. One
  that Yarn or anything else made does not, and is replaced.
- **A lockfile of an older Yarn.** Yarn 4 moves the lockfile of Yarn 3 to its own format, and `yarn install` then adds settings to
  `.yarnrc.yml` that keep the old behaviour (`enableScripts: true` among them). The lane judges that new lockfile and publishes both files,
  without touching the lines that were there; the output names the formats and the settings. `--immutable` refuses, as in Yarn.
- **Registries and tokens.** `npmScopes` and `npmRegistryServer` follow [private registries](private-registries.md). A `${NAME}` is
  read in the operator's own `~/.yarnrc.yml` only; a committed project file that takes a value from the environment is on the
  one-shot route. A `YARN_*` variable that the lane does not know, or that weakens TLS or carries a credential, puts the command on
  that route too, and is named.
- **Cooldown.** The longer of `install.cooldown_days` and the project's `npmMinimalAgeGate` applies. Explicit public `<pkg>@latest` arguments on `yarn add` and `yarn up` are translated before resolution to the newest exact version `<= dist-tags.latest` outside that effective window, printing the chosen `name@version` on stderr (bare package names stay untouched, and private or custom-registry packages are never sent to the public registry).
- **The one-shot route.** From a committed shape: `nodeLinker` `pnp` or `pnpm`, `portal:`, `link:`, `file:`, git and
  tarball sources, a lockfile of a newer Yarn than the one that runs, a committed `.yarn/cache` when the plan changes.

### The Bun project lane

`internal/lane/bun` is the project lane for Bun 1.4 and 1.5, on the same engine, rules and exits as npm's. It is on by default, in front of
the bun gate, under the same `install.project_lane` switch. It covers `install`, `ci`, `add`, `update` and `remove` with a text `bun.lock`: workspaces, catalogs,
overrides, patches, both linkers. The suite is `tests/install/project_lane_bun.sh`, with the real Bun of the machine.

- **What is judged.** Bun resolves in a private copy of the manifests, lockfile and patches, with `--lockfile-only` and scripts off. The lane
  judges the difference between the two lockfiles, installs the judged one with `--frozen-lockfile` in a staged tree, and checks that tree
  package by package before it replaces `node_modules`. A lockfile that fits the manifests keeps its bytes.
- **What the installed tree is held to.** Bun compares an archive with the hash of the lockfile when it downloads it, and never again: what is in
  its cache is installed as it is. So the lane never uses the user's cache. It keeps each package it saw Bun download and check, under that hash, and
  gives every install a cache of its own with the packages the judged lockfile names by theirs. A lockfile entry without a hash is
  refused. Not proved: the bytes of each file after the copy, and which of two versions a peer dependency gets.
- **Settings.** Bun gets no settings file of the project or of the home directory. The lane reads `bunfig.toml` and `.npmrc` of both and writes its own
  from what they say of registries, scopes, linker, hoisting and groups. A security scanner (`install.security.scanner`) is code that Bun loads
  to resolve: with one, or with a setting the lane does not know, no Bun of the lane runs and the command takes the one-shot route from a committed
  state. `BUN_OPTIONS`, a registry token in the environment, and settings of Bun in a `.env` file are refused.
- **Credentials.** A `$NAME` or `${NAME}` reaches Bun when `~/.npmrc` or `~/.bunfig.toml` takes a registry credential from it. A project
  file never makes a variable carried.
- **Scripts** never run. The report names the commands for them: `bun pm trust <package>`, which also adds the package to `trustedDependencies`,
  or `bun run --cwd <folder> <script>` for one that is trusted already.
- **Cooldown.** The longer of `install.cooldown_days` and the project's `minimumReleaseAge` applies. Explicit public `<pkg>@latest` arguments on `bun add` and `bun update` are translated before resolution to the newest exact version `<= dist-tags.latest` outside that effective window, printing the chosen `name@version` on stderr (bare package names stay untouched, and private or custom-registry packages are never sent to the public registry).
- **A tree that is already there** is kept, or built upon, as with [Yarn](#the-yarn-berry-project-lane). Bun writes no record of its tree, so the lane knows
  it by the `package.json` of every package in it.
- **A binary lockfile** (`bun.lockb`) keeps today's gate. To have a text one: `bun install --save-text-lockfile --frozen-lockfile --lockfile-only`,
  then commit `bun.lock` and remove `bun.lockb`. A project with no `bun.lock` and the lockfile of another manager keeps that gate too.

### The Go project lane

`internal/lane/golang` is the project lane for Go, on the same engine, rules and exits as npm's. It is on by default, in front
of the go gate, under the same `install.project_lane` switch. It covers `go build`, `test`, `run`, `vet`, `install` and `tool` in a module or a workspace, `go get`, and `go mod tidy`, `download` and
`vendor`. A package given as `path@version` to `go install` or `go run` keeps the ordinary gate. The suite is
`tests/install/project_lane_go.sh`, with the real go of the machine.

- **A build that has nothing new starts at once.** safe keeps one small file for each `go.mod` and `go.sum` it judged, named by their content.
  When it finds that file, go starts with no scan, no question and no network. Another checkout of the repository can use it once it has the
  same files committed. A change of the blocklist or of the private registries, or a module that is gone from the module cache, has the
  files judged again.
- **What is judged.** The modules of the build that are new over the committed files, before go compiles any of them. A `go get` or
  `go mod tidy` works on copies of `go.mod` and `go.sum` with a module cache of safe's own; the project gets the two files after the
  judgement. On `go get`, explicit public `<module>@latest` arguments (excluding registered private modules, `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB`, and `GOPROXY=off|direct`) are translated before resolution to the newest exact `<module>@<version>` outside `install.cooldown_days` using the public module proxy (`/@latest`, `/@v/list`, and lazy `.info` reads), printing the chosen version on stderr and refusing without downgrading a newer baseline.
- **What a build is held to.** go holds each module to `go.sum`, and the lane holds each new hash of `go.sum` to the public checksum database,
  whatever `GONOSUMDB`, `GOFLAGS` or `GOPROXY` the project or the caller sets. A Go toolchain that `go` downloads under `GOTOOLCHAIN` is held
  by `go` to the public checksum database; the lane refuses settings that let `go` skip or replace that check (a sole `file://` `GOPROXY` or
  `GIT_HTTP_USER_AGENT` naming `proxy.golang.org` with the checksum database off or bypassed, or a caller-chosen `GOSUMDB`). Not proved: a module that the operator's own Go configuration
  calls private (`GOPRIVATE`) rests on the hash of its first download, the publish time is the one the author wrote in the commit, and go
  compares the files of `vendor/` with nothing.
- **The ordinary gate** keeps a build when evidence about the committed files cannot be read and nothing in them is new, so an outage stops no
  build that it did not stop before.

### The Cargo project lane

`internal/lane/cargo` is the project lane for Cargo, in front of the cargo gate with the same switch. It covers
`cargo build`, `check`, `test`, `run`, `bench`, `doc`, `clippy`, `fix`, `rustc`, `rustdoc`, `fetch` and `vendor`, and `cargo add`, `update`,
`remove` and `generate-lockfile`. It also covers `cargo package`, `cargo publish` and `cargo install --path`, which compile the same crates.
`cargo install <crate>` keeps the ordinary gate. The suite is `tests/install/project_lane_cargo.sh`, with the real cargo of the machine.

- **Aliases and programs.** An alias of cargo's configuration is the command it stands for, for every gate: `i = "install"` is audited as
  `cargo install`, and cargo is started with the words of that command. A program that extends cargo (`cargo nextest`, `cargo miri`) can start
  builds that no gate sees, so the project is judged before it starts, as for `cargo build`. Those that compile nothing of the project
  (`cargo fmt`, `cargo audit`, `cargo deny` and the like, listed in `readers`) start at once.

- **Nothing is compiled before the judgement**, because build scripts and procedural macros run in a build. A `Cargo.lock` that was judged with
  these manifests starts at once, as for Go. Otherwise cargo works out the crates in a copy of the manifests, where it fetches the index and
  no crate. The build then runs with `--locked`: cargo compiles the judged `Cargo.lock` or stops. What a build runs after that is the
  user's own command.
- **What a build is held to.** cargo holds each crate to the digest in `Cargo.lock`, and the lane holds the digest of each new crate to the index
  of crates.io. Not proved: a crate of a git repository rests on its commit, and one of another registry on the digest of its first download.
  Neither has a public advisory; the lane names them.
- **What leaves the lane.** A source of crates that neither the baseline nor the operator's own cargo configuration has, and a project
  `.cargo/config.toml` with `[patch]`, `paths`, `include`, `[unstable]` or a credential provider, or a `rust-toolchain.toml` with a `path`: the
  one-shot route from a committed state, refused from an uncommitted one.
- **Another source in the place of a registry** (`[source.crates-io] replace-with`, as `cargo vendor` proposes). The lane judges such a project
  while the configuration is committed, and says that cargo compiles what that source has. One that is not committed is refused: with it, any
  files can carry the name and the digest of a judged crate.
- **Settings from elsewhere.** The operator's own configuration is `.cargo` of the home that safe's record names, whatever `HOME` and `CARGO_HOME`
  say. The same reading holds for `--config` and for the configuration of another `CARGO_HOME`: a setting that can change the crates is refused, the
  others pass. The variables `CARGO_SOURCE_*`, `CARGO_PATCH_*`, `CARGO_PATHS` and `CARGO_INCLUDE` are refused.
- **The scan after a command** hears of the crates of crates.io only: those of another registry or of a git repository are left out of it.
- **Release age.** cargo 1.100 and later gets `install.cooldown_days` as its own `min-publish-age` and takes an older version by itself. safe
  judges the result with any cargo. On `cargo add` against crates.io (without `--path`, `--git`, `--registry`, `--offline`, or a custom default/replaced source), explicit `<crate>@latest` and bare `<crate>` (not already constrained in `Cargo.toml`) whose newest non-yanked stable release is inside `install.cooldown_days` are translated before resolution to exact `<crate>@=<version>` pins outside the cooldown, clearly noting on stderr that an exact pin is selected for `Cargo.toml` (leaving existing manifest constraints and already-mature bare names untouched, never auto-selecting a prerelease when no stable release exists while preserving deliberate exact prerelease pins, never downgrading a newer baseline, and refusing with exit 100 when no eligible stable release passes).

### The npm project lane: machine readiness (`safe doctor`)

When `install.project_lane` is on (the default), `safe doctor` runs an offline readiness reading (`Ready` in `internal/lane/npm/doctor.go`, in a process group of its own that a 15-second deadline ends) against this machine and this session. The directory `safe doctor` is run in only tells the version manager which npm to name; it is never judged as a project, so what the lane refuses about where a project is (inside safe's own roots, holding a destination the environment names, a path with a newline) is not part of the reading, and `safe doctor` gives the same answer from a home directory as from anywhere else:

1. **The launcher** (`runtime.resolve`): resolves the non-wrapper `npm` (or version-manager launcher behind a `mise` shim, confined to the `installs` directory beside the shim's absolute `shims` `PATH` entry, or confirmed on `PATH`) and sibling `node` for the current directory.
2. **The capability floor** (`runtime.capability`): checks the selected npm's version and required option definitions (`11.17.0` or later).
3. **The session's environment** (`selectors`, `workspaceSelectors`, `destinations`, `gate.NodeOptions`): checks `PREFIX`, `DESTDIR`, workspace environment selectors, `npm_config_*` destinations, and `NODE_OPTIONS` outside its allow-list.
4. **Private storage, prerequisites, and the operator's npm configuration** (`Storage.Check`, `safe-audit` beside safe, the private-registry stores, `lane.Cooldown`, `runtime.settings`, `runtime.selected`): checks that safe's private lane storage is valid or creatable (without creating or changing anything under the data root), runs npm's own `@npmcli/config` loader on the user and global configuration (with no project `.npmrc`), checks default registry canonicality (`https://registry.npmjs.org/` or `https://registry.npmjs.org`), and reports only key names, layer names, variable names, and cause codes — **never a value**. Registry-scoped key labels (`//...`) emit only the host (with port, without any user part), `/.../` when the path is non-empty, and the setting name (`//registry.example/.../:_authToken`, `//host/:_authToken`), or `(unprintable)` if unparseable; a key that holds a `/` without being a registry key (one written with a scheme, say) is `(unprintable)` — in both `safe doctor` and the lane's own refusals. Configuration cause descriptions come from one shared function (`finding.text`) used by both the lane and `safe doctor`.

The lane and the reading call the same functions. Their agreement between the lane and `safe doctor` (refusing if and only if doctor reports `not_ready`, with matching causes and keys) is held by the hermetic agreement table in `tests/install/run.sh` (`case_doctor_project_lane_agrees_with_lane`) and the real-loader live agreement table in `tests/live/project_lane_private_origins.sh` (`L8`).

Nothing is written to the current directory, configuration, data root, or logs; the reading writes temporary probe files under the cache root's `tmp` directory (`$SAFE_ROOT_CACHE/tmp/safe-gate-project-lane.*`). That directory is made and removed by the `safe doctor` process itself, outside the process group the deadline kills, so it is removed whatever ends the reading: its normal end, `HUP`, `INT` or `TERM`, and the deadline's `KILL` when a child ignores `TERM`. Only a `KILL` of the doctor itself leaves it, as for any program. When the lane is off (`install.project_lane` is `false`), the reading does not run and the doctor line is unchanged. Because an unready lane needs operator action and does not break `safe` itself, `safe doctor` reports it under `feature readiness:` and exits `0` (the same class as `safe run sandbox: not ready` and `osv lockfile formats: UNREADABLE`).

In human output, `safe doctor` prints:

- Ready: `  npm project lane: on, ready (npm <version>) (the gate of npm project commands)`
- Not ready: `  npm project lane: on, NOT READY for this machine (npm <version>)` (version omitted if npm could not be probed), followed by one `    - <detail> [<code>] — remedy: <remedy>` line per cause (naming only the specific fix for that cause on this machine) and one closing line pointing to `docs/configuration.md ("The npm project lane: where each refusal leaves the operator")` for the other ways out.

In `safe doctor --json`, `.features.npm_project_lane` stays `"on"` or `"off"`, and `.features.npm_project_lane_readiness` carries `{state: "ready"|"not_ready"|"off", ready: true|false, npm_version: "<ver>"|null, causes: [{code, key, layer, variable, detail, remedy}]}`. Each cause's `remedy` is its specific machine fix; no configuration or environment value appears in any field.

When `install.sh` installs wrappers, the lane is on and the `PATH` it runs with holds the wrappers, it runs the same bounded readiness reading and prints one warning line if the machine is not ready (`npm project lane is on but NOT READY for this machine (<N> cause(s)); run 'safe doctor' to read them`); it prints nothing when ready or off, and never fails or hangs installation beyond the reading's deadline.

| Cause `code` | Layer | What it reports (`key` / `variable`) | Remedy |
| --- | --- | --- | --- |
| `npm_not_found` | `runtime` | `npm` — no non-wrapper npm answers on PATH in this directory | install npm 11.17.0 or later on PATH (or check your version manager) |
| `unsupported_launcher` | `runtime` | `npm` — launcher is neither npm's CLI file with Node beside it nor a supported version-manager launcher | use npm's own CLI file with Node beside it or a supported version-manager launcher |
| `readiness_timeout` | `runtime` | `npm` — the readiness reading did not finish within its 15s deadline | run `mise which npm` (or `npm --version`) in this directory to see what hangs |
| `safe_audit_unavailable`, `readiness_probe_failed` | `runtime` | `safe-audit` is missing beside safe, or the reading could not complete | rerun `install.sh` |
| `scratch_unavailable` | `runtime` | `TMPDIR` — safe cannot write its temporary probe files | fix the temporary storage and retry |
| `lane_storage_unavailable`, `cwd_unreadable` | `runtime` | `data_root` or `cwd` — private lane storage cannot be established (unwritable, a symlink, another owner, a data root that is not absolute), or the current directory cannot be read | fix permissions or symlinks on safe's data directory, or run from a readable directory |
| `npm_capability`, `capability_probe_failed`, `platform_selection_unreadable` | `capability` / `runtime` | `npm` — version below floor, missing required options (e.g. `allow-git`, `min-release-age-exclude`), or unreadable definitions/platform | use npm 11.17.0 or later (or repair the Node/npm installation) |
| `env_selector` | `env` | `PREFIX` or `DESTDIR` exported in the session | unset the variable |
| `env_workspace_selector` | `env` | `npm_config_workspace`, `npm_config_workspaces`, or `npm_config_include_workspace_root` | unset it and pass `-w` or `--workspaces` on the command line |
| `env_destination` | `env` | `npm_config_cache`, `npm_config_logs_dir`, `npm_config_prefix`, `npm_config_userconfig`, or `npm_config_globalconfig` not a plain absolute path (the lane also refuses one that lies inside the project a command runs in; the reading judges no project) | unset it or point it at a plain absolute path, outside the projects npm is run in |
| `env_node_options` | `env` | `NODE_OPTIONS` with an option outside `--max-old-space-size`, `--max-http-header-size`, `--stack-trace-limit`, `--no-warnings` | unset `NODE_OPTIONS` or keep only the allowed options |
| `startup` | `user` / `global` / `builtin` | start-up key (`node-options`, `script-shell`, `onload-script`, `extension-file`, `userconfig`, `globalconfig`, `cache`, `logs-dir`) | remove the key from npm configuration |
| `control_variable`, `alternate_config`, `untrusted_expansion`, `setting_expansion` | `user` / `global` / `env` / `cli` | config key (registry paths and userinfo redacted) and expanded `variable` name that the lane cannot carry | rename a control variable, move the setting to the default user or global configuration, or remove the expansion |
| `relative_tls_file` | `user` / `global` | `certfile` or `keyfile` using a relative path | set the key to an absolute path |
| `setting`, `parity`, `projection_parity`, `frozen_parity` | `user` / `global` / `env` | unsupported npm setting (`install-strategy`, `global`, `workspace`, `before`, `save`, `package-lock`, `dry-run`, etc.) or PWD/phase parity drift | remove the setting (pass `-g` / `-w` / `--workspaces` on the command line instead) |
| `non_canonical_registry` | `config` | `registry` — default registry is not `https://registry.npmjs.org/` | remove the default registry override (scope private registries via `safe run private-registry add`) |
| `private_store_unreadable`, `invariant`, `changed_config`, `config_discover_failed`, `config_audit_failed`, `config_probe_unknown`, `cooldown_policy` | `config` | config/store key (`private-registries`, `install.cooldown_days`, `npmrc`, etc.) that cannot be read or held across runs | fix the store or configuration, update npm, or rerun `install.sh` |

### The uv project lane

`uv sync`, `add`, `remove`, `lock` and `run` in a project go through the project lane, on the same switch as npm's (`install.project_lane`).
They are judged by what they introduce: an advisory that was there before the command is reported and does not stop it. The baseline, the
evidence, the cooldown, the questions at the operator's terminal and the standing decision per project (`safe run one-shot-project add`) are the
ones described above. `uv pip`, `uv tool` and `pip` keep the ordinary gate, and so do `uv run --no-project` and a script with its own list of
dependencies.

**Plan and installation.** A `uv.lock` that still fits the project is kept, byte for byte. Otherwise uv writes the plan in a copy of the project,
with builds off and a program of safe in the place of Python, which says what the interpreter is and starts nothing else: some versions of uv
build the project's own packages in spite of `--no-build`. The judged plan is installed in a new `.venv` that takes the place of the old one, with
`uv.lock` and `pyproject.toml`. Because the environment is new each time, packages added to it by hand (`uv pip install`) are not in it any more,
and the report names them. The groups and extras that `uv sync --inexact`, `uv add` and `uv run` would leave there are installed again. uv 0.11 is
the oldest release the lane follows.
uv is found once, by absolute path, and one that lies in the project is not followed. Its cache is one of safe's own.

**`uv run`.** When safe has a record that this `uv.lock` was judged, and the lockfile fits the project and `.venv` fits the lockfile, by uv's own
offline checks, there is nothing to judge and the program starts at once. Otherwise (the first `uv run` in a checkout that came with its `.venv`
included) the lane judges the lockfile, and installs what is missing, first. In both cases the command then goes on with `--no-sync`, through the
ordinary gate, which audits the packages of `--with`.

**Wheels first, builds last.** No code of a package runs before the plan is judged, and none is built from source: every package the machine needs
must have a wheel. The project's own packages (and those of the workspace, or of a directory named in `[tool.uv.sources]`) are built after the
judged environment is in place, offline, with build requirements that were judged with the plan. That works for the backends hatchling,
setuptools, flit, poetry-core, uv_build and pdm, whose demands are known without a run.

**The interpreter.** The lane takes one that is on the machine: the one of `--python`, of `.python-version`, of your own configuration, or of the
environment that is there. It downloads none itself.

**Cooldown.** uv leaves out versions younger than your window when it writes the plan (`exclude-newer`), and that filter does not stay in
`uv.lock`. It only helps uv choose. What decides is safe's own reading of PyPI, by the newest file of a release, since a file can be added to an
old version.

**What holds `.venv` to the plan.** Before it is published:

- uv has checked each wheel it downloaded against the sha256 in the judged `uv.lock`;
- the environment has exactly the packages, by name and version, that the plan installs on this machine;
- every file is one that the `RECORD` of a wheel lists, with its digest, or one of the few a virtual environment consists of.

Not proved: that a wheel already in the lane's cache still has the digest it had when uv fetched it; the programs in `.venv/bin`; the files
`--compile-bytecode` writes; and what the build backend of the project's own packages does. A `.pth` file of a package runs whenever Python starts,
so a package that has one runs code at the first `uv run`.

**Not covered.** The ordinary gate takes the command, after one line that says so, when the project is an established one and the lane cannot
carry one of these:

- in the project: a package from git, from an address or from a file; a package without a wheel for this machine; another build backend (maturin,
  for example); an index that you did not register; a `[tool.uv]` setting the lane does not know; an interpreter that is not on this machine;
- in the command or the environment: `uv add` of a path, a git address or with `--editable`; `--find-links`, `--no-binary`, `--active`,
  `--isolated`, `--offline`, `--no-build-isolation`; `UV_CONSTRAINT` (with `uv add`), `UV_FIND_LINKS`, `UV_PROJECT_ENVIRONMENT` and the like.

What the project has counts as established when the committed files had the very same thing, whatever dependency was edited since. For a
package that needs a build that means: the committed `uv.lock` had it without a wheel, or, for one of the project's own, the committed
`uv.lock` had it in the same directory (without a committed `uv.lock`: it is the project itself or a member of its workspace) and its
committed manifest left the same to the same build, with the same requirements. A change of the `[tool.uv]` settings that can change a build
or an index (all but the lists of dependencies, `sources` and `workspace`) takes that away. For anything else every file the plan rests on
must be the committed one: `uv.lock`, `uv.toml`, the manifests of the workspace, a `setup.py` or `setup.cfg` beside one, and the files of a
directory beside or above the project that is in a repository. A symbolic link is the committed one when the commit has that link and the
file it leads to is a committed one. For a word of the command or a variable these are the `pyproject.toml`, `uv.lock` and `uv.toml` of the
project. Otherwise the command is refused, and the operator can confirm that one command at their terminal. `uv remove` is never refused for
such a cause.
A uv older than 0.11 and a `.venv` that is a link go to the ordinary gate in any case: they belong to the machine, not to a change.

**Private indexes and credentials.** An index registered with `safe run private-registry add` is followed. `UV_INDEX_<NAME>_USERNAME` and
`_PASSWORD` are given to uv only for an index that you registered or that your own `uv.toml` defines, so a project cannot name one to receive
them. A keyring is asked when your configuration, the project or the command turns it on; it answers for the address a password was stored under.
None of these values is printed or written.

## Audit Machine Config

Default machine config:

```json
{
  "machines": {
    "local": { "type": "local" },
    "remote-a": { "type": "ssh", "host": "remote-a" }
  }
}
```

A machine name that the file does not have is refused with the names it has. A `host` that starts with a dash is refused with one line where the machine is resolved, before `ssh` or `scp` starts: `ssh` would read it as an option (`-oProxyCommand=<program>` starts that program). `ssh` and `scp` also get the host after an end-of-options marker (`--`).

`machines.json` lists targets in selection order. The first entry of type `local` is the default.
Each entry can set `scan_root`. Give an `ssh` entry a `host`. See
[machine selection](safe-audit.md#machine-selection-and-execution) for examples.

`tools.json` records tool paths per machine. Setup and scan detection refresh it under a
`tools.json.lock` writer lock. Keep both in the writable audit configuration directory.
The cache must be a regular file. A refresh that finds the same paths leaves it untouched.
Local tool entries must name executable files by absolute path. Relative
entries are ignored even when the working directory contains a matching program.
See [safe audit](safe-audit.md) for recovery and concurrency details.

## What safe takes from its environment

Every program of safe (the dispatcher, `safe-run` under any runner name, `safe-audit`) starts by keeping the caller's environment aside and building the one its own tools run in:
its own `PATH`, `HOME=/dev/null` (a home that holds nothing, so no `.curlrc` or git configuration is found), its own scratch directory `<cache root>/tmp`, and the C locale.
The tools of the probed class (the scanners, the Socket tool, the credential helper) run under the operator's own home, the record's, because a version manager behind a scanner's shim keeps its trust state there; the remote audit's `ssh` and `scp` run under it too (for the programs `ssh` starts, a `ProxyCommand` for one: `ssh` itself reads its configuration and the known hosts the remote host is checked against from the account's home, whatever `HOME` says), and the sandbox's `podman` and `gpg`. Every other tool of safe's keeps the home that holds nothing.
The caller's environment goes back to the package manager the command asked for, to a project's already-installed `node_modules/.bin` binary started by `safe run`, and to the programs of safe it starts (those programs do the same entry); safe changes in it only what it sets on purpose (the install-script policy and the package-manager settings it pins, its scanner adapter, the isolation of a package manager's configuration where a lane needs it, the variables a version manager computes for the project), and does not hand back the names of its own state (`SAFE_GATE_*`, `SAFE_INSTALL_*`, `SAFE_REUSE_*`). The names safe takes
from the caller are the ones of `share/env.list` (built into the program; its rows with the holder `ignored` are the names safe takes nothing from and says so about); `safe doctor` shows which of them are set in the session and which names were ignored:

```text
SAFE_AUDIT_VERBOSE                      output only
SAFE_AUDIT_SOCKET_TIMEOUT               deadlines in seconds: a caller can lengthen one, never shorten it (from the value safe uses when it is not set, in the order of these six names 15, 90, 10, 730 for the audit's leash, 90 and 90, to 99999; below: the default and one line)
SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT
SAFE_AUDIT_SSH_CONNECT_TIMEOUT
SAFE_INSTALL_TIMEOUT_SECONDS
SAFE_HOST_ALLOW_REVIEW_TIMEOUT
SAFE_RUN_PREFLIGHT_TIMEOUT
SAFE_SCANNER_TIMEOUT_MS                 the scanner adapter's deadline, 5000 to 25000
TERM, NO_COLOR                          how output looks
SSH_AUTH_SOCK                           the agent socket, handed to the remote audit's ssh and scp and to no other tool of safe's own
NODE_OPTIONS                            filtered to the lane's allow-list (--max-old-space-size, --max-http-header-size, --stack-trace-limit, --no-warnings): refused (100) outside the list on the project lane; other tokens (and npm_config_node_options) dropped without refusing for the gate's own Node-backed steps (project scan's npm audit, private-registry question, standing-pin and scripts-allow probes; the Socket CLI and the scanners get no NODE_OPTIONS at all), while the delegated command keeps the caller's value as it came
CODEX_THREAD_ID, CODEX_CI, CLAUDECODE, OPENCODE   an agent session (the operator-terminal check)
```

Any other `SAFE_*` name is removed at the entry and named on one stderr line (`safe: ignoring ...`), printed by the dispatcher; `SAFE_TEST_*` is reserved for the test harness and is removed
silently. A proxy and a certificate bundle are configuration, not environment: `install.network.proxy`, `install.network.no_proxy` and `install.network.ca_file` in the run configuration
are put into the environment of the tools safe starts (`curl`, `git`); `HTTPS_PROXY`, `SSL_CERT_FILE` and their family set in the caller's environment are ignored and named on the line.
If `SSL_CERT_FILE` appears on every call, check the shell startup files and the launcher that starts the session.
Remove an unnecessary export there. If Safe needs a custom CA bundle, set `install.network.ca_file` to its absolute path.
At startup, `safe`, `safe-run` and `safe-audit` read these optional settings only from a readable regular file.
A FIFO at `config.json` therefore cannot stall network setup. Commands that need a valid configuration can still refuse it.
The scan mode, the cache lifetime, the advisory sources, the first-run switch and the channels between safe's programs are arguments and constants, never variables:
`--no-init`, `--result-out`, `--artifact-lockfile`, `--socket-consent` and `--scratch` lead the command line of the auditor; `--no-init` and `--runner-name` lead the runner's.

What this does not hold (the contract says it too): a variable that makes the dynamic loader inject code into every process (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`) acts before the first
line of any program of safe; an exported shell function is imported by a shell one of safe's tools starts (`safe doctor` shows both when the session has them); the package manager,
`mise` and the scanner adapter that runs inside the package manager run in the caller's environment, by right.
