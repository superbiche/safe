# Architecture

`safe` is organized around one dispatcher and two direct component CLIs.

```text
safe
  run      -> sandboxed package runner
  audit    -> evidence and verdict engine
  install  -> audited npm host install, or safe run install with --sandbox
  vendor   -> safe vendor update
  setup    -> safe audit setup
  status   -> combined status
  doctor   -> local readiness diagnostics
```

The dispatcher forwards `safe run`, `safe audit`, `safe setup`, and unknown
runner invocations without changing their meaning. Direct binaries remain
installed for compatibility and for scripts that intentionally call `safe-run`
or `safe-audit`.

The Bash entry point prepares the environment and locates its siblings.
The installed Go dispatcher (`safe-core dispatch`) selects a fixed handler
and how many leading words it consumes. Bash checks both against the
invocation and hands the original remaining arguments and stdin to that
handler. A malformed reply stops execution with exit 100. Help, version,
status, doctor and explain keep their Bash routes for recovery. A checkout
without a built core uses the same local routing table. Individual handlers
can still require the core.

## Components

`safe run` decides how package execution is allowed:

- blocklist entries are refused;
- host allowlist entries run on the host with script execution suppressed where supported;
- unknown packages are sandboxed in Podman (after an interactive prompt);
- sandbox-known packages run in Podman without another prompt;
- unknown non-TTY execution blocks unless explicitly allowed by flags.

`safe audit` handles evidence gathering and verdicts:

- project and multi-machine scans;
- SBOM generation and vulnerability scans;
- package behavior checks;
- IOC updates and scans.

`safe install -g` runs `safe audit package-audit` for explicit package specs, prompts,
then delegates to the selected package manager. npm is the default; `--pnpm`,
`--yarn`, `--bun`, and `--composer` translate `-g` to each manager's native
global command. After successful installs of exact npm versions, interactive
runs can add that exact version to host-allow; `--trust-host` makes that step
explicit. `safe install --sandbox` keeps the isolated `safe run install` workflow.

Install wrappers are executable shims on PATH that exec `safe gate <tool>`.
The gate runs `safe audit package-audit` (install-gate mode) for package installs or
`safe audit repo-audit .` for project-local installs, then delegates to
the first non-wrapper executable of that name on PATH — so mise/asdf shims
and per-project tool versions keep working, in every shell.

`safe vendor update` wraps explicit vendor-native updater commands. It cannot
intercept in-process auto-updaters automatically, but it records a durable audit
trail for intentional updates that bypass package-manager safeguards.

## Direction: Go

`safe-core` (`cmd/safe-core`) hosts the logic migrating from Bash to Go.
For example, `internal/scanreport` builds and renders audit reports from
finished artifacts. `internal/projectlane` reads those reports for the install
paths and judges npm project changes. Other Go packages handle lockfile
diffs, package verdicts, tool discovery, tree checks and strict JSON parsing.
See the [migration map](maps/safe-go-migration.md) for the current split.

The first Go lane, `binary-audit` (the `release-review` composite, 1.34.0 to
1.66.1), was removed after 1.66.1 with its only consumer: release binaries are
installed through mise backends, which check checksums and, where the backend
supports them, signatures and attestations. The mise gate reports those tools
as not advisory-audited.

### Project lane: the binding transaction

Unless the operator switched it off (`install.project_lane` is `false`, see
[configuration](configuration.md)) the gate calls these commands for npm project commands (`install`, `update`, `ci`, `dedupe`, `prune`); with the switch off nothing calls them. Where each refusal of the lane leaves the operator is the table in [configuration](configuration.md#the-npm-project-lane-where-each-refusal-leaves-the-operator). The lane's own order of
steps is the header comment of "Project lane (npm)" in `lib/gate-lib.sh`. The
project lane judges an npm command on what it introduces and must then
install exactly what was judged. That last step is `safe-core project-bind`
(`internal/projectlane/transaction.go`), and the tree check it relies on is
`safe-core project-tree` (`internal/projectlane/tree.go`), usable on its own.
Linux only (it is built on descriptor-relative operations, `renameat2` and
`/proc`); elsewhere `project-bind` refuses.

**Threat model.** The content of a project (a cloned repository, its lockfile,
anything committed or left in its directory) is untrusted input: nothing the
transaction finds there may steer it. The install command is the admitted npm
with scripts off and is *trusted as today's delegate is*: it runs with the
installing user's filesystem access and its writes are not confined (no
sandbox), and a same-user process that wants to bypass the gate can call npm
directly. The document says so (`assumptions`). What the transaction guarantees
is about the project: that what lands in it is what was judged and verified,
and that it is left either as it was or as judged.

`project-bind --project <dir> (--lock-fd <n> | --take-lock) --state-dir <dir>
--publish <rel>=<file>... --copy <rel>=<file>... --live <rel>=(sha256:<hex>|absent)...
(--env-fd <n> | --env-file <file>) --os <os> --cpu <cpu> [--libc <libc>] [--omit dev|optional|peer]...
-- <absolute command> [<arg>...]` takes the judged manifests and lockfile
(`--publish`), the judged configuration (`--copy`), the digest of every project
input as it was judged (`--live`, which must include `npm-shrinkwrap.json=absent`:
the competing lockfile name), the whole environment of the install command
(NUL-separated `KEY=VALUE`, with no inherited entries). The lane supplies an
anonymous pipe with `--env-fd`. The binder consumes and closes the descriptor
before it starts the transaction. Standalone callers can supply `--env-file`.
It also takes safe's own state directory (`--state-dir`, outside the project: where the record of each
staging directory it creates is kept) and the selection the install was probed
with. It prints one versioned document (`schema_version` 1, the same members
every time) and exits with the outcome's status:

| Exit | `outcome` | Meaning |
| --- | --- | --- |
| 0 | `published` | the verified tree and the judged files are in place (`--files-only`: the judged files are in place) |
| 2 | | usage |
| 3 | | a judged input or the supplied environment cannot be read |
| 30 | `refused` | refused before anything ran; `reason` says why (descriptor table unreadable, lock not held or lock operation failed, tree root a symbolic link, input a symbolic link or with set-id bits, lockfile with links or paths outside the tree, competing lockfile, state directory invalid or not private, ...) |
| 31 | `install_failed` | the install command failed; its own status is in `install` (`exit_code`, or `signal`), apart from this one |
| 32 | `verification_failed` | the staged tree is not the judged one; `verification` lists the problems |
| 33 | `inputs_changed` | a live input, or the tree root, is no longer what was judged (or a lockfile, configuration or tree root appeared); `inputs_changed` lists them |
| 34 | `interrupted` | a signal ended the run before publication |
| 35 | `publication_failed` | publication failed and was undone (see `publication`) |
| 36 | `install_unsettled` | the install ran but it could not be established that its process group is gone (or that it ended): told apart from an install failure; staging is kept and marked kept |

**Identity, not pathnames.** The transaction holds directory descriptors for
the project (a duplicate of the caller's locked one), the staging directory, the
record directory, and the live and staged trees, and works relative to them:
every lookup of the transaction is one name below a held directory, opened with
`O_NOFOLLOW`, so no symbolic link is followed at any component and a replaced
ancestor redirects nothing. The tree that was verified is the tree that is
moved: its handle is kept from before verification to the end and its identity
(device and inode) is checked again immediately before the exchange; the live
tree root is held from the first look, and the displaced object is inspected
after the exchange: a replacement is exchanged back and the transaction stops.
The verifier is anchored on the held staged-tree descriptor and resolves each
name below it with an `Lstat` per component (no link followed); it is not an
`openat` chain, and the documentation claims no more. Removal of a directory
never follows a link and never crosses a device or mount boundary (a bind mount
of the same device included).

**Order of the steps and what each interruption leaves.** There is no journal and
no replay. The guarantees below concern a *process* that is interrupted or killed
(a signal, `SIGKILL`, a crash of `project-bind`) with the filesystem running on.
They are not a power-loss guarantee: the extracted tree, the state record and the
directories touched by renames carry no durability barriers.

| Step | What it does | If it stops here (failure, signal, kill) the project is |
| --- | --- | --- |
| 1 | check the request, seal every inherited descriptor (an unreadable descriptor table refuses), take or prove the lock | untouched |
| 2 | remove staging directories this command recorded for this project (and not marked kept) | untouched |
| 3 | check the tree root and every live input against the judged digests; the tree root is "absent" or "present" from the first look | untouched |
| 4 | create staging (0700, random name), record it, copy the judged inputs in, probe the atomic exchange | untouched; staging exists (removed at the end; after a kill, by the next run) |
| 5 | run the install in staging; once it has exited kill its process group and wait until the group is empty | untouched |
| 6 | verify the staged tree against the judged lockfile bytes; an install that leaves no tree for a lockfile that selects none verifies as empty | untouched |
| 7a | last digest pass, then the signal check; from here a signal is deferred to the end of publication; the record is marked **kept** | untouched; staging kept |
| 7b | for each file in order: atomic exchange of the prepared file with the destination (`renameat2(RENAME_EXCHANGE)`) recorded the moment it succeeds, the displaced object inspected (bytes and permission bits must be the ones judged and seen at preparation), anything else exchanged back and the run stops; a file that did not exist is created with `RENAME_NOREPLACE` | each file is the old bytes or the judged bytes; tree old |
| 7c | the tree: exchange with the live tree (`RENAME_EXCHANGE`; `RENAME_NOREPLACE` when there was none; nothing when there was none and none is selected), the displaced tree's identity checked | all files judged; tree old, then the verified one (never none while an old one existed) |
| 7d | final check of everything, published destinations and the tree included | published |
| 8 | mark the record not kept, remove staging (old tree and old files with it) and its record | published |

So after any interruption the tree in place is the old one, none (only when
there was none) or the verified one, and each manifest and the lockfile is
either the old bytes or the judged bytes. A kill inside 7b or 7c leaves the files
and tree in one of those combinations; nothing repairs it: the next lane command
re-judges from what it finds (its judged digests no longer match, and
`project-bind` reports `inputs_changed` rather than guess).

**Undo never deletes what it cannot identify.** A failure inside publication
(an error, a changed input found by the final check) is undone in the same
process, in reverse order, best effort. Every object the undo takes out of the
project is *inspected* (identity, bytes and permission bits) and goes to the
document: the judged object goes back to staging; anything else is somebody's
change and is put straight back where it was (a file the run created is moved,
never deleted, and moved back if it was edited). If that fails too, the object is
**retained**: staging is kept, its record says kept, and `publication.retained`
names the object, where it is and what was observed of it. A kill from step 7a on
leaves the same: the staging directory is kept and the next run names it in
`recovery.left` and does not remove it, because it may hold an object displaced
from the project (an editor's save) that nobody has inspected. `publication`
says exactly which state was left: `state` (`not_started`, `committed`,
`rolled_back`, `partial`), `tree` (`old`, `none`, `verified`, `changed`), each
file (`old`, `judged`, `changed`), `conflicts` and `retained`.

**Leftovers and the record.** safe's own state directory (`--state-dir`, outside
the project, and not inside or holding it) holds, per project, a record of each
staging directory this command created: the project's and the directory's
device and inode, and whether it is kept. The state directory, its
`project-bind` directory and the per-project directory must belong to the user,
not be writable by group or others, and not be links; they are used through held
descriptors. A later run removes a leftover `.safe-bind-*` directory only when a
valid record names it for this project, the record does not say kept, the
directory is the very object recorded, owned by the user and on the project's
mount. Any other `.safe-bind-*` directory (a name copied from a repository, one
holding a journal, a link, a kept one) is left untouched and named in
`recovery.left` with the reason. The record of a run killed after publication
began says so; once a later run has published a whole tree, its reason says
that too. The next command of the lane on the project says it first, before
anything can refuse it: the manifest and the lockfile may be newer than what is
installed, and which `npm install` to run before any code of the project. Pruning removes only records it validated
(regular file of the user, right name, strict JSON, this project's identity)
whose directory is gone. This run's own cleanup removes the directory it holds
only if the name still refers to it. Limit: the record is not defended against a
writer running as the same user, nor against an inode reused under the same
128-bit random name.

**Why every command builds the whole tree.** npm could start from a copy of the
installed tree and fetch only the difference. The lane does not do it, because npm
does not read the content of a package that is already there: a file someone changed
in the old tree would be published as part of a judged one. Measured on npm 11.20.0
and 12.2.3, `npm install` on such a copy keeps the changed file, `npm ci` restores it,
and `project-tree` accepts both trees, since it compares identities and not content.

**Files-only publication** (`project-bind --files-only --project <dir> (--lock-fd <n> |
--take-lock) --state-dir <dir> --publish ... [--copy ...] --live ...`, with neither
environment option, selection nor command: usage error otherwise) is the gate's `npm install
--package-lock-only`. It runs the same transaction without its install and tree
steps: the lock, the sweep of recorded leftovers, the live inputs against their
judged digests, the staging directory and its atomic-exchange probe, then publication
of the files by atomic exchange with the displaced object inspected, the last check of
everything and the undo, all unchanged. The tree root is neither read nor touched
(`publication.tree` is `old`, `install.ran` false, `verification` null). It exists so
that a lockfile-only command is bound by exactly the checks a full one is.

**The recorded baselines** are kept by `safe-core project-baseline record --state-dir <dir>
--project <canonical dir> --name <lockfile> --file <file>` and `... read (--digest <sha256> [--out <file>]`, see [configuration](configuration.md) for the layout, what makes a
record trusted and the rule of choice. `record` exits 0 or 3 (it cannot be stored); `read` exits
0 (a trusted record is stored under that digest; with `--out` its bytes are written, without it only
the match is asked) or 4 (none: nothing recorded, or what is there is not
trusted: an untrusted record is named on stderr as ignored and is never an error). Two small
helpers serve the gate: `project-lockfile-admit <lockfile>` (the binder's own lockfile admission
on a lockfile that has not been judged: exit 0, or 30 with the reason) and `git-tree-entry
--hash-bytes <20|32> --name <name>` (reads a raw git tree on stdin, validates every entry, refuses a
tree too large to read whole, and prints the entry's RAW mode and id) and `exact-versions` (every
version of an evidence request checked as a whole string).

**The lock** is the caller's: the gate takes `flock(LOCK_EX)` on the project
directory before it reads anything and keeps it until it exits, so `project-bind`
is given the descriptor (`--lock-fd`, the descriptor `flock -x <fd>` took in
bash, which a child inherits) and proves it: it is the project directory, a
separate open file description cannot take even a shared lock on it, and the
descriptor can take the exclusive lock without waiting. It never releases it.
`--take-lock` takes it itself, without waiting, and releases it on exit: it
reports contention (`lock_held_by_another`) apart from an operation that is
unsupported or fails (`lock_operation_failed`), so a filesystem without
working locks is not mistaken for a busy project. Give the lock's open file
description to exactly one binder at a time: two binders inheriting the same
description both pass the proof.

During projection and the frozen check, `safe-core env-exec --env-fd <n>`
reads and closes an anonymous pipe, checks the supplied entry count,
enters the selected working directory and replaces itself with the Node
process using the supplied environment. The binder seals inherited descriptors
for its child. `env-exec` closes the environment pipe and preserves the other
inherited descriptors. The Node runner starts the selected
npm with that same environment. In staging the Node runner rechecks the
complete configuration against the frozen check and the operator config
files against the identities recorded at the audit. The runner holds staging
open while it reads the frozen copy and returns through that descriptor.
It closes the descriptor before starting npm.

**The install command** is run as a child in its own process group with exactly
the given environment, and every inherited descriptor, whatever its number, is
close-on-exec for it (checked: a table that cannot be read refuses before
anything runs). Once the child has exited its process group is killed and waited
for until it is empty; nothing else is looked for. A process that left the group
(`setsid`, a double fork) is outside the stated assumption: the install command is
trusted and runs no script. If the group cannot be shown empty, or the child does
not end after `SIGKILL`, the outcome is `install_unsettled`, not an install
failure, and staging is kept.

`project-tree [--omit ...] --os <os> --cpu <cpu> [--libc <libc>] <lockfile> <dir>`
exits 0 when the tree below `<dir>/node_modules` is the judged one and 32 when
it is not (30 for a lockfile with link entries, which this slice does not
verify). Nothing is read through a symbolic link; a package directory without a
manifest is broken, not absent. **Absence is excused on the judged lockfile's own
flags and on the platform, as npm does**: an entry may be absent when its optional,
dev, devOptional or peer flag is deselected by the selection, or when its os, cpu
or libc constraint excludes a stated platform (a constraint deselects only
against a stated os, cpu and libc: leave the libc out and an entry that carries
one must be present), or when the occurrence it is nested under is itself absent
and deselected; an entry nested under a *present* occurrence is never excused by
it. **The optional set**: npm also leaves out what only an excluded optional package
needed (`@emnapi/core`, `tslib`, ... below `@rolldown/binding-wasm32-wasi`), which
carry no platform field of their own. The verifier proves that from the judged
lockfile alone, as arborist's `optional-set.js` does: the seeds are the entries
excluded by a stated platform (never the `--omit` clauses); each seed is joined by
every package with a non-optional edge (prod, dev, peer) to a member, and a seed
whose upward part reaches the root or a workspace member proves nothing beyond
itself; the set is then everything reachable from those, minus, until nothing
changes, what a package outside the set still depends on (a cycle inside a set
stays in it). The edges are the lockfile's, and a name is looked up as arborist
looks it up: in the node's own `node_modules`, then in those of the nearest
directory above that is itself a node (the entry that holds it, the workspace
member it lives under, the member that encloses a member), to the root; a
directory the lockfile does not list holds nothing a name can reach. All edges
are resolved in one walk of the lockfile's directories and the set in linear
passes, so the work is bounded by the lockfile's size, whatever its shape. An
absent entry is excused by the set only when it is in it and
carries `optional: true`; a member that is present is verified like any entry; no
membership is read from the tree or the environment. Limit, kept as a refusal: npm
also drops an optional package whose `engines` reject the running Node or npm, with
its set; the verifier does not read `engines`, so such an entry stays `missing`.
**The extraneous entries** (ticket 2339): npm's projection can write entries that
nothing needs. When an optional peer conflicts with a version the graph already
holds (`webpack-cli`'s optional peer on `js-yaml` 4 or 5 beside the `js-yaml` 3 of
jest's coverage loader), arborist resolves the peer and places it where only that
optional peer edge reaches it; a new ideal tree is not pruned, so
`npm install --package-lock-only` writes the node, and what only it needs, with
`extraneous: true`. A frozen installation of that lockfile installs neither: it
loads the lockfile with a root, which makes every flag suspect
(`load-virtual.js`), computes the flags again from the lockfile's edges
(`calc-dep-flags.js`: a node stays extraneous unless a node that is not
extraneous reaches it through an edge that is not an optional peer) and prunes
what stays extraneous; the flag written in the lockfile is not what decides. The
verifier proves that absence from the judged lockfile alone, on the edges of the
optional set (`lockGraph`): the set is every entry that no project node (the root,
a workspace member) reaches through edges that are not optional peers
(`computeExtraneousSet` in `optionalset.go`). An absent entry is excused by the set
only when it is in it and carries `extraneous: true`: an unreachable entry
without the flag is a stale lockfile and keeps its refusal and its advice, and
the flag on an entry the project needs excuses nothing. A member that is present
(the tree of ticket 2296's fixture, which npm built, holds both) is verified like
any entry. The entries stay in the judged graph: admission, binding, evidence,
the cooldown and the decision read them like every entry, though the frozen
installation leaves them out, and nothing is recorded for an artifact the
verified tree does not hold. The decision document names in `extraneous_only` the
artifacts the target lockfile holds in such entries and in no other, by the same
rule on the same edges (`Graph.MarkExtraneous`; a lockfile that reading refuses
names none), and the gate says so on the line of a finding that names one (ticket
2755). `TestExtraneousOracle` holds the computed set to npm's own flags on the
lockfiles npm wrote.
The flags are not checked against the lockfile's dependency edges (that
check refused lockfiles npm 11 writes). Limit: a lockfile whose flags lie yields
an incomplete tree, never a foreign or an extra package. Extras include hidden
entries apart from npm's `.package-lock.json` and `.bin`. Each `.bin` entry that
is present must be a symbolic link whose text is exactly the relative path npm's
linker writes for a command a package's lockfile entry declares
(`../<package>/<declared file>`, as `bin-links` computes it; a link with a
cancelling or redundant component, a file or a directory in `.bin` is refused)
and the declared file must be a regular file beneath that package directory
reached without following a link (an `Lstat` per component, then an
`O_NOFOLLOW` open). npm's hidden lockfile, when present, must be readable and
record exactly the tree (version, name, resolved location, hash and bundling of
every entry, compared as written, absent against absent included).

**An empty install.** A lockfile that selects no package (no dependency, or every
entry deselected) and an install that leaves no `node_modules` verify and
publish: with no old tree the result is **no tree** (`publication.tree` is
`none`, and a tree root that appears meanwhile refuses as changed input); with
an old tree the old tree is replaced by an **empty** `node_modules` directory,
made in staging and verified like any other.

**Limits.** The verifier attests the *set of packages and their identities*; it
does not attest the bytes of their files. Payload integrity rests on npm
checking each tarball against the integrity hash of the lockfile, and the
hidden lockfile is read as written by the install command that is trusted to
write it. Both are stated in the report (`limits`, `assumptions`). Also: the
engines of an optional package are not part of the selection, so an optional
package npm skipped for its `engines` reads as missing; publication is not
atomic as a whole, only ordered so that every interruption leaves a state the
table above names.

**Exact keys.** Lockfiles, installed manifests and npm's hidden lockfile are read
by exact, case-sensitive member names, as npm reads them: a repeated member, a
second spelling of a field that matters (`name`, `version`, `resolved`,
`integrity`, `link`, `inBundle`, the flags, the dependency maps, `packages`; any
other case or Unicode fold), a `null` where an identity field is present, or
content after the document is refused, in the judging core's loader
(`internal/lockdiff`, every entry of it, the root and the ones it skips included)
as in the verifier. Unrelated npm fields stay allowed in any spelling.
Compatibility limits: a UTF-8 byte-order mark refuses (npm strips it), and so does
a lockfile that npm would take for a merge-conflicted file (seven or more each of
`<`, `=` and `>` anywhere in its text).

#### Workspaces in the project lane

An npm workspace root (`package.json` with a non-empty `workspaces` array or
`{"packages":[...]}` object) is covered by the project lane when the command is
run from the workspace root.

- **Discovery, snapshot, and member path rule.** `safe-core project-workspaces` (`internal/projectlane/workspaces.go`, `workspaces_linux.go`) walks the project without following symbolic links to collect a **superset** of candidate member manifests into a clean snapshot, then the gate runs npm's own `@npmcli/map-workspaces` (a mode of the lane probe script) over that snapshot to resolve the exact member map. Any pattern the walk does not narrow is walked from the project root; a symbolic link where a candidate could sit, a rejected pattern (escaping `..` or absolute), or hitting a discovery cap refuses rather than skipping. Caps (defined once in `internal/projectlane/workspaces.go`): `WorkspaceMaxDirs = 20000` directories, `WorkspaceMaxDepth = 16` levels, `WorkspaceMaxMembers = 512` candidate manifests, and `WorkspaceMaxManifestBytes = 16 MiB` per manifest. Project errors thrown by `@npmcli/map-workspaces` (`EDUPLICATEWORKSPACE`, `EWORKSPACESCONFIG`, `EJSONPARSE`, probe exit 4) refuse naming the error code and how to fix the project; load/runtime/shape failures (probe exit 3) refuse as probe failure, never as "no members". Every resolved member path must satisfy the single character rule (`ValidWorkspaceRel`): `/`-separated segments made of ASCII letters, digits, `.`, `_`, `-`, `@`, `+`, `~`, none starting with `-` (and none `.`, `..`, `node_modules`, `.git`, or segment-0 `.safe-bind-*`). A resolved member outside the rule refuses as an unsupported project shape naming the cleaned path; non-member directories never refuse because of their name.
- **Admission and `bin` declarations.** Every resolved member manifest's dependency sections (`dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`) are admitted with the same rules as the root manifest (`member.<dir>.*`), while member-only refusals (`route: fix_member`) reject an invalid member `name`, member `overrides`, non-empty `bundleDependencies`/`bundledDependencies`, `directories.bin` (even when `bin` is also declared), and unsafe `bin` declarations (control characters, any `..` segment as written before cleaning such as `bin/../cli.js`, absolute paths, `node_modules`, `package.json`, `.safe-bind-`, empty strings, non-string entries, or non-string/non-object `bin`). Each refusal from `project-admit` carries structured `file` and `route` (`refuse`, `fix_member`, `established`) fields so the gate routes on structured fields alone without pattern-matching `where`, and reads committed member manifests from `HEAD` segment by segment (raw mode `40000` tree for every intermediate directory; symlinks `120000` and submodules `160000` refuse as unreadable, never established).

- **npm aliases.** An alias dependency (`"string-width-cjs": "npm:string-width@^4.2.0"`) of an installed lockfile entry (a path with a `node_modules/` segment) is a registry package mounted under another directory name, and `project-admit` admits it (`checkAliasDep` in `internal/projectlane/admit.go`): the target after `npm:` must be one valid package name with a registry version, range or tag, or none (a nested alias, a file, URL or git target, an invalid name or a spelling npm rejects refuse, with the reason); the entry the edge reaches must be that package under its real name and not a link (`checkAliasEdges`): npm itself checks only the version there (arborist's `dep-valid.js`), so that a package published under the name of an alias directory and required by anything else in the graph would take the alias's place. The entry is found by npm's lookup (arborist's `node.js`: the node's own `node_modules`, then its resolve parent's, the nearest directory above that is itself a node, so a member inside a member looks in the enclosing member), with the walk the tree verifier's optional set uses (`walkLockEdges` in `optionalset.go`): one walk for every edge, bounded by the lockfile's bytes. Both names enter the set the registry rules and the private-namespace case folding apply to, and npm's own parser is asked about the alias exactly as the lockfile spells it (`checked` kind `alias`: it must read an alias for the same registry package) and about the target as a dependency (kind `dep`, never the `npm:` spelling); `tests/live/npm_spec_oracle.sh` holds the Go reading of an alias target to npm-package-arg's on its whole table of spellings. The root entry, a workspace member's entry, the manifests, the overrides and the command line keep refusing aliases in the lane; `project-admit --allow-registry-aliases` (`AllowRegistryAliases`), which only the gate's lockfile-only route sets (ticket 2479), extends the same reading of an alias (`checkAliasDep`, through `checkDep`) to a manifest and to the lockfile's root and member entries, never to an override, and changes nothing for an installed entry. After admission nothing else is alias-aware by exception: the graph reader already names the occurrence by its real name (`Name`) with the directory as `Alias`, the binding check holds the canonical tarball of the real name and version, evidence, cooldown, the Socket request and the difference are keyed by `(name, version)` of the real package, the blocklist is read on the real name and on the directory's (`blocklist_names`, `MaliceItem.Mounts`), the tree verifier compares the installed `package.json` with the entry's real name under the directory and follows edges by the directory's name, and the report carries the directories an introduced artifact is installed as (`installed_as`, omitted when empty) while refusals name both (`name@version installed as <directory>`).
- **Selection options and working directory.** `-w`/`--workspace`, `--workspaces`/`--ws`, `--no-workspaces`, `--include-workspace-root`/`--iwr`, and `--no-include-workspace-root`/`--no-iwr` are accepted from the workspace root. `-w <value>` matches an exact member name, a normalized relative member path (collapsing repeated `/`, stripping leading `./` and trailing `/`), or members exactly one segment below a parent directory (matching npm's `lib/utils/get-workspaces.js`; a value that is both a member name and a directory matches both); glob/escape characters (`* ? [ ] { } ( ) ! \`), absolute paths, and `..` segments refuse. `-ws` (single-dash, which npm 12 rejects) refuses naming `--ws` or `--workspaces`. Workspace selections from the environment (`npm_config_workspace`, `npm_config_workspaces`, `npm_config_include_workspace_root`, any case) or configuration files (`.npmrc`) refuse before npm runs. `npm update --save` / `-S` in a workspace refuses because npm rewrites manifests across all workspace members regardless of selection. The lane supplies the parsed CLI workspace flags to npm's loader for the phases that use them. It compares all other configuration settings across phases.
- **Projects under an ancestor `package.json` (ticket 2123).** Before judging a project, the lane checks every ancestor directory to `/` (without consulting `.git`). With no ancestor `package.json`, no extra work runs. When an ancestor `package.json` exists, the lane branches on whether the project's own manifest declares `workspaces` (`safe-core project-workspaces --check-only`). A falsy value there declares none too; npm itself stops on it with `EWORKSPACESCONFIG`, and the lane relays that. The gate's listing keeps what it saw of each entry (that it resolves, to a regular file, that the user may read), and `safe-core` reads the entry a moment later. An entry the two do not see alike refuses in both branches, with a line that says what changed and a way out that is to retry: listed and gone at the read (the entry or its directory), a link whose target was there and is not, a manifest that was regular or readable and is not. It is never taken for a manifest that declares no workspaces, because one reading cannot tell a shape that stands (a dangling link, a manifest nobody may read: npm ignores both, and the lane skips them) from the same shape held for the time of the read. A directory the user may search and not read refuses too, without claiming a change: npm reads its `package.json` by path, and the lane's reader, which opens the directory first, cannot. What stays out of reach is the content: a regular `package.json` created or rewritten above the project between the reading and npm's run is not held, and a workspace root, a project with no ancestor `package.json` at the listing and the lane's scratch runs carry no pin (ticket 2134). The two branches:
  - **Standalone project (no `workspaces` of its own):** two layers protect it. **Layer (a)** runs `safe-core project-workspaces --ancestor` on each ancestor `package.json` and, for every ancestor with a `workspaces` field, resolves its members with npm's `@npmcli/map-workspaces` over the snapshot. Ancestor manifests that npm's `loadLocalPrefix()` ignores (dangling symlink, directory, special file, `EACCES`/`EPERM`, non-JSON, non-object JSON, falsy `workspaces`) are skipped when the gate's listing saw them in that same shape, so a stray unreadable ancestor never blocks a standalone project; if the project is a resolved member of an ancestor workspace root (nearest matching root wins), the lane refuses (never confirmable) naming that root and `-w <member>` (even when the user passed `--no-workspaces`/`--workspaces=false`); if membership cannot be determined (symlink to regular file, UTF-8 BOM, malformed truthy `workspaces`, discovery cap exceeded, or `@npmcli/map-workspaces` failure), the lane refuses accurately without claiming the ancestor is a workspace root. Otherwise, **Layer (b)** pins every npm invocation whose cwd lies under the project's ancestors, whether or not one of them holds a `package.json` (so that one which appears during the command changes nothing): (frozen config probe, frozen `ci --dry-run`, projection, and `project-bind` `npm ci`) with CLI `--no-workspaces`, asserts `workspaces == false` in the configuration audit, and requires an npm that defines `workspaces`. Because no pinned npm invocation reifies onto an existing `node_modules` (projections use `--package-lock-only` in a scratch directory without `node_modules`; `project-bind` runs `npm ci` in a fresh empty staging directory), `@npmcli/arborist`'s on-disk `--no-workspaces` prune quirks cannot trigger.
  - **Nested workspace root (own manifest declares `workspaces`):** stays on the conservative rule (`safe-core project-workspaces --strict-ancestor`): plain readable non-workspace ancestors (a falsy `workspaces`, `null`, `false`, `""` or `0`, declares none, as npm reads an ancestor) skip so the root is served unchanged; any ancestor workspace root refuses (naming `-w <member>` if it is a member of the outer root, or naming the nested-root refusal if outside the outer root's members); any unreadable/symlink/malformed ancestor manifest refuses naming that `<ancestor>/package.json`.
- **Changed-manifest belt.** Only the manifests that the verb and selection may legitimately change are published; any unexpected edit by projection refuses before publication:
  - `ci`, `prune`, `dedupe`, `update`, bare `install` (no package specs): no manifest (`package-lock.json` only).
  - `install <specs...>` with no workspace flag or `--no-workspaces`: root `package.json` only.
  - `install -w <m>... <specs...>` (or `--workspaces`/`--ws`): selected member manifests only; adding `--include-workspace-root`/`--iwr` also permits root `package.json`.
- **Multi-tree binding, verification, and scripts.** `project-bind` accepts `--member <dir>`, `--member-bin <member>=<rel>`, and (`ci` only) `--selected-root <dir>` / `--select-root`. It stages 0-byte stubs for validated in-member `bin` files (regular live files checked without following links; stubs are never published), exchanges the root `node_modules` and every member's `<member>/node_modules` in the same ordered transaction with full rollback/retention on failure or mid-run appearance, verifies all trees and workspace symlinks (`node_modules/<name>` -> `<member>`) and `.bin` links via `project-tree`, and reports lifecycle scripts across root and member trees via `project-scripts --member`.
- **Named-package ties and `Present`.** With `-w <member>`, Socket scoring ties and `present_direct` checks resolve `<member>/node_modules/<name>` first, else hoisted `node_modules/<name>`, and never satisfy from another member's tree.
- **Dropped members.** A directory removed from `workspaces` that still holds a `node_modules/` and satisfies `ValidWorkspaceRel` is admitted on the old lockfile, named in one stderr notice per directory, left untouched, and not verified. Any link target in an old lockfile outside `ValidWorkspaceRel` is withheld from old-lockfile admission so the baseline is refused rather than silently dropped.
- **Behavioural differences from plain npm:**
  1. **Materialisation scope:** selection carries to the projection for every verb, and to frozen materialisation (`npm ci`) for **`ci` only**. For `install`, `update`, `dedupe`, and `prune`, the lane installs the whole judged lockfile so unselected members' trees are not wiped when adding a dependency to one member. On a checkout with no tree, `npm install -w a` through the lane installs the whole lockfile where plain npm installs only `a`'s part; use `npm ci -w a` for a partial tree.
  2. **Member `bin` file permissions:** plain npm `chmod`s a member's live `bin` file; the lane stages 0-byte stubs and never modifies a member's live files.
  3. **Member `directories.bin` and `..` in `bin`:** refused at admission rather than expanded or cleaned.
  4. **Running from a workspace member or nested workspace root under an ancestor workspace root:** workspace members refuse naming the workspace root and `-w <member>`; a nested workspace root under another workspace root refuses naming the outer root; a standalone project (declaring no `workspaces` of its own) outside every ancestor root's `workspaces` patterns is served as its own project with `--no-workspaces` pinning.

### Project lane: the tarballs of the packages that bundle others

Ticket 2601; what it refuses is in [configuration](configuration.md). npm fetches and Go reads, so no HTTP client, credential or
registry rule is duplicated. `safe-core project-bundles --list <lockfile>` prints the registry artifacts that cover a bundled
entry, each with an `id` made of its name, version, location and integrity. `safe_gate_npm_bundles_read` (`lib/gate-lib.sh`), which the lane
and the two older npm routes share, runs `npm pack` once per artifact into `<dir>/<id>/` with the npm and the configuration of
its caller. `safe-core project-bundles --tarballs <dir> <lockfile>` (`internal/projectlane/bundles.go`) prints one reading per
bundled entry: a `reason` when the tarball does not hold it as stated, a `gap` when that could not be established, neither when it
does. It opens each tarball without following a link, compares its bytes with the integrity first (the strongest algorithm it names,
as npm does), and reads the archive as npm unpacks it: the first path component is dropped, a link is no
`package.json`, and a path written twice must agree each time. `project-decide --bundles <file>` turns the readings into
unbound entries and `bundle` gaps; which entries need one comes from the judged graph, so an entry the document leaves out counts as not read. The
covering artifact of an entry is found by one function, `lockdiff.CoveringPath`, for the comparison of two lockfiles, the binding and
this reading.

### Project lane: the entries of the auditor it calls

The lane reads the world through the auditor installed beside the dispatcher (and `safe-run`), never one the caller names. Each entry, what the
gate hands it, what the gate's consumer requires of its answer, and the case that holds both sides
(`tests/contract/lane_auditor.sh` runs the real entry and gives its real answer to the consumer; the members and types of each answer are
defined once in `tests/lib/lane_auditor_shapes.json`, and every stand-in a suite uses is held to the same definition):

| entry | the gate hands it | the consumer |
|---|---|---|
| `scanner-batch --evidence` | the identities of the plan and the names to check against the blocklist | `safe-core project-decide --evidence` |
| `package-audit --ecosystem npm --evidence-only` (no roots) | the identities whose cached Socket result may block | `safe_gate_project_lane_socket_cache_doc` |
| `package-audit --ecosystem npm --evidence-only` (named roots) | the named roots | `safe_gate_project_lane_socket_roots_doc` |
| `lane-acceptances` | the artifacts the decision left outstanding | `safe-core project-decide --acceptances` |
| `lane-revoke` | the identities adverse evidence touches, with whether the operator's own authority cleared every adverse signal (`own_cleared`) | `safe_gate_project_lane_revoke` (its reading of `.revoked`) |
| `package-audit <spec> --gate install --op install` | a named root, after a verified publication | its exit, and the receipt it leaves (`safe_gate_project_lane_receipt`) |
| `package-audit <spec> --ecosystem npm --json` | the audit `safe-run host-allow add` runs before it writes (closed stdin, no initialisation) | `safe-run host-allow review` and the grant's preflight (`.verdict`, `.warn_causes`, `.block`, `.resolved_versions`) |
| `repo-audit . --deps-only --result-out` | the project, after a verified publication | `safe_gate_project_lane_scan_report` (`safe-core project-scan-summary` on success, `safe-core project-scan-incomplete` on failure or reader timeout) |
| `record-installed`, `safe-run` host-allow | an answer the operator gave at a terminal (a closure confirmation of an unnamed dependency included) | the stores the gate reads back (the follower's ledger, `closure_allowances`, is read by the project lane alone); refuse in an agent session |

The Socket entry answers `schema_version`, `roots`, `cached_blocks` and `cache_gap`. The request carries what the reader is asked (`roots` and
`cached`) and nothing else. The operands the gate could not tie to the plan (`untied`) are the gate's own statement, kept in a file of its own that
the reader never sees; the gate does not ask the reader for them. With the final answer accepted, it alone decides for a completed call; a root
for which it and a row the reader appended as it went DISAGREE (or that the answer lacks and a row holds) is an unavailable result, never the
weaker of the two.

What each entry answers is not described by hand anywhere: `tests/contract/lane_auditor.sh` runs every real entry on fixtures that fill every
array, computes the member paths and types of the real answers, and holds them byte for byte to `tests/lib/lane_auditor_shapes.json`, which it
generates (`SAFE_TEST_LANE_SHAPES_UPDATE=1` rewrites it; the file carries `generated_by`, and an edit by hand fails the suite). Every stand-in a suite uses is
held to that file: no path and no type the real answers lack, every path they all have, exactly one document, no member repeated.
That comparison is a first net, not the hold: a stand-in is held by what it does to the gate's consumer. For each situation a suite scripts on a
stand-in (a clean answer, a block, a gap, each Socket outcome, each scanner status, an acceptance, a revocation), the consumer is given the stand-in's
answer and the real entry's answer to the same request, and gives the same documents, the same decision (exit and class) and the same line. Every
request the lane sends the Socket reader is built by a function of `lib/gate-lib.sh` that the lane and the suite both call
(`safe_gate_project_lane_socket_cache_read` for the cache alone, `safe_gate_project_lane_socket_roots_read` for the named roots,
`safe_gate_project_lane_socket_reread_request` for a consent). `SAFE_TEST_LANE_SHAPES_UPDATE=1` shows what changed, writes nothing when a case failed, and
the run is red whatever happens: the file is confirmed by a run without the variable.

## Where the components come from

`bin/safe`, `bin/safe-run` and `bin/safe-audit` each find their siblings (the others, `safe-core`, and for the dispatcher
the gate library) from their own resolved location (`readlink -f`), and from nothing else: no environment variable, no
directory under `HOME` and no `PATH` lookup. `install.sh` lays them side by side in the binaries directory; the wrappers name
the dispatcher by the absolute path it wrote; the Bun scanner adapter names the auditor by the absolute path written into it.
The tests do not reach this by a variable: `tests/lib/safe-core.sh` (`safe_test_layout`) lays out copies of the components with
the built core beside them, and a fixture is placed by overwriting the file there. `tests/contract/gate_components.sh` is the
lint and the bypass cases.

## Where the roots come from

Where safe reads and writes its configuration, its stores (host-allow, scripts-allow, the blocklist, the follow ledger), receipts, logs, caches, the tool cache, the lane's state and the exports under the
home is named by **one record**, `safe-roots`, beside the dispatcher (ticket 1682, B2). Each program (`safe`, `safe-run`, `safe-audit`, and the Go core through `internal/roots`) reads the record beside its
own resolved location with one reader (three byte-identical bash copies, held by `tests/contract/drift.sh`, and a Go twin held to the same answers by `tests/contract/roots_record.sh`); the library takes
what the dispatcher read. `install.sh` is the only writer, from the passwd home of the user who runs it and from arguments for another layout. The reader refuses (exit 100, one line) a record that is
unreadable, malformed, a symbolic link or that names a relative path, and an installed layout (the library beside the dispatcher) with no record; a development checkout (the library in `lib/`) with no record
uses the git-ignored `.safe-dev-roots` inside the checkout. There is no second record, no `--roots` argument between the programs and no redirect: a variable that names another directory is not read,
and `tests/contract/roots_lint.sh` holds that no file expands a root selector, `HOME` or `XDG_*` outside the functions listed (with their reason) in `tests/contract/roots-allow.txt`.

## What the programs run under

Each program is started as `#!<system bash> -p` (so `BASH_ENV`, an exported function, `SHELLOPTS` and a `bash` on `PATH` change nothing); a shell a program starts itself is `"$BASH" --norc --noprofile -p -c`, because `-p` does not stop a `bash -c` that takes bash's remote-shell path (a socket for stdin, or `SSH_CLIENT`) from sourcing `$HOME/.bashrc`, and the auditor's local runner is no login shell; and
assigns its own PATH, `/usr/bin:/bin`, before its first external command. The PATH the caller had is kept in `SAFE_CALLER_PATH` and read by
one out-variable accessor per program (`safe_caller_path <var>`, never through a command substitution, so trailing newlines stay intact and never collapse into the current directory; ticket 2917; the directories of Node, npm and safe's own programs are read the same way, ticket 2951); what is the caller's own (a delegate, the project's `node`) is looked up and run through it, everything else is not.
`share/tools.list` (installed beside the dispatcher) is the one source of what the programs run and of its class: plain tools from the two
system directories, delegates and `node` from the caller's PATH, scanners from the tool cache and the install directories. The tests reach
none of this by a variable: `safe_test_layout --tools-dir` / `--probe-dir` / `--system-path` lay out copies whose PATH or probe directories
are edited, and `tests/contract/gate_tools.sh` is the lint and the bypass cases.

### The environment entry (ticket 1682, B3)

The first statements of each program (the same text in `safe`, `safe-run` and `safe-audit`, held identical by `tests/contract/drift.sh`; inline, before the first function call, and not run when
the file is sourced) read the environment the process started with (`/proc/self/environ`, builtins only: no process), keep it in `SAFE_CALLER_ENV`, neutralise the shell's own variables
(`BASH_COMPAT`, `FUNCNEST`, `POSIXLY_CORRECT`, `GLOBIGNORE`, `CDPATH`, `TMOUT`, ...) and remove every exported variable that `share/env.list` does not name as taken: the tools the program runs
(`jq`, `curl`, `git`, a scanner, `podman`) inherit `HOME=/dev/null`, the C locale, a scratch directory under the cache root and nothing else. What is the caller's own is read through
`safe_caller_var` / `safe_caller_val` / `safe_caller_home` (a delegate's registry and configuration, a home file the delegate will read) and given back by one function:
`safe_caller_env_restore`, behind `safe_start` (a program of safe started by a program of safe, which does its own entry), `safe_exec` (the same, replacing the process) and
`safe_as_caller` (a tool that must see what the delegate will see: `go env`, `mise which`, `npm config`) and at the delegate's own `exec`. What the gate changes on purpose in the
delegate's environment (an allowed script, a Python isolation, mise's `[env]`, the scanner adapter) is a change of that copy (`safe_delegate_set`, `SAFE_DELEGATE_OVERRIDES`), never of the
process the gate's own tools run in. `tests/contract/env_lint.sh` derives from the code that every `SAFE_*` name a program expands is assigned by it or on the list, and that a program of safe is
started only through the three functions; `tests/contract/env_inherit.sh` runs each entry under a second tree of forged names. The tests that need a name back lay out a copy with `safe_test_layout
--seam NAME` (or `--strict-env`, which asks for the entry exactly as installed).

## Trust Tiers

Packages move through four persistent tiers:

```text
blocked        never run
host-allow     pinned versions allowed on the host
sandbox-known  known enough for sandbox execution
unknown        prompt in TTY, block in non-TTY
```

`blocked.json` is shared by `safe run` and `safe audit package-audit`, so a package
blocked during audit is also refused by the runner.

## Data Flow

Runtime decisions and audit output are intentionally separated from config:

- config: policy and machine state under `~/.config/safe`;
- data: logs, SBOMs, scan results, package checks, and IOC output under `~/.local/share/safe`.

This keeps policy reviewable while allowing high-volume generated evidence to live in data directories.
