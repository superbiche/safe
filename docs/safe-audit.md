# safe audit

`safe audit` is the evidence and verdict engine for the ecosystem.

Call it through the dispatcher:

```bash
safe audit repo-audit .
```

The compatibility `safe-audit` binary remains installed for scripts, but
documentation and examples use the dispatcher form.

Run `safe audit help` (or `safe audit --help`) for the command list.
Help and unknown commands leave the audit configuration, cache and history
alone. `check` remains an alias for `package-audit`. Use `safe audit status`
without arguments and `safe audit tools-report` with at most one `--json`.
Both commands reject extra arguments before initializing the audit stores.
The version forms `safe audit -v` and `safe audit --version` keep their
usual first-run initialization. With no executable `safe-core`, `setup`,
`diff`, `repo-audit`, `machine-audit`, `status` and `tools-report` exit 3.
Run `install.sh` from the release checkout to restore the matching binary.

## Capabilities

Both formats work before first-run initialization. The installed command
renders them in Go. A checkout without a built core uses the same ordered
capability names and produces the same text and JSON.

Use the machine-readable capability command when integrating with other scripts:

```bash
safe audit capabilities --json
```

The capability response has five groups.

- `top_level` includes package-audit, repo-audit, machine-audit, tools-scan, diff, status, sas and relais.
- `ioc` covers lookup, list scanning and updates.
- `setup` covers machine setup and scanner bundle creation.
- `sas` includes `pack` to prepare a Linux collector, `supplement` to
  complete its observation and `npm-optionals` for watches with explicit
  platform packages. `installed` compares those packages with local npm
  manifests without starting the tool. `probe` checks public metadata for
  changes and `unavailable` records a failed collection offline.
  `packagist` adds an optional Composer advisory source.
- `relais` includes `compare` for local comparisons of installed Composer
  files with signed archives in projects with partial public coverage.
  `campaign` selects exact Composer and npm versions for maintenance
  and rechecks the resolved project.

## Public qualification and local maintenance

Use [Sas and Relais](sas-relais.md) to prepare a public release before its
normal age and check what a proposed change would do on a particular host.
On Linux, `safe audit sas pack` can prepare a disposable worker offline.
`safe audit sas collect` reads a trusted list of public names. A cluster
worker can read public archives and OSV without `curl` and pass its
observation to `safe audit sas supplement` on a trusted scanner with
a local Grype database. Separate commands sign and verify the resulting
snapshot. `safe audit relais watch`
drafts exact requests from local locks for review. It contacts no
registry and publishes nothing. Its private draft cannot serve directly
as an origin watchlist. Scoped npm names require a separate trusted
list via `--known-public`. `safe audit relais select`
lists possible replacements before age filtering.
[`safe audit relais campaign`](sas-relais.md#choose-versions-for-a-maintenance-campaign)
chooses exact versions for a maintenance batch, produces resolver inputs
and rechecks the resolved project. `safe audit relais plan`
uses the local project, a trusted inventory and a proposed lockfile.
For a mixed Composer project, collect with `--packagist advisories` and
`--archives` on an approved list. Then use
[`safe audit relais compare`](sas-relais.md#compare-public-distributions-in-a-mixed-composer-project)
to examine the measured packages while leaving the deployment open.
These observers grant no installations and run no package scripts. The normal
install gate stays available when the origin is offline.

## Scanner Setup

`safe audit setup` detects already-installed scanner tools and can install
scanner binaries from an explicit local bundle. It does not download upstream
release assets, run `curl | sh`, or run language package installers.

Scanner dependency policy and upstream links are documented in
[External Dependencies](dependencies.md).

Create a bundle from an audited machine:

```bash
safe audit setup --create-bundle ./scanners.tar.gz
```

Omitting the path after `--create-bundle` selects the default archive.
An explicit empty path is refused. Creation skips machine selection
and cannot be combined with a target or `--bundle`.

A bundle holds the scanners themselves. When a scanner is found through a
mise shim, `safe` asks `mise which` in your home directory and packs the
program it names; the manifest records that path. The mise it asks is the
one in the install directories or the system ones, never one from the
caller's `PATH`. Creation fails, names the scanner and leaves an existing
archive as it is when a shim leads to no program or when a scanner is a
script instead of a standalone executable, or a file that was cut short. To
pack another build, put its
executable in `~/.local/bin` and run `safe audit setup` first.

Install that bundle on a target machine:

```bash
safe audit setup local --bundle ./scanners.tar.gz
```

For `setup`, a positional machine name is one target, even if it contains
a comma. It takes precedence over `--machine` and `--all`. To select a list,
use `--machine desk,other` alone. Setup stops at the first failed machine,
returns its exit status and leaves later machines untouched.
Use `--validate-path <path>` to select the directory checked after setup.

Use a bundle from a source you already trust. The v1 manifest records
the host, time, source paths and version strings for inspection. It does
not authenticate the programs. The Go writer publishes the gzip tar
archive by rename after it finishes writing all three files.

The reader requires one nonempty regular file for each of
`bin/osv-scanner`, `bin/syft` and `bin/grype`. It accepts an optional
`bin/` directory entry and `manifest.json`. Extra entries, links,
duplicates and truncated transfers fail before installation. Recreate
nonstandard bundles with `safe audit setup --create-bundle`.

Local setup stages all three programs under the destination directory
and replaces each executable by rename. The three renames are separate.
Remote setup sends the bundle and safe's own program to a private
directory of the other machine, which checks and installs the files there
in the same way. Allow space for the bundle beside the extracted files.

### How a scanner is resolved

A scanner that does not resolve is reported missing, and a missing scanner
degrades the verdict to WARN — which looks exactly like a finding. A scanner is
**never taken from the caller's PATH**: a program that a project file or a shell
profile placed first on PATH must not be able to play the part of the check
(`socket` has never been taken from PATH; the others follow it). Resolution goes
through two steps in this order:

1. **The machine's tool cache** (`~/.config/safe/audit/tools.json`), which
   records the absolute path of each scanner found at detection time.
   Relative entries and directories are ignored. Run `safe audit setup`
   to refresh a hand-edited cache.
2. **The standard install directories** — `~/.local/bin`, `~/.npm-global/bin`,
   `~/go/bin`, `~/.cargo/bin`, `~/.local/share/mise/shims` — for a scanner
   installed since the last detection. They are the OPERATOR's own (the passwd entry of the user the program runs as, never `HOME`).

A scanner that starts another program by its name (`govulncheck` and `osv-scanner` start `go`, a scanner written for Node starts `node`)
finds it in the same install directories, the system directories, `/usr/local/bin` and `/usr/local/go/bin`, in that order. The caller's PATH is not
searched: a `go` that a project puts first on PATH would otherwise answer for the check. A wrapper of safe is passed over: the scanner gets the next
program of that name, the one mise names for your user when it is a mise shim, or the one safe moved aside for its wrapper. `safe audit tools-report` and `safe doctor`
name a program that a scanner needs and that only the caller's PATH holds: install it, or link it, into one of these directories.
A package manager the audit runs keeps the caller's PATH first.

No directory comes from the environment: `SAFE_AUDIT_SCANNER_DIR`, which used to be looked in first (and put on the PATH of a command, and handed to the remote copy of a
scan), is not read by any program: a directory a caller names selected the scanner of a scan. A test names its own directory in the layout it owns.

What records a scanner in the cache is detection: `safe audit setup`, and the
refresh every scan makes. It runs in a plain shell (no profile, no rc file: `$HOME` names no code that runs
there), so a scanner is recorded when it is in `/usr/bin` or `/bin` (a distribution package), in the install directories above (a mise install
through its shims directory) or in the probe directories, the home-based ones being those of the operator's own home (the passwd entry of the user the program
runs as: never `HOME`, which a caller names), so nothing a caller's `HOME` holds changes what detection records (a development checkout, which is not the installed gate, keeps `HOME`); a scanner that only a login profile put on the PATH (a prefix added by `.bash_profile`) is not recorded any more. Move it into one of those directories or `/usr/bin`; `safe doctor` and `safe status` name it meanwhile, while it is on the PATH of the shell that runs them. After an
upgrade, a machine whose scanner was found *only* through the PATH of the caller
(a trimmed script PATH that nevertheless held it) and is not in the cache or in
those directories no longer finds it: the scan says so as it always did (the
scanner is reported missing, the verdict WARN), `safe doctor` and `safe status`
name a scanner that is on the caller's PATH and not found by a scan, and
`safe audit setup` records it once it is installed where detection looks.
Local detection searches the system directories first and then the
operator directories. The remote login shell searches its own PATH
and the installation directories under its own home.
The tools that are the caller's own — the package managers a gate fronts, and
`node` beside `npm` — are still taken from the caller's PATH; every other program
safe runs (`curl`, `git`, `podman`, …) comes from `/usr/bin` and `/bin` only (see
[configuration](configuration.md#what-the-gate-looks-up-and-where)). `safe audit
tools-report [--json]` prints, per tool, its class, what it resolved to and
whether it is present.

A local refresh keeps a previously detected executable if the probe misses
it and the file still works. A remote refresh uses only the remote probe.
A failed or incomplete probe stops the operation and leaves the entry intact.

Writers of the tool cache take turns on `tools.json.lock`. Each writer
rereads the cache under the lock so concurrent updates for different machines
survive. A changed entry is written beside the cache and renamed into place.
Readers see a complete file and an unchanged refresh leaves the inode alone.
Writers wait up to ten seconds for the lock.

On first use, `safe audit` creates private audit directories
and publishes the default `machines.json` and empty `host-allow-log.jsonl`
only where missing. Each seed is complete before its name becomes visible.
Concurrent starts preserve an existing file, including its modification
time. A symlink to a regular file works for these two files. A dangling
link or a non-regular file stops initialization. Repair the path and retry.
Help, capabilities, the evidence reading and commands with the
leading `--no-init` option skip this step.

During initialization, safe recreates a missing, empty or malformed cache
as an empty object. It refuses to replace a symlink, directory or other
special file. `scanner-batch` needs no tool paths and skips this step.

A cache that cannot be *read* — a directory in its place, a file the config
directory will not let safe rewrite — is audit-infrastructure breakage, and
scans refuse on it with a repair hint. It is never reported as a missing
scanner: those are opposite facts, and conflating them sends an operator
reinstalling scanners that were installed the whole time.

## Reading audit history

`safe audit status` lists configured machines, names from the tool cache
and the most recently modified JSON report under the results directory.
At equal modification times the last path in byte order wins. The displayed
day comes from the filename. An empty history shows `last scan:      none`.

`safe audit diff` compares the last two daily SBOMs for each selected
machine in filename order. For example, `safe audit diff --machine local
--since 7d` compares the latest inventory with the last earlier filename
whose modification time is at or before the cutoff. The cutoff accepts
seconds, minutes, hours, days or weeks (`s`, `m`, `h`, `d`, `w`) and GNU
`date -d` expressions such as `2026-02-15`. Compact durations use decimal
integers, so `08w` is eight weeks and `010w` is ten. Use a single number
and unit. Arithmetic such as `1-2w` and combined units such as `2h3m` are
rejected. The same rules apply to `ioc --update --since`.
Both commands use `safe-core` to expand durations
and GNU `date` to apply the local calendar. The cutoff is recalculated
for each machine and after a first scan.

With no inventory, `diff` requests one scan. `--project <path>` supplies
its target. A single inventory or no eligible predecessor produces a warning.
History belongs to the machine. A later scan on the same day can replace
that day's files, including when it targets a different project.

Added and removed counts include each unmatched name/version occurrence.
Version changes and new finding IDs are unique and sorted. IDs come from
the reports for the two inventory dates. If either report is missing,
`New CVEs: 0` means no IDs were compared. Invalid paired documents stop
the comparison. The optional host-allow section includes entries at or
after the previous inventory's modification time. It applies the UTC
offset in each timestamp before comparing instants, then shows the
original timestamps in log order. An unreadable or malformed log omits
that section.

## Project And Machine Scans

`repo-audit` takes one local project directory and defaults to `.`.
For a project on another host, use `machine-audit --project <path>
--machine <name>`. The project path only needs to exist on that host.
Only `repo-audit` accepts `--filter-private-npm` and `--grype-local-db`.
The latter disables Grype's automatic database download during matching.
The npm project lane uses it because its post-install report has a 60-second
default deadline. A missing or expired database still produces a scanner error.
Run `grype db update` outside the lane or enable the [daily tools scan](tools-scan.md).
Ordinary repo scans retain Grype's automatic refresh.

Both commands parse their options and select their targets before they
start work. Supply at most one mode flag, even if the
two flags are identical. Each option that takes a value consumes the next
argument literally. Use a separate `--pip-requirement` for each file.
`--result-out` requires a single target.

Local project scan:

```bash
safe audit repo-audit .
```

Verbose project scan:

```bash
safe audit repo-audit . --verbose
```

Default project and machine scans use `source` mode. This is the normal
high-signal mode:

- audit dependency manifests and lockfiles;
- stage first-party source files for SBOM and source-risk checks;
- skip installed or generated dependency trees such as `node_modules/`,
  `vendor/`, virtualenvs, caches, and build output.

The staged source scan includes high-signal static checks for suspicious loaders
and credential/network use. A default machine scan discovers projects under the
configured scan root and scans those project roots; it does not fall back to
scanning every random source file under the whole root unless you pass an
explicit `--project` target or `--full`.

Scan modes:

| Mode | Flag | What it scans | Main use |
| --- | --- | --- | --- |
| `source` | default | Dependency evidence plus first-party source, excluding installed deps and generated trees. | Normal project and machine scans. |
| `deps` | `--deps-only` | Dependency manifests and lockfiles only. | Fast dependency check when source-risk scanning is not needed. |
| `full` | `--full` | Full target tree, including installed deps such as `node_modules/` and `vendor/`. | Deep investigation when speed is secondary. |

`--full` decides what the SBOM and the vulnerability scanners cover. The
source-risk checks of a local `--full` scan read the whole tree, nested
repositories included. When a
remote `--full` scan builds its SBOM over the SSH tunnel, they read first-party
files only: every file of the target except installed and generated trees,
nested repositories and paths a `.safe-audit` ignores.

`--verbose` prints the resolved target, scan mode, project roots, lockfiles,
manifests, staged source files, skipped nested repositories, and scanner inputs.
Use it when confirming that a scan is constrained to the intended project or
machine root.

Both audit commands check the machine tools (`osv-scanner`, `grype`, `syft`)
before scanning. Local collection also checks the commands selected for the
project, such as `npm` or `composer`. A missing tool normally produces install
guidance and a command to rerun. With both stdin and stdout on terminals,
each check offers one choice for the missing tools in that group. Only
`y`, `Y` and `yes` continue. Pressing Enter, declining or giving an unknown
answer skips the scan (status 2). Without a terminal the default is to skip.

`--allow-missing-tools` continues automatically only for missing project
commands. The report names the gap. A missing machine tool still requires
the partial-audit confirmation. An unreadable machine tool cache stops the
operation with repair guidance. Neither confirmation installs tools or
records a standing choice.

Dependency-only scan:

```bash
safe audit repo-audit . --deps-only
```

### Private packages in a scan

The names of a [private registry](private-registries.md) you registered never reach a public service, in any scan, with no option
to pass. `osv-scanner`, `npm audit`, `pip-audit` and the Go tools get a copy of each lockfile or
manifest without the private packages. When safe cannot write such a copy with certainty (a Yarn or Bun
lockfile that names a private package, for example), the file is not handed over and its coverage is
reported as `partial`. Syft and Grype ask nobody: the SBOM on this machine holds the private packages, and Grype
matches the inventory without them, because the advisories of a public package of that name say nothing
about yours.

The result document counts what was left out, per ecosystem, in `private_omitted` (absent when nothing was).
A private-registry store that cannot be read, or a malformed `follow.signers`, stops the scan before any
scanner starts.

`repo-audit --filter-private-npm`, which the npm project lane passes, adds one thing: the result records
`private_npm_filter: {"filtered": <bool>, "omitted": <int>}` for npm.

### Project discovery

A scan walks its target once, on the machine that holds it. It lists regular files and
does not descend through directory symlinks. Each manifest belongs to the
nearest enclosing `.safe-audit` directory within the target, or to its own
directory if there is no configuration. A root appears once even when it
has several manifests. An `npm-shrinkwrap.json` contributes lockfile
evidence but does not establish a project root on its own.

Dependency staging uses the manifests. Source staging also includes
recognized first-party files under the discovered roots, even if a file
appeared before its project's manifest. A target with no project markers
can supply its own fallback root for an explicit scan. The default machine
scan keeps unrelated files outside its scope.

The source-risk checks of a tunneled remote scan take a wider list from the
same walk (`first-party`): every regular file it reaches, without the rules on
file names and project roots, so a script with no extension is still read.

An incomplete walk stops the scan before the cache lookup or the
publication of a report. A remote scan uses the same rules: the walk is done
by the copy of the program that runs on the other machine.

With `--deps-only`, when the scanned project declares a workspace
(`workspaces` in `package.json`, or `pnpm-workspace.yaml`), a JavaScript project below it that has a
lockfile of its own and that no workspace pattern names is left out: an install
here does not read that lockfile. A vendored copy of another repository is the usual case. One line
names what was left out. Its other ecosystems are still audited, and the
other modes scan it.

### Project configuration and ecosystem selection

For local and locally staged trees, discovery and the choice of the adapters
share the line parser for `.safe-audit`. Each root uses its own settings.
For example, a project can request the Python adapter even when its
requirements file has a custom name.

```text
ignore:
  - generated/
ecosystems:
  python: true
scanners:
  python: pip-audit
```

Only the three headers shown above change sections. Indentation is
optional. A `#` starts a comment. The last valid assignment for each key
wins. Use lowercase `true` to request an ecosystem or `false` to disable
it. Omit the key for automatic detection. The selector checks regular
files directly under the root, including symlinks to regular files.
The inventory's ignore patterns do not override those checks.

| Key | Default adapter | Files used for automatic detection |
| --- | --- | --- |
| `npm` | `npm-audit` | `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `bun.lockb` |
| `python` | `pip-audit` | `pyproject.toml`, `requirements.txt`, `requirements-dev.txt`, `requirements.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock` |
| `php` | `composer-audit` | `composer.json`, `composer.lock` |
| `rust` | `cargo-audit` | `Cargo.toml`, `Cargo.lock` |
| `go` | `govulncheck` | `go.mod`, `go.sum` |

An explicit `--pip-requirement` also selects Python unless the root sets
`python: false`. Use that option to supply a custom file. Enabling Python
alone does not select a particular file.

The tool check and per-root collection each read the settings in table
order. The tool check lists each command once, at its first occurrence.
Adapter names accept ASCII letters, digits, dots, underscores and hyphens.
An unknown adapter produces a configuration error row if collection runs.
Project settings cannot add executable commands. An incomplete selection
stops the operation.

### Selecting local inputs

After discovery, the scan selects files for each consumer. The
inventory used for the cache keeps its original paths.

- A scanner that asks a public service gets a file without the registered
  private packages, or no file (see [Private packages](#private-packages-in-a-scan)).
- Python targets start with `requirements.txt` and `requirements-dev.txt`
  when present. Explicit `--pip-requirement` files follow in command-line
  order, skipping paths that resolve to an earlier file. `repo-audit`
  resolves relative arguments from the project directory. `machine-audit`
  uses the caller's working directory even with `--project`. A project with
  `pyproject.toml` also contributes its directory.

### Staging project files

For dependency and source scans, the selected regular files are copied
into a fresh private directory, which Syft reads.
A missing file, a changed file during copying, a symlink in a selected path
or a write failure stops staging. An empty selection still produces an empty
tree and a warning. Local full mode uses the original tree and the Syft
exclusions from discovery.

During discovery, remote dependency and source scans skip inaccessible
or disappearing subdirectories just as local discovery does. A failure to
copy a file already selected still stops staging.

When a remote strategy needs project files, the program on the other
machine sends a gzip-compressed tar archive. Allow local temporary space for
both the archive and its extracted files. The sender's exit status is
checked before the transfer is extracted. The receiver accepts
regular files and hard links to earlier files in the tree. It checks paths,
the tar end marker and the gzip checksum before publishing the directory.
A failed transfer no longer triggers a retry with just the manifests.
If staging fails, the command returns an error without a verdict for that tree.

### Network and cloud file systems

A scan does not enter a directory below its target on which a file system of
another machine is mounted: NFS, SMB, Ceph and the like, and every FUSE file
system (sshfs, rclone, WebDAV, a desktop's remote folders) but those that keep
their files on this machine (gocryptfs, mergerfs, ntfs-3g, ...). Nor does it
enter an automatic mount that nothing has opened yet, since looking into it would
mount the share. Reading one costs the network and the quota of the drive, and
can take hours.

The scan names each directory it did not enter, in its output, in its summary
(`Not scanned: …`) and in the result document (`not_entered`). For another machine
that is scanned from a copy of its files, only the output names them. A target
that is itself on such a file system is scanned: `safe audit repo-audit <path>`.
A tool that looks for the packages of a project itself can still list such a
directory when it lies inside the project: `govulncheck` with a Go module,
`pip-audit` with a Python project that has no lockfile. `safe audit ioc` searches
every directory below its target.

### Nested repositories

A repository nested inside the target is skipped: linked git worktrees (a `.git`
file pointing into `<repo>/.git/worktrees/`) and independent clones (a `.git`
directory) are second copies of a codebase, and auditing them as part of the
target reports the same findings once per copy. A project with 11 worktrees
under `.task/` produced 4356 packages and 72 CVE criticals where 6 were real.

Git **submodules are kept**. Their lockfiles are the parent project's
dependencies, and they are part of what the parent builds. A submodule has its
gitdir in `modules/` of the parent's own gitdir: `<repo>/.git/modules/` for a
main checkout, `<repo>/.git/worktrees/<name>/modules/` for a linked worktree,
and one more `modules/` for a submodule of a submodule. The rule resolves the
two `.git` entries and requires the gitdir to name the directory back, as Git
records it in `core.worktree`. What a nested repository writes in its own
`.git` file is not enough, and a linked worktree of a submodule is skipped like
any other. When the parent's gitdir is not there, or belongs to another
checkout, the target is a copy (a staged worktree, a container mount): the
rule then compares only the paths in the two `.git` files.

The rule is ancestry, not "carries a `.git`": a directory is skipped only when
another directory at or below the scan target — the target itself included —
also carries a `.git` entry. A `machine-audit` scan root is a plain directory
holding independent repositories side by side, so none of them has such an
ancestor and all of them stay discovered.

Detection does not descend derived directories (`vendor/`, `node_modules/`,
`build/`, and the rest of the skip list). A repository found there is a
source-installed **dependency** — `composer install --prefer-source`, a CMake
`build/_deps/` fetch — not a second copy of the project, and `--full` exists to
catalog installed trees, so it catalogs those as it always has.

Skipped roots are excluded from manifest and lockfile discovery, from the
staged source scan, from the `.safe-audit` config walk, and from the SBOM,
`--full` included. A remote `--full` stage leaves them on the remote host; it
still sends submodules, installed trees and the target's own `.git`. A scan
that skipped any prints one line saying how many;
`--verbose` lists them.

The SBOM exclusions mirror that scope. A skipped root is handed to Syft as an
anchored, escaped `./path` — escaped, because a directory literally named
`clone[1]` is a directory, not a character class, and `clone{a,b}` is not
alternation. Each `.safe-audit` ignore composes with its config's own
location: a bare name matches at any depth under that config's directory
(`./cfg/**/name` for a config in `cfg/`), while an explicitly authored prefix
keeps its shape — `./x` at the config's root, `*/x` one level below it,
`**/x` any depth under the config's directory. A root config's `./x` stays root-only;
Syft never receives a pattern with the any-depth wildcard in front of the
config's directory, which would exclude same-named paths outside the
config's scope and miss deeper ones inside it.

### What osv-scanner is handed

osv-scanner selects an extractor from the filename, and a file it has no
extractor for is fatal for the **whole batch**: it exits nonzero, writes
nothing, and discards the lockfiles it had already extracted. So discovery's
set is translated before the scanner sees it:

- `go.sum` is replaced by its sibling `go.mod` — the Go extractor reads the
  module file, never the checksum file.
- `bun.lockb` is replaced by its sibling `bun.lock`; the binary format has no
  extractor. `bun.lock` on its own is read directly.
- A file without a regular sibling of the required name is dropped, and
  the drop is reported. If multiple files select the same path, its first
  occurrence determines its position in the batch.

Two safeguards sit behind the translation, because the failure it prevents is
silent by nature — the tier goes missing while the scan still completes:

- If the batch fails anyway, each lockfile is rescanned on its own and the
  results are merged. One unreadable file costs its own coverage, never the
  whole tier; the tool status becomes `partial` and names the file.
- Coverage that was lost is stated on the surface's closing line
  (`finished ... with degraded coverage: ...`), not only inside the result
  JSON's `tool_status`. A degraded tier also WARNs the verdict and blocks
  caching.

`safe audit lockfile-support [--json]` probes the installed scanner against
every format safe hands it and reports any it can no longer read. `safe doctor`
runs it, so a scanner upgrade that drops an extractor is visible before it
costs a scan rather than after.

### Advisory details in scan reports

Project and machine reports list distinct critical/high OSV and Grype findings,
critical first, with each advisory ID, affected package/version, scanner, and
upstream summary. Entries are deduplicated by scanner, advisory ID, package, and
version; the headline counts include repeated occurrences across scanner inputs,
so they can exceed the number of listed entries. Multiline summaries become one line, capped at 240 characters.
The result JSON preserves the full upstream text. Bulk report data passes through
stdin rather than process arguments, so large findings and scan deltas are
not constrained by the operating system's per-argument size limit. If the scanner or an older
cache entry supplies no summary, the report says so and still shows the ID;
`--no-cache` refreshes old results with any descriptions supplied by the scanners.

An OSV finding counts in the band that the package gate's severity ladder gives
it (see below), and shows the label or the CVSS vector that agrees with that
band. One whose severity cannot be read is shown as `unknown` and counts as
medium: this is the project report's rule.

Notes taken from a scanner's stderr, the directories beside them and the lines
of the source scan are printed on one line, without control characters and
without invisible format characters such as the bidirectional controls. The
result JSON keeps the original text.

Unsupported ecosystem audits are grouped by scanner and reason, with a count
of affected roots. Individual roots remain in the result JSON. Successful and
broken ecosystem audits keep their per-root detail. This presentation does not
change verdicts, counts, or operator overrides.

### Scan cache for dependency scans

A dependency-only scan reads only dependency evidence: the lockfiles and
manifests discovery finds, plus the few per-root files a scanner reads to
decide its answer (enumerated below). When the evidence and scanner set
match a cacheable scan less than 24 hours old, the auditor can reuse the
recorded result. Advisory databases may have changed in the meantime.
The first line of a replay shows its age.

```text
[safe audit] scan cache hit (17m old) — dependency evidence unchanged; --no-cache forces a fresh scan
```

The verdict, counts, and exit code are the recorded ones. Entries live in
`~/.local/share/safe/audit/scan-cache/<sha256>.json`, keyed on the machine,
target, mode, and each evidence file's own hash. Changing the contents of
a lockfile or manifest forces a fresh scan. `--no-cache` skips both lookup
and storage. The TTL is fixed at 24 hours.

The cache can only ever skip work, never invent a verdict: a missing, expired,
corrupt, or structurally unrecognizable entry falls through to a real scan, and
a scan with no dependency evidence at all is never cached. Source and `--full`
scans are never cached — they stage arbitrary files whose set the evidence hash
does not capture.

An entry is replayed only for the request that produced it. The stored envelope
records the schema, key, machine, target, and mode, and every field is checked
before replay. The key includes every ecosystem marker at each discovered
root and the registered private namespaces, which decide what a scanner
is shown. An entry of an earlier schema is not read, so the first lookup
after an upgrade may run a fresh scan. No manual cache cleanup is needed. The reader checks the report's
identity, counts and scanner coverage as well as the
envelope. A malformed entry triggers a fresh scan. On a hit, the summary
and `--result-out` come from the same bytes even during a concurrent refresh.

The auditor checks the key and the set of paths again after scanning.
If either changed, it returns the report without caching it. The key uses
relative paths so a remote target can move between staging directories.
An unreadable or non-regular input, or a path containing a line break or
backslash, disables caching for that scan. Cache writes are atomic and a
failed write leaves the scan result available.

A result is stored only when the scanner set that produced it is fully
represented by the key. Nothing is cached when:

- **govulncheck is involved at all.** It analyses `./...` — Go source, which no
  evidence hash covers. That holds even when it was merely absent, so
  installing it later is never masked by a replay of the run that lacked it.
- **a composer audit answered from the installed tree.** `composer audit`
  reads `vendor/composer/installed.json`, then drops every recorded package
  whose install directory is absent. Two things therefore decide its answer
  that no file hash can represent: the metadata bytes (a `vendor/` rebuilt
  from another branch changes the verdict under an unchanged lock) and the
  mere existence of each package directory (creating one empty directory
  turned a clean result into one critical while every hashable byte stayed
  identical). Keying that would mean reproducing every installer's
  package-presence rules, so the lane is not replayable at all. Each
  composer record carries the state that decided it — `installed`, `lock`, or
  `none` — and only the last two are cacheable. **The cost is real**: a PHP
  project with a vendor tree re-runs the dependency scan at every install
  preflight. A project audited from its lock — a path package, a checkout
  before its build — still replays.
- **an ecosystem audit failed, was absent, or returned partial coverage**, or
  any of osv-scanner, syft and grype is in a non-ok state. Missing coverage is
  not a cacheable answer. (A deterministic `unsupported` record — npm audit
  facing a pnpm lockfile — and a `covered` record — an npm workspace member
  covered by an enclosing workspace root's `ok` lockfile audit — *are*
  cacheable: both are decided by files that are in the key, including each
  file's regular-versus-symlink kind and the on-disk root lockfile
  alongside the copy without private packages. This also applies
  when the lockfile is a symlink.)

Beyond the manifests and lockfiles discovery finds, the key also hashes the
per-root inputs that decide what a scanner *asks*: `.npmrc` (which registry
`npm audit` queries), `.safe-audit` (which ecosystems are audited at all),
`setup.cfg` and `setup.py` (the dynamic dependencies pip-audit resolves when it
audits a `pyproject.toml` by path: a change there alone, the pyproject
unchanged, is a miss), and every known evidence name that exists as a
**symlink** — discovery walks regular files, but `npm audit` reads the link
happily.

The **scanner set** is part of the key too: each tool's presence and, when
present, its path, size and mtime. Installing pip-audit gains a project Python
coverage it did not have; removing it loses that coverage. Neither touches an
evidence file, so without this a cache hit would replay a verdict produced by a
different set of tools.

One input remains deliberately outside the key: **advisory databases**. OSV and
the ecosystem audits consult live data that can gain an advisory while an entry
is still fresh. That window is exactly the TTL, and it is the price of the
cache: pass `--no-cache` when a
scan must reflect advisories published in the last hours. A replay always says
so on stdout, with the entry's age.

Evidence is re-enumerated and re-hashed after the scanners finish: if a
lockfile or manifest changed while they ran — or a file that was not there
before appeared, like a `.safe-audit` that switches an ecosystem off — the
result describes a project that no longer matches the key, and is not cached. A file that is swapped out and restored inside that same
window is not detected — the residual is the same class as absolute-path
invocation, documented in [Install Wrappers](install-wrappers.md).

Evidence paths enter the key relative to the scan root rather than by absolute
path, so a target staged into a fresh temporary directory on every run derives
a stable key.

### Ecosystem audits and `audit_totals`

Beside osv-scanner and grype, a scan runs each ecosystem's own auditor in the
project root: `npm audit`, `composer audit`, `cargo-audit`, `govulncheck`,
`pip-audit`. Each reports in its own shape, and safe normalizes them to one
record with per-severity counts.

Every scheduled auditor has one result in the report. A missing result
stops assembly before publication.

`npm audit` never runs in the project. It runs in a private directory that
holds the lockfile and the manifest only, under the operator's npm
configuration. The project's `.npmrc` is read for one thing, the registry it
names. When that is a registry of its own, `npm audit` is recorded as
`unsupported` and asks nobody: npm would expand a `${VARIABLE}` in that address and
send it there. osv-scanner still covers the lockfile. A scope that is registered as
private as a whole (`@scope/*`) may have its registry named there: none of its
packages is in the lockfile that `npm audit` reads. The audit always covers
development, optional and peer dependencies, whatever the project's
or the operator's configuration omits from an install.

A Python project with a `uv.lock` or a `poetry.lock` is audited from the exact
versions of that lockfile. Its `pyproject.toml` is not resolved again: that
could choose other versions, needs a Python the project supports, and may
build the project.

- A scanner's **exit status is not trusted alone** — npm audit and pip-audit
  exit nonzero when they *find* something. Output that parses as a result is a
  result; anything else (empty, HTML from a proxy, an unknown shape) is
  `status: "error"`. "Ran, failed, found nothing" is never reported, because it
  is indistinguishable from a clean project.
- The npm reader sums the severity counters directly. A negative,
  fractional, repeated or overflowing count produces a scanner error.
- Counts are **advisories, not dependencies**. pip-audit lists every dependency
  with its own `vulns`, and composer keys advisories by package.
- A severity that cannot be determined is `unknown`, never `medium`.
  cargo-audit advisories usually carry only a CVSS vector, which safe scores.
- Evidence a scanner **structurally cannot read** is its own state,
  `unsupported`, distinct from both a finding and a breakage: `npm audit` needs
  an npm lockfile, so a pnpm or Yarn project is reported as not run rather than
  as a broken scanner. It does not change the verdict — osv-scanner reads that
  lockfile, so the project IS covered, and warning there would put every pnpm
  project behind an operator prompt for a tool that was never going to answer.
  A `package.json` with **no lockfile at all** is different: nothing covers
  those dependencies, so that WARNs rather than reporting a clean project.
- An **npm workspace member** (`package.json` with no lockfile beside it) whose
  exact case-sensitive relative path under an enclosing project root inside the
  scanned tree (with no symbolic link on the path, manifest, or lockfile) is
  listed as a non-link `.packages[<rel>]` target of a `node_modules/*` `link`
  entry in a readable npm lockfile (version 2 or 3) is recorded as `covered`
  (with fixed note `covered by the workspace root's lockfile` and a
  `covered_by` field naming the enclosing root relative to the scan target)
  only when these further conditions hold: every dependency declared by the
  member's `package.json` (`dependencies`, `devDependencies`,
  `optionalDependencies`, `peerDependencies`, `bundleDependencies`/`bundledDependencies`,
  and matching `name` when both state one) is held at the same spec in that
  lockfile entry, every dependency it declares (the four maps; a peer only when
  `peerDependenciesMeta` does not mark it `optional: true`) has a resolved record
  in that lockfile, the root's own npm configuration names no workspace, and the
  enclosing root's own `npm-audit` row is `ok`. A record
  is looked for as Node resolves: `<member>/node_modules/<name>`, then each
  ancestor directory's, then the root's `node_modules/<name>`; the first key
  present decides and must be a version (with no `link` member, or `false`), or
  a link (`link: true`) to a local record that is not itself a link and is not
  under a `node_modules` (a sibling member, a local directory): npm reads every
  truthy `link` as a link and audits no link as a registry package. A name that
  is not a package name has none. A project `.npmrc` beside the root lockfile can
  make the root's audit read some workspaces only (`workspace`, `workspaces`,
  `include-workspace-root`): no member is `covered` when that file is anything
  but a regular readable file, or when a line of it holds the word `workspace`,
  a backslash or a `$` before its first `=` (a comment line included). If the
  member's manifest is ahead of or out of step with the lockfile entry, if a
  declared dependency has no such record, if the root's npm configuration may
  select workspaces, or if the root's `npm-audit` row did not return `ok`, the
  member stays `unsupported` with a fixed note explaining why. The
  check is of the member's own declared dependencies: the dependencies of those
  records are not walked (a lockfile that omits a transitive record is audited as
  written, for a member as for the root), and it does not test that the resolved
  version satisfies the declared spec. `covered` says the member's dependencies
  are among what the root's `npm audit` was asked to read. Scanning a member alone never
  reads above the scan target; pnpm, yarn and bun workspaces keep their
  `unsupported` rows. `covered` rows are not counted in `audit_totals` (the
  root's `ok` row already carries the counts) and are not coverage gaps. The member is compared with the on-disk lockfile while the root's `npm audit` reads the one without the registered private packages: `covered`, like the root's `ok`, then speaks of the public dependencies only, the private packages being withheld from that audit by design.
- `cargo-audit` is started by its own path, since `cargo audit` would run the
  first one of the caller's PATH. It receives `--file Cargo.lock` and never
  generates a lockfile.
  A Rust root without its own `Cargo.lock` is reported as skipped with a missing
  coverage warning, including a workspace member whose lock lives at another
  root. Existing lockfiles at other discovered roots are still audited. Provide
  the missing lockfile and retry where independent dependency evidence is needed.
  This avoids cargo-audit's default `cargo update --workspace` re-entering the
  package gate during a project audit. If the file disappears after the check,
  the explicit file argument makes the scanner fail instead of generating it.
- Coverage that is partly missing is `partial`: when pip-audit audits two
  requirements files and one fails, the advisories the other one found are
  still counted. A failure in one target must not erase a critical found in
  another.
- A scanner reporting **nothing to audit** is a clean result, not a breakage:
  a `composer.json` with no dependencies makes `composer audit` exit 0 with an
  empty stdout and `No packages - skipping audit.` on stderr. That is a
  complete answer — zero advisories because there is nothing to look at — and
  it is recorded as `ok` with the note `composer reported no packages to
  audit`. Mirrors the osv-scanner `No package sources found` benign zero.

A scanner that is **absent** does warn (its coverage is genuinely missing), and
a scanner that **failed** warns and blocks caching. `pip-audit` audits every
declared target — `requirements.txt`, `requirements-dev.txt`, a
`pyproject.toml` *by path*, and every file named with `--pip-requirement`
(the install gate threads the `-r`/`-c` files of the command being gated,
whatever their basename; they join the scan-cache evidence) — because a bare
`pip-audit` audits the active Python environment rather than the project,
and stopping at the first target hid every dev-only advisory.

`govulncheck` is required to exit 0: in `-json` mode it reports findings in
the stream, so a nonzero exit means the run itself failed, whatever prefix it
managed to write. That stream is a sequence of **concatenated JSON documents**,
each pretty-printed across many lines — not NDJSON — and safe slurps it as
such. A stream that stops mid-document still fails to parse and is still an
`error`; a run whose findings were truncated is never reported as clean.

A scanner that exited 0 but whose output could not be validated says exactly
that (`output validation failed (scanner exit 0)`) rather than
`failed (exit 0)`: the status is still `error`, but the note names the output
as what broke instead of implying the tool did.

`composer audit` reads the **installed** tree by default, and `--locked` reads
the lock file instead — a different package set. safe audits the installed tree
first, because a deployed checkout whose lock has drifted can carry an
installed advisory the lock does not mention: against such a fixture the
default run reported six advisories including one critical while `--locked`
reported none.

The lock file is used only when there is no installed tree to read. composer
refuses that case outright (`No installed packages found ... pass --locked`) —
every path package in a monorepo, every checkout audited before its build — and
safe then reruns with `--locked` rather than reporting a broken scanner. The
record's note says `audited composer.lock (no installed packages)`, because a
lock-file audit and an installed-tree audit are not the same coverage. With no
lock either, the refusal stays an `error`: nothing was audited.

Each composer record also carries `evidence` — the state that decided its
package set: `installed` when the installed tree answered, `lock` when the
lock did, `none` when the project declares no dependencies. The
[scan cache](#scan-cache-for-dependency-scans) reads it, and reads it strictly: a
refusal raised while `vendor/composer/installed.json` exists was decided by
which install directories are present, so that record is `installed` even
though the lock produced the counts.

Every audit record carries the **root it ran in** (`.root`, relative to the
scan target; `.` is the target itself), on `.ecosystem_audits[]` and on
`.audit_totals.ecosystem[]` alike. A monorepo runs the same scanner once per
package, and without the root the report read as one scanner reported N times.
The scan summary follows: the `ECOSYSTEM AUDITS:` line in the CVE block names
each scanner once with its counts summed across the roots it ran in (and
`across N roots` when that is more than one), while the detail block below
prints one line per record, prefixed with its root.

`safe audit machine-audit --allow-missing-tools` turns a missing ecosystem auditor from
an abort into a reported gap. Callers that gate on the result document
(`safe install --project`, the PATH-wrapper preflight) pass it: without it, a
Rust project on a machine without cargo-audit could not be audited at all from
a non-interactive shell.

`audit_totals` is the aggregate every gating consumer reads: the CVE scan plus
each ecosystem audit that returned `ok`, with a per-scanner breakdown under
`.audit_totals.ecosystem`. These are **scanner reports, not distinct
advisories** (`deduplicated: false`): only osv and grype carry comparable ids,
so one advisory seen by three scanners counts three times. The aggregate
answers "is there a critical anywhere", which double counting cannot change;
anything showing a number to a human shows the per-scanner breakdown instead.

`.audit_totals.by_ecosystem` splits the same counts by ecosystem (`npm`,
`composer`, `python`, `go`, `rust`, and `other` for findings no scanner
attributes to one): osv by the package's ecosystem, grype by the artifact type,
each ecosystem audit by its scanner. It adds up to the totals. An install
gate's project scan reads it to weigh only the ecosystem the tool installs,
plus `other` ([install wrappers](install-wrappers.md)).

### JVM / Maven and Gradle

JVM dependencies get **coverage without command-gating**. Gradle and Maven are
declarative — dependencies resolve transitively at build time, with no discrete
install verb to wrap the way `npm install <pkg>` is wrapped — so there is no
PATH shim for `mvn` or `gradle`, and a JVM dependency add is not intercepted at
install time. Coverage comes from the audit engine instead:

- **`safe audit repo-audit`** sweeps `pom.xml` and `gradle.lockfile` through
  OSV like any other lockfile, so a project scan covers JVM dependencies and
  reports a verdict rather than silently skipping them.
- **`safe audit package-audit --ecosystem Maven <group:artifact>@<version>`** is
  the single-coordinate preflight; `Maven`, `maven`, and `gradle` all map to the
  OSV `Maven` ecosystem.

There is **no per-ecosystem JVM auditor** (no equivalent of `npm audit`), and
**Socket has no Maven tier**, so a JVM audit is OSV-only: the behavioral tier
degrades honestly to a disclosed skip (`Socket has no Maven tier`) — never a
false `GO`, and never an infrastructure-outage signal. A qualified Maven version
OSV cannot range-match (`1.0.0.RELEASE`, `2.5-RC1`) resolves to a WARN with a
pin-an-exact-version hint rather than a silent pass.

### `--result-out <file>`

For a single target, use a new path or a writable regular file in a
writable directory. The final path cannot be a symlink. A caller that
makes a decision from the result (including `safe install --project`)
needs its own path. The report then goes to that file and nowhere else.
Without the option, a scan replaces the report of the day at
`~/.local/share/safe/audit/results/<machine>/<date>-scan.json` and the SBOM
beside it, which `diff` and `status` read. A gate that scans a project
therefore no longer replaces your own scan of the day.

The files are prepared in their destination directory with mode `0600`.
A preparation error leaves all existing files intact. Scans of one machine
replace the files of the day one after the other, waiting up to ten seconds for the lock.
Each rename is atomic. Readers opening several files can span generations,
and a later rename failure cannot roll back an earlier replacement.

`lockfiles` in the report gives, for each lockfile, how many packages
`osv-scanner` and `syft` read in it (`null` when one did not read it), so a lockfile that a scanner
read as empty is visible.

Each command works in one private directory of its own and removes it when
it ends, also on an interruption. Keep persistent outputs outside it.

The JSON report and the text summary are built from the same scanner
results. Totals count each scanner observation. The list
of findings keeps one entry per source, advisory ID, package and version.
Per-root audit evidence remains available in `ecosystem_audits`.

If assembly or rendering fails, the scan exits non-zero before replacing the
daily SBOM, daily report or caller's copy. Cache replay validates and renders
one private copy of the entry before announcing a hit. Unreadable entries
fall back to a fresh scan.

Full filesystem scan, including installed dependency trees:

```bash
safe audit repo-audit . --full
```

### Machine selection and execution

The scan commands, `setup` and `status` select machines from
`~/.config/safe/audit/machines.json`.
For example, this configuration selects `desk` by default and visits both
machines in file order with `--all`.

```json
{
  "machines": {
    "desk": {"type": "local"},
    "remote-a": {"type": "ssh", "host": "build", "scan_root": "/srv/projects"}
  }
}
```

The first local entry is the default name, falling back to `local`.
`local` is this machine even when no entry has that name. Any other name that
the file does not have is refused, with the names it has: a mistyped name must
not pass for a machine that is down. A comma-separated list keeps
its order and repetitions. The last `--machine` list wins. With `--all`,
the configured list takes precedence over any explicit list.
The command checks all selected hosts before
starting work and uses those same settings throughout the run.

Configured machine scan:

```bash
safe audit machine-audit --machine remote-a --project /path/to/project
```

All configured machines:

```bash
safe audit machine-audit --all
```

Results are written under:

```text
~/.local/share/safe/audit/results/<machine>/
~/.local/share/safe/audit/sbom/<machine>/
```

Local targets run directly. Remote `deps` and `source` runs stage files
for local processing, with the scanners of this machine. A remote `full` run
first checks whether it can run with the scanners of the other machine. If
that path is unavailable or fails, a copy of this machine's Syft catalogs the
tree there and the other scanners run here. Staging is the last fallback.
An interruption stops the sequence.

### Remote commands and transfers

A remote command copies safe's own program to the other machine with `scp`,
into a private directory (mode `0700`) under its temporary root, runs it there over `ssh`, reads its
answers on that connection and removes the directory at the end, also when the command fails or
is interrupted. Safe itself does not have to be installed there, and no shell script or `jq` is needed. The
scanners do: when `osv-scanner`, `grype` or `syft` is missing there, one line says so and names the
`safe audit setup <machine> --bundle` that installs them, before anything is copied. The two
machines must have the same operating system and architecture. Otherwise the scan is refused with
both names; run `safe audit` on that machine instead.

The system OpenSSH clients are used, with a single connection attempt and the
configured connect timeout. The SSH agent of the caller is used when there is one.
Set `TMPDIR` in the remote account to an absolute path if the default temporary directory
is mounted `noexec`; a refusal says so. Use letters, digits, slashes, dots,
underscores and hyphens only. The returned path is checked before it is used
as a copy destination or removed. Cleanup has a separate 15-second deadline, and
a cleanup warning preserves the status of the command.

Before trusting a remote Grype scan, `safe audit` checks `grype db status -o json -q`. The stale threshold is a constant, 7 days: a larger one would accept staler evidence, so no variable and no key changes it.

## Package Checks

```bash
safe audit package-audit express@4.21.0 --ecosystem npm
safe audit package-audit express --ecosystem npm            # unpinned: resolves the target first
safe audit package-audit ruff@0.11.0 --ecosystem python --json
safe audit package-audit org.apache.logging.log4j:log4j-core@2.17.1 --ecosystem Maven
```

Checks are **version-aware**: the command first resolves the version the
package manager would actually install, then matches OSV advisories against
that exact version's affected ranges.

- An exact version in the spec is used as-is (no network).
- An unpinned npm spec resolves through the registry packument: dist-tag for
  installs, and with `--op update` the **in-range** target derived from the
  project's `package.json` and lockfile ranges (what `npm update` would
  install, not the dist-tag). Registry selection reads CLI flags, environment
  selectors, and `.npmrc`, `pnpm-workspace.yaml`, `.yarnrc.yml`, `.yarnrc`, and
  `bunfig.toml` / `.bunfig.toml` from the project directory upward plus
  user, home, XDG and global locations. For npm with an explicit project
  directory, a readable `package.json` and no possible ancestor workspace,
  the project's `.npmrc` takes precedence over matching user and global keys.
  An ancestor declaring workspaces or an unreadable ancestor manifest keeps
  private user and global settings in consideration. Other scopes, ancestor settings and
  other managers' registries still count. A private entry wins where the
  manager or workspace is ambiguous. An alternate userconfig does not replace
  a project's own `.npmrc`, even when the project is the home directory.
  An unreadable or malformed file stops public resolution. The warning
  identifies the file relative to the project, home or config selector.
  Repair that file and retry. `${VAR}` registry values are never expanded and
  stay non-public. The wrapper refuses `bun --config=<file>`.
- pip/uv, cargo, composer, and go unpinned specs resolve to the registry's
  latest release. A go spec does so only where `GOPROXY` starts with the public
  proxy, as it does by default: with `direct`, `off` or another proxy first, the
  public one is not asked and the version stays unresolved.
- A spec that is or holds an address (`https://host/pkg.tgz`, `git+https://…`,
  `name @ https://…`, a path, an archive, npm's `owner/repository`) is asked of
  nobody, neither a registry nor OSV nor Socket: it is no package they know, and
  it can hold a credential. The name written beside it is held against the
  blocklist and the private registrations, and the verdict is a WARN.
- The extras, the range and the marker of a Python requirement
  (`requests[socks]>=2.31 ; python_version < "3.9"`) are not a part of its name:
  the audit asks about `requests`. A range has no version that safe can tell.
- When resolution fails (network, private registry, `||` ranges, git/workspace
  specs), the check degrades to a package-level audit with a WARN floor and
  reason `version_unresolved` — never a silent GO.

Advisories are classified per resolved version as `affecting`, `remediated`
(fixed at or below the resolved version), `unfixed`, or `ambiguous`. Only
**affecting** advisories drive the verdict: a bump that is itself the
remediation gets a PASS with a notice naming the fixed advisories. An
affecting advisory whose severity is listed in `install.block_severities`
(default: `critical`) produces BLOCK. Other affecting advisories produce WARN
— except advisories below **high** severity, which inform and never gate
(operator ruling 2026-10-12): when every affecting advisory is moderate or
low (and none blocks by policy and none is a malware record), on complete
OSV data, the OSV line reads `INFO (… all below high severity —
informational, not gating: …)`, naming the first three and any withheld
count (the receipt lists them all), and adds no verdict cause — the install
needs no confirmation for severity alone. Such a GO records
`osv_below_high_only` in install-known (never a clean-OSV claim) and counts
as GO evidence like a clean check: the signal was evaluated and ruled
non-gating, not missing. An advisory whose severity cannot be read
(`unknown`) is not provably below high and still WARNs, and so does a
partial OSV answer. An OSV outage produces WARN
(fail closed), never a zero-CVE PASS.

An advisory's severity is read from its OSV record against the package
queried, by one ladder that every reader shares (`package-audit`,
`scanner-batch` and the project lane's `scanner-batch --evidence`; operator
ruling 2026-12-11, ticket 2331). Each source is a generic score, not the
severity on the project, so they are not stacked: the advisory database's own
label (`database_specific.severity`, GitHub's reviewed rating for a GHSA)
decides when the record has one; the ecosystem's label
(`ecosystem_specific.severity` of the matching affected entries, the most
severe of them) comes next; the CVSS v3 and v4 vectors decide only when the
record has no label, the most severe of them (an invalid v4 vector counts as
high). With none of these, the label of GitHub's record of the same vulnerability
(a `GHSA-` alias) decides: Go's database labels nothing, and RustSec's little.
A RustSec record that is no vulnerability (`unmaintained`, `notice`) is low;
an `unsound` one is not. Otherwise the severity is `unknown`. A CVE (the record's id or
one of its aliases) listed in CISA's Known Exploited Vulnerabilities catalog
makes the advisory at least high, whatever its label; where GitHub's record gives
the label, the CVE that record names counts too. The catalog is the one
`safe audit ioc --update` stores under the audit data directory
(`ioc/catalogs/cisa-kev.json`); the readers fetch it themselves when their last
successful fetch is a day old (one bounded request, one attempt an hour at
most, and never from a `--no-init` run), and read it only while that fetch is at
most seven days old. When the catalog was never fetched, is older than that, or
cannot be read as CISA's shape (every entry with a CVE id, each CVE once, and a
`count` equal to the number of entries), nothing is lowered: the advisory keeps the
most severe band of every source, labels and vectors together, as before this
ruling. `package-audit --json` records which in `.osv.kev` (`read`, and a
`note` that says why it was not); `scanner-batch` says it on stderr. A KEV
outage is neither an audit outage nor a finding: no WARN cause, prompt or exit
status of its own.

Socket is the primary behavioral tier, scoped by the 2026-09-22 operator
ruling: under `install.socket.mode: auto` (the default) it is consulted only
for **npm and Python** releases younger than `install.socket.fresh_window_days`
(default 7). Without a cached score, `consent_required` means that the
live check has not run. Only an otherwise GO verdict that reaches exit 13
offers that check at the install gate. At the operator's terminal, **Y**
(the default) runs it and `n` proceeds on advisories, blocklist and age
alone. Any WARN takes precedence, including a cooldown warning or a
high advisory. Neither accepting a warning nor overriding a BLOCK runs
a Socket check. If a parent captures the text report, the install gate
also shows the outstanding Socket reading at the operator's terminal
alongside the override guidance. A standalone audit never prompts.

A release at or beyond the window, and any ecosystem outside
`install.socket.ecosystems`, skips the tier silently: the check line reads
`SKIP (outside Socket scope: …)` with no WARN, and OSV, the blocklist and the
release-age rule decide. An unknown release age fails closed into the consent
branch. A valid cached score replays without prompting — a cache hit is not a
call. `mode: always` restores unconditional calls for in-scope checks (no
prompt); `mode: never` turns the tier off entirely (WARN `socket_disabled`,
the pre-scope posture). A validated Socket result BLOCKs only for a
`critical` `supplyChainRisk` alert. Critical vulnerability alerts,
high-severity alerts, and scores below 70 WARN; the receipt retains the
validated envelope for review. When Socket IS called, missing CLI, auth,
rate-limit, timeout, and malformed-result conditions remain infrastructure
WARNs, not package findings. Every audit appends one line to the verdict log
(`<data>/audit/audit-log.jsonl`, `~/.local/share/safe/audit/audit-log.jsonl` with the default roots; no variable moves it) recording the socket state, scope/consent outcome and verdict —
the measurement behind the scope ruling.

Successful envelopes are cached for the exact ecosystem, package name, and
resolved version under `<cache>/socket/` (`~/.cache/safe/socket/` with the default roots; default TTL: 7 days; configure
`install.socket.cache_ttl_days`). The cache root is configurable via
`install.socket.cache_dir` (the only way: `SAFE_AUDIT_SOCKET_CACHE_DIR` is not read).
An entry holds the score and the alerts a verdict is made of, and nothing else of
Socket's answer. In a directory that is not safe's own, an entry this machine
did not write can only warn or block, never clear
([configuration](configuration.md)). Cache entries are private and atomically
written. An entry dated in the future is not used. Expired entries never decide a verdict: if the refresh fails, safe
returns the live infrastructure WARN and may disclose the last complete score
and its age as context.

Verdicts and their exit codes:

```text
GO    (exit 0)
WARN  (exit 10)
BLOCK (exit 20)
```

PEP 440 local version segments (`torch==2.10.0+rocm7.0`) are exact
identities: the pin is audited without a registry fetch, and the advisory
query uses the base version (`2.10.0`) — local segments are build metadata
and do not participate in published-range comparisons, so an advisory
affecting the base version decides exactly as it would for the final
release. The custom index itself never escalates the verdict: on an exact
local-segment pin it stays a WARN (operator override or
`trusted_registries`). A python request that is NOT an exact version
degrades to the unresolved path when a custom source is in play (mirroring
rust/php): a pypi-latest lookup would audit an artifact from a different
index than the one the manager installs from.

A fourth code, **exit 30**, means the audit could not produce a verdict at all —
audit-infrastructure breakage (the verdict engine is missing, version-skewed, or
failed; or the evidence could not be assembled). It is not a package finding and
carries no evidence about the package, so a consumer treats it as breakage-to-fix,
never as a risk signal.

In gate mode a fifth code, **exit 13**, means the verdict is GO but a
fresh-release Socket check awaits the operator's consent — the gate resolves
it to a normal verdict (Y) or a consented proceed (n); a non-interactive
shell receives the operator-TTY refusal instead. A sixth code, **exit 14**,
means GO with a still-pending Socket score (`GO_PENDING_SOCKET` receipt): not
all-green, so unattended shells refuse 102 and an interactive terminal
confirms as before. Current local host-allow and standing tolerated WARN decisions use **exit 22**,
`ALLOWED_VIA_LOCAL_APPROVAL`, and proceed unattended without claiming green.
Prior source-bound gate confirmations also use 22 on later audits, including
mise install followed by mise use. Legacy auditors used exit 15 for WARN passes.
An eighth code, **exit 16**, replaces 13, 14 and 15 when the exact resolved
version is covered by a followed operator-signed grant: the operator accepted
that version on the exporting machine, so the follower installs it unattended
(`ALLOWED_VIA_FOLLOWED_GRANT` receipt and a `followed_grant` line in the verdict
log, both naming origin and signer). See
[Followed grants at the install gate](safe-run.md#followed-grants-at-the-install-gate).
A ninth code, **exit 17**, means BLOCK covered by an operator override
recorded on this host (`host-allow add --accept-block`). Current auditors
resolve local approval to exit 22 without another terminal confirmation. A followed grant whose
origin recorded such an override clears the BLOCK as exit 16. See
[BLOCK overrides](safe-run.md#block-overrides).
A further gate-only code, **exit 21**, replaces 13, 14, 15 and a one-version
WARN when the exact resolved version is covered by a followed install
allowance: safe allowed it to install on the origin and its signed statement
says so (`ALLOWED_VIA_FOLLOWED_INSTALL` receipt and a `followed_install`
verdict-log event, both naming origin and signer). The audit still ran, so a
BLOCK on fresh evidence remains exit 20. See
[Followed install allowances at the install gate](safe-run.md#followed-install-allowances-at-the-install-gate).
A closure confirmation of the npm project lane (a dependency the command did not name; see
[Closure confirmations](safe-run.md#closure-confirmations-the-npm-project-lane)) is not an install allowance and never yields exit 21.
`record-installed --verdict CLOSURE_TTY_OVERRIDE` (operator terminal only; the result document carries
`closure: {advisories, wait}`) writes it to `closure_confirmed` and touches no receipt or approval; `lane-acceptances` reads the
follower's ledger for the lane, and `lane-revoke` keeps a local record only while the operator's own approval still clears the artifact.
Exits 18 and 19 are the private-registry lane (below).

The result document (`--json`, and the receipt) carries `package` and, on a
BLOCK, `block: {class, advisories}` — `class` is `advisory`, `malware`,
`blocklist` or `unresolved`, and `advisories` lists the blocking advisory ids
of an advisory-only BLOCK (the evidence an override accepts). In gate mode the
decided result is also written, with `gate_exit`, to the file named by the
leading argument `--result-out FILE` when the caller passes it (no variable carries it); the install gates use it to put the BLOCK override
to the operator without re-running the audit.

### Evidence reading

```bash
safe audit package-audit --ecosystem npm --evidence-only < {"roots":[…],"cached":[…]}
```

The project lane's reading of Socket, in one process. `roots` are the exact versions the command introduces or names;
`cached` are the versions of the graph for which only a stored score counts. The request comes on stdin (a terminal is
refused), and the reading takes no package argument and no `--gate`. It asks nothing, decides nothing, and writes nothing
but the scores it read: it is dispatched before the initialisation that creates the registries and the host-allow log.

One call of `socket package shallow` scores up to 1,024 `roots` that have no score in the cache, and the scores are written
to the cache the other commands read. After a call that fails, no other call is made. A private name is never sent: it is
`unavailable`. Each root carries its `outcome`, its `gate_exit` (the exit the install gate takes for that Socket result), the
Socket line, the causes and whether the result came from the cache:

| `outcome` | `gate_exit` | meaning |
|---|---|---|
| `clear` | 0 | a score with nothing to say |
| `adverse` | 10 | any finding but known malware |
| `unavailable` | 11 | Socket could not be read, or may not be asked |
| `rate_limited` | 12 | Socket is rate-limited |
| `pending` | 14 | Socket has no reading of this version, or does not hold its files |
| `blocked` | 20 | an alert of type `malware` |

For `cached` no call is made. The versions a stored score knows as malware are the `cached_blocks`. An absent entry says
nothing; an entry that cannot be read or is dated in the future is a `cache_gap`, and the blocks already read are kept. Only
a path shown to be absent (ENOENT) is an absent cache directory; a permission or input/output failure is a gap. The answer
has `schema_version`, `roots`, `cached_blocks` and `cache_gap` and no other member.

The Socket tool comes from the operator's tool configuration (`tools.json`, then the standard install directories) and never
from `PATH`, and so does the credential helper (`bw-env-run`): when it is needed and is not there, the reading is
`unavailable`.

### Project lane doors: `lane-acceptances` and `lane-revoke`

Both commands require one JSON object on non-terminal stdin. The entire
batch must parse before any store lookup or removal. Names, versions and
hosts must be strings without NUL, CR or LF. Duplicate JSON keys, invalid
UTF-8 and unpaired Unicode escapes are rejected. Empty arrays are valid.

Each entry must supply `name`, `version` and `host`. Order and duplicates
are preserved.

- `lane-acceptances` reads a `candidates` array. Each entry must include
  `blocking_advisories`, an array of strings. The command returns the
  standing acceptances for the artifacts still awaiting a decision. It
  reads local approvals and host-allow pins, followed grants, followed
  advisory overrides, followed install allowances and
  `install.auto_allow_tolerate` from the caller's pinned store. These
  apply only to the default registry host. The command initialises
  nothing and writes nothing. After verified publication, the lane uses
  `package-audit --gate install` on a named root to record evidence.
- `lane-revoke` reads an `identities` array. The optional `own_cleared`
  field must be a boolean and defaults to false. The command can only
  remove records. It uses the audit's receipt removal function for the
  requested version and default registry source. When `own_cleared` is
  true, it keeps operator decisions (`WARN_TTY_OVERRIDE`,
  `GO_SOCKET_DECLINED`, `GO_PENDING_CONFIRMED` and `WARN_TOLERATED`).
  It always removes matching clean `GO` receipts, `GO_PENDING_SOCKET`,
  followed verdicts and unknown verdicts. It keeps approvals, but without
  `own_cleared` the signed export no longer states them until a check lets the
  artifact pass again. It runs no audit and makes no network requests.

### Install gate mode

The shell install wrappers and `safe install` invoke the check as a gate:

```bash
safe audit package-audit <pkg> --ecosystem npm --gate install --op install|update
```

With [install peers](safe-run.md#install-peers) configured, the gate
checks the peer's signed decisions directly for an exact source-bound
install. A match has the same exit 21 and audit trail as a followed
install allowance. The local receipt is never shared as a new decision.
Parallel writers serialize changes to the common receipt store.
Typed advisory overrides retain the accepted IDs across later answers.
An unnamed dependency gets no named install allowance from that answer.

Gate mode applies the allow policy itself and exits 0 when the install may
proceed:

- **GO** proceeds and records the pinned resolved version in
  `~/.config/safe/run/install-known.json` (machine-written evidence with a
  pointer to the check receipt) — no operator terminal involved. An approval of
  the operator is another record
  ([configuration](configuration.md)), so a confirmed artifact whose check is
  clean gets its `GO` evidence, and the offline/timeout fallback serves it. The
  one exception is a decision that only the receipt holds (a local
  `host-allow` pin, or an approval that does not travel): it is left in place.
- **WARN** proceeds when prior source-bound gate consent applies, a followed
  allowance applies, a pinned `host-allow` entry matches the
  **resolved** version, or when every WARN cause is listed in the opt-in
  `install.auto_allow_tolerate` config and no advisory affects the resolved
  version. Adverse evidence removes a clean `GO` receipt, `GO_PENDING_SOCKET`
  and followed verdicts. It leaves the receipt of an operator's decision in
  place while their own authority on that artifact stands (a local approval, or a
  local non-followed `host-allow` pin on the default source). A `BLOCK`, or an
  unreadable blocklist, removes every receipt of the version, and the signed
  export no longer states the approval until a check lets the artifact pass
  again. When a local approval promotes a `WARN` or `BLOCK` to
  exit 22 (`ALLOWED_VIA_LOCAL_APPROVAL`), refusal hints (`host-allow add`,
  `operator review required`, recorded-block terminal notice) are suppressed;
  audit-infrastructure recovery lines on exits 11 and 12 still print. Otherwise
  it refuses with an actionable, always-pinned hint —
  suggestions never use `@latest`. The refusal code distinguishes the cause: a
  WARN whose causes are **entirely** audit-infrastructure outages (Socket/OSV
  unreachable) with no adverse package evidence exits **11** (or **12** when
  every cause is specifically `socket_rate_limited`) — a missing signal,
  not a package finding — while any WARN carrying real package evidence exits
  **10**. Plain `safe audit package-audit` exits 10 for both; only gate mode
  distinguishes them, so the install gate can offer the operator a deliberate
  per-instance override for exit 11 rather than a misleading host-allow vouch.
  Exit 12 offers one deliberate operator-terminal approval for rate-limit-only
  results across the current install command. Every package is still audited;
  another outage or finding keeps its own decision path. This consent expires
  at command exit and is unavailable to agents. At an interactive terminal
  where `safe run` can carry the install faithfully (npm, project-local,
  via `safe install`), the socket-failure terminus proposes the **sandbox
  fallback first**: default **Y** re-runs the install under the `safe run`
  sandbox (behavioral containment for the missing behavioral evidence), `n`
  installs directly, the `n` itself being that confirmation.
- **Exit 13 (fresh-release consent)**: the verdict is GO but a live Socket
  check on a fresh npm/python release awaits the operator's say-so (2026-09-22
  ruling). At the TTY: default **Y** re-runs the audit with the check and
  continues on its verdict; **n** proceeds without the behavioral check, the
  `n` being that confirmation; no clean receipt is minted for a declined
  check. Non-interactive shells refuse 102 — the operator hands over the
  complete pinned command.
- **Private registries (exits 18/19, BLOCK class `private`)**: a name in the
  namespace of an operator-authorized private registry never reaches public
  evidence. It is a trusted origin (ruling a37): exit 18 proceeds unattended
  when the package manager would fetch it from the registry's canonical
  origin and names registry, origin, name and version; exit 19 needs an
  operator decision (102 unattended); any other source BLOCKs with class
  `private` (never recordable). `safe audit private-npm-project`,
  `safe audit private-go` and `safe audit private-python-project` are the
  npm-family, Go and requirements-file checks the wrappers run before
  delegating. `package-audit` takes the gate's Python context flags
  `--find-links-selected`, `--python-isolated` and
  `--uv-config-file-selected`. Exit 30 means the trust stores of the private
  registries, `follow.signers` included, cannot be read: nothing was asked and
  nothing decided. See [private registries](private-registries.md).
- **BLOCK** refuses (exit 20) and points at operator review. At an operator
  terminal, a BLOCK on one exact resolved version takes a typed override
  (`<pkg>@<version>` installs once; `record <pkg>@<version>` also records an
  advisory-only override); a BLOCK without one exact version prints the pin
  hint. An override recorded on this host that covers every blocking advisory
  now uses exit 22. A prior exact local approval also covers advisory-only
  BLOCKs; malware, blocklist and supply-chain BLOCKs remain enforced.

A Socket scoring failure (missing CLI, auth, rate limit) is reported as an
infrastructure failure with a recovery path (`socket login`, `safe doctor`),
explicitly distinguished from a package finding. It still refuses by default:
fix the wiring rather than tolerating blind installs.

Socket improves behavioral scoring. Authenticate with:

```bash
socket login
```

For predictable repeated use, use a Socket account token. The practical token scope for `socket package score` is `packages:list`. `safe doctor` reports the Socket CLI and token wiring.

### Scores ahead of the installs

`safe audit socket-prefetch [<project>...]` asks Socket about packages before a
command needs them. Without a project it reads the lockfiles under the scan root
of the local machine in `machines.json`, found as `machine-audit` finds them
(not in a [network or cloud file system](#network-and-cloud-file-systems)):
`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (Yarn
Classic and Berry), `bun.lock`, `uv.lock` and `poetry.lock`. The daily timer of
[tools-scan](tools-scan.md) runs it.

- **What is asked.** The packages of `install.socket.ecosystems` that have an
  exact version and no score of this machine in the cache, or one that expires
  within 26 hours. Those of the lockfiles that changed last come first. A package
  Socket has no reading of is not asked about again until
  `install.socket.cache_ttl_days` has passed on this daily path. An explicit
  `--socket prefetch` on `safe audit sas collect` or `safe audit sas supplement`
  can request an unscored npm release
  again after 15 minutes or the configured cache lifetime, whichever is shorter.
  The summary names the earliest retry time. Both paths remember the last
  empty response. A score that another machine wrote
  in a shared cache does not count: it can only make a verdict worse.
- **What it costs.** One call scores up to 1,024 packages for 100 units of the
  quota, like a call for one package. `install.socket.prefetch_daily_units` limits
  a day ([configuration](configuration.md)). Both Sas commands share
  this limit with the daily job on the same host. Opt-in
  `install.socket.sas_reserve_units` (default `0`, bounded by
  `prefetch_daily_units`) holds back unspent reserved units from ordinary
  `socket-prefetch` for explicit Sas `--socket prefetch` runs. Once Sas has
  spent the reserve it can still use any remaining daily units. Both keep
  the 200-unit hourly quota reserve. Each reserves units
  under the same local lock before a batch, updating the day's total and Sas
  counts atomically in `socket-prefetch.json` (which remains readable by older
  releases) and releasing a reservation if the hourly quota check denies it.
  An older writer preserves the total but drops the Sas share. After a
  downgrade, ordinary prefetch can therefore hold back the reserve again
  until the next day. The daily limit still applies.
  If another run is still busy or the spending record cannot be read or
  saved, the summary identifies the interruption. No unaccounted scoring
  call is made. Check the cache directory and preserve the day's count
  when repairing `socket-prefetch.json`. What does not fit waits for the
  next runs.
- **What never leaves.** A name under a registered private namespace, and a
  package that the lockfile does not take from npm's public registry or PyPI.
  pnpm, Yarn Berry and Bun leave the registry out of the lockfile when it comes
  from their settings. safe then reads the `.npmrc`, `.yarnrc.yml`, `.yarnrc`,
  `pnpm-workspace.yaml` and `bunfig.toml` of the project, of the directories above
  it and of the home, and `~/.config/pnpm/rc`. A scope that one of them sends to
  another registry stays out, and so does the whole lockfile when one of these
  files cannot be read or parsed, including empty or malformed registry entries.
  Both readers accept Yarn Classic `key value`, `key: value` and `key:value` scalar entries in
  `.yarnrc`. Nested blocks and `=` assignments are unsupported. `${VAR}`
  placeholders in a registry URL are not
  expanded and stay non-public. A registry that only an environment variable
  names is not seen by lockfile prefetch: register its namespace
  (`safe run private-registry add`).
- **What it says.** One line of counts. A rate limit or an outage is part of that
  line, and the exit status stays 0. It asks nothing. A package that Socket knows
  as malware is named with the lockfiles that hold it and its page on socket.dev,
  at each run while a lockfile holds it, and the command exits 20, so the unit
  fails and shows.

### Advisory evidence for the project lane

`safe audit scanner-batch` reads one JSON object on stdin. The `packages`
array contains objects with nonempty `name` and `version` strings free of
whitespace and control characters. The reader sorts these pairs by name,
then version, and keeps one copy of each. Both modes use private scratch
files for the request and the resulting list. Invalid input exits 2.
Failure to stage the request exits 4. Repeated JSON keys and malformed
Unicode are rejected.

The default mode requires at least one pair and returns a Bun-shaped
advisory array. An infrastructure failure exits nonzero with no advisories.
Only a leading `--evidence` selects the structured mode. It permits an
empty array and optional `blocklist_names`. It takes a state directory
only when `--state-dir` and an absolute path immediately follow `--evidence`.

The evidence reader keeps the original limits from `validate-npm-package-name`
(`lib/index.js`, 214 characters including the scope) and `node-semver`
(`MAX_LENGTH` in `internal/constants.js`, 256 characters for the version).
The original npm 12.2.2 check accepted a 214-character name and refused
215. The reader counts Unicode code points.

The structured response has the following shape.

```json
{"schema_version": 1,
 "policy": {"block_severities": ["critical"]},
 "identities": [{"name": "p", "version": "1.0.0", "coverage": "complete", "gap": "",
                 "advisories": [{"id": "GHSA-…", "severity": "high", "malware": false, "low_impact": true}]}],
 "blocklist": [{"name": "evil", "reason": "…"}]}
```

Each exact identity carries its own validated advisories and its own coverage.
A chunk, page or advisory detail that fails marks only the identities it covered
as `missing` and says why in `gap`; every other validated hit stays. Within a
chunk whose answer is paired to the queries, each result stands or falls on its
own; the hits of an identity whose pages are re-queried are the union of the
batch answer's and of every page read, so a failure on page two keeps what page
one carried. A malformed answer (`NaN` is not JSON), or one that repeats a member, is a gap,
never an empty reading; a repeated member inside one result costs that result
only, one in the envelope costs the whole chunk. A `MAL-` record keeps the
name and version it affects (`malware: true`). `low_impact` is there, and true, for
npm, Composer and Python when every weakness (CWE) of the record is on GitHub's
list for its Dependabot preset for development dependencies, the KEV catalog was
read and it does not list the vulnerability. It lowers no severity: the lane
decides where it counts. The blocklist is reported by
name, independently of every OSV outcome. The input may also carry `"blocklist_names": [...]`: names checked against the
blocklist and reported in `blocklist` exactly like the packages' names, but never
sent to OSV (the project lane gives it every name of the target graph, whatever
the advisory request holds). In this mode `packages` may be empty; the blocklist
is still read, and an unreadable one is still exit 4. The document carries no verdict:
the project lane reads it as written and decides what a command
introduces. The standing acceptances are a second, separate answer of the auditor
(`lane-acceptances`: a strict document `{"schema_version": 1, "acceptances": [...]}`), so
nobody merges or re-encodes the evidence to add them; an evidence document that
carries an `acceptances` member, a repeated member or any other foreign member
is refused. The mode itself
exits 0 with a document, 2 for malformed input and 4 when no document can be
trusted (an unreadable blocklist).

## IOC Workflows

Lookup one advisory and scan the default machine:

```bash
safe audit ioc GHSA-example-id
```

Scan with a custom IOC JSON file:

```bash
safe audit ioc --list ./ioc.json --machine remote-a
```

Update the CISA KEV-derived IOC catalog and scan (the same catalog ranks a
known-exploited advisory at least high, see the severity ladder above):

```bash
safe audit ioc --update --since 7d --all
```

## Advisory evidence for the project lane

`safe audit scanner-batch --evidence` is the structured reader the project lane takes its advisory evidence from (the
lane runs the one installed beside safe's own dispatcher, never one the environment or `PATH` names). It keeps each validated answer per exact identity with its coverage. An advisory whose OSV record carries a
withdrawal date (`withdrawn`) is removed before it can count: it is no hit and no gap, so it can neither be present,
introduced nor fixed.

Which advisories each identity carries is asked of OSV on every call, in requests of up to 1,000 identities (the
service's limit; the plain batch keeps its 100). An advisory's record is the costly part (one fetch each), so the
evidence mode may keep the classified reading of a record between two calls (ticket 1671), only when the caller names
its state directory with `--state-dir <absolute path>` (never from the environment; without it nothing is kept). A
reading is addressed by the advisory, the modification stamp OSV gave with the membership answer, and the queried
package; it is trusted for one day at most and never when dated in the future, is held in
`<state-dir>/advisory-records/` under the checks of
the lane's other stores, and is never a decision, a policy label, a coverage statement or a hit list. A record that
could not be fetched, read or classified is not stored, so a known-malware record or a new advisory is seen by the
next call. A `withdrawn` member of a record that is not a timestamp that existed (a date that converts to another, as 29 February 2025 does, is not one) makes the record malformed (missing evidence for the identities that carry it, nothing stored). No value whose size follows the number of identities travels as a process argument. The blocklist is read once for all the names (the per-name reading still decides each name a store holds
an entry for).

A name in the namespace of a registered private registry is not sent to OSV, in either mode. The evidence mode gives it the
coverage `missing` with that reason, and the default mode names it on stderr. When the private-registry stores cannot be
read, the command exits 4 and sends nothing.

## Arguments the gate hands the auditor

The dispatcher validates global options before the command word. Each file
option consumes the following argument literally, even if it looks like a
flag. Repeating an option applies it in order. `--socket-budget` and
`--fresh-budget` take 1 to 99999 seconds without leading zeros. The shared
minimum deadlines still apply. The shell checks option names against the
original arguments before applying them.

The channels between safe's programs are leading arguments, never variables (ticket 1682, B3: an inherited `SAFE_*` name is removed at the entry): `safe audit --no-init <command>` skips first-run
initialisation (a probe must not seed state), `--result-out FILE` names where the gate's decided result goes, `--artifact-lockfile FILE` names the lockfile the artifact was resolved from,
`--socket-consent` is the operator's yes to the fresh-release Socket check (it grants that one check and softens no verdict), and `--scratch DIR` names the private directory the project lane removes
after the call. `safe audit ioc <id> --root DIR` names the directory an indicator scan searches and `safe audit setup --validate-path DIR` the path it scans afterwards. The scan mode is
`--deps-only` / `--full`; `--no-cache` and `--allow-missing-tools` are flags; the cache lifetime, the Grype database age, the KEV address and the KEV catalog's refresh and freshness ages are constants.

The scanners (`osv-scanner`, `syft`, `grype`, `govulncheck`, `cargo-audit`, `pip-audit`: the probed class, with the Socket tool and the credential helper) run under the operator's own home, the record's, with `NODE_OPTIONS` unset and the PATH described [above](#how-a-scanner-is-resolved), because a version manager behind a scanner's shim keeps its trust state there; the package managers the auditor runs for a project (`npm audit`, `composer audit`, `cargo audit`) and the private-registry client questions (`npm config get`, `go env`, `go work`/`mod edit`) get the caller's environment with `NODE_OPTIONS` filtered to the lane's allow-list (`--max-old-space-size`, `--max-http-header-size`, `--stack-trace-limit`, `--no-warnings`) and `npm_config_node_options` removed, without refusing (ticket 2906); every other tool keeps the home that holds nothing. The remote audit's `ssh` and `scp` run under the record's home and are handed the caller's `SSH_AUTH_SOCK` (the one name taken for them; `ssh` reads its configuration and known hosts from the passwd entry's home, not from `HOME`).

The Socket tool runs under an environment the gate builds (the record's home, no `NODE_OPTIONS`, the tokens the project lane admits included, and nothing else of the caller's): its credential is the operator's, the vault mapping read by the credential helper or the tool's own stored login, and a token or any `SOCKET_*` name in the caller's environment is ignored and named on the ignored-variable line.
