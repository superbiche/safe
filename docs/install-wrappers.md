# Install Wrappers

The install wrappers protect persistent host installs in **every shell** —
interactive zsh, `bash -c`, Makefile recipes, CI steps, and agent harnesses
alike. They are executables on PATH, installed by `install.sh` at:

```text
~/.local/bin/{npm,pnpm,pnpx,yarn,bun,pip,pip3,uv,cargo,go,composer,mise}
```

Each one is a three-line shim:

```bash
#!/usr/bin/bash -p
# safe-gate-wrapper v1 tool=npm
exec /home/you/.local/bin/safe gate npm -- "$@"
```

(The dispatcher is named by the absolute path `install.sh` wrote, never by the name `safe`
through `PATH`: a `safe` placed ahead on `PATH` by a shell profile or a project file is not
the gate. The first line is the absolute system bash with `-p`; see
[Installation](installation.md#the-interpreter).)

The fetch-and-execute runners are not wrappers: the `npx`, `bunx` and `uvx`
commands are symlinks to `~/.local/bin/safe-run` that `install.sh` owns (see
[Installation](installation.md)). The `mise` wrapper also sends a shim named
after one of them to `safe-run`, so a bare `bunx` through the mise shims never
reaches the raw binary. It names `safe-run` from the absolute path of the dispatcher it already holds, and runs no command by name (no
`readlink`, `head` or `grep`) before it hands over, so the caller's PATH decides nothing there; the one lookup left is the caller's own
`mise`, for a shim that is neither gated nor a runner. `pnpx` is a wrapper above and `bun x` is audited by the
`bun` wrapper. `safe doctor` reports what each runner resolves to.

All routing lives in `safe gate` (`safe-gate-lib.sh`, installed beside the dispatcher), so upgrading
safe upgrades the gate — the wrappers themselves never need rewriting.

They used to be zsh functions sourced from `.zshrc`. That only gated an
interactive zsh: a non-interactive shell went straight to the version-manager
shim and was never audited. `~/.config/safe/install-wrappers.zsh` still exists
and is still sourced (it now only warns, once, when an interactive shell finds
no wrapper installed), but it defines no wrapper functions.

An existing file of a wrapped name that does not carry the
`# safe-gate-wrapper` marker is never overwritten: `install.sh` reports it and
skips, leaving that tool ungated. `uninstall.sh` removes only marked wrappers.

## Displaced binaries

That rule has one exception, because for some tools it would mean the tool can
never be gated at all. `uv` installs itself to `~/.local/bin/uv` — exactly the
path its wrapper needs — so skipping left `uv add` and `uv sync` permanently
outside the gate.

For those tools `install.sh` moves the real binary aside instead:

```text
~/.local/bin/uv            # the wrapper
~/.local/bin/uv.original   # the binary that was there
```

`safe gate` resolves the delegate by walking PATH and skipping its own
wrappers; when that walk finds nothing, it falls back to `<tool>.original`.
The fallback is genuinely last — a real tool further along PATH, such as a
mise shim, still wins, so per-project versions are never overridden by the
displaced copy.

Two safeguards apply. If a `<tool>.original` already exists, nothing is moved
or overwritten: `install.sh` reports the conflict and leaves the tool ungated,
because that file may not be ours. And `uninstall.sh` moves the displaced
binary back when it removes the wrapper — removing the gate must not uninstall
the tool.
Check the wiring with `safe status`, which reports one of six states per
tool: `installed`, `shadowed` (something earlier on PATH wins),
`not-on-path` (the wrapper exists but nothing resolves — the bin directory
is missing from PATH), `missing` (no wrapper file), `foreign` (a file of
that name exists but safe does not own it), or `unreadable` (a file
exists at the wrapper path and could not be read to
check for safe's wrapper marker). Wrapper-marker classification uses pure
bash builtins bounded to 4096 bytes (stopping at the first NUL byte), so
missing plain tools (`head`, `tr`, `sed`, `grep`) during reporting commands
never mistake a wrapper for a real tool or a real wrapper for a foreign file.

A lookup that meets a file it cannot read (a candidate named like the tool on
`PATH` that fails to open, or whose read fails) does not guess: it neither
starts that file nor goes on to the next one. A gated command then refuses with
exit 100 and one line that names the file. The way out is the operator's: run
the command again (a read that failed once), make the file readable, or take
its directory out of `PATH`. `safe run`, when no real runner is linked and it
would ask the manager for one, refuses the same way, and `safe run link` is one
more way out there. An executable the caller may run and not read is never in
that case: it cannot be one of safe's wrappers, so it is the real tool.

The copy `install.sh` moved aside (`<tool>.original` beside the wrapper, for a
tool whose only installation sat at the wrapper's path) is read the same way
before a lookup falls back to it. One that is itself one of safe's wrappers is
never the tool. One that cannot be read is refused by name when no tool is
further along `PATH`, and the line then says to make the file readable, not to
take its directory out of `PATH`: safe's wrappers are in that directory.

## Behavior

A wrapper execs `safe gate <tool> -- "$@"`, which runs a check or scan, then
delegates to the real tool: the first executable of that name on PATH that is
not itself a wrapper. For node tools that is normally the mise/asdf shim, so
per-project tool versions keep resolving. A mise shim bound to the gate's `mise`
wrapper is not run itself (its dispatch would send the command back into the
gate): the gate starts the real `mise` under the tool's name, the first one on
`PATH` that is not a wrapper, and only when it was found through an absolute
`PATH` entry. One found through an empty, `.` or relative entry would be a file
of the current directory (an empty entry is the current directory wherever it
stands, the last one included), which the shim itself would never have started: the
command refuses with one line and exit 100 (put the manager's directory on
`PATH` as an absolute entry before any empty or relative one). A shim named
after a tool the gate does not gate (`node`, say) reaches the `mise` wrapper's
own `argv[0]` dispatch, which looks the real `mise` up the same way and refuses
the same way.

On Linux, mise 2026.12.10 and later treat an executable path ending in
`/mise` as a direct CLI invocation even when `argv[0]` names a shim. Safe
executes the selected native manager through `/proc/self/fd/N` for shim
dispatch, including gated delegates and npm configuration queries. Bash
passes the read-only descriptor on to the tool. A nested shim reuses a
matching descriptor when available. Script managers keep their script path.
If a native manager cannot be opened or the descriptor path is unavailable,
check read access to the binary and the procfs mount (exit 126).

`mise` itself is wrapped too: backend package installs (`npm:*`, `pipx:*`,
`cargo:*`, `go:*`) are audited on `mise install`/`up`/`use` — bare
invocations preflight the configured tools and audit not-yet-installed (and,
on `up`, non-exactly-pinned; on `up --bump`, all) backend entries — and a
package manager behind `mise exec --` starts through its own gate: mise builds
its environment, then starts `safe gate <tool> -- …` in place of the tool. The
command is judged once, as if it were typed in that environment: the version
mise selects is the one that runs, mise's variables apply, and the project lane
takes the commands it covers. Behind `corepack` it still refuses them. When another program of that name comes before
mise's shims on `PATH`, safe has mise put its own tools first for that command.
A sandbox that hides safe's files (`--deny-read`, `--deny-all`, `--allow-read`)
keeps the gate from starting: exit 102, and an operator can confirm at their
terminal; with `--deny-write` a refusal is not written to the audit log.
`mise exec` also preflights configured tools unless
`exec_auto_install` is verifiably disabled, since exec installs missing
tools on demand. Bare shorthands (`mise install prettier`) resolve to their
effective backend via `mise registry` before the runtime-vs-package call is
made; audits run with mise's project `[env]` package-source variables
applied, so the verdict covers the source mise will actually install from.
Official runtime installs (`node@22`) pass through; non-registry backends
(ubi/gem/asdf/vfox) and source-bearing specs (`pipx:owner/repo` GitHub
shorthands, `git+`/URL forms) pass with an explicit notice that they are
not audit-gated — a public-registry audit must never vouch for them.
Release-binary backends (`aqua`, `github`, `gitlab`, `forgejo`, `http`,
`s3`, `packslip`), on which mise runs its own checksum (and, where the
backend supports it, signature/attestation) checks, pass the same way but
share one summary line per command (`safe: mise: N release binaries not
advisory-audited (mise checksum/signature checks only): …`) instead of a
notice per tool.
Every helper query safe makes (`registry`, `ls`, `env`, `settings`) runs
under the same context as the delegated command — `-C`, `-E`, and the
config/env-disabling switches (`--no-config`, `--no-env`, `--no-hooks`) —
and the audit itself runs from the `-C` directory, since directory-scoped
config files (`.npmrc`, Cargo config, pip config) are part of the source.
Flags that change the target set change what safe audits: `install --force`
audits every configured tool (it reinstalls installed ones), `upgrade
--exclude` drops the excluded tool from the audit set, and
`--minimum-release-age` refuses for non-exact targets because mise
deliberately selects an older release than safe would check. Tool options
are honored, not discarded: an identity-neutral option (`bin_path`, `exe`,
`platform`, `os`, …) keeps the audit, while any other option — including
`package_manager`, which selects an installer whose own registry inputs
differ — can change the source, so the spec takes the not-audit-gated
notice path instead of a verdict for a package that may come from
elsewhere. The same classification covers options from every surface:
bracket syntax in a spec, configured options, and `mise use`'s
`--tool-option`/`--postinstall` flags (bound to the tool that follows
them; unattributable or malformed options fail closed).
`allow_low_downloads` is neutral: it lifts only the installer-internal
download-count reputation threshold and selects no source, so the audit
still judges the exact package. Configured tools carry options too, and
`mise ls` does not show them, so the bare preflight reads each entry's
options with `mise tool --json` before trusting `key@version`.

The audit's source derivation covers every wrapped ecosystem: npm, Python
(pip/uv env and config), Go (GOPROXY), Cargo, Composer, and Bun — env
selectors, argv selectors, and the parseable config files each installer
reads. Cargo registry selection (`--registry`/`--index`, the
`registry.default` key via `CARGO_REGISTRY_DEFAULT`, or mise's
`cargo.registry_name` setting) resolves the selected name through its
`CARGO_REGISTRIES_<NAME>_INDEX` environment definition; a name whose index
safe cannot see becomes the opaque identity `cargo-registry:<name>`, which
floors the verdict like any custom source and can be trusted verbatim in
`install.trusted_registries`. Composer repositories declared in
`$COMPOSER_HOME/config.json` (composer merges them into every run, global
and per-project) are read directly, including the packagist-disable
shapes; `COMPOSER_AUTH` carries credentials, not a source, and floors
nothing. Bun reads its own chain — `BUN_CONFIG_REGISTRY`, then npm's env
forms upper-before-lower, then its two npmrc files (the user one under
`XDG_CONFIG_HOME` when set) — and the audit judges that chain when the
installer is bun: selectors apply to the installer that actually reads
them, so bun's registry variable affects a bun install, not an npm one,
and an exported but empty selector chooses nothing. mise's
`pipx.registry_url` reaches the installer as a normalized PEP-503
`/simple` index and is judged as that endpoint. Which installer runs an
npm-backend install comes from the environment first and then from mise's
own `npm.package_manager` setting (which `mise env --json` does not
export); an unreadable or unrecognized value refuses rather than assuming
npm. A tool with several configured version requests is not audited at
all but flagged: mise reports one option set per tool, so safe cannot
tell which request carries which source.

What stays outside the model is TOML config: Cargo's `config.toml`
(`[source]` replacement and `registry.default` are not env-settable, so a
config file is the only way to set them) and bun's `bunfig.toml`. Ambient
config files are operator-owned machine state under the reviewed
boundary, but per-invocation injection of those surfaces fails closed
instead of earning a default-source verdict: `cargo install --config …`
and bun's `--config=<file>` on gated subcommands are refused, and a
`CARGO_HOME` set on the mise route keeps the not-audit-gated notice,
since it swaps in a config.toml safe does not read.

An unversioned explicit `mise upgrade <tool>` is checked at each of the
tool's configured requests that can actually move — an exact pin cannot,
so it is not reported as a verdict for a no-op — while `upgrade --bump`
is checked at the target it will move to rather than the request it is
leaving.

Display-only invocations pass through untouched: `--help` (including a
leading global one), a bare `--version`, and `--dry-run`/`--dry-run-code`
install nothing. A `--help` *after* `--` belongs to the inner command and
does not disarm the gate, and a leading `--version` *followed by a
subcommand* is not display-only — mise still installs, so it is gated.

The `[deps]` of a mise configuration start package managers in the project:
`mise deps` runs them, and mise runs those marked `auto = true` before `exec`,
`run`, `watch`, `en` and the `bootstrap` task. mise looks a program up in its
own tools first, so the npm of a node it manages would run in place of safe's
wrapper. The gate has mise look in the wrappers first, through a system
configuration that holds only their directory (`mise-front` in safe's cache,
named by `MISE_SYSTEM_CONFIG_FILE`). Each package manager then goes through its
own gate, in the project where it runs. For `exec` and `run` the gate starts the
automatic providers in a command of their own and then adds `--no-deps`, so the
programs you start behind them run as before. `watch`, `en`, `bootstrap` and a
task of another project of a monorepo have no such form: all of the command runs
with the wrappers first. `--list`, `--explain` and `--dry-run` are free. The gate
refuses (102, or a question at the operator's terminal) when the wrappers cannot
be first: the project puts its own `npm` before every tool, or the machine has a
mise system configuration. Programs that safe does not gate (poetry, bundler,
deno...) run as they do outside mise. `mise oci build` and `mise oci run`
install nothing on the host: they copy the installed tools into an image and
refuse a missing one.

A mise plugin (`asdf:`, `vfox:`, the `[plugins]` and `[bootstrap.plugins]`
tables) is a repository of scripts that mise clones and runs at once, and no
audit covers it. mise fetches the missing ones on `install`, `exec`, `run`, and
also on `env`, `latest`, `ls-remote` and `lock`. Before a plugin that is not
installed, the gate asks at the operator's terminal and refuses 102 elsewhere.
An installed plugin is not asked about again, and neither are the registry tools
whose plugin is inside mise itself (`poetry`, `php`...). `mise plugins update`
passes with a notice, `mise plugins link` fetches nothing.

An unversioned explicit `mise upgrade <tool>` upgrades within the tool's
configured request, so safe checks that configured version rather than the
latest one; a target with no configured request is refused rather than
guessed.

Fail-closed refusals: enumeration or env-derivation failure (refused as
infrastructure breakage, never a package verdict — this includes a missing
required field in `mise ls` output, a non-string value for a source
variable, and a `-C` directory that does not exist), `mise exec -c '<shell
string>'` (rewrite as `mise exec -- <argv…>`), bare interactive `mise use`
(rerun as `mise use <tool>@<version>`), and scope-changing flags the
preflight cannot model (`--monorepo`, `--inactive`, `--local`; per-directory
`-C` is threaded and supported). A launcher first word behind `mise exec --`
(`env`, `sh`, wrapper scripts) is a documented residual, same class as
absolute-path invocation: this is a seatbelt for cooperative agents, not a
jail.

Package installs run:

```bash
safe audit package-audit <package>@<version> --ecosystem <ecosystem>
```

Project-local installs run:

```bash
safe audit repo-audit . --deps-only
```

The preflight is deps-only on purpose: what an install is about to change is
the dependency evidence, and that mode is the one the scan cache can replay, so
a bare `npm ci` in an unchanged tree costs a cache hit rather than a full
scanner run. The source-level risk scan a `--full` scan performs is not part of
the preflight; run `safe audit repo-audit .` for that.

If `safe audit` is missing, wrappers warn once and continue. If package checks are available, package install checks fail closed: `WARN`, `BLOCK`, timeouts, and audit failures stop before the real install command runs.

Project scans are stricter for critical findings. The preflight reads the
scan's **result document**, not its exit code — a scan that finds a critical
advisory still exits 0, since its verdict lives in the document — so a critical
count above zero prompts interactively and refuses with exit 102 in a
non-interactive shell. The count is the one of the ecosystem the tool installs
(npm, pnpm, yarn, bun: npm; composer; pip and uv: python; cargo: rust; go),
read from the document's `audit_totals.by_ecosystem`, plus every finding the
scanners could not attribute to an ecosystem: a `yarn install` does not stop on
a PHP advisory it cannot change. Critical findings of the project's other
ecosystems are named on stderr, never dropped silently.

The preflight, projected lockfile check and `safe install --project` each
pass their private result file to `safe-core project-scan-verdict` once.
The reader uses `audit_totals.critical`, falling back to `cve_scan.critical`
only when the aggregate is absent or null. A negative, fractional, overflowing
or repeated total gives no verdict. In contrast, an unreadable or inconsistent
`by_ecosystem` breakdown leaves the total usable. The full count applies if
the breakdown is absent, contains duplicate keys or exceeds 1 MiB in compact
form. The size of the rest of the report does not affect this calculation.

The audit-only command reports the whole project. It requires a recognized
verdict, critical and high counts and readable scanner statuses. A scanner
with status `error` stops the command even with `--yes`. Partial coverage
appears in the summary. A critical finding or a `BLOCK` verdict still
refuses with exit 104.

A lockfile-only `npm install` or `npm update` (`--package-lock-only` on the
command line) is the way out of such a lockfile, so in a session with no
operator it is judged on the lockfile it would write rather than refused
(ticket 2479; with `install.project_lane` off — the lane, the default, judges
these commands on what they introduce, and a command it hands to the one-shot
route does not take this route: ticket 2758). Before anything is written: every source the
arguments, `package.json` and `package-lock.json` name is a registry package,
an `npm:` alias counting when its target is one and being audited as that
target (one reading of an alias target, the project lane's: for the alias
dependency of an installed lockfile entry the lane's own rule, under which the
entry the alias reaches must be that package; `--allow-registry-aliases`
extends the reading to the manifest and to the lockfile's root entry, for this
route only) (no workspace root, no shrinkwrap); the npm that projects is 12 or later
(older ones run a git dependency's preparation scripts while they resolve,
`--ignore-scripts` or not); a scan of the root files alone finds the critical
there (one in another lockfile of the project is not this command's to
remove); the command is projected in a scratch copy as `npm dedupe` and
`npm prune` are (the same `@npmcli/config` configuration audit and launcher
parity check, scripts off, and npm's own configuration must read it as lockfile-only), with every npm run in the
project and copy (the configuration and version questions and the projection, on
both this route and the older lock-diff path of `npm dedupe` and `npm prune`, whose
real command too) started with the one Node and npm the configuration audit loads,
resolved once in the project by the lane's resolver (ticket 2881: never the shim,
whose dispatch would send the projection back into the gate, and never the manager
under npm's name, which would pick npm again in each directory; the caller's
`NODE_OPTIONS` goes through the lane's rule first), with git off as the project lane
runs npm (`--git=/bin/false --allow-git=none`, which the command's arguments
must not undo), and npm, asked `npm prefix` with
the command's own arguments inside the copy, must name the copy, so no
spelling of a prefix or a global location moves it; every entry of the
projected lockfile, changed or not, is bindable by the project lane's rule
(`safe-core project-graph`) with the public registry as the only expected
host: a tarball with its integrity at the canonical location, on
registry.npmjs.org, of the very name and version the audit and the scans
read, or a bundled entry its bound parent covers and whose name and version
are those of the `package.json` in that parent's tarball (ticket 2601; below,
**Bundled entries on these two routes**); a `resolved` or an alias's
`name` that points elsewhere, a tarball on a registry configured for a scope,
an entry with no integrity, or any other source, a link or a local directory
included, stops the route (102); the projected lockfile is scanned afresh (no scan cache) and must carry no critical finding in npm
dependencies (nor unattributed, nor in npm audit's own rows), with
osv-scanner having read the lockfile and npm's own audit run at its root, and
every scanner complete; every artifact it introduces passes the ordinary
package audit, an entry kept at its version with another location or another
integrity included. Then the judged
`package.json` and `package-lock.json` are published by `safe-core
project-bind --files-only`, which refuses when a project file changed since it
was copied; npm does not run in the project, nothing is installed and no script
runs. A projection that still carries a critical keeps the 102 refusal (a
partial remediation does not pass), and the operator's terminal keeps its
prompt.

A failed or partial scanner produces a warning. The install can still
proceed when the verdict permits it. The preflight and the npm project
lane read the same status fields in Go. Both ignore free-text notes and
recognize `covered` on a workspace member whose root supplied the audit.
Both name each recognized gap once, including skipped tools, up to 20.
They count the rest as `other`, with unrecognized names and statuses.

```text
safe install: scanner coverage: osv-scanner partial, syft unavailable; that coverage is missing — safe doctor
```

A missing or unreadable coverage section makes preflight coverage unknown.
The reader skips unrelated inventory as it reads the document, so a report
larger than 16 MiB can still supply coverage. If the reader itself fails or
returns no answer, the preflight has no verdict. The projected lockfile
check requires both status sections and refuses an unreadable scan with
exit 100.

A scan that produced **no verdict at all** is different, and it is one terminus
whatever the cause (ruled 2026-11-17): the scan failed outright (a non-zero exit
— required scanners missing is the common case), it exited 0 without a readable
result document, or the gate had nowhere to write that document. This is
audit-infrastructure breakage; the preflight never treats the silence as a clean
result and never describes it as a vulnerability finding. At the operator's
terminal it says the project was not audit-gated and proceeds. A session with no
operator has no one to weigh that and is refused with exit 100, mirroring the
projected-dependency scan guard rather than letting an unaudited install
through; the operator's lane is the same command at their terminal.

## Wrapped Package Installs

Examples that trigger package checks:

These are routing illustrations, not recommended package versions. Resolve and
audit each real target before using it; `example-package` is illustrative.

```bash
npm install -g cowsay@1.6.0
npm install example-package@1.2.3
pnpm add example-package@1.2.3
yarn global add example-package@1.2.3
bun add -g cowsay@1.6.0
uv tool install example-package==1.2.3
uv add example-package==1.2.3
uv pip install black==24.4.0
pip install black==24.4.0
pip3 install pytest==8.3.0
cargo install example-package --version 1.2.3
go install golang.org/x/tools/cmd/stringer@v0.24.0
go get example.com/module@v1.2.3
go mod download example.com/module@v1.2.3
composer require vendor/package:1.2.3
```

### What a global package brings with it

`npm install -g <package>` and the `npm:` tools of mise keep no lockfile. The gate audits the packages the command names, and npm
then resolves their dependencies on its own. The compiled gate has npm resolve them once before, in scratch and with scripts off,
one lockfile for each named package, and reads all of it in one batch (`internal/lane/closure.go`):

- a blocklist entry, a malware record or a Socket block already in the cache stops the command (exit 104). At a terminal the
  operator can type the override for this one command, as for any malice;
- an advisory in it is said on one line, with the count of critical and high ones, and stops nothing. The versions in the cooldown
  are not looked at;
- without a plan the command goes on as it did before, after one line: `… what it brings with it is not judged: <why>`. That is
  the case for an npm older than 11.17.0, an option or a setting the project lane does not carry (`--registry`, `--tag`), a package that is
  not one of the registry, tools that mise installs with pnpm or bun, `npm update -g` without a name, and a plan and its reading that
  take more than two minutes together.

npm resolves again when it installs, so what it installs can differ from the plan: a version published in between, a version that
a global package already has on disk and that still satisfies the range, or a release-age limit that mise adds to its own npm
command. The release-age filter of npm's own configuration is in the plan; the operator's `install.cooldown_days` is not, since it
does not hold for the command either. `install.project_lane: false` turns the plan off with the lane.

## Wrapped Project Operations

Examples that trigger project scans when matching project files are present:

```bash
npm ci
pnpm install
yarn install
bun install
uv sync
uv add -r requirements.txt
uv pip sync requirements.txt
uv pip install -r requirements.txt
pip install -r requirements.txt
cargo build
cargo test
go mod download
go test ./...
composer install
composer update
```

The scan reads the project the command works on: `pnpm --dir`, `yarn --cwd`,
`bun --cwd`, `uv --directory`/`--project`, `cargo --manifest-path` and `go build -C`
are followed.

`go build` and `go test` install nothing when every module that `go.sum` has
code for is in the module cache, or when the project is vendored, as long as go
may not change `go.mod` (no `-mod=mod`, no `-modfile`, no workspace). The scan
is then a report: it names its critical findings and does not gate the command.
A malware record still gates it, and so does a scan without a result.

Non-install and non-exec commands pass through unchanged. A bare `yarn`
installs, but `yarn --version`, `yarn -v`, `yarn --help` and `yarn -h` only
print and pass through. So do `bun -e <code>` / `--eval <code>` and
`-p` / `--print <code>`: the code is the flag's separate value, parsed like
the `=` form (`bun -e` still lets bun auto-install what the code imports;
that boundary is the same for both spellings).

`pack` (`npm pack`, `pnpm pack`) builds a tarball and installs nothing, so it
passes through; `--pack-destination` takes a value, never a package.
`npm pack <registry-spec>` downloads a tarball without extracting it or
running any script, as `npm view` reads a manifest; it is not audited.
`pip download`, `pip wheel` and `pip lock` are gated like `pip install`: pip
builds a source distribution to read or pack it, and the build runs its code.

A `pkg@catalog:` or `pkg@catalog:<name>` specifier on `pnpm` and `bun` is
resolved against the workspace catalog before the audit (pnpm:
`catalog:`/`catalogs:` of the nearest `pnpm-workspace.yaml`; bun: `catalog`/
`catalogs` of the workspace root `package.json`, top level or under
`workspaces`), searched upward from the command's directory. The audit then
judges the version or range the entry names. bun ignores a member package's
own catalog, and the gate does not evaluate workspace globs, so for bun every
manifest that could be the root must name the same entry: each manifest
upward that declares `workspaces`, plus the nearest one when it carries
catalog fields. An entry the gate cannot read (no catalog, no such entry,
candidates that disagree, one manifest naming the entry both at the top
level and under `workspaces` with different values, a manifest that is not
strict JSON, no `workspaces` declaration at all, a git/file/workspace value,
a layout the line reader does not model, or a global install) leaves the
specifier unresolved, and the audit refuses it as before.

pnpm 12 checks a project's dependencies before it runs a script or binary
(`run`, `exec`, `test`, `start`, a bare `<script>`) and installs what is out of
date, range-resolved and unaudited, unless `verify-deps-before-run` says
otherwise. The gate sets `pnpm_config_verify_deps_before_run=warn` for the
delegate (it outranks the project's `pnpm-workspace.yaml` and `.npmrc`; the
`npm_config_` spelling is not read by pnpm), also behind `mise exec --`.
A `false`, `warn` or `error` the environment already sets stands; one given on
the command line (`--config.verify-deps-before-run=…`) stands too, since a flag
pnpm reads outranks the variable, but the gate still sets the variable: the same
spelling after the binary or script name belongs to the child and pnpm never
reads it. Any installing request (`install`,
`prompt`, a bare flag) makes the verb an install: it takes the project gate
that `pnpm install` takes (scan, and the usual 102 at a non-terminal), and
the verb's own arguments are never audited as packages.

pnpm 12 has other packages to give than those of the npm registry. A crate
(`pnpm add crate:serde`, `serde@crate:1`, `pkg:cargo/serde@1`) and a Python
package (`pypi:httpx`, `pkg:pypi/httpx@0.28.1`) are audited as such, from the
index that `registries` declares in `pnpm-workspace.yaml` when it declares one,
and `pnpm add -g a,b` is two packages. `yarn` names two: the package `yarn`, and
`@yarnpkg/cli-dist`, which holds Yarn since its release 2 and which pnpm 12
installs. `--save-types` is refused, with the way to name the types: pnpm would
add `@types/<name>` packages that no word of the command names. The gate turns
the setting `saveTypes` off the same way it turns `verify-deps-before-run` to
`warn`.

`pnpm self-update`, `pnpm with <version>`, `yarn set version` and `yarn policies
set-version` audit the release of the manager they fetch. pnpm also switches to
the release a project pins (`packageManager`, `devEngines`) before any command:
that switch is not gated, and pnpm 11 and later check npm's signature on it.

## Managers That Start Other Managers

`safe gate` also reads the commands of these programs:

- **`pn`, `pnx`, `yarnpkg`** are second names of `pnpm`, `pnpx` and `yarn`.
- **`corepack`** fetches a release of pnpm or yarn and runs it. The gate audits
  that release when corepack does not hold it yet (the one of the command, else
  of the project's `packageManager` or `devEngines`, else corepack's last known
  one), then gates the command it is given: `corepack pnpm add <package>` audits
  both. So does a `pnpm` or a `yarn` on `PATH` that is one of corepack's shims. A
  release named by an address is refused.
- **`vp`** (Vite+) and **`vpx`** run the project's own manager. The gate reads
  their install commands, `vp create`, `vp dlx`, `vp exec`, `vp upgrade` and the
  `vp env` commands that fetch a manager.

Any `-r` file on `pip install`, `uv pip install` or `uv add` — whatever its
basename — every file of `uv pip sync`, and the `--with-requirements` files
of `uv tool install` route through the project scan. The named requirement
and constraint files (`--overrides` and `--build-constraints` too) ride into
the scan's pip-audit lane (`--pip-requirement`), so their packages are
audited even when no conventionally-named requirements file exists. An
editable install, and a dependency group (`--group`) of the project's own
`pyproject.toml`, take the same scan. `uv add` installs the project it
changes, so it is also scanned like `uv sync` where there is a project.

A remote (`https://…`) requirement file cannot be inventoried and refuses,
with the download-locally recovery on the line; so does one read from standard input or a pipe (`-`, `/dev/stdin`, `<(…)`),
which only one program can read. A missing local file delegates to the
tool's own error. With `uv --directory`, paths and the scan are read from
that directory.

A line break in an argument of these commands refuses, as it does for npm:
the tool reads one file or package name, and the gate could audit another.
The check covers every option and package. On `uv run` and `uv tool run` it
covers the words that name a package, never the program's own arguments.
Rename the file, or pass one value per argument.

One value can name several files. `--with-requirements` is split on commas,
and empty members are ignored. uv up to 0.12 also splits `--constraints`,
`--overrides` and `--build-constraints` on spaces, and later releases do
not: when such a value holds a space, the gate asks uv for its version. The
scan takes the files of both readings only when uv does not tell.

A package named beside a requirements file, an editable or a local path is
audited like any other: `pip install -r base.txt example-package==1.2.3`
takes the scan and the package audit.

The gate reads these command lines from one table of options per command,
validated against pip and uv, with their aliases, clusters (`-qrfile`) and
attached values:

- **Abbreviations.** pip takes any unambiguous prefix of a long option.
  One that can only be one option is read as that option (`--cons` is
  `--constraint`). One that could be several refuses and lists them:
  `--requirem` is `--requirement` for some versions of pip and an error for
  others. uv takes no abbreviation, so there it refuses.
- **Unrecognized options.** `--<name>=<value>` stands alone. A bare
  `--<name>` before another option refuses, because that option could be its
  value.
- **Same spelling, other meaning.** `--only-binary` and `--no-binary` take a
  value on pip and `uv pip` (`:all:`, `:none:`, package names); on `uv add`,
  `uv tool install`, `uv tool run` and `uv run` `--no-binary` is a switch,
  and `--no-binary-package`/`--no-build-package` take the value.
  `-e`/`--editable` takes a path on pip and `uv pip install`; on `uv add`
  (`--editable` only) and `uv tool install` it is a switch.
- **uv's global options** may stand between the command words
  (`uv pip --quiet install …`).

`uv tool install` audits its package, `--from`, and every `--with`,
`--with-editable` and `--with-executables-from`; a Git or HTTP address among
them is audited as `uv tool run --from` audits it, never taken for a local
artifact. With `--editable`, a path or the name of an existing directory is
the local project; anything else is audited as a package.

A `--group` of another project's `pyproject.toml` names packages the scan
cannot see: it refuses with the way out on the line.

A Python script can carry its own dependencies, in a
[`# /// script`](https://packaging.python.org/en/latest/specifications/inline-script-metadata/)
block. The gate audits each package the block names wherever the tool reads it:
`uv run` (with `--script`, `--gui-script`, or the script on standard input),
`uv sync --script`, pip's `--requirements-from-script`, and a script given as a
requirements file to uv. The indexes of the block's `[tool.uv]` table are the
sources of the audit, and the versions of the script's lockfile
(`<script>.lock`) are the ones audited while the block still asks for them. A
script at an address is refused: download it and run the file.

pip and uv also read options from the environment. The files and packages that
`PIP_REQUIREMENT`, `PIP_CONSTRAINT`, `PIP_BUILD_CONSTRAINT`, `PIP_EDITABLE`,
`PIP_GROUP`, `PIP_REQUIREMENTS_FROM_SCRIPT`, `UV_CONSTRAINT`, `UV_OVERRIDE` and
`UV_BUILD_CONSTRAINT` name are gated as if they were on the command line, and
`UV_WORKING_DIR` and `UV_PROJECT` move the project as their options do. pip's
configuration file (`pip.conf`) can name requirements too: the gate does not
read it.

`uv tool upgrade` audits what the upgrade can change: the package of each named
tool (`--all` for every one) and those it was installed with, as uv recorded
them in the tool's `uv-receipt.toml`. An exact version and a local package do
not move, and are not audited again.

A pip/uv argument naming a local archive (`.whl`, `.tar.gz`, `.tgz`, `.zip`)
is a local artifact, not a package identity — including the bare-relative
spelling (`dist/x.whl`, not only `./dist/x.whl`). Local-artifact installs
delegate without a package audit (the bytes are already on this machine),
and the gate audit log gains one `LOCAL_ARTIFACT` line per archive naming
its resolved path and sha256, so the log proves what was installed.

The project lane is the gate of npm project commands unless the operator turned it off (`install.project_lane` is `false`, [configuration](configuration.md)); today's gate described below is the one-shot route of those commands and the gate of every other tool. npm
`install`, `update`, `ci`, `dedupe` and `prune` (with `--dry-run`; with `--package-lock-only` for
`install`, `update` and `dedupe` only) take the project lane instead — including npm workspace roots run from the workspace root with `-w`/`--workspaces` and standalone projects kept under an ancestor workspace root outside its `workspaces` patterns ([architecture](architecture.md#workspaces-in-the-project-lane)): judged on what they introduce, installed by
`safe-core project-bind` from the judged lockfile, with scripts off: the lane runs no lifecycle script and, after the publication, says which
install-time scripts and `binding.gyp` files are on disk in what the command put there ([scripts](configuration.md)). `ci` has no projection: its plan is the lockfile on
disk, and malice is read over the whole graph. A shape the lane cannot judge that is established (every
file it comes from committed and unchanged: a recognised legacy lockfile, a source that is not a registry
package, a committed `.npmrc` setting outside the allow-list) goes to the checks below after a
`[lane: one-shot, …]` line for `install`, `update` and `ci`, as do the `install-test` families; `dedupe`
and `prune` go to today's older differential path, which judges them where it can and refuses the rest in its own words, with no override of its own but the question on an artifact its audit does not speak for (below). A flag or environment setting, a failed guard, an npm without
the capabilities the lane needs, `ci` or `prune` with `--package-lock-only` and the same
shapes in uncommitted changes refuse with `[lane: project]`; a global command, in the plain form `-g` or
`--global` only, keeps the checks below ([routing](configuration.md)). Private names matching an
operator-authorized private registry are judged inside the lane by their origin binding without
sending them to public audit services, and the post-publication scan passes `--filter-private-npm`
to `repo-audit` so private npm entries are filtered out of npm scanners (`npm audit` runs in a
fresh directory holding only the filtered lockfile and manifest, with no `.npmrc`) while every other
ecosystem in the project is still scanned and reported ([private registries](private-registries.md)). The older lock-diff path of `dedupe` and
`prune` is their one-shot route (a confirmed command, a pinned project, an established shape the lane cannot bind) and their whole gate with the lane switched off; its configuration probes, scratch projection and real command start the one Node and npm the configuration audit loads, resolved once in the project by the lane's resolver (ticket 2881; never the shim itself, and never the version manager, which would pick npm by directory), in the delegate's environment (a launcher that is a program of its own, a file named `npm-cli.js` whose first line does not start `node` included, is started as it is, the Node beside it held first on its `PATH` by a directory that holds nothing else; no other `PATH` entry moves); a `NODE_OPTIONS` token outside the lane's list refuses (100) before the route's own npm and Node runs. For the gate's own Node-backed steps outside those routes (the project scan's `npm audit`, the private-registry scope query, the standing-pin `prefix`/`root` questions and the `scripts-allow` `npm --version` check — ticket 2906), the same allow-list filters `NODE_OPTIONS` without refusing (admitted tokens are carried, every other token and `npm_config_node_options` are dropped), while the delegated command keeps the caller's environment as it came. The Socket CLI and the scanners get no `NODE_OPTIONS` at all.

**What the older lock-diff path compares.** Two lockfile entries are the same artifact when the name, the version, the
source, the resolved location and the integrity are the same (`safe-core lockdiff`, ticket 2563). An entry that `npm dedupe`
or `npm prune` keeps at its version and moves to another registry, or gives another integrity, is therefore introduced and
audited, and so is a registry entry with no integrity, even when it was there before. The audit reads the public registry's
package of that name and version, so each registry artifact the command introduces, or would fetch because `node_modules`
lacks it, must be tied to it by its own entry: an integrity npm can compare; on `registry.npmjs.org`, the canonical tarball
of that name and version; on another registry of npm's configuration, for a version the project's lockfile already holds,
the integrity recorded there. An artifact that is not tied refuses 102 on one line that names it, with nothing run. At the
operator's terminal one question covers all of them, for that command alone; a no refuses 100.

A bundled entry (`inBundle: true`, no location) is compared by the artifact that carries it, name, version, location and
integrity (ticket 2601): when the parent changes, what it bundles is introduced and audited, even at the same version. The
same parent installed at another path carries the same bundle. An introduced bundled entry that no registry artifact covers
is still refused as one that is not a registry artifact.

**Bundled entries on these two routes.** The older lock-diff path and the lockfile-only route hold every bundled entry of the
lockfile the command would write to the tarball that carries it, as the project lane does (`safe-core project-bundles`,
[configuration](configuration.md)): the route's npm fetches the tarball of each package that bundles others, with the
configuration of the projection, and the tarball's bytes must match the lockfile's integrity before its content is read. An entry
the tarball does not hold with that name and version refuses 102 with nothing run or written; `dedupe` and `prune` put it in the
same question at the operator's terminal as an artifact that is not tied. A tarball that could not be fetched or read is
audit-infrastructure breakage: 102 unattended, one question for that command at the operator's terminal, 100 when the answer
is no.

When an operator-authorized private registry exists, project operations also
check the origin binding of their private identities before delegating
(trusted origins): npm `install|ci|update|dedupe|prune` check that every
registered scope maps to its origin and that every private lockfile entry
resolves there, and `go build|test|vet|list`, a local `go run`/`go install`
and the downloading `go mod` commands check that `go env` routes every
registered namespace to its origin (local `file://` sources may come first).
Each private identity logs `ALLOWED_VIA_PRIVATE_REGISTRY` or reaches the
private termini 19/20; pnpm, yarn and bun projects naming a private package
ask the operator. Explicit `pip install` / `uv pip install` specs carry
`--python-isolated`: when the lane allows a private name the delegate runs
with its configuration switched off and its source environment dropped, so
the argv sources the lane checked are the installer's whole source set;
`uv --config-file` is flagged; a requirements file naming a private package
(its `-r`/`-c` includes walked, bounded) asks, and so does one that cannot be
fully inventoried. A private-registry allow on a project operation that
carries no complete audit line is refused. With no private registry configured this costs one file test. See
[private registries](private-registries.md).

## npm's `=` forms: the front door

npm's argument parser (nopt) reads `--flag=value` as the two arguments `--flag value`, and whether `value` is the
flag's depends on the flag's **type**. For a Boolean-typed flag a value other than the words `true` and `false`
stays a **positional argument**: `npm --json=install evil` runs `install evil`, `npm install --json=evil`
installs `evil`, `npm exec --json=evil` fetches and runs it, and the short forms behave the same
(`-g=install`, a cluster `-gf=evil`). A String-typed flag whose value looks like a flag (`--tag=-g`) hands the
value back to the parser as that flag. The gate's scanners read an `=` form as one unambiguous word, so any of
these hid the real command or package from them.

Before any scanner reads the arguments, the `npm` wrapper (the `npm exec`/`x` family and every other path that reads an npm argument vector) reads the vector the way nopt does
whenever an argument before the option terminator starts with a dash (a single-dash cluster such as `--Cq` or
`-gf` included; a vector with no such argument is not read, which costs about 3 ms on `npm --version` and 10 ms
on `npm run build --silent` in a gated shell). Then:

- A value npm consumes as the option's goes on as before. A value npm would leave as an argument, or re-read as
  another option, refuses (exit 100, one line, no value printed: the way out is to write the option without the
  value and keep the word as its own argument). A literal value of a mixed-type option (`--color=always`) is the
  option's, as npm reads it. `--no-` on an option that takes a value, written with an `=`, refuses.
- An option name is known only when it is exact (the option or its shorthand). An abbreviation or an unknown name
  is read both ways (the value the option's, and the value an argument); with several of them every combination is
  tried, up to four, and the command goes on only when all give the same ungated command, otherwise it refuses.
  The way out is the full name for an abbreviation, and the environment (`npm_config_<name>=<value> npm …`, the
  same setting for npm and the scripts it runs) for an unknown name. Scoped and nerf-darted keys
  (`--@scope:registry=…`, `--//host/:_authToken=…`) are not affected: no npm types them.
- A shorthand cluster that leaves a word over or gives one option another's flag as its value (`-Cq` is `--prefix
  --loglevel warn`, so npm installs a package named `warn`) refuses; the way out is to write the options
  separately.
- The options the gate interprets (`location`, `global`, `package`, `call`, `prefix`, `registry`, `workspace`)
  refuse a value that is empty, padded with white space, outside the listed values or missing, and two settings of
  global mode that disagree refuse: npm trims, cleans or picks among them under rules the gate does not emulate.
- `npm exec` / `x` with a package selector or call string written before the verb (`npm --package=evil exec
  cowsay`) refuses: the audit reads the selectors after the verb, so the way out is to write them there.
- `--location=global`, in any spelling (`--location global`, `-L global`, an abbreviation, before or after the verb),
  refuses on a command the gate audits, and the location never decides global mode for the gate: npm 8.1.0 parses
  the location and does not act on it (its install reads only the `global` setting; `npm --location global prefix`
  prints the project prefix there and the installation prefix on every later npm), so the gate cannot tell whether
  the command is global. The way out is `-g` (or `--global`), the one global form every version acts on; another
  location (`--location=project`, `--location=user`) does not change the mode.
- A negated option whose plain form takes a value (`--no-local-address`), followed by a word, refuses on a command
  the gate audits: every version gives `--no-local-address 127.0.0.1` its address, and the literals of that option are
  the interfaces of the machine, which no snapshot can hold. The way out is the word before the negated option
  (`npm install <package> --no-local-address`) or the plain option with its value attached. An option that is
  Boolean with fixed literals only (`--no-color`, `--no-color always`) reads the same everywhere and is not affected.
- For the commands the gate audits, an argument holding a line break, a package argument padded with white space,
  or a lone `-` refuses (the extractors and npm read them differently); one clean package per argument is the way
  out. Only what a gate extractor reads is checked: after the terminator of `npm exec` the first operand is the
  package or command to audit, and the rest are the child's own arguments, which are not read (`npm exec -- node -e
  '<two lines>'` passes).
- No refusal prints a value. The exec auditor's refusal of an attached call string (`-c=<call>`) names the option and
  advises `-c <call>` or `--call=<call>`, and an abbreviation's refusal names the full option when exactly one option
  begins with the text, and says "the option's full name" otherwise.

- An option the npm versions the gate vouches for read differently (absent in one, Boolean in another, value-taking
  in a third: `--allow-git`, `--min-release-age`, `--cpu`, `--os`, `--install-strategy`, ...) is **version-dependent**:
  an older npm reads it as a switch and takes the next word for a package (`npm install --allow-git evil` installs
  `evil` on npm 8.1 and 10.9, and not on 11.20), a newer one takes the word as the option's value. The vector is read
  under every combination of the readings of the version-dependent options it names, abbreviations of their names
  included (up to four; five refuse), and the command goes on only when every reading gives the same command, the
  same positional arguments and the same global mode, or the command is not one the gate audits. The way out of the
  refusal is the value attached (`--install-strategy=nested`, `--cpu=x64`): every npm version consumes an `=` value
  for a name it does not define as Boolean, so the readings agree. The reference versions are listed in
  `SAFE_GATE_NPM_REFERENCE_VERSIONS` (npm 8.1.0 to 12.2.1, generated by `scripts/npm-option-snapshot.cjs`); an npm
  older than the oldest of them is outside what the snapshot can vouch for.

Every refusal's way out is a command the gate accepts (one case per refusal text follows it literally in
`tests/install/run.sh`). `safe install --host --manager npm` extracts packages on its own before the gate and then
hands the command to the gate: a package its extraction misses (`--save=evil`, `--filter sample@1.0.0`) is audited
by the gate's reading of the same command before npm runs (`tests/install/host_extraction_npm_reading.sh`).

The reading follows a snapshot of npm's option types (`SAFE_GATE_NPM_OPTIONS`, `SAFE_GATE_NPM_SHORTHANDS` in
`lib/gate-lib.sh`, generated by `scripts/npm-option-snapshot.cjs` over npm 8.1 to 12.2). The hermetic drift guard
(`tests/contract/drift.sh`) checks it for consistency and against nopt's behaviour on the facts above; the live
oracle (`tests/live/npm_option_oracle.sh`) compares it with the npm the gate delegates to, compares the bash
reading with npm's own parser on a corpus made of the union of the names of every reference version (so a name an
older npm does not define is tried against it as the unknown name it is), and (`SAFE_ORACLE_GATE=1`) compares the gate's whole
reading (command, the exact audited identities, the delegation, the project scan decision and global mode) with
npm's; it fails unless every corpus case was evaluated, and `tests/lib/npm-option-gate-oracle.sh --selftest` shows
that its judge reports a wrong observation of each kind. Global mode is read the same way, so a shorthand
cluster (`-gf`), `--local false` and an option that swallows a following `-g` (`--cache -g`) agree with npm.
pnpm 12 and yarn 4 reject the form; bun consumes the value or rejects it.

## npm script-policy hold (rebuild and sibling verbs)

The npm verbs that can rebuild or reinstall a dependency without being a gated
install route — `rebuild` (`rb`), `edit`, `link` (`ln`), `patch`, `uninstall`
(`un`, `remove`, `rm`, `r`, `unlink`), and `audit`, plus their camel-case and
abbreviated spellings — are routed through the gate for script-policy
enforcement only (no audit, no project scan, no project lane).

- **By construction:** the gate asks the delegate `npm` once (from an empty
  scratch directory of the gate's own holding a minimal `package.json`, with
  `HOME` set to the record's home and without caller `npm_config_*`, `PREFIX`,
  `DESTDIR`, or `NODE_OPTIONS`) for the operator's own `ignore-scripts`
  setting. The policy holds for every node version when it is in the user file;
  a policy that lives only in one installation's global file holds for the npm
  of that installation. When that setting is `true` (or the query fails,
  reported on one stderr line as a config-query failure, never as a package
  finding), or when the caller's environment already narrows
  `npm_config_ignore_scripts=true`, the delegate receives
  `npm_config_ignore_scripts=true`. When the query answers `false`, the gate
  checks `userconfig` and `globalconfig` from the JSON (must be absolute paths
  without `${`), asks the same `npm` for its plain `config list` (same
  directory, environment, and four options), requires the exact `cli` header
  and this call's random `cache` entry (an unforgeable per-call canary), no
  `project` or unknown layer, and no `userconfig` entry anywhere in the listing
  (including an npm installation whose own `builtin` file sets `userconfig`,
  which is treated as unknown and held with the general config-query-failed
  notice), and inspects each listed `builtin`, `user`, and `global` file as well
  as any existing file named by `userconfig` or `globalconfig`. Because a file
  npm reads can add arbitrary raw lines to the plain listing through quoted ini
  keys, no rule depends on where a line stands in the listing and adding lines
  can only move the answer to unknown. If any inspected file
  cannot be read or contains `${` other than `${HOME}` or `${HOME?}` (comments
  and escaped forms included, safe direction), the gate cannot establish the
  operator's value independently of the session and holds `ignore-scripts=true`
  for the command with a notice naming the file (never a line or value) and the
  two ways out (a script-policy option on the command line at an operator
  terminal, or a configuration file that does not interpolate environment
  variables). The inspection reads the file's bytes, and npm decodes a value or
  a key before it interpolates it (a quoted `"\u0024{NAME}"` is `${NAME}` to
  npm), so an inspected file is held the same way, with a notice that names the
  escape, when it contains a backslash that does not start one of the sequences
  standing for one fixed character other than `$` and `{`: `\\`, `\n`, `\r`,
  `\t`, `\"`, `\/`, `\b`, `\f`, `\;`, `\#` (an inline `ca` certificate with
  `\n` is therefore not held). The npm installation's own `builtin` file is read only when npm
  lists it; one holding nothing but `globalconfig` (and, on npm 12,
  `global-ignore-file`) is not listed. Nothing is added when the operator's
  value is `false` or absent and no inspected file interpolates another
  variable. In npm's precedence the
  environment sits above project `.npmrc`, `userconfig=`, `--userconfig`,
  `--prefix`, `-C`, and the global file selected by `PREFIX` or `DESTDIR`, so a
  project file or existing `package.json#allowScripts` entry cannot run scripts
  unattended.
  Widening `npm_config_*` script-policy variables are removed with one notice
  naming the operator's lane; narrowing values
  (`npm_config_ignore_scripts=true`,
  `npm_config_dangerously_allow_all_scripts=false`,
  `npm_config_strict_allow_scripts=true`) are kept in their canonical
  lower-case underscore spelling, winning over any conflicting widening
  spelling of the same name (on gated installs too).
- **Command-line script-policy options:** on these verbs every spelling of
  `allow-scripts`, `strict-allow-scripts` and `dangerously-allow-all-scripts`,
  whatever its value, and `ignore-scripts` when it is false (resolved via the
  nopt reader for every dash count, negation chain, separated value, and
  abbreviation before `--`), is confirmed at the operator's terminal
  (`/dev/tty`, never `--yes`; exit 102 unattended, exit 100 on decline);
  `--ignore-scripts` passes. An abbreviated option with a glued `=` value (such
  as `--ignore-s=false`) is refused with exit 100 by the front door and names
  the full spelling (`--ignore-scripts=<value>`). The prompt lists the named
  targets (or every package of the tree when none) and any
  `package.json#allowScripts` entries; on confirmation the command runs as
  typed.
- **Script-approval commands:** `npm install-scripts`, `approve-scripts`, and
  `deny-scripts` (with camel-case and abbreviated spellings) pass through for
  read-only forms (`install-scripts ls|list`, `install-scripts prune --dry-run`,
  `approve-scripts --allow-scripts-pending`, `--help`) and require
  operator-terminal confirmation (102 unattended, 100 on decline) for writing
  forms (`approve`, `deny`, `prune`, or unknown subcommands).

## Wrapped Exec and Update Commands

Exec-style subcommands that fetch and run registry packages are audited the
same way installs are — the named package goes through `safe audit package-audit`
before the real tool runs:

```bash
npm exec --no -- create-vite  # local-only: refuses if the binary is absent
npm x cowsay@1.6.0
npm exec --package=cowsay@1.6.0 -- cowsay hi
pnpm dlx cowsay@1.6.0
yarn dlx example-package@1.2.3
bun x cowsay@1.6.0
uv run --with example-package==1.2.3 script.py   # audits the --with / -w packages only
uv tool run example-package==1.2.3
go run example.com/cmd/tool@v1.2.3
pnpm create example@1.2.3     # audits create-example, the package that runs
```

`npm create`, `pnpm create`, `yarn create` and `bun create` (`bun c`) run the
package `create-<name>`, and that is the package audited. A template of Bun
that is already on this machine (`.bun-create/<name>`, a `.tsx` file) is not a
package.

The package is identified as the value of `--package`/`--from` (or the first
positional); `uv --with`/`-w` extras are audited too. An **unknown** bare
(space-form) flag before the command is ambiguous, so the wrapper **fails
closed** with a legible refusal — rewrite it as `--flag=value` to
disambiguate.

`npm exec` uses npm's greedy config parser, so a `--package` even *after* the
command still selects the fetched package and is audited; the command's own
flags after it are ignored. `--with-requirements <file>` (uv) names a file of
packages that cannot be vetted inline, so it fails closed with a legible
refusal. `go run` classifies build flags
the same way (value vs switch, validated against `go help build`) and fails
closed on an unrecognized flag before the run target, so a value flag like
`-C dir` or `-mod mode` cannot hide a later `module@version`.

The installed `safe-core` identifies targets for `go run`, `go install` and
registry-based `cargo install`. It distinguishes separate flag values from
package names and stops at the program in `go run`. The gate checks every
returned word against the original arguments before auditing or delegating.
A missing helper or unusable reply stops these routes with exit 100. Rerun
`install.sh` to restore matching components. Local and Git-based Cargo
delegation and the Cargo configuration refusal still precede target parsing.

The per-tool flag tables (which flags select a package, take a value, or are
switches) are validated against each tool's `--help` and are load-bearing:
an unknown flag fails closed, but a *misclassified* known flag can bypass (a
boolean wrongly listed as value-taking would consume the package). Keep the
tables in sync with upstream when adding tools or flags; the test suite pins
the known cases.

Update families are gated like project installs (scan, plus package checks
for named specs): `npm update|u|up|upgrade|udpate`, `npm it|install-test`,
`pnpm update|up|upgrade`, `bun update`, `yarn up|upgrade|upgrade-interactive`,
`yarn global upgrade`.

Passthrough by design — these never fetch registry packages: `pnpm exec`
(project binaries only, with pnpm's own pre-run install switched off as
described above) and `composer exec` (vendor binaries only), `uv run` without
`--with`/`-w`, and `go run` of local paths.
`npm exec <tool>` / `bun x <tool>` pass through only for a **bare** command
name backed by `node_modules/.bin/<tool>` in the physical cwd or a parent
directory (npm's own bin resolution, covering hoisted monorepos); a versioned or aliased spec
(`tool@1.2.3`, `tool@npm:other@1.2.3`) can still resolve to a remote fetch, so it
is always audited even when a same-named local bin exists.

## Refusal Contract

Every gate refusal is a single stderr line in the shape:

```text
safe: BLOCKED <tool> <action> — <reason>; to allow: <operator command>; details: safe explain
```

Refusals exit with dedicated codes so callers can distinguish a policy block
from a missing binary (127): `100` policy block, `101` host-allow version pin
mismatch, `102` interactive operator confirmation required (non-TTY refusal),
`103` invalid package name, `104` `safe audit` BLOCK verdict. See the
[Agent Contract](agents.md) page and `safe explain`.

At an interactive terminal a gate WARN is not a dead end: the gate offers the
operator a deliberate override rather than only the host-allow copy-paste. Any
other infra-only WARN (every cause an audit-infrastructure outage, with no package
finding — gate exit `11`)
prompts a one-shot confirmation; an adverse WARN (a real package finding)
prints it and offers `[y]` accept this exact artifact / `[a]` accept and record a standing
host-allow grant (npm/python only) / `[N]` cancel. The override reads
`/dev/tty`, never stdin, so a non-interactive caller (an agent, CI, or a parent
that does not hand the terminal over as stdin) always refuses with the hint instead — `--yes` cannot reach
it. See the [Agent Contract](agents.md).

Every gate prompt uses one operator-terminal test: stdin is a terminal and no
recognized agent session is running (`CODEX_THREAD_ID`, `CODEX_CI`,
`CLAUDECODE`, `OPENCODE`). stdout and stderr need not be terminals: when a
parent captures them — a script that runs `uv sync` through
`subprocess.run(..., capture_output=True)` — the prompt and the finding it asks
about are written to `/dev/tty`, so the operator can still override instead of
meeting an unanswerable `102`. In that captured-output mode the gate also
copies its stderr — audit reports, BLOCK and WARN explanations, refusals — onto
`/dev/tty` while the parent keeps receiving the unchanged stream, and shows the
repo-audit report on the terminal when stdout is captured. `safe run host-allow
add` (the `[a]` grant and the BLOCK `record` path) uses the same
operator-terminal test.

## Snapshot-stripped shells are no longer a special case

The zsh wrappers carried inlined "degraded mode" guards for harnesses that
snapshot interactive shell functions but strip helpers, which used to produce
a silent 127 mid-install. Executable wrappers have no such state: a wrapper
either exists on PATH and execs the dispatcher, or it does not exist and the tool
is ungated. Nothing can be half-loaded.

The one comparable failure — `safe gate` unable to find its routing tables
(`safe-gate-lib.sh` missing) — fails closed with the usual `safe: BLOCKED` line and
exit 100, never a silent passthrough.

## Timeouts

Package checks are wrapped with `timeout` when it is available. The leash is
computed so it always exceeds the audit's sequential worst case — Socket
score (15s under the gate, `SAFE_AUDIT_SOCKET_TIMEOUT`) times two attempts
(the auth-failure vault retry), one 90s fresh-release Socket retry with the
same two-attempt budget, the paginated OSV query budget (80s) per resolved
version plus the cooldown re-query, and a 120s allowance for the remaining
individually bounded registry fetches. With defaults that is 730s. The number
is deliberately generous: the component
budgets are the operative bounds, so a hanging component degrades to its own
legible infra WARN inside a completed audit, and the leash only fires as a
backstop against a component escaping its own bound — which previously meant
an indefinite hang.

`SAFE_INSTALL_TIMEOUT_SECONDS` overrides the computed leash absolutely:

```bash
SAFE_INSTALL_TIMEOUT_SECONDS=60 npm install example-package@1.2.3
```

### Operator command consent

The sibling `safe-core` reads the operator's answer from the controlling
terminal for fresh-release Socket consent, rate-limit command overrides,
and the wrappers' pending and tolerated prompts. It checks terminal stdin
and agent markers again. If the read fails or the reply cannot be confirmed,
the gate stops with exit 102. Retry at an operator terminal. If the helper
is missing or incompatible, run `install.sh` to restore it. A lost answer
cannot authorize an install without a Socket score.

A fresh npm/Python release inside the Socket window (default 7 days) is not
scored automatically (2026-09-22 scope ruling): in the wrapper lane the audit
returns gate-only exit 13, the operator answers at the terminal (Y runs the
Socket check, n proceeds without the behavioral evidence), and a
non-interactive session refuses 102 so the agent hands over the pinned
command. The consent channel is the leading argument `--socket-consent` of the auditor, passed only by the
gate for that one re-audit; no variable carries it, and it grants only the permission to run the fresh-release Socket check.

A followed operator-signed grant for the exact version (gate-only exit 16,
2026-09-29 direction) installs unattended in every wrapper lane, `mise`
included: it replaces the consent ask (13), the pending-score confirm (14) and
the host-allow/tolerated WARN confirm (15), and logs
`ALLOWED_VIA_FOLLOWED_GRANT`. See
[followed grants at the install gate](safe-run.md#followed-grants-at-the-install-gate).
A followed install allowance (gate-only exit 21, 2026-10-13 ruling) does the
same in every lane when safe allowed that exact version on the origin — no
host-allow pin needed, no host-execution trust, never clearing a BLOCK — and
logs `ALLOWED_VIA_FOLLOWED_INSTALL`. See
[followed install allowances at the install gate](safe-run.md#followed-install-allowances-at-the-install-gate).

A BLOCK (104) has an operator override at an interactive terminal (2026-09-30
rulings), in every wrapper lane and `safe install`: when the audit resolved one
exact version, the gate names the evidence and asks the operator to type
`<pkg>@<version>` (reusable advisory acceptance; other BLOCK classes install once, `BLOCK_TTY_OVERRIDE`) or, for an
advisory-only BLOCK on npm/python, `record <pkg>@<version>` (also runs
`safe run host-allow add --accept-block`, `BLOCK_TTY_OVERRIDE_RECORD`).
Anything else refuses 100. A BLOCK covered by an override recorded on this
host now proceeds as gate exit 22 (`ALLOWED_VIA_LOCAL_APPROVAL`), without
another terminal prompt. Prior exact host-allow or source-bound gate consent
also covers advisory-only BLOCKs. Malware, blocklist and supply-chain BLOCKs
retain the 104 refusal unattended and their deliberate operator override.
Mise consumes the same reusable approval as the other wrappers. See
[BLOCK overrides](safe-run.md#block-overrides).

A WARN caused solely by Socket rate limiting has gate-only exit 12. The
operator can accept missing Socket scores once for the current install command.
The gate keeps auditing each package; only repeated rate-limit-only prompts are
suppressed. Other outages, adverse findings and BLOCKs retain their normal paths.
An existing exact host-allow grant remains effective; this feature creates none.
Consent lives only in the gate process, expires at command exit and is never
saved as host trust or exposed as an environment bypass switch.

The new approval requires the operator terminal (below), reads `/dev/tty`,
and rejects recognized agent sessions. A PTY is not human authentication: agents
must never manufacture one, clear markers or answer these prompts.

An unattended command may name any number of package targets. Each target keeps
its normal audit and refusal paths; package count alone requires no terminal.
ALWAYS pin exact versions in agent installs and operator handoffs; NEVER use
`@latest`, moving tags, ranges or unversioned package targets. Lockfile installs
retain their exact resolved versions without listing transitives on the CLI.

Local exact host-allow grants, standing tolerated WARNs and source-bound gate
confirmations proceed without duplicate approval (gate exit 22). Audits still
run; reused approval never becomes a clean GO. This covers a later mise use
of the same approved registry package. Changing the version, ecosystem or
source does not inherit a gate confirmation. Direct host confirmations retain consent for a single resolved source-bound
artifact; command-wide missing-signal permission still expires with the command. See
[configuration](configuration.md) for consent storage and artifact identity limits.

Reusable install consent is minted only by an operator-terminal receipt path;
recognized agent sessions and headless callers cannot create it. Historical
install-known verdicts without that provenance are not migrated as grants.
Followed host-allow pins retain their ledger/signer revocation checks and never
become independent local pins. A successful Socket Y recheck retains consent
only after the recheck allows the install, so a later cache miss does not ask again.
