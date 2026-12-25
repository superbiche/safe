# Changelog

## Unreleased

- Project lane: a high or critical advisory that a command introduces no longer stops it when GitHub lists its weakness as of low impact for development dependencies (denial of service and the like) and only development dependencies carry it. The command names it in an `INFO` line. For npm, pnpm, Yarn, Bun, Composer and uv; never for an advisory known to be exploited, nor for malware.
- Go and RustSec advisories, whose databases give no severity, take the one of GitHub's record of the same vulnerability. A RustSec record that says only that nobody maintains a crate informs. Both stopped an agent before.
- Security: the Cargo lane reads every place cargo takes settings from, for a project it judged before too. A `[source]` replacement that is not committed, a `--config`, a `CARGO_HOME` other than your own or a `CARGO_SOURCE_*` variable could put other files in the place of a judged crate. They are refused now; a committed `cargo vendor` configuration keeps working, and `--config` for anything else (`net`, `build`, `term`) passes.
- The project scan after `cargo add` no longer sends the names of crates from other registries or git repositories to a public service.
- Security: the Go lane judges a module that `go.mod` requires and `go.sum` does not hold (`go mod download` fetched it unjudged), holds a project it judged before to every condition of the first time (`-overlay`, the registry of a private module), reads `-diff=false` as go does, and takes the operator's Go settings from their own home only. Settings that would let go download a toolchain without the checksum database are refused.
- The project scan after a Go command no longer sends the names of private modules to a public service.
- `cargo` aliases (`cargo xtask`, `cargo i`) are gated as the command they stand for, and a program that extends cargo (`cargo nextest`, `cargo miri`) starts once the project's `Cargo.lock` is judged. `cargo package`, `cargo publish` and `cargo install --path` are judged too: they compile the same crates. Neither was gated before.
- Security: `safe release follow` starts no hook, filter, file monitor or helper that the Git configuration of the checkout names. They ran before the signature of the release was checked.
- Security: `safe install --reuse` follows a link to where it leads. A link that goes through another one could leave the project while its text stayed inside.
- Security: a blocked Python package stays blocked under every spelling PyPI accepts (`evil-pkg`, `Evil_Pkg`, `evil.pkg`), for the Python runners too.
- `./uninstall.sh --purge` also removes the read-only clones of `safe ref`, on which it failed.
- Security: local blocklist matching in `safe-audit` now compares Python names under PEP 503 normalization (`evil-pkg`, `Evil_Pkg`, `evil.pkg`) and Packagist names in lower case.
- OSV advisory matching compares package names in their ecosystem's normal form (PEP 503 for PyPI, lowercase for Packagist, hyphen/underscore-folded for crates.io), and malformed range annotations no longer downgrade a valid severity band.
- Security: registry and package URLs whose username or password holds `@` (or a uv named index) no longer leak credentials into audit output, logs, receipts, check files or `curl` process arguments.
- Security: empty or dangling private-registry trust stores and repeated `follow.signers` keys in `config.json` now fail closed instead of reverting private namespaces to public.
- Security: when the local blocklist cannot be read, prior approvals, host-allow pins and followed or peer decisions no longer let an install pass unattended; the operator terminal keeps its confirmation.
- Security: followed host-allow grants and install allowances from signed statements apply only to the ecosystem's public default registry; install peers keep their source binding.
- Security: project scans (`repo-audit`, `machine-audit`) and `tools-scan` no longer read configuration from the scanned project (`osv-scanner.toml`, `.syft.yaml`, `.grype.yaml`, `.cargo/audit.toml`, `composer.json` audit/policy ignores), and `composer audit` runs with `--no-plugins --no-scripts --no-interaction`; scanner configuration under the operator's home stays in effect.
- Security: project scans refuse `npm audit` when a project's `.npmrc` sets a non-public scoped registry, keep registered private Composer packages out of `osv-scanner`, `composer audit`, and Grype, and stage `.npmrc` and workspace/requirements includes on remote dependency scans.
- Project scans now reject `osv-scanner` error exits (such as API outages or unreadable lockfiles), empty Grype/Syft JSON objects, and malformed `uv.lock`/`poetry.lock` files; score OSV CVSS v4 vectors and apply the KEV severity ladder; warn on any lockless JavaScript subproject; and invalidate the dependency scan cache when included Python requirement files (`-r`/`-c`) or private registry origins change.
- Security: the pnpm project lane refuses credential helper programs from the command line or the environment, holds the settings that pnpm takes from a project's `.npmrc` to the same allow-list as npm's lane, and disallows `strictSsl: false` in `pnpm-workspace.yaml` (committed settings outside the allow-list take the one-shot route; introduced ones are refused by setting name).
- pnpm now tracks lane-installed trees in safe's state directory like Yarn and Bun (replacing an outside `node_modules/` once silently), runs `--ignore-scripts=false` only via `pnpm rebuild` on the verified tree while letting an operator's `ignoreScripts: true` win, and routes `--ignore-workspace` in a workspace to the one-shot route instead of re-resolving after judgement.
- Security: the Yarn project lane carries only an explicit allow-list of `YARN_*` environment variables (routing any other to the one-shot route from an established project), confines version-manager shims to `installs/` and corepack caches to the operator's home, and requires `.yarnrc.yml` itself to commit a project `yarnPath`.
- Security: pnpm, Yarn and Bun anchor operator home and XDG configuration lookups to the operator's home record, Bun checks nested `"."` and duplicate `overrides`/`resolutions` before resolution and harvests cache entries only after tree verification, and YAML parsing handles tabs around colons and comments consistently with YAML 1.2.
- `safe install --reuse` checks where each package of an npm tree lies, not only which versions it holds. A stale tree with the right versions in each other's folders passed for the locked one; it is now an evidence gap that names the folders.
- Security: a package named by an address that holds a password or a token (`uv tool install https://user:password@host/tool.whl`) no longer shows it in a refusal, a question, a report or the logs of `safe`.
- Project lane: when the auditor cannot answer, a project whose packages all come from a private registry is no longer cleared without its blocklist check. The command ends as with any missing evidence: 102 for an agent, one question at the operator's terminal.
- `safe-audit` is now part of the compiled `safe-core`. `install.sh` installs it as a link to that program, in place of the Bash script. The commands, their options and the files they keep are the same.

- `safe audit machine-audit`, `setup`, `diff` and `ioc` refuse a machine name that `machines.json` does not have, and list the names it has. The name was taken for an SSH host, so a mistyped one said "host unreachable; skipping scan" and ended with status 0. To scan another host, add it to `machines.json`.

- Before a remote scan copies anything, one line says which scanners the other machine lacks and the `safe audit setup <machine> --bundle` that installs them.

- Security: `npm audit` in a project scan no longer runs under the `.npmrc` of the scanned project. That file could name a registry with a variable in its address, and npm expanded and sent it, with the npm project lane off too. It could also leave development dependencies out of an audit reported as `ok`. The audit now runs in a private directory with the lockfile and the manifest only, and covers every kind of dependency. A project with a registry of its own gets an `unsupported` row for `npm audit`. osv-scanner still covers its lockfile.

- Security: no project scan sends the name of a registered private package to a public service. It took `--filter-private-npm`, and covered npm only. Private npm, Python, Go and Composer packages are now kept from `osv-scanner`, `npm audit`, `composer audit`, `pip-audit` and the Go tools in every scan, and the result counts them in `private_omitted`. The SBOM, which stays on this machine, lists them.

- Security: a scanner no longer starts a program of the caller's `PATH`, such as the `go` of `govulncheck`, the `node` of a scanner written for it, or the first `cargo-audit` that `cargo audit` finds there. They come from the operator's install directories, the system directories, `/usr/local/bin` and `/usr/local/go/bin`. `safe audit tools-report` and `safe doctor` name one that only your `PATH` holds.

- A remote scan copies safe's own program to the other machine for the time of the scan, in place of shell scripts that needed `jq` there. Both machines must have the same system and architecture; otherwise the scan is refused with a clear line. A remote source or dependency scan now uses the scanners of this machine, and also reads `setup.cfg` and `setup.py`.

- `safe audit repo-audit --deps-only` leaves out a JavaScript project that has a lockfile of its own and that no pattern of the scanned workspace names, such as a vendored copy of another repository. An install there does not read that lockfile, but its findings blocked the install. One line names what was left out.

- A Python project with a `uv.lock` or a `poetry.lock` is audited from the versions of its lockfile. `pip-audit` resolved `pyproject.toml` again before, with the Python of the auditor, and failed on a project that needs another one.

- `safe audit repo-audit --result-out <file>` writes its report to that file only. It also replaced the report and the inventory of the day for the machine. The result now gives, for each lockfile, how many packages `osv-scanner` and `syft` read in it.

- `safe audit package-audit --evidence-only` reads its packages on stdin alone and scores them in one call. The form that took one package, and `--evidence-progress`, are gone: nothing asked for them any more.

- `safe audit socket-prefetch [<project>...]` scores with Socket, up to 1,024 packages in one call, what the lockfiles of this machine hold and the cache does not. The daily tools-scan timer runs it, so an install finds the score of a known version in the cache and has no question to ask about it. It uses at most `install.socket.prefetch_daily_units` of the quota a day (300 by default, 3 calls) and leaves 200 units for the commands of the hour. Private names are never sent. Only a package Socket knows as malware makes it fail (exit 20).
- On the project lane, Socket informs and no longer stops an install. A low score, a high or critical alert, a missing score, a rate limit or an outage is a line of the report, with the page of the package on socket.dev. The questions about them are gone from the lane, at the terminal too. Only a package Socket knows as malware blocks (104). The lane now scores every public package the command introduces, not only the ones it names, in one call of 100 quota units for up to 1,024 packages; before, each named package cost 100 units. `safe gate` commands outside the lane keep their questions and exits 12, 13 and 14, and find these scores in the cache.

- Project lanes: a refusal about a version (inside the cooldown, a critical or high advisory it introduces, malice on that version) comes with the versions that pass, each with its date, why it passes, whether it crosses a major version, and the exact command. The last line names the command to run, and an agent runs it without the operator. When no version passes, the first that will is named with its date.

- Project lanes: no command waits for the project scan. At most once a day for a project, a command starts it on its own, with the lowest priority, and ends; the next command says in one line what it found and whether the lockfile changed since. `safe status` lists the projects whose last scan did not complete. A scan kept by `safe audit repo-audit` now names the directory it read (`project`).

- Security: `npm install -g`, `npm update -g <package>` and the `npm:` tools of mise are judged with what they bring. npm resolves the dependencies once before, in scratch; a blocklist entry, a malware record or a cached Socket block among them stops the command, and their advisories are said on one line. When npm cannot make that plan, one line says so and the command goes on as before.

- npm project lane: fewer commands are refused. `--legacy-peer-deps`, `--strict-peer-deps`, `--force`, `--prefer-offline`, `--prefer-online`, `--production`, `--only=prod`, `--no-optional`, `--progress`, the log levels, `--registry`, `--tag`, `--install-links`, `--engine-strict`, `--foreground-scripts`, `--no-bin-links`, `--lockfile-version` and the `--fetch-…` options are carried, an option may stand before the verb, and `npm update` takes package names. The lane works on the project npm works on: that of `--prefix`, the one above a subdirectory, and the workspace root for a command typed in a member. A committed project that the lane cannot judge (an `npm-shrinkwrap.json`, a workspace root under another one, a workspace pattern or an npm setting it does not carry) or an npm older than 11.17.0 takes the ordinary gate, after the one line that says so.
- The project lane for pnpm 11 and 12 is in the code, and no installed command uses it yet. It judges `pnpm install`, `add`, `update`, `remove`, `dedupe`, `prune` and `ci` on what they introduce, and installs exactly what it judged. An option or a setting that says only where or how packages are put down (`--store-dir`, `--offline`, `enableGlobalVirtualStore`) keeps the judgement, and pnpm itself then installs the judged lockfile. `safe gate pnpm` keeps today's gate until a release installs the compiled one, which has the lane in front of it.
- The project lanes for Go and Cargo are in the code, and no installed command uses them yet. `go build` and `cargo build`, with the other commands that compile, start at once when their lockfile was judged before: no scan, no question, no network. When a module or a crate is new, it is judged before anything compiles. `go get`, `go mod tidy`, `cargo add` and `cargo update` are judged on what they introduce. `safe gate go` and `safe gate cargo` keep today's gate until a release runs the compiled gate.
- npm: a command whose directory is written in one of npm's rarer ways (`npm install -C=dir <package>`, `--prefi dir`, `-EC dir`) is judged on the project of that directory. The gate scanned the project of the current one.

- `safe` and the installer are one static Go program. `safe`, `safe-run` and `safe-audit` are links to `safe-core`, the tool list, the environment list and the agent contract are built into it, and an install removes the files earlier releases kept beside the dispatcher. `safe release follow` of an earlier release upgrades to it. `./install.sh` still builds from the checkout, and a build that fails changes nothing.

- Security: the loader variables, `BASH_ENV` and the exported functions of a session no longer reach the dispatcher. They still act on the shell of a PATH wrapper before it starts `safe`. A script that wants no shell in between can start `~/.local/bin/safe gate npm -- install`.

- `safe` completes in bash instead of zsh. The completion goes to `~/.local/share/bash-completion/completions/safe`, where `bash-completion` finds it by itself. The installer no longer writes in your `.zshrc`: it removes the lines earlier releases wrote there, their zsh completion and `~/.config/safe/install-wrappers.zsh`.

- New `safe ref add|list|remove`: keeps one commit of a public repository under `~/.local/share/safe/references`, without write and execute permissions, with the reason and the exact commit in a manifest. It is for reading how another project does something.

- `./uninstall.sh` also removes the timers of `--review-timer` and `--tools-scan-timer`, which kept starting a program that was gone. It puts a tool that was moved aside back in one step, and names every file it could not remove instead of ending as if all was done.

- When `uv` or `uvx` was installed again over its wrapper or link, the installer and the uninstaller name it with the `<name>.original` that safe had moved aside. Until now the older copy stayed there without a word.

- `safe install --host` takes npm's own reading of a package spec before the first audit, as the install itself does. The first audit could read a spec another way than npm then installed it.

- safe no longer needs `jq`, nor any other tool of the shell. It starts, reports and refuses on a machine that has none, and the installer asks for `bash` alone, which the PATH wrappers run under. `share/tools.list` names the twenty tools of the system a feature starts. The installer warns about a missing one, and the feature that needs it refuses with its name and its package. `safe audit ioc` passed over a missing `ps` as if no process matched, and an audit without `curl` said that the advisory service was unreachable.

- `safe doctor --json` no longer has `dependencies.core.jq`, `dependencies.core.zsh`, `dependencies.audit.tar`, `dependencies.verify`, `dependencies.sandbox.timeout`, `paths.safe.argv0` and `environment.install_wrappers.script_present`: safe does not use those tools, and the file the last one spoke of is gone.

- `composer install`, `update`, `require`, `remove` and `reinstall` go through the project lane: a command is judged by what it introduces, so `composer update` is no longer stopped by the critical advisory it repairs. The report names the advisories it fixed and the ones that stay. The installed `vendor/` is compared with the judged plan, file by file, before it replaces the old one. Scripts and plugins do not run during the command, and the report gives the commands that run them. Branches, `vcs`, private and `path` repositories, aliases and local patches of `cweagans/composer-patches` are covered: a package that no public record speaks for is named in the report, its name goes to no public service, and only a new one asks. `safe run private-registry add` takes `--ecosystem composer`, with `vendor/*` or `vendor/project` as namespace; update the machines that follow this one first, since an older safe refuses a signed statement that carries a Composer registry. A project with a plugin or a setting outside the lists in the configuration page keeps today's gate.

- Go and Cargo have the project lane, on by default and under the same `install.project_lane` switch as npm's. `go build` and `cargo build`, with the other commands that compile, start at once when their lockfile was judged before: no scan, no question, no network. When a module or a crate is new, it is judged before anything compiles. `go get`, `go mod tidy`, `cargo add` and `cargo update` are judged on what they introduce.

- Security: commands that fetched packages with no audit are now gated: `pip download`, `pip wheel` and `pip lock`, `uv tool upgrade`, the dependencies that a Python script declares in its own text (`uv run`, `uv sync --script`, pip's `--requirements-from-script`, which was refused), and the files and packages that the environment names for pip and uv (`PIP_REQUIREMENT`, `PIP_CONSTRAINT`, `UV_CONSTRAINT`...). `uv run -` works again: the gate refused it.

- Security: the release of a package manager is audited when a command fetches it: `pnpm self-update`, `pnpm with <version>`, `yarn set version`, `yarn policies set-version`, and everything corepack downloads.

- `corepack enable` and `corepack disable`, started through the gate, write their links beside the real corepack, and are refused a directory that holds the wrappers of safe: they would replace them.

- Security: `pn`, `pnx`, `yarnpkg`, `corepack`, `vp` and `vpx` have a wrapper: they installed packages, or fetched and started a package manager, with no audit. The gate knows them, and gates `vp create` and `vp env`. A `pnpm` or `yarn` that is a shim of corepack is gated like corepack.

- Security: with pnpm 12, crates and Python packages (`pnpm add crate:<name>`, `pypi:<name>`, `pkg:cargo/...`) are audited as what they are, and `pnpm add -g a,b` as two packages. `--save-types` is refused and the setting `saveTypes` has no effect behind the gate: pnpm added `@types` packages that nobody had audited. `bun add --analyze`, which installs what a file imports, is refused.

- npm project lane, workspaces: with a selection (`-w <member>`), a member inside another member now finds its dependencies in the enclosing member's `node_modules` first, as npm does. The installed tree could be refused, or a missing package accepted, for such a project. A deeply nested lockfile no longer makes the check of a selection slow.

- npm project lane: the first command on a project with many advisories is faster. The caches of advisories and publish times no longer wait for the disk after each entry.

- The auditor fetches the records of advisories eight at a time, where it fetched one after the other. The answer, its order and what a failed fetch means have not changed.

- The reports of the npm project lane keep the host of a private registry on an IPv6 address (`[::1]`); it was left out. The half-written file of a report whose command was killed is removed by a later command.
- The timers of `install.sh --review-timer` and `--tools-scan-timer` start when safe is installed under a path with a space. The units named the program and its `PATH` without quotes, so systemd cut the path at the space.

- pnpm 11 and 12 have the project lane, on by default and under the same `install.project_lane` switch as npm's. It judges `pnpm install`, `add`, `update`, `remove`, `dedupe`, `prune` and `ci` on what they introduce, and installs exactly what it judged. An option or a setting that says only where or how packages are put down (`--store-dir`, `--offline`, `enableGlobalVirtualStore`) keeps the judgement, and pnpm itself then installs the judged lockfile. What it does not cover keeps the ordinary gate.
- Yarn 3.3 to 4 has the project lane, on by default and under the same switch. It judges `yarn install`, `add`, `up`, `remove`, `dedupe` and `workspaces focus` on what they introduce, and installs from the lockfile it judged. Yarn Classic keeps the ordinary gate. An install on an unchanged lockfile keeps the `node_modules` that the lane installed before, and another one starts from it: seconds, where a second whole tree took a minute on a large project.

- Security: a package audit sees the registry that `CARGO_REGISTRY_DEFAULT` and `CARGO_REGISTRIES_<NAME>_INDEX` choose. The installed audit dropped both variables with the rest of the environment, so a crate that Cargo takes from another registry was judged by the crate of the same name on crates.io.

- `safe audit approvals` lists the installs you accepted on this machine, and `safe audit approvals remove <ecosystem>:<package>@<version>` takes one back at your terminal. The next install of that artifact is judged and asked again, and the next signed export no longer states it. Before, the only way was to edit the install store by hand.

- An install you confirmed at the terminal stays confirmed for the machines that follow this one. The confirmation shared one slot per package with the result of the last check, so a check of another version, or a block that was lifted later, removed it from the signed export without a word while this machine kept installing. The two are now separate records, and a clean check of a confirmed package counts again for the offline fallback.

- Security: a Socket score that this machine did not read can no longer clear a package. When `install.socket.cache_dir` names a shared directory, an entry that another machine or program wrote there can make a verdict worse, never better. The cache keeps only the score and the alerts, not the rest of Socket's answer, and refuses an entry dated in the future.

- Security: the advisory batch (`safe audit scanner-batch`, used by the npm project lane and the Bun scanner) no longer sends the names of registered private packages to OSV.

- Security: a `follow.signers` setting that cannot be read stops the audit (exit 30, with the repair to make). Before, every private namespace known only through a signed statement became public again without a word, and its names went to the public registry.

- A private npm scope whose registry URL holds a credential (`@scope:registry=https://user:password@host/`) is found. npm refuses to print such a setting, so safe took the scope for unmapped. The credential stays in npm's own process.

- Rust and Composer installs reach the install peers. They were recorded under a name that the exchange between peers does not accept, so each machine asked again.

- Security: an OSV answer that names a member twice is no longer read by its last one, which could hide advisories. It counts as a failed reading.

- Package audits also read a CVSS v3 vector without its scope (`S:`) as an unknown severity, which warns.

- `safe audit package-audit torch==2.4.1 --ecosystem python` reads the version. The whole text was taken for the name of the package.

- Bun 1.4 and 1.5 have the project lane, on by default and under the same switch. It judges `bun install`, `ci`, `add`, `update` and `remove` on what they introduce, for a project with a text `bun.lock`. Bun does not compare a package of its cache with the lockfile, so the lane installs from packages it keeps by their hash. A project with `bun.lockb` keeps the ordinary gate.

- Security: packages that pnpm, yarn and bun install through a longer spelling of a command are now audited: `pnpm add -w <package>` (the gate took the package for the value of `-w`), `pnpm recursive add` with its aliases, `pnpm with <version> add`, `yarn workspace <name> add`, `yarn workspaces foreach add`, `yarn global` with an option before `add`, and `bun a`. A command inside another one counts too (`pnpm with <version> recursive add`, `yarn workspaces foreach dlx`). `pnpm fetch`, `pnpm deploy`, `yarn workspaces focus` and the other names of `pnpm ci` now take the project scan. pnpm's `--config.registry=` counts as a source, and the project scan follows `--dir` and `--cwd`.

- uv 0.11 and later has the project lane, on by default and under the same `install.project_lane` switch as npm's. It judges `uv sync`, `add`, `remove`, `lock` and `run` by what they introduce, installs dependencies from wheels only, and compares the new `.venv` with the judged plan, file by file. The project's own packages are built last, with build requirements that were judged. `uv run` starts at once when nothing is missing. `uv pip`, `uv tool` and `pip` stay with the ordinary gate. `safe run one-shot-project add` takes a directory with a `pyproject.toml`.

- Security: `pnpm create`, `yarn create` and `bun create` (with `bun c`) ran a `create-<name>` package from the registry without an audit. The gate now audits it, as it does for `npm create`. A template of Bun that is already on this machine is not a package.

- Security: `go get <module>` and `go mod download <module>@<version>` audit the modules they name, as `go install` and `go run` do. `@none`, `all`, `./...`, `go` and `toolchain` name nothing to audit. `go install -ldflags -p <module>` no longer hides the module, and `cargo +<toolchain> install <crate>` and cargo's `b`, `c` and `t` are gated as the commands they are.

- `go build` and `go test` are not refused for a critical finding when they install nothing: every module of `go.sum` is already in the module cache, or the project is vendored, and go may not change `go.mod`. The scan is then a report. A malware record still stops the command. The gate asks as before when a module is missing, in a workspace, and with `-mod=mod` or `-modfile`. `go build -C <dir>`, `go mod tidy -C <dir>` and `cargo --manifest-path` scan the project they build.

- A question of the install gate ends when nobody answers it for five minutes. The command is refused (102) and names the way to answer, instead of holding the terminal and what waits for it.

- An audit that ends without a verdict, because it broke or ran out of time, no longer leaves the operator without a way on: at a terminal the gate says what is missing and asks whether to install this once. Nothing is recorded for later. Elsewhere it still refuses (100).

- When a value of safe's own configuration stops every audit, such as `install.cooldown_days` out of range, the refusal of the gate names the key and its value instead of advising to rerun the installer.

- Project scans read a Cargo advisory whose CVSS v3 vector has no scope (`S:`) as one of unknown severity. Such a vector is invalid; it was scored as if the scope were unchanged.
- Security: every mise command that installs a tool is gated, not only `install`, `use`, `upgrade` and `exec`. `mise run` and a bare task name, `watch`, `en`, `shell`, `env <tool>`, `install-into`, `test-tool`, `bootstrap`, `deps`, `daemons start`, `tool-stub`, `asdf install` and the shell's hook for a missing command installed what the configuration or the task names without an audit. Where safe cannot list what a command would install (`run --at`, `bootstrap --from`, `test-tool --all`), it refuses and says why. The gate also no longer takes a tool name with a newline in it, or an entry with no requested version, for another one.
- Security: the package managers that a mise configuration starts are gated. `mise deps`, and the `[deps]` providers with `auto = true` that run before `mise exec`, `mise run`, `watch`, `en` and the `bootstrap` task, ran the npm (pnpm, uv...) of mise's own tools and passed by safe's wrappers. They now start through the wrappers. When a project puts its own program before them, or the machine has a mise system configuration, safe refuses with exit 102 and an operator can confirm at their terminal. See [install wrappers](docs/install-wrappers.md).
- `mise exec -- npm install` (and `update`, `ci`, `dedupe`, `prune`) works in a project. The project lane refused it because mise, not safe, started npm. mise now starts the gate of the package manager in its own environment, so the command is judged once and as if typed there; this holds for every gated tool behind `mise exec` and `mise x`, and a pin of the one-shot route applies. With `--deny-read`, `--deny-all` or `--allow-read` the gate cannot start in mise's sandbox: exit 102, and an operator can confirm at their terminal.

- Security: mise no longer fetches and runs the code of a plugin (`asdf:`, `vfox:`, `[plugins]`, `[bootstrap.plugins]`, `mise plugins install`) without a decision. No audit covers that code, and even `mise env` or `mise latest` fetched it. An operator confirms at their terminal; any other session gets exit 102. Installed plugins, and the registry tools whose plugin is inside mise, are not asked about.
- Security: Python install commands that reached the tool with no audit are now gated. The gate matched a few spellings of a few options; it now reads each command from one table of the options pip and uv define. Closed: abbreviated options (`pip install --requirem f.txt`), clusters and attached values (`-qrf.txt`, `-e.`, `-ihttps://…`), `uv pip sync`, `uv add` (packages and `-r`), `uv tool install -e` and its `--with=`, `--from=` and `--with-requirements=` forms, uv options between the command words (`uv pip --quiet install x`), `pip install --group=dev`, and a package named beside a requirements file, an editable or a local path. An abbreviation that could be more than one option, requirements read from standard input or a pipe, `--requirements-from-script` and a `--group` of another project refuse (100) with the way out on the line. So does a line break in an argument, which could make the gate scan another file or package than the one the tool reads (also in a package named to `uv run --with`, `uv tool run` and the other run-a-package commands). Files listed with spaces in uv's `--constraints`, `--overrides` and `--build-constraints`, as uv up to 0.12 reads them, are all scanned. `uv tool install` of a Git or HTTP address is audited as `uv tool run --from` already was. `pip install .[extra]` now takes the local route `pip install .` takes. See [install wrappers](docs/install-wrappers.md).

- `safe audit setup --create-bundle` packs the scanners themselves on a machine where mise installs them. It packed the mise shims: a few lines of shell, or mise under the scanner's name, which start nothing on another machine, and it reported success. It now asks `mise which` for the program behind each shim, in your home directory, and the manifest names that program. A scanner that is a script, a file that was cut short, or a shim that leads to no program is refused with its name and the reason, and an existing archive stays as it is. Create again any bundle made on such a machine.

- Tests: the acceptance script of the npm project lane (`tests/live/lane_acceptance.sh`) reports a refusal in a way the operator can act on. A failed story carries the gate's final line whole, in its own line and in the summary: it was cut at 200 characters, before the part that says what to do. A gate that cannot run the lane on the machine (an npm configuration it does not carry, for example) is found by one `npm ci` in a project that installs nothing and said once, and no story starts; every story used to fail with errors about files that were never built. The summary and the plan name what story 4 or 5 leaves only when the run has that story.

- The report document of the npm project lane says when a named package has no Socket result because your settings leave it out of scope: its `unscored` member names the setting (a release older than the fresh window, `install.socket.mode` set to `never`, or an ecosystem that is not listed). Such a package was recorded as `clear`, like one Socket had looked at.

- `safe install --reuse` reuses what has a source. In a project with `vendor/` and `node_modules/`, a tree that no other checkout holds stopped the whole command, and the other tree was not copied. It is now named in a `not reused:` line, and the command ends 0. A tree refused for another reason no longer holds the other one back either; the command still ends with that refusal.

- `safe install --reuse` copies `vendor/pestphp/pest/.temp` as an empty directory. It left the directory out with the files a test run writes in it, and Pest, which expects it, then passed an empty cache directory to PHPUnit.

- Security: `safe install --reuse` no longer lets a checkout choose a program for its git questions. A checkout whose own `.git/config` names a file monitor (`core.fsmonitor`) or a hooks directory had it run by the gate's git.

- `safe doctor` states the Socket policy in force (`install.socket.mode`), in its text and as `.environment.socket.mode` in its JSON. A script or an agent can now tell whether a gated install will read Socket without reading the operator's configuration.

- Security: `npm audit fix` no longer installs versions nobody audited. Without an operator it is refused: run `npm audit fix --package-lock-only`, then `npm ci`. At your terminal the gate asks first (2109).

- Security: `npm init <name>` and `npm create <name>` audit the `create-<name>` package before npm fetches and runs it (2110).

- Security: a session without the operator can no longer change the script policy, the registries or the credentials of your own npm configuration with `npm config set|delete|edit` or `npm set`. `--location=project` still works, and your terminal is not asked anything (2111).

- Security: on the ordinary npm gate, a project `.npmrc` with `ignore-scripts=false` no longer overrides the `ignore-scripts=true` of your own configuration (2112).

- Security: `npm link <name>` audits a package that is not installed globally yet, since npm then fetches it (2120).

- Behind mise, the npm that runs the command now answers for your `ignore-scripts` setting, not the npm of another directory (2121).

- A credential or a registry taken from the environment in your `.npmrc` no longer makes the gate hold install scripts. Only a variable that can decide the script policy does (2832).

- npm project lane: `npm install`, `update` and `ci` are faster. The project scan, the audits of what was installed and the reading of publish times run beside each other.

- Security: npm project lane: when a registry address in your npm configuration holds a password, the lane gives npm a cache that ends with the command. npm writes the address into its cache, which the lane keeps for the next command (2127).

- npm project lane: a workspace root that appears above your project while a command runs no longer changes that command (2134).

- npm project lane: a named package that Socket was not asked about is no longer counted as scored in the lane's Socket line. The line says why it was left out (2323).

- npm project lane: the command after one that was killed while it published says so, and says what to run (2281).

- npm project lane: a dependency whose only accepted versions are inside the cooldown no longer ends as a failed projection. The refusal names the version and the date from which it installs, and your terminal can accept it (2297).

- `safe-core` has a command left only where an operator, the installer or a check against the real npm starts one; without arguments it lists them. The commands that served the shell programs (`lockdiff`, `project-decide`, `scan-report`, `env-exec` and some twenty others) are gone.

- With the npm project lane off, `npm dedupe`, `npm prune` and lockfile-only commands take the ordinary gate, as `npm update` does. The older comparison of two lockfiles is gone.

- Project scans count an OSV advisory by its exact CVSS score. The report looked for digits anywhere in the text: a `CVSS:3.1/...` vector counted as low whatever its score, `19.0` as critical and `v9.1` as critical. An advisory without a readable database label now takes the most severe of its scores, CVSS v3 vectors included, and a label of blanks no longer hides them. A vector counts only when it is a complete CVSS 3.0 or 3.1 one: with a missing, repeated or invalid metric it counts as medium, never low. The count, the verdict and the advisory list always use the severity shown. A project whose lockfile holds such an advisory can now show a critical finding that was reported as low before. Cached dependency scans are recomputed once.

- Security: text that an ecosystem auditor writes to stderr can no longer send control sequences to your terminal through the scan report. The report prints these notes, the project directory beside them and the lines of the source scan on one line without control characters, as it already did for advisory summaries. All of them now also lose invisible characters, such as the bidirectional controls that can show a text in another order than it is written.

- A remote `machine-audit --full` that stages the target on this machine no longer transfers linked worktrees and nested clones, which could be gigabytes that the local scan then skipped. Submodules, installed trees and the target's own `.git` are still sent.

- Project scans keep the submodules of a linked worktree. Git puts their gitdir in `.git/worktrees/<name>/modules/`, and the scan knew only `.git/modules/`: scanning a worktree skipped its submodules and their lockfiles as if they were clones. Local discovery and both SSH helpers now resolve the `.git` entries, which also covers worktrees of a bare repository. A linked worktree of a submodule, and a nested repository whose `.git` file only claims to be a submodule, are now skipped.

- A remote `machine-audit --full` that builds its SBOM over the SSH tunnel no longer runs the source-risk checks on nested repositories, `vendor/` or `node_modules/`. Each linked worktree or clone repeated the findings of the project, and every installed dependency added its own. Submodules and all other files of the target are still read.

- Runner links: `install.sh` no longer reports a displaced `uvx` as linked when its real path could not be recorded. A `run/config.json` that is not one JSON document, or that cannot be replaced, left `safe-run` without the real `uvx`, or ended the install halfway. `uvx` now goes back where it was, the configuration stays as it was, and the install names `uvx` and exits 1. `install.sh` names `safe run link` as a next step only for a run without the wrappers: with them it has made the links itself. `uninstall.sh` names a `uvx.original` it leaves behind because `uvx` is no longer the link to `safe-run`. `safe status` and `safe doctor` show the whole path of a runner in a directory whose name holds a newline.

- A project with a `package.json` over 128 KiB works with a private npm registry. The check of the lockfile's private entries passed the manifest to jq as one argument, which the kernel refuses at that size, and safe then said that the lockfile could not be read (exit 19).

- Security: what a lockfile says a package bundles is now checked against the package's tarball. A bundled entry (`inBundle: true`) has no location and no hash of its own, npm unpacks the parent's tarball without comparing the two, and every advisory reading goes by the entry, so a lockfile that named another version there hid a vulnerable one. `npm install|update --package-lock-only` published such a lockfile; an install on the lane stopped only at the check of the staged tree, after npm had unpacked it. The npm project lane now fetches the tarball of each package that bundles others (`npm pack`, no script runs), compares it with the lockfile's integrity, and compares the `name` and `version` of each bundled `package.json` with its entry. A mismatch or a missing `package.json` refuses with exit 102 and names both. A tarball that could not be fetched is audit-infrastructure breakage: exit 102, or the operator's confirmation for that command. A command on a lockfile with bundled entries therefore makes one more request per such package.

- The npm project lane says when a finding is on an artifact npm will not install. The lane judges every entry of the lockfile, including the `extraneous: true` entries npm writes for an optional peer and then leaves out, so such an entry can refuse a command although it never reaches `node_modules`. The refusal line, and the prompt at the operator's terminal, now add `(the lockfile holds it only in extraneous entries, which npm will not install; the lane judges every entry)`. The note is given only when the lane proves it for every entry of that version; what is refused and what is asked do not change.

- Security: a Node or npm installed in a directory whose name ends with a newline is now read from that directory. The gate took the directory through a command substitution, which drops the newlines a value ends with, so it used the directory of the same name without them: the `node` and npm there ran in place of the real ones, first on the `PATH` of every npm run of the project lane. The same holds for the `safe-run` beside the auditor and for the project directory that `npm dedupe`, `npm prune` and `npm install --package-lock-only` judge with the lane off. Nothing changes for any other path.

- Removed the development-only `run-host-integrity public` and `verify` requests. Installed imports and signed follows already verify registry metadata in Go. Standalone checkouts still skip unverified pins. Update older development copies together with `install.sh`.

- Security: safe's own npm questions no longer let npm check for its own update. With npm 12 and the npm project lane off, `npm dedupe`, `npm prune` and `npm install|update --package-lock-only` asked `npm config list` before they had audited the configuration, and npm sent its update check to the registry of the project's `.npmrc`: with `registry=https://host/${NAME}` the value of that variable left in the URL, although the command was then refused. The private-registry question (`npm config get`) and the project scan's `npm audit` sent the same extra request. All of them now turn the check off, whatever the command, the environment or an npmrc says. So do `npm prefix` and `npm root`, which the lane asks about a project on the one-shot route before anything is audited, and the projections: there a `--update-notifier=true` of the command's own still turned the check on. The command npm finally runs keeps its arguments. `---`, which npm reads as `--`, is refused on these routes as `--` already was.

- Security: a `blocked.json` that names a member twice is no longer read by its last one. The auditor read the file with jq, which keeps the last of two members with one name: with a second, empty `packages` it saw an empty blocklist, and a package the operator had blocked was reported as not blocked. Such a file, at any depth, is now unreadable for the auditor, as it already was for `safe run`: the install gate warns instead of passing, and `safe audit scanner-batch` ends with exit 4. `safe-core repeated-members < blocked.json` names the member to repair.

- The npm project lane sees a workspace root whose `package.json` holds a number too large for a float, such as `1e400`. That is valid JSON and npm reads it, but the lane took the file for "not JSON". A member of that workspace was then treated as a standalone project, instead of being refused with the name of its root.

- `safe explain` works with jq 1.7 when it renders the text itself (an install whose native core is missing or does not match the contract). It ended with a jq error and exit 5, because jq 1.7 reads one expression of the word wrap in another way.

- `install.sh` works when it is started through a symlink to the script, as `uninstall.sh` already did. Both now check the system tools before they read the roots, so a machine without `realpath` or `dirname` gets the one refusal line that names the package. Before, it got raw shell errors, and `uninstall.sh --purge` refused for a wrong reason. When the uninstaller cannot read a `mise` on `PATH`, it no longer points the mise shims at it: it leaves them alone and names the file. A `PATH` entry that ends in `/` no longer shows as `//` in the gate's messages.

- The install preflight now names at most 20 scanners in its coverage line and counts the rest as `other`, as the npm project lane already did. The same scan result gives the same line on both gates.

- A JSON document that names one field twice is now refused when the second spelling differs only by Unicode case folding (the long s `ſ` for `s`, the Kelvin sign for `k`), as it already was for upper and lower case. Go reads both spellings as the same field and keeps the last one, so `"block_ſeverities":[]` after `"block_severities":["critical"]` emptied the policy without a word. This covers the package verdict, the private-registry policy and statements, and the scan artifacts.

- On the npm project lane, `"workspaces": false`, `""` and `0` now declare no workspaces, as `null` and an absent field already did, so a workspace root below such a `package.json` installs instead of being refused as malformed. A value npm takes for a declaration but cannot read (`true`, a non-zero number, a bare string) is still refused. In a project's own manifest npm itself stops on a falsy value (`EWORKSPACESCONFIG`); you now see npm's error instead of the lane's refusal.

- Each check of the local blocklist now reads it once, and a lookup in it that fails is reported as breakage. Before, a `blocked.json` replaced or damaged between its check and its search read as "not blocked", in `safe audit`, in both `scanner-batch` modes and in the standalone runner. An entry whose reason is empty now blocks too, and a dangling link at that path counts as unreadable instead of absent. For a name declared private, an unreadable blocklist used to be ignored: the install now needs an operator decision (exit 19, 102 for an agent) until the file is repaired or removed.

- Removed the development-only `run-config setting` and `run-config-check setting` requests. Installed commands already read these settings in Go. Standalone checkouts retain their jq reader. Update older development copies together with `install.sh`.

- Removed the development-only `run-config limits` and `run-config-check limits` requests. Installed sandbox launches already validate resource limits in Go. Standalone checkouts keep their Bash checks. Update older development copies together with `install.sh`.

- Removed the development-only `run-dispatch --install` and `run-dispatch --sandbox` requests. Public `safe install --sandbox`, `safe run install` and standalone package runs keep their existing behavior. Update older development copies of `safe-run` and `safe-core` together with `install.sh`.

- Removed the development-only `run-config sandbox` protocol. Installed runners already read and update sandbox usage in Go. Standalone checkouts retain their jq path and share the same lock. Update older development copies of `safe-run` and `safe-core` together with `install.sh`.

- Removed the development-only three-field `audit-dispatch` reply. Public `safe audit` commands are unchanged. Update older development copies of `safe-audit` and `safe-core` together with `install.sh`.

- Removed the development-only `run-config signer-edit` command. Public `follow-signer add` and `remove` keep their operator checks and configuration format. Release follow still uses `run-config signers`. Update older development copies of `safe-run` and `safe-core` together with `install.sh`.

- Removed eight development-only intermediates for signed follow (`run-host-statement`, six `run-follow-*` commands and `run-history follow`). Public follow commands and signed statement formats are unchanged. Update older development copies of `safe-run` and `safe-core` together with `install.sh`.

- Removed four development-only host staging commands (`run-host-allow`, `run-host-import`, `run-host-export`, `run-signed-export`). Public imports, exports and grants keep their existing formats. Update older development copies of `safe-run` and `safe-core` together with `install.sh`.

- Concurrent installs now preserve each other's receipts, approvals and revocations. Optional install peers publish exact source-bound decisions after each local change, including the last package in a batch. Peer decisions confer installation only. An advisory exception must cover the same blocking IDs. Malware, supply-chain, blocklist, integrity and private-origin checks remain in force.

- Removed the development-only `run-sandbox` entry and legacy `run-transfer` modes for imports, signing, follow and signer edits. Both unsigned exports keep their original format. Public commands are unchanged. Update mixed development copies of `safe-run` and `safe-core` together with `install.sh`.

- Removed the development-only `run-link/1` and `run-change/1` protocols and the intermediate `run-link --checked` request. Older development shells must update with `safe-core` via `install.sh`. Public commands and standalone behavior are unchanged.

- Removed eight internal startup and reporting requests used only by development builds. Public runner commands and standalone startup are unchanged. Update mixed development copies of `safe-run` and `safe-core` together with `install.sh`.

- Removed six internal runner protocols used only by development builds. The public CLI and standalone checkout keep their behavior. If you mix development revisions, update `safe-run` and `safe-core` together with `install.sh`.

- `safe run link` and `unlink` leave obsolete Volta settings alone. Saved Volta executables are still ignored. Go now creates the four convenience aliases on the system-directory path and restores earlier aliases if a later one fails. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now selects runners and prepares restores under the configuration lock when `safe run link` or `unlink` needs sudo. Relative PATH entries now produce absolute backup paths on this route. If the plan cannot be confirmed, the command stops before moving files. Update both components with `install.sh`.

- Go now checks completion of `safe run link`, `link --force` and `unlink` and confirms that a runner directory still needs elevated privileges before handing control to Bash. On exit 100 inspect the links and `.original` backups before retrying. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now checks the completion of runner policy edits before any automatic signing. An unexpected terminal request for `scripts-allow remove` now returns 100. If confirmation fails, inspect the store before retrying. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now checks completion of signing, signer changes, imports and follow. An import preview can no longer confirm an actual import or vice versa. A missing confirmation stops the command with exit 100 without retrying. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now checks unsigned `host-allow` and `private-registry` exports before printing them. A completed transfer with duplicate JSON keys, unexpected top-level fields or an invalid export date now stops with exit 100. Update `safe-run` and `safe-core` together with `install.sh`.

- On the system-directory path for `safe run link` and `unlink`, Go now checks each proposed configuration edit before the runner moves. Duplicate keys, unrelated changes and stale replies stop the operation. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now checks the recorded runner directories before initialization and verifies all seven files again after the writer exits. A changed path or lost confirmation stops startup without retrying. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now prints the runner version and help, including help for a missing package. `safe-core run --version` reports the same runner version as `safe run status`. An unconfirmed response exits 100 without repeating output. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now validates and displays runner status, lists and host reviews. Duplicate keys in private registry reports and malformed review JSON are refused. An unconfirmed report exits 100 without retrying. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now streams `safe run audit` directly to the reader. Unfiltered reads use bounded memory even for very long records. A missing or malformed completion receipt stops the command with exit 100 without repeating output. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now reports operator-terminal refusals for `safe run` trust changes and signed exports. The terminal checks and exit 102 stay in place. Update `safe-run` and `safe-core` together with `install.sh`. An unconfirmed refusal stops with exit 100 without retrying.

- Go now reports `safe run` syntax errors for `host-allow`, `scripts-allow` and `private-registry` and unknown `one-shot-project` subcommands. Operator checks keep their precedence. Update the shell and core together with `install.sh` to avoid exit 100 on an unconfirmed diagnostic.

- Go now reports syntax errors for `safe run block`, `audit` and `link`. An unconfirmed diagnostic stops the command with exit 100. Update `safe-run` and `safe-core` together with `install.sh`.

- `safe-core run block import` now accepts URLs. Both entry points download one literal URL with system curl before locking the blocklist. Local files still take precedence. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now checks automatic signing after confirmed host and private registry edits. Host refresh accepts captured stdout at an operator terminal. A missing refresh confirmation warns without repeating the edit or signature. Update `safe-run` and `safe-core` together with `install.sh`.

- Go now reports when `safe run` ignores `--proxy` or skips a host pin for Bun, uv or pipx. A missing notice confirmation stops the command without repeating an audit write.

- Go now reports runner refusals and writes their audit entries. A failed audit append is visible even for an unreadable blocklist. The refusal stands, and a missing confirmation stops the runner without a second write.

- Go now distinguishes command paths, bare gate tools and package requests in `safe run`. The installed shell checks this choice before initializing stores. Update `safe-run` and `safe-core` together with `install.sh`.

- The installed `safe run` and sandbox installer now share the Go parser for package names and versions. The runner checks the name boundary before routing and preserves the original version bytes.

- Go now applies runner flags in order and selects the first `--` to consume. The installed `safe run` checks the result before startup and passes the remaining arguments through unchanged.

- The installed `safe run` now delegates bare tool names to gate wrappers through Go. It checks the first executable and the tool-specific marker again after logging the decision. An unwritable audit log stops the launch.

- The installed runner now launches local project tools and pinned npm commands in Go. It refuses a relative `npx_real` or a runner setting that changes during mise lookup. Use `safe run link` to repair a saved path. A mise lookup has ten seconds to return an absolute path under a Node installation.

- Go now audits unknown packages, asks for sandbox approval and updates sandbox usage in the installed runner. Agent sessions cannot approve an unknown package, even with a terminal. A forced BLOCK remains a one-time sandbox run. A failed preflight log write stops the launch.

- Go now chooses the execution route for installed `safe run` package commands. A host run needs an exact npm pin. A Python pin with the same name cannot authorize it. If the pin is revoked or the package is blocked while mise resolves the runner, execution stops before launch.

- `safe run` now starts and removes package sandboxes in Go. It passes package arguments literally, requires a local Podman image and records the exit status even when a package fails. A missing or malformed Grype result now records `sbom_vulns=skipped`. An unconfirmed run exits 100 without replay.

- `safe run install`, `safe install --sandbox` and `safe-core run install` now launch Podman through Go. They require a local Node image, pass packages to npm as separate arguments and refuse project paths containing a colon. An unconfirmed launch returns 100 without retrying.

- `safe run link` and `unlink` now share a Go writer with `safe-core run` for writable runner directories. A failed link also restores the executable displaced by `--force` and the convenience aliases. System directories still use the existing Bash and sudo procedure.

- `safe run private-registry` now shares `add`, `remove`, `forget-origin` and `list` with `safe-core run`. Registry edits reject agent sessions and allow an operator to capture output. Listing and adding refuse unreadable trust data so a missing conflict check cannot pass silently.

- `safe run private-registry export` and `safe-core run private-registry export` now share one Go implementation for plain JSON, operator signing and automatic republication. A damaged local policy stops export instead of publishing an empty registry set that could withdraw trust on other machines.

- `safe run private-registry follow` and `host-allow follow-signer add|remove` now run in Go and are also available through `safe-core run`. Private follow checks the signer again after acquiring the ledger lock. A signer removed while it waited can no longer publish a new generation.

- `safe run host-allow export --sign` and `safe run host-allow follow` now use Go for signing and verification. A lost reply stops the command without repeating a write. Follow preserves concurrent revocations on replay and reports a malformed local pin without blocking valid siblings.

- A nested gate such as `mise reshim` no longer warns about `AUBE_SECURITY_SCANNER` when it names the scanner adapter installed beside that dispatcher. Other paths and missing adapters still trigger the warning.

- `safe-core run host-allow import <file> [--dry-run]` now previews and imports verified npm and PyPI pins without Bash or jq. Applying changes requires an operator terminal. Manual imports ignore follower allowances.

- `safe-core run host-allow export [--json]` writes the unsigned host document without Bash, jq or GPG.
- `safe-core run host-allow follow [--dry-run] [--from <dir>]` verifies signed host and private-registry statements without Bash or jq.

- `safe-core run host-allow export --sign [--out <dir>]` and automatic publication after native host edits use GPG directly at an operator terminal.

- `safe run host-allow import` and unsigned `export` now use the same Go implementation as `safe-core run`. If a reply is incomplete, inspect the local store before retrying.
- `safe doctor` now treats mise shims linked to the gate wrapper as expected and reports links that need repair. The ignored `SSL_CERT_FILE` warning points to the calling shell or launcher.

- `safe run block` now requires the sibling `safe-core` for edits and uses the same writer as `safe-core run block`. For remote imports, include the URL scheme. Missing local files no longer trigger a download.

- The npm project report uses Grype's local database to keep large downloads outside its time limit. Local scans reclaim stale, incomplete Grype imports. The daily tools scan still updates the database.
- An installer running under `safe release follow` can now enable the selected systemd user timers without an inherited session environment.
- Socket's missing-login input error now reports an authentication failure. Other input errors retain the generic command failure.
- The opt-in Syft and Socket probes resolve installed tools on gated hosts. The aggregate splits install cases across workers by default and gives the closure-record fixture time for the post-install report under load.

- `safe run host-allow add` and `safe-core run host-allow add` share the operator-only Go writer. A concurrent change to the reviewed pin stops the grant. `--accept-block` binds the typed decision to one exact advisory-only audit result. Import and follow now require a matching `safe-core` to verify new pins and reject responses for a different npm or PyPI package even when the version and hash match.

- `safe run host-allow update` and `safe-core run host-allow update` now share a Go writer. It checks private registry policy before each public lookup and again under the writer lock. The registry must return the requested package and exact version in one document. An ambiguous WARN needs explicit confirmation. A changed or removed pin stops the update.

- `safe-core run host-allow remove <pkg>` and `rm` revoke a local host pin. `safe run` uses the same Go writer. Revocation keeps the signed follow ledger intact and refreshes the review digest without re-auditing. The digest now explains that removal needs no terminal. Audit appends preserve recorded paths containing a symlink followed by `..`.

- `safe run` and `safe-core run` share the Go writers for `scripts-allow` and `one-shot-project`. A script grant binds the displayed hooks and integrity to one npm version document. The writer refuses conflicting responses and checks private registry policy before public lookups and publication. Invalid signer settings stop the grant. A missing or ambiguous WARN cause list requires confirmation at the terminal.

- `safe-core run block` can add and remove package names and import a local list. It shares the blocklist and writer lock with `safe run`.

- `safe run` now uses the native Go reports for lists, history, status and grant reviews. Status discards paths from failed mise probes and ignores custom `MISE_*` settings. Duplicate verdict keys give `unknown` in reviews.

- `safe report-fp` now runs in Go and can file a signed task through a configured liaison installation. Use `--stdout` to keep the evidence local. Without tracker integration it prints the note automatically. It no longer needs or writes a checkout.
- `safe release follow` only fast-forwards the default branch. It leaves local capture commits intact and warns on divergence after installation.

- `safe-core run host-allow review` reports pin age and usage, checks the sibling auditor and can write the same JSON and Markdown digests as `safe run`. Ambiguous auditor replies yield `unknown`.

- `safe-core run status` shows store counts, the review digest, local Podman images and runner paths without Bash or jq. Its mise probe uses the recorded home, ignores custom `MISE_*` settings and discards results from failed lookups.

- `safe-core run audit` reads runner history directly, including `--blocked` and `--since`. Ordinary durations work without external commands. Extended date expressions still use GNU date.

- `safe-core run` can list `host-allow`, `scripts-allow`, `block` and `one-shot-project` without Bash or jq. Use `--no-init` before the store name to skip first-run setup. The project list is always read-only. `safe run one-shot-project list` now refuses a missing or incomplete reporter reply with exit 100 before printing a table.

- A single `safe-core` executable can now show the agent contract with `safe-core explain` or `safe-core explain --json`, even when Bash, jq or the rest of the install is unavailable. `safe explain` still honors the document beside the dispatcher.

- The installed `safe` dispatcher selects top-level commands in Go. A mismatched reply stops the command before entering a handler. Help, version, status, doctor and explain remain reachable for repair.

- The Go launcher now enters the npm project lane's working directories and refuses incomplete environments before starting a probe, projection or frozen check.

- Fixed fresh-release installs treating an interrupted Socket question as permission to proceed without a score. The wrappers, mise and `safe install --host` now stop with exit 102 when the answer is unavailable. The Go helper also handles command rate limits and the wrappers' pending and tolerated confirmations. A failed read for those prompts now returns 102 instead of the explicit refusal code 100.

- The gate now parses `go run`, `go install` and registry-based `cargo install` targets in Go. A missing or incompatible `safe-core` stops these routes before delegation. Reinstall the matching components with `install.sh`.

- Runner status, audit history, grant and block lists, and host reviews now use only the Go reporter. The installer supplies `safe-core`. In a source checkout, build it with `go build -o bin/safe-core ./cmd/safe-core`. A missing reporter stops these commands before initialization or probes. A successful removal still stands if the digest cannot be refreshed.

- `safe release follow` now checks the archive version and signed tree paths in Go. It refuses failed or incomplete Git listings, detects `.gitattributes` even under names Git normally quotes, and requires a regular `VERSION` file without NUL bytes.

- Fixed Linux shims launching mise itself since mise 2026.12.10. Commands such as `node` and `caddy`, gated delegates and the gate's npm queries reach the requested tool again. Reinstall the wrappers to update existing shims.

- `safe release follow` now prepares Git fetch failure diagnostics in Go. Transport errors omit remote URLs from stderr and the audit log. A NUL in the fetch output stops the update. Long lists of rejected tags retain the first repair hint and the manual recovery path.

- `safe release follow` now reads the checkout and replay flags from one snapshot in Go. The installer checks the cumulative component selection with the new core. The release follower uses the same primary fingerprint reader as signed statement follow.
- Go prepares the last-pass record and reports its age and warnings. Failed status writes warn without changing the release verdict. Non-regular destinations and symlinks are refused. `safe doctor --json` can include large status records without passing them through argv.

- `safe release follow` now selects stable tags and reads annotated tag metadata in Go. Large version numbers keep their numeric order. A failed Git listing refuses the update instead of reporting that nothing is newer. The commit used for ancestry and installation must match the target in the signed tag object.

- The installed followers and `follow-signer` now parse GPG key listings and signature status in Go. They reject ambiguous records, including a subkey fingerprint in place of a missing primary or a second truncated `VALIDSIG`. GPG still verifies signatures and the same primary pins are required.

- The installed runner now prepares the signed `host-allow` envelope in Go and publishes both host and private-registry exports in Go. GPG still signs the checked document. Publishers lock the output directory, reject symlink and non-regular destinations, and replace the signature then the document with mode `0600`. This fixes a false success when a destination was a directory.

- `host-allow follow-signer add|remove` now shares the configuration lock with `link` and `unlink`. The installed runner prepares the edit in Go after key verification, preserving changes made during verification. Both layouts reject malformed signer lists and publish the configuration atomically.
- Fixed a startup hang in `safe`, `safe-run` and `safe-audit` when the optional network settings were read from a FIFO at the runner configuration path.

- `host-allow follow` and `private-registry follow` now read pinned signers and compute their final summaries in Go when installed. Both layouts reject multiple configuration documents and fingerprints with a trailing line break. The installed reader also rejects duplicate keys and invalid UTF-8. Signature verification and grant rules are unchanged.

- Fixed `host-allow follow` overwriting an intervening ledger edit on rollback. Both layouts check the ledger before each replacement and restore the exact pre-mark bytes after a failed pin write if the mark is still current. The installed runner calculates change reports and publishes the ledger in Go. It reports committed closure changes only after confirming publication. Signing and grant rules are unchanged.

- Fixed `host-allow follow` losing applied identities when a large integrity field exceeded the command-line limit. The installed runner collects candidates, signed identities and overrides in Go and checks the complete result before resetting a generation. Both layouts keep large fields on pipes. Signing and grant rules are unchanged.

- Fixed `host-allow follow` overwriting a concurrent pin change detected between the ledger mark and publication. Both layouts keep the changed store and roll back the mark for retry. The installed runner now resolves conflicts across origins and prepares pin updates in Go, with an independent check before marking each identity. Trust rules are unchanged.

- The installed runner prepares `host-allow follow` ledger edits in Go and checks each change with jq before publishing it. A mismatched reply stops host follow with exit 100. Grant rules, publication order and rollback on a reported pin-write failure are unchanged.

- Fixed `host-allow follow` failing with `Argument list too long` on large previews and ledger writes. The installed runner validates the ledger and selects generations in Go, rejecting duplicate members and invalid UTF-8. Both layouts refuse broken links, non-regular ledgers, embedded NUL bytes and malformed digest types. The signature checks, replay rules and per-identity publication order are unchanged.

- The installed runner parses verified `host-allow follow` statements in Go and checks the result against the same snapshot before use. It rejects invalid UTF-8 and stops on a broken parser reply. Both layouts skip entries with NUL or line breaks in identity or integrity fields. Signing, generation selection and propagation rules are unchanged.

- Manual `host-allow import` now skips a pin that appeared, changed or disappeared during registry verification. Other entries continue. The installed runner prepares writes in Go. Both layouts verify each edit under the host lock, publish with mode 0600 and stop on store errors or failed audit appends. An append failure leaves the published pin intact.

- The installed runner prepares manual `host-allow import` and `--dry-run` in Go. Both layouts read one regular file once, skip entries with line breaks or NUL in identity or integrity fields, and require valid override dates. Go rejects duplicate keys and invalid UTF-8. Applying an import requires terminal stdin and refuses recognized agent sessions with exit 102. Captured stdout is supported. Preview stays read-only.

- The installed runner builds `host-allow export` documents in Go. Both layouts read each store once and handle large exports without passing documents as command-line arguments. A failed read, a broken link or a malformed store stops publication. Go also rejects duplicate keys and invalid UTF-8. Export schemas and signing are unchanged.

- The installed runner prepares local `host-allow add`, `update` and `remove` edits in Go. Both layouts verify the full edit under the existing writer lock and publish with mode 0600. Updates stop if the reviewed entry changed or disappeared. Malformed stores stop the edit. Go also rejects duplicate keys and invalid UTF-8.
- `scripts-allow add` now refuses recognized agent sessions with exit 102 and reads confirmation from the operator terminal. Captured stdout no longer skips the `host-allow update` question.

- The installed runner prepares `scripts-allow add` and `remove` edits in Go. Both layouts serialize writes, check the full edit and replace the store atomically with mode 0600. Malformed stores and invalid script snapshots stop the edit. The Go reader also rejects duplicate keys and invalid UTF-8.
- The runner announces a sandbox-known Podman run only after the usage update succeeds.

- The installed runner reads sandbox-known names and prepares usage updates in Go. Both layouts serialize counter increments, stop on a malformed store or failed edit, and refuse to recreate a name removed during a refresh. New snapshots use mode 0600.

- The installed `safe run block` prepares add, remove and import edits in Go. Both layouts serialize writers, merge imports in one pass and replace the store atomically with mode 0600. Text lists accept CRLF. Malformed object or array imports and invalid store structures stop the edit. The Go reader also refuses duplicate keys and invalid UTF-8.

- The installed `safe run` writes audit and host execution logs in Go. New log files use mode 0600. `link` and `unlink` serialize configuration edits and check each proposed change before moving its runner. A failed `link` restores the previous configuration instead of clearing earlier settings.
- The installed `safe run` reads and renders `host-allow list`, `scripts-allow list` and `block list` in Go. Both layouts stop without printing a partial table on unreadable or malformed stores. The Go reader also rejects duplicate JSON keys and invalid UTF-8.
- The installed `safe run host-allow review` reads each usage log once after probing, computes the summary and renders reports in Go. It uses safe's RFC 3339 timestamps for last use. Digest writers now serialize updates and stage both files before replacing either. Non-regular and symlink destinations are refused. An invalid or multi-document host-allow store stops the review before publication.
- `safe run audit --since 24h` now accepts compact durations and compares timestamps by instant, including the cutoff second across UTC offsets. A time filter skips malformed timestamps. The installed runner reads the log and renders `status` in Go. Broken links, non-regular files and malformed stores or review digests show an error marker on read, including duplicate JSON keys with the Go reader.
- `safe run` initializes missing stores without overwriting concurrent writes. The installed runner reads configuration and validates sandbox limits in Go. It refuses malformed or duplicate-key configuration on use. Both modes interpret integer limits as decimal and fall back on overflow.
- `safe run` now parses install switches, normalizes runner package names and selects sandbox arguments in Go. An incomplete or inconsistent plan stops the command with exit 100 before launch. Resource limit warnings now precede the local image check.
- `safe run` now parses `host-allow`, `private-registry`, `scripts-allow` and `one-shot-project` in Go. After the usual operator checks, a missing value for an `add` option now names the option and exits 1.
- `safe run` now parses `block`, `audit`, `status`, `link` and `unlink` in Go. A missing value after `safe run audit --since` exits 1 with a usage diagnostic naming the option.
- `safe run` now uses Go to dispatch commands and parse wrapper and runner flags. Help documents private registry management, runtime selectors and the first `--` separator. A failed or inconsistent dispatcher stops the command before store initialization with exit 100.
- Both `scanner-batch` modes now parse a single JSON request in Go and keep the request and sorted name/version pairs in private scratch files. The installed parser rejects duplicate object keys and malformed Unicode. Invalid input exits 2. A failed input transfer or unusable parser exits 4.
- `safe audit` now parses `record-installed` options in Go after the operator-terminal check. `lane-acceptances` and `lane-revoke` validate one complete JSON request before reading or removing records. Multiple documents and identities containing NUL, CR or LF are refused. The installed parser also rejects repeated JSON keys and malformed Unicode.
- `safe audit private-npm-project` and `private-python-project` now name the option missing its value and exit 1, matching `private-go`. All three commands parse their options in Go and preserve the arguments after `--` verbatim.
- Go now validates the seven leading `safe audit` options, renders `capabilities` and initializes the audit stores. Concurrent starts publish complete default files without replacing existing configuration or updating the history timestamp. A dangling link or a non-regular file in place of either seed stops initialization.
- `safe audit` now dispatches commands through Go. Help and unknown commands no longer initialize audit stores. `status` and `tools-report` reject extra arguments. Help and zsh completion now include `tools-report`, `--installer` and `--pip-requirement`.
- `safe audit -v` and `safe audit --version` now work with the same set of tools. If `safe-core` is missing, commands that need it for argument parsing or reporting exit 3 and name the repair.

- `safe audit setup` and `diff` now parse options in Go. Help and zsh completion include `setup --validate-path` and `diff --project`. Bundle paths retain trailing newlines. An empty `--create-bundle` argument is refused to prevent accidental machine setup. Omit the argument for the default archive.
- Multi-machine `setup` explicitly returns the first failure status and skips the remaining targets.
- `diff --since` and `ioc --update --since` use `safe-core` to read decimal durations. `08w` means eight weeks and `010w` means ten. Compact durations with arithmetic or multiple units are refused. GNU date expressions remain supported.

- `safe audit repo-audit` and `machine-audit` now parse options and select targets in Go. Project requirement paths retain trailing newlines. Use an existing readable file for each explicit `repo-audit --pip-requirement`.

- `safe audit diff` now applies the recorded UTC offset when comparing host-allow events with the previous inventory. The displayed timestamps stay unchanged.
- `safe audit` prepares all scan outputs in Go before publishing each file atomically. Use a regular file or a new path for `--result-out`. Symlinks are refused. Local scan scratch is reclaimed when the shell closes its request pipe, even after an abrupt shell exit.

- `safe audit status`, `safe audit diff` and daily report history selection now run in Go. A failed history read stops the comparison. Directory names containing glob characters no longer interfere with excluding today's files.
- The dependency cache now tracks every ecosystem marker, including `requirements.lock`. Schema 5 ignores older entries, so the first lookup after upgrading runs a fresh scan. No manual cleanup is needed.
- `safe audit` checks missing tools and handles setup guidance and partial-audit choices in Go. The default remains skip. `--allow-missing-tools` still applies only to project commands.
- `safe audit` now reads local and staged `.safe-audit` settings in Go. The tool check and per-project collection use the same ecosystem selection rules. Existing configuration files need no changes.
- `safe audit` resolves tools, reports availability and prepares scanner bundles in Go. Local detection ignores relative cached paths. Run `safe audit setup` to refresh them. Remote detection searches the remote user's installation directories. Setup checks the entire archive before installing or forwarding the three executables. Recreate archives containing extra entries or links with `safe audit setup --create-bundle`.
- `safe audit` now selects machines and execution strategies in Go. Concurrent detection updates for different machines survive in `tools.json`. An incomplete probe leaves the previous entry intact and stops the operation. Keep the cache as a regular file beside its new writer lock, `tools.json.lock`.
- `safe audit` runs remote commands and transfers through Go. A failed transfer or incomplete set of result files cannot publish a partial tree. Uploads attempt bounded cleanup on interruption. A failed local transport now returns an error while an unreachable SSH host still produces a skip warning.
- `safe audit` now stages local files and extracts remote project archives in Go. A failed copy or incomplete transfer stops the scan before it can report on a partial tree. Remote staging no longer retries with only manifests and needs temporary space for the compressed archive during extraction.
- `safe audit` now selects local lockfile inputs, private npm filter candidates, Python targets and the file list for staging in Go. A failed or truncated selection stops the scan. Filenames retain embedded line breaks, including in the directory containing a replacement lockfile.
- `safe audit` now discovers local project roots, manifests, lockfiles, source files and Syft exclusions in one Go walk. Failed or incomplete discovery stops the scan before it can return an empty inventory.
- Local discovery, remote lockfile discovery and remote source staging treat nested repository names literally. A nested clone named `clone[1]` no longer hides a sibling named `clone1`.
- `safe audit` now normalizes local ecosystem results and checks npm workspace coverage in Go. Invalid npm counts are reported as scanner errors. Distinct roots such as `packages/one` and `packages_one` keep their own results, and a missing root result stops report assembly.
- The standalone SSH helper now records scanner errors even when the scanner left stderr empty.
- `safe audit` now manages its dependency scan cache in Go. Existing schema 4 entries keep their 24-hour lifetime. Replay rechecks report identity and scanner coverage, and a malformed entry triggers a fresh scan.
- With `--filter-private-npm`, a symlinked npm lockfile now contributes both its original and filtered contents to the cache key. The first scan with such a filtered link rebuilds its entry.
- `safe audit` builds scan reports and renders fresh and cached summaries in Go. A failed build or render leaves the previous daily files and caller output intact. A cache entry that cannot be rendered triggers a fresh scan.
- Install preflight, projected npm lockfiles and `safe install --project` now read a single scan result in Go. Invalid or repeated critical totals and a missing reader follow the no-verdict path. An inconsistent ecosystem breakdown keeps the full total. Reports larger than 16 MiB can now supply preflight coverage.
- Project audits require readable scanner status sections. The summary keeps separate counts by source and shows up to five top findings.

## 1.81.1 - 2026-12-13

- Upgrading requires no configuration changes.

- `safe doctor` and `safe doctor --json` work again with jq 1.7. The environment fields and JSON schema are unchanged.
- The install preflight and projected lockfile check now use the same Go reader as the npm project report for critical counts by ecosystem. Only findings attributed to another known ecosystem are excluded. Both checks use the full total if the reader fails or the compact breakdown exceeds 1 MiB.

## 1.81.0 - 2026-12-12

- Upgrading requires no configuration change on machines with a compatible system Go. Hosts with an older compiler can use the local pin below.
- Signed release updates can use one local mise Go version pinned in `<config>/release-follow-go`. The build stays offline with the system PATH. Without a pin, followers continue to use system Go. See [installation](docs/installation.md#pinning-go-for-signed-release-updates).
- The install preflight and npm project reports share one scanner coverage reader. A null status now appears as unreadable coverage in both paths. The preflight reports unknown coverage if the reader fails or the scan result exceeds 16 MiB. Critical counts and install decisions are unchanged.
- `safe-core ci-delta` compares npm v2/v3 and Composer lockfiles offline for CI and Renovate. It emits a read-only JSON report. Unsupported layouts and missing or incomparable evidence produce `unmeasured`. The command runs no scanners and makes no install or merge decision. See [CI lockfile comparison](docs/ci-delta.md).

## 1.80.0 - 2026-12-12

- Upgrading to this release requires no configuration changes.
  - The advisory database's severity label takes precedence over CVSS when the CISA KEV catalog is available. Known exploited CVEs are rated at least high. If the catalog is unavailable or stale, safe uses the highest severity from all sources. The auditor refreshes the catalog from CISA when due.
  - When npx or bunx runs an already installed local executable, it receives the caller's environment again. This restores compatibility with version managers such as mise. Only run local tools in projects you trust.

- **Advisory severity: the advisory database's label decides, and a known-exploited advisory always gates (operator ruling 2026-12-11, ticket 2331).** An OSV advisory's band was the most severe of every source (the database's label, every CVSS v3 and v4 vector, the ecosystem's label), so the oldest, most pessimistic score decided. It is now the advisory database's own label (`database_specific.severity`, GitHub's reviewed rating for a GHSA) when the record has one, the ecosystem's label next, and the most severe CVSS vector only when there is no label (an invalid CVSS v4 vector is still a high candidate; nothing readable is still `unknown` and warns). A CVE (the record's id or one of its aliases) in CISA's Known Exploited Vulnerabilities catalog is at least high whatever its label. What an operator sees change: `uuid` below 11.1.1 (GHSA-w5hq-g745-h8pq, labelled moderate, CVSS 3.1 high) now informs instead of stopping an agent's install at 100 when the project lane sees it introduced; `immutable` 3.x below 3.8.3 (GHSA-wf6x-7x77-mvgw, labelled high, CVSS 3.1 critical) is high, so it still gates with the ordinary override at a terminal instead of the typed per-install critical BLOCK (104). The KEV limit: the readers keep the catalog current themselves (one bounded fetch of the constant CISA address when the last one is a day old, one attempt an hour at most; `safe audit ioc --update` fetches it too) and read it only while that fetch is at most seven days old; a catalog never fetched, older than that, or unreadable lowers nothing: the advisory keeps the most severe of every source, `package-audit --json` says so in `.osv.kev` (`read`, `note`), and `scanner-batch` says so on stderr. No new prompt, refusal or exit status. One ladder for every reader (`JQ_SEVERITY_LADDER` in `bin/safe-audit`: `package-audit`, `scanner-batch`, `scanner-batch --evidence`); the evidence reading's record cache names the KEV catalog a band was read with, so none is replayed under another. Unchanged: malware records, Socket BLOCKs, blocklist entries, `install.block_severities` and the below-high ruling apply to the band that comes out; the project scan's ecosystem audits (`cargo audit` already read the label before the vector) are untouched. Tests: `tests/audit/severity_source.sh`.
- **`safe run` (`npx`/`bunx` mode): a project's local `node_modules/.bin/<pkg>` runs with the caller's environment restored (ruling a64).** In `bin/safe-run`'s `LOCAL_BIN` branch (shared by `npm`/`npx` and `bun`/`bunx` runner modes), executing an already-installed local binary previously passed only the caller's `PATH` while keeping the B3 entry environment (`HOME=/dev/null`, `TMPDIR=/dev/null`, `LC_ALL=C`, caller variables stripped), breaking tools whose `#!/usr/bin/env node` hits a version-manager shim (e.g. `mise` refusing global config as untrusted under `HOME=/dev/null`). The `LOCAL_BIN` branch now prepends `${local_bin%/*}` to the caller's `PATH` via `safe_delegate_set` and execs the binary via `safe_exec_delegate`, matching `npm run` and `./node_modules/.bin/<pkg>`. Audit logging (`LOCAL_BIN`), exit codes, gate-internal variable stripping (`SAFE_GATE_*`, `SAFE_INSTALL_*`, `SAFE_REUSE_*`), and every other path (blocklist, `--no-install`, versioned/scoped specs, host-allow, sandbox, B3 entry) are unchanged. Tests: strict-env `npx` and `bunx` local-bin regression cases in `tests/run/safe_audit_integration.sh`.

## 1.79.0 - 2026-12-11

- Upgrading to this release: what an operator has to know before the first command. On a machine where every tool is present and readable and no `NODE_OPTIONS` is set, nothing changes in what you type or are asked.
  - A file on `PATH` that the gate cannot read where it looks for a tool now stops the command (exit 100, one line that names the file and the way out) instead of being taken for "not safe's wrapper" (ticket 2938). `safe status` and `safe doctor` show such a file as `unreadable`.
  - `NODE_OPTIONS`: the programs the gate starts for its own decision (the project scan, the private-registry question, the standing pin's lookup) run with only the lane's admitted tokens (`--max-old-space-size`, `--max-http-header-size`, `--stack-trace-limit`, `--no-warnings`); other tokens are dropped for those steps, with no new question or refusal, and your command still gets your environment as it came (ticket 2906). On the older routes of `npm dedupe` / `npm prune` and the lockfile-only route, a token outside that list refuses (exit 100) as the project lane already did (ticket 2881).
  - On those older routes the manager's per-directory environment no longer reaches the real npm command, and a project that pins another npm installation than the manager's default now goes through instead of the parity refusal (ticket 2881).
  - `safe doctor` gets a `NOT HELD` line when mise trusts project configurations wider than file by file (`yes`, or `trusted_config_paths`), and starts mise twice to ask it (ticket 2884).
  - `uninstall.sh` refuses before removing anything when it can read no tools list, and leaves the mise shims as they are when the first mise on `PATH` comes through an empty or relative entry (tickets 2940, 2890).

- **Uninstaller: mise shim restoration accepts only a manager found through an absolute `PATH` entry, reading the caller's `PATH` without command substitution (ticket 2890).** `resolve_real_mise` in `uninstall.sh` now reads `SAFE_CALLER_PATH` through `safe_caller_path` via `printf -v` (no command substitution, so a trailing newline in the last entry is preserved rather than turned into an empty entry) and walks every entry as a shell does (leading, interior, trailing empty entries and an empty `PATH` mean the current directory), accepting the first non-wrapper `mise` only when found through an absolute entry — matching `safe_gate_resolve_manager` (ticket 2888). When the first non-wrapper `mise` comes through an empty or relative entry, `restore_mise_shims` leaves the bound shims untouched, prints a warning naming the relative `PATH` entry and the `mise reshim` repair hint, and never skips to a later candidate or runs the relative binary. Identical with and without `CLAUDECODE=1`. Tests: `case_uninstall_mise_shims_refuses_relative_path_entry` in `tests/install/run.sh`.
- **Uninstaller & standalone gate library: start-tool check holds for every call form and refuses without a tools list; standalone `lib/gate-lib.sh` loads without `sed` (ticket 2940).** `uninstall.sh` now resolves its own script directory for every form of the call (including bare `bash uninstall.sh` with no slash, and symlinks when `readlink` is present in `SAFE_SYSTEM_PATH`), checks every `start` row against `SAFE_SYSTEM_PATH` with pure builtins, and refuses before removing anything on a single stderr line naming both checked paths (and the way out) whenever neither `share/tools.list` beside the script nor `$BIN_DIR/safe-tools.list` is readable or holds any `start`-tool entry. `install.sh` already held for bare `bash install.sh` (verified with `--print-record` and a missing start tool). `lib/gate-lib.sh` sourced alone (without `bin/safe` already loaded) now extracts the dispatcher's environment-entry block with a pure bash `read` loop instead of `sed`, loading the exact same functions with zero stderr even with `sed` absent or `PATH=""` (and for bare-name sourcing). Identical with and without `CLAUDECODE=1`. Tests: `tests/contract/gate_tools.sh` and `tests/contract/wrapper_detect_parity.sh`.
- **Caller `PATH` is never read through a command substitution (ticket 2917).** `safe_caller_path` in `bin/safe`, `lib/gate-lib.sh`, `bin/safe-run`, `bin/safe-audit`, and `install.sh` now writes the saved caller `PATH` directly into a caller-named variable (`printf -v "$1" '%s' "${SAFE_CALLER_PATH-${PATH-}}"`), replacing the printing form that dropped trailing newlines inside `$(safe_caller_path)` (which turned a trailing newline-named directory entry into an empty entry — the current directory — both in lookups and in `PATH` values built for started programs). Every reader in those five files (all fifteen in scope plus the two direct `$PATH` reads admitted in `lib/gate-lib.sh` for ticket 2881, now routed through `safe_caller_path` + `safe_delegate_set`) uses the out-variable accessor, and the three `IFS=':' read -r -a` lookups (`safe_gate_resolve_real_into`, `private_real_tool`, `resolve_real_go`) now split on `:` with pure bash parameter expansion so embedded/trailing newlines are not truncated while preserving their exact non-newline semantics (trailing empty field and empty `PATH` dropped). `tests/contract/gate_tools.sh` now holds that all five copies are byte-identical out-variable accessors, rejects `$(safe_caller_path)`, backtick/pipe/here-string forms, `safe_caller_val`/`safe_caller_var PATH`, and the printing form, removes the ticket-2881 direct-`$PATH` exemption, and adds trailing-newline and control cases for every kind of reader. Nothing changes for any `PATH` that does not end with a newline, and nothing changes in what the operator types or is asked.
- **Gate steps and auditor no longer run under the caller's unallowlisted `NODE_OPTIONS` (ticket 2906).** Every Node-backed step the gate or auditor starts for its own decision — the project scan (`repo-audit` -> `npm audit --json`, reached by npm on today's gate, pinned hand-overs, lockfile-only pre-scans, `pnpm`/`yarn`/`bun` and polyglot `pip`/`uv`/`cargo`/`go`/`composer` installs, `safe install --project`, and direct `safe audit repo-audit`), the private-registry question (`private-npm-project` and `package-audit` -> `npm config get @scope:registry`, including global installs and `npm exec`/`pnpm dlx`/`pnpx`/`yarn dlx`), the standing one-shot pin lookup (`npm prefix` and `npm root` before hand-over), and the `scripts-allow` `npm --version` probe — now runs through one shared `NODE_OPTIONS` filter (`safe_node_options_token_admitted` / `safe_node_options_filter_value` / `safe_node_options_prepare_step_env` in `lib/gate-lib.sh` and `bin/safe-audit`, drift-guarded by `tests/contract/drift.sh`) using the project lane's exact allow-list (`--max-old-space-size`, `--max-http-header-size`, `--stack-trace-limit`, `--no-warnings`) with no pathname expansion (`read -r -d '' -a`, also closing a glob-expansion edge case in `safe_gate_lane_check_node_options`). For the gate's own steps, admitted tokens are carried and any other token (preloads `--require`/`--import`, loaders, inspectors, `--env-file`) plus every case/hyphen spelling of `npm_config_node_options` is dropped with no new refusal and no new prompt; the project lane and the ticket-2881 routes keep their exit-100 refusal, and the delegated command afterwards keeps the caller's environment unchanged. The Socket CLI and the scanners keep running without `NODE_OPTIONS` at all, the admitted tokens included: a heap limit the caller names must not turn a score into an outage. `NODE_OPTIONS` is added to `share/env.list` and documented in `docs/configuration.md`, `docs/safe-audit.md`, and `docs/install-wrappers.md`. Tests: section 21 of `tests/contract/env_inherit.sh` (real Node preloads, forging-preload bypass checks, admitted-token carry, `npm_config_node_options` variants, adversarial glob/newline/`--env-file` shapes, with and without `CLAUDECODE=1`) and `case_node_options_filter_is_identical_in_safe_audit_and_gate_lib` in `tests/contract/drift.sh`.
- **Wrapper-marker checks use pure bash builtins and never treat an unclassifiable file as "not a wrapper" (ticket 2938).** Every reachable wrapper-marker reader (`safe_gate_is_wrapper` and `safe_gate_wrapper_marker_tool` in `lib/gate-lib.sh`, `private_real_tool` in `bin/safe-audit`, `gate_wrapper_marked` and `runner_gate_state` in `bin/safe`, `safe_run_target_is_gate_bound` and `safe_run_real_manager` in `bin/safe-run`, and `real_tool_is_wrapper` in `tests/lib/real-tool.sh`) now reads the leading 4096 bytes up to the first NUL byte with bash builtins only (`LC_ALL=C`, `exec {fd}<`, `IFS= read -r -d '' -n 4096`), with zero external processes (`head`, `tr`, `sed`, `grep`) and zero stderr on large ELF binaries. When a plain tool is missing during reporting commands (`safe doctor`, `safe doctor --json`, `safe status`, `safe audit tools-report`, `safe-run status`), wrappers are still recognized and skipped (never returned as real tools, never reported as `foreign`/`ungated`, and never started). Every reader distinguishes "wrapper" (exit 0), "definitively not a wrapper" (exit 1, including execute-only binaries that cannot run as bash scripts on Linux), and "could not classify" (exit 2: the file could not be opened, or its read failed, which bash reports as it reports the end of a file, so a file that holds bytes and gave none counts as not read); a lookup reads each candidate once (what it is, a wrapper, a manager's shim or the real tool, is decided on the same bytes), and one that meets such a candidate neither returns it, nor starts it, nor goes on to the next one; the copy `install.sh` moved aside (`<tool>.original`) is read like any candidate before a lookup falls back to it (one that is itself a wrapper is never the tool; one that cannot be read is refused by name when no tool is further along `PATH`); a gated command then refuses (exit 100, one `BLOCKED` line that names the file and the way out: run the command again, make the file readable, or take its directory out of `PATH`, which the line does not say of a moved-aside copy, whose directory is the one safe's wrappers are in; `safe run` adds `safe run link`), `safe status` / `safe doctor` report unreadable wrapper files as `unreadable`, and `tools-report` reports unclassifiable PATH candidates under `unclassified_on_caller_path` (`NOT CLASSIFIED`). The localized ticket 2884 `head`/`tr` self-test in `safe_gate_manager_trust_reading` is removed now that the check itself does not invoke `head` or `tr`. On a machine where every tool is present and readable, nothing changes. Tests: `tests/contract/wrapper_detect_parity.sh` (parity fixtures, 4 MiB bounded-read checks, empty `PATH`, execute-only and `chmod 000`) and section 19–20 of `tests/contract/env_inherit.sh`.
- **`safe doctor` says when the version manager trusts a project's configuration without a decision (ticket 2884).** In a project mise trusts, any tool behind a shim runs what the project's configuration says before safe is asked anything; the gate cannot stop it. When mise trusts wider than file by file, the `environment:` section now has a `NOT HELD` line: one when its `yes` setting is on (`MISE_YES in this session`, or `its settings`), one naming every path of its `trusted_config_paths` (`MISE_TRUSTED_CONFIG_PATHS in this session`, or `its settings`; 16 named on the line, the rest counted). `safe doctor --json` carries the same in `.environment.unheld.version_manager_trust` (whether the manager was found and read, the yes answer, each path as the manager gives it, where each comes from); the line shows each path as a JSON string whose DEL, C1, zero-width and direction characters are escapes too, so that no character of a path is removed or replaced and none acts on the terminal. The facts are the manager's own effective answer, `mise settings get yes` and `mise settings get trusted_config_paths`, put to the `mise` the gate starts (one found through an empty or relative `PATH` entry is not started), with the caller's environment, stdin closed, from `/`, under a 5-second deadline; the live probe `tests/live/lane_manager_answer.sh` asserts, with mise 2026.12.5, that these questions start no program of any project (trusted and tracked ones included) and attempt no network connection. A manager that fails, hangs or answers what cannot be read gives one `NOT READ` line with the reason, never "nothing is trusted"; so does a candidate on `PATH` that cannot be read to check whether it is safe's own wrapper (nothing is started; `safe_gate_is_wrapper` uses pure bash builtins since ticket 2938, so missing `head` or `tr` never mistakes safe's wrapper for the manager, and with `head` missing, which bounds the manager's answer, the manager is not asked and the `NOT READ` line names the tool); a setup that trusts file by file, or no `mise` on `PATH`, gives nothing. Not reported, on purpose: files trusted one by one, a trusted file edited afterwards, a linked git worktree, `MISE_GLOBAL_CONFIG_FILE`. Nothing else changes: no exit status, refusal or prompt; `safe doctor` (and `install.sh`, which runs it) now starts mise twice when one is on `PATH`. Tests: section 19 of `tests/contract/env_inherit.sh`; section 12 of `tests/live/lane_manager_answer.sh`.

- **Install gate, the older differential path (`npm dedupe`, `npm prune`) and the lockfile-only route: one Node and npm for every run, `NODE_OPTIONS` through the lane's rule, no scratch left after a signal (ticket 2881).** These routes are reached with `install.project_lane` off, or when the lane hands `dedupe` / `prune` to the one-shot route; the project lane itself is unchanged. (1) Each npm run was started through npm's delegate: behind a version manager's shim, the scratch copy (which holds no project file of the manager) ran the manager's default npm while the configuration audit and the real command ran the npm the project pins. The routes now resolve the runtime once, in the project, with the lane's resolver (`safe_gate_npm_lockdiff_pin_runtime`, same refusals and lines, before the first npm run), and start every run with it: the configuration probes, the projection, `npm --version` and `npm prefix` of the lockfile-only route, and the real `npm dedupe` / `npm prune`. npm's CLI file runs under the Node beside it (a launcher that is a link to that file takes the same shape; a file is npm's CLI file by its first line, `#!/usr/bin/env node` or an absolute `node` with no option, never by its name alone, so a shell launcher whose file is named `npm-cli.js` is a program of its own); a launcher that is a program of its own is started as it is, so what it sets up for npm stays, and its Node is held: a directory of safe's own scratch (`safe-gate-node.*`) that holds one name, `node`, the Node beside the launcher, comes first on the `PATH` of its runs and of the real command, so a launcher that asks the `PATH` for its Node gets the one the audit loads whatever `node` comes earlier on the caller's `PATH`. The directory is removed when the route ends, when the gate's main shell ends, and for `dedupe` / `prune` when the real command has ended (a keeper whose descriptor the real command inherits). Limit: a launcher that names its Node by an absolute path of its own is not held; the audit's anchors remain. The audit loads that same Node and npm; the manager is asked once and starts no npm; no other `PATH` entry moves and the held directory holds no gated tool, so what the real command starts by name finds the gate's wrappers as before. Fewer refusals: a project that pins another installation than the manager's default went to the parity refusal (100) and now goes through, and so does an earlier `node` on `PATH` than the Node beside npm. Changed: the manager's per-directory environment no longer reaches the real command (the projection never had it); an npm that needs a variable only that environment gives fails with its own status and message, and the way out is the variable in the caller's own environment. A launcher with no Node beside it now refuses on the resolver's own line before any npm runs. (2) The caller's `NODE_OPTIONS` goes through `safe_gate_lane_check_node_options` before the route's own npm and Node runs (not before what today's gate runs ahead of a route, the project scan and the private-registry question): an admitted value is carried as it is; any other token (a preload, a loader, an inspector) refuses with exit 100 and one line, `NODE_OPTIONS has an option that cannot be carried to the npm runs of this command`, the same with and without an agent marker; the way out is to unset it or keep only `--max-old-space-size`, `--max-http-header-size`, `--stack-trace-limit` and `--no-warnings`. A lockfile-only command meets it only when it takes the route. (3) The routes' scratch copies (`safe-gate-lockdiff.*`, `safe-gate-lock-only.*`) are removed when a signal (HUP, INT, TERM, even a KILL of the main shell) ends the gate, by a keeper process; no trap is set in the gate's main shell and its status for the signal is unchanged. Tests: `case_npm_lockdiff_routes_run_the_npm_their_audit_loaded`, `case_npm_lockdiff_routes_solicitation_table`, `case_npm_lockdiff_routes_without_the_managers_project_environment`, `case_npm_lockdiff_routes_scratch_is_removed_on_a_signal`, `case_npm_lockdiff_pin_stays_on_its_two_routes` and `case_npm_lockdiff_real_command_children_find_the_same_tools` in `tests/install/run.sh`; `L_lockdiff_c2_earlier_node_on_path_mismatch` of `tests/live/lockdiff_config_audit.sh` now expects the command to go through with the Node beside npm. `L_lockdiff_c3_script_launcher_asks_path` holds the same, with real Node and npm, for a launcher script that starts `node` by name. `case_npm_lockdiff_routes_start_a_shell_launcher_named_as_the_cli_file` and, with a real Node, `L_lockdiff_c4_shell_launcher_named_as_the_cli_file` hold that a shell launcher whose file is named `npm-cli.js` goes through as it did (third review round).

## 1.78.0 - 2026-12-09

- Upgrading to this release (ticket 1641, the cutover below): what an operator has to know before the first command.
  - `npm install`, `update`, `ci`, `dedupe` and `prune` in a project go through the project lane with no configuration at all: the command is judged on what it introduces, installs exactly what was judged, and runs no install-time script. A configuration that already holds `"install": {"project_lane": false}` keeps the lane off: remove the key to get the lane.
  - The lane refuses what it cannot carry instead of falling back to the earlier gate. `safe doctor` reads it in one line after `install.sh` (`npm project lane: on, ready`, or not ready with its causes): the npm that will run (11.17.0 or later), the launcher, the host's npm configuration, and safe-core beside the dispatcher.
  - Behind a version manager's shim the lane runs only an npm that stands inside the manager's installation directory, the `installs` directory beside the `shims` directory on `PATH` (ticket 2883): a `mise link` to a directory elsewhere, `shims` and `installs` not side by side, or a `PATH` entry spelled with `..` refuses.
  - A `mise` found through an empty, `.` or relative `PATH` entry is never started as the version manager (ticket 2888): with such an entry before the manager's directory, a gated tool behind a shim, `safe run` with no runner linked and the installed `mise` wrapper refuse in one line (exit 100), the lane and `safe doctor` name it as a launcher the lane cannot carry, and the private-registry lane asks (19). The way out: put the manager's directory on `PATH` as an absolute entry before any empty or relative one, or drop that entry. An entry of that kind that holds no `mise`, or one placed after the manager's directory, changes nothing.
  - The ways out of a refusal, in order: remove the cause; `safe run one-shot-project add` for a project (operator terminal); `install.project_lane: false` for the machine. The table of every refusal and its way out is in `docs/configuration.md`.

- **Install gate, npm project lane, doctor & config audit: the gate never starts a version manager found through a relative `PATH` entry (ticket 2888).** Behind a version manager's shim, the gate does not run the shim (bound to the gate's own `mise` wrapper, it would loop): it looks the real `mise` up by name on the caller's `PATH` and starts it, to ask `mise which npm` in the project (the npm project lane, its ticket 2829 branch, the `safe doctor` readiness line, the configuration audit of the older differential path) and to run a tool whose delegate is the shim under the tool's `argv[0]` (every gated tool, not only npm). That lookup read an empty entry as the current directory and took a relative entry as it was, so with `.`, an empty or a relative entry before the manager's directory, an executable `mise` of the project was what the gate started, where the caller's own shim, bound to its manager, would never have run it. The manager is now accepted only when it was found through an absolute entry (`safe_gate_resolve_manager` in `lib/gate-lib.sh`), and one found otherwise is refused, never skipped (skipping would start another program than the one the caller's `PATH` names), before anything runs, the same with and without an agent marker: the lane, the doctor's readiness line and the configuration audit say `a version manager found through a relative PATH entry (mise)` (the unsupported-launcher terminus of ticket 2883); a command the gate lets through to a delegate behind the shim, and the first use of npm's delegate on the older differential and lockfile-only routes, refuse with one `safe: BLOCKED` line and exit 100 (a policy refusal; it was never 127). **Way out:** put the manager's directory on `PATH` as an absolute entry before any empty or relative one, or drop that entry. A relative entry that holds no `mise`, or one placed after the manager's directory, changes nothing. The gate of `mise` itself (a command that names the manager) is unchanged. The lookup reads every entry of `PATH` as a shell does: an empty entry is the current directory wherever it stands, the last one included, and so is an empty `PATH` (a `mise` of the project found only through a trailing empty entry used to end on "no manager"; it is the same refusal now; another tool is still never found through such an entry). **The same lookup in three other places, the same rule:** the installed `mise` wrapper's `argv[0]` dispatch (a shim of a tool the gate does not gate, `node` say, bound to the wrapper) skipped an empty entry but took a relative one, and started the `mise` it found there; it now refuses with one `safe: BLOCKED <tool>` line and exit 100, for an empty entry too (takes effect when `install.sh` rewrites the wrapper). `safe run`, when no real runner is linked, asked whatever `mise` came first on the caller's `PATH` (`mise which <runner> --tool=<tool>`): it now asks the first `mise` that is not safe's wrapper, only when found through an absolute entry, and otherwise refuses the host run with one line and exit 100 (`safe run status` says the runner was not asked of mise). The auditor's own resolver (`private_real_tool` in `bin/safe-audit`: the private-registry lane's question to the npm or go behind a shim, and `safe audit tools-report`, which `safe doctor` and `safe status` run) started that file too; it no longer does: the lane asks (19, `private_registry_unreachable`) with the reason and the way out instead of "rerun install.sh", and the report names the tools it did not look up (`manager_on_relative_path` in the JSON, `NOT LOOKED UP` in the text, one more line in `safe status`). **Stated, not changed: what the question to the manager does in a project it does not trust** (measured with mise 2026.12.5, new rows 27 to 30 of the live probe `tests/live/lane_manager_answer.sh`, loopback only): it runs nothing of the project and installs nothing, but it writes a link to the project's configuration file under `tracked-configs/` in the manager's state directory, and when the file names a version the installations do not settle (`lts`, `sub-…`, a `prefix:` nothing installed matches, a `github:` tool at `latest`) it attempts to fetch the version list (`nodejs.org`; `mise-versions.jdx.dev` then `api.github.com`, for which the manager takes the caller's GitHub token). The caller's own shim does both, the same way, with no gate involved. The manager's offline mode is not applied to the question: it does not stop the link, and where no version list is cached it would find no version where the shim fetches one. `docs/configuration.md` says this beside the limit of ticket 2883. Tests: `case_project_lane_manager_found_through_relative_path_entry_refuses`, `case_project_lane_manager_on_absolute_entries_still_runs`, `case_gate_delegate_behind_a_shim_refuses_a_manager_found_through_a_relative_path_entry`, `case_npm_lockdiff_refuses_manager_found_through_relative_path_entry` and `case_doctor_project_lane_manager_found_through_relative_path_entry` (the whole doctor and the tools report included) and `case_mise_wrapper_dispatch_refuses_a_manager_found_through_a_relative_path_entry` and `case_gate_manager_lookup_reads_every_path_entry_as_a_shell_does` in `tests/install/run.sh`; the ticket 2888 blocks of `tests/install/private_registry.sh` and `tests/run/safe_audit_integration.sh`.

- **npm project lane: a known-malware record is named with the link to its advisory (ticket 1641; spec 1625, story 5).** The spec asks that a malice signal block the command "in an output set apart from every other finding, with its identifier and link". The lane printed the identifier alone. It now adds the public page of the advisory (`https://osv.dev/vulnerability/<identifier>`, the form `safe audit`'s reports already give): in the final line of a refusal with no terminal (`known-malware record on <name>@<version> (<identifier>, <link>)`), and at the operator's terminal on a line of its own before the question (`safe: <name>@<version>: advisory <identifier>: <link>`). A blocklist entry is the operator's own and has no page to link: its lines are unchanged. The identifier comes from the advisory service: the evidence reader already refuses one that holds anything but letters, digits, dots, underscores and hyphens, and only a plain one (letters, digits, hyphens) gets a link. Exit statuses, the override and what is recorded are unchanged. Held by `case_project_lane_known_malware_on_an_untouched_package_blocks` and `case_project_lane_tty_a_malice_override_is_for_this_command_and_records_nothing` (both red without the change). The acceptance script's story 5 still reports the link as not shown live (that would take a real malware record in the graph) and names the two cases that hold it.

- **npm project lane and doctor: a display setting of the caller's npm configuration no longer refuses the lane (ticket 1641; a regression of ticket 2767).** With `color=always` or `loglevel=silent` in the caller's npm configuration (the environment, as `npm_config_color=always`, or the user npmrc), every npm project command on the lane was refused (exit 100, "npm configuration the frozen installation reads differently from the projection (logColor)", or `(silent)`), and `safe doctor` read the lane not ready for the same cause. The lane puts its own display flags (`--heading=npm --no-color --loglevel=error`) on the projection and on its check of the frozen installation, and the comparison of the phases excused `color` and `loglevel` but not the two settings npm derives from them (`logColor`, `silent`); with the default colour and log level the derived settings were equal, so the default configuration was served. The comparison (`lib/gate-lib.sh`, the lane's probe script) now excuses `logColor` and `silent` in the same two places as `color` and `loglevel`: they follow the lane's own flags and change what npm prints, not what it resolves or installs. Held by rows L8j of `tests/live/project_lane_private_origins.sh` (real npm 11.20.0 and 12.2.1, loopback: both settings, from the environment and from the user npmrc, read ready by the doctor and served by the lane; red without the change) and by rows I2 of `tests/live/project_lane_binding.sh`, which found it.

- **Tests: the acceptance script's story 5 and two rows of the live binding suite read the gate's current lines (ticket 1641).** Story 5 of `tests/live/lane_acceptance.sh` (a blocklist entry anywhere in the graph blocks) asked, at the operator's terminal, for the final line of a refusal with no terminal ("blocklist entry on <name>@<version> (...)"). A terminal that declines the typed override reads "no override was typed for <name>@<version>; the command is not installed": the gate was right and the story reported `FAILED` on the operator's run of 2026-12-09. The story now asserts the decline's line (a `GATE_SAYS_*` constant, held to the gate's text by `tests/contract/drift.sh`), and `case_project_lane_tty_a_malice_override_is_for_this_command_and_records_nothing` pins it with an ENTER answer. In `tests/live/project_lane_binding.sh`, row R4 expected the way out as written before ticket 1653 (the line now also names the operator's terminal) and row H8 expected identical output with the lane on and off (since the cutover a project command run with the lane off says so in one line). No gate behaviour changes with these.

- **npm project lane, doctor & config audit: behind a version manager's shim, the manager's answer is run only inside the manager's installation directory (ticket 2883, a84).** Behind a version manager's shim (`tool=mise`), `safe_gate_lane_resolve_runtime` in `lib/gate-lib.sh` previously accepted any absolute executable `mise which npm` named when a `node` and `../lib/node_modules/npm` sat beside it; a trusted project file (or a modified file in a previously trusted path or linked git worktree, or an ambient `MISE_*` variable) could redirect the lane's npm and Node probes to project-controlled binaries with the lane's environment. The resolver now decides on the shim's `PATH` entry before it asks the manager: the entry must be absolute (a relative or empty entry refuses), hold no `..` component, and end in `shims` (trailing slashes ignored); the `installs` directory beside it, canonicalized (a linked `shims`, `installs`, or data directory still works), is the installation directory, established without reading any environment variable or project file. It accepts the manager's answer only when it is an executable regular file and the canonical paths of the launcher's directory, the launcher file, the sibling `node`, and `../lib/node_modules/npm` all lie strictly inside that installation directory, and it executes the launcher at its canonical directory, never at the spelling the manager gave. Any other answer refuses through the existing unsupported-launcher terminus (shared by the project lane, `safe doctor`, and the configuration audit of ticket 2828). **Honest setups now refused and ways out:** a `mise link` to a directory outside the installations, `shims` and `installs` not side by side (for example split `MISE_INSTALLS_DIR` or `MISE_SHIMS_DIR`), a `shims` directory under another name, or a `PATH` entry spelled with `..`. Three ways out hold for every command: keep `shims` and `installs` together under one data directory, use a Node installation the manager manages, or put the Node installation's `bin` directly on `PATH` (form (b) or ticket 2829). `safe run one-shot-project add` and `install.project_lane: false` lead out for `npm install`, `update` and `ci`; they do not for `npm dedupe` and `npm prune`, which then take the older differential path, whose configuration audit uses the same resolver and refuses the same answer, nor, with the lane off, for a `--package-lock-only` install or update that is judged on the lockfile it would write (a critical finding in the project's lockfile and no operator at the terminal), which runs the same audit. **Stated limit:** the manager still runs a project's configuration code before it answers `mise which npm`, with the caller's environment, as the caller's own shim does: in a project it trusts, under an environment that tells it to trust (`MISE_YES=1`, `MISE_TRUSTED_CONFIG_PATHS`), or under one that names a project file as its global configuration (`MISE_GLOBAL_CONFIG_FILE`). In those cases a project's code still runs when an npm command goes through the gate; this change ensures the manager's answer is then run only inside the manager's installation directory. Three other outcomes move. Behind a shim, an entry the resolver refuses now refuses even when the manager is absent or fails (it was npm not found, 127), since the entry is judged first; and a manager that answers a directory now ends as npm not found (127) where it was a refusal. On the ticket 2829 branch (no shim), a `node` beside the launcher that is not a regular file now refuses; nothing else moves there. Tests: new live probe of the real manager `tests/live/lane_manager_answer.sh` (excluded from `tests/run-all.sh`; it asserts the rows the design rests on and both sides of the stated limit), new hermetic cases `case_project_lane_manager_answer_outside_installs_refuses` and `case_npm_lockdiff_config_audit_refuses_manager_answer_outside_installs` plus updated doctor/agreement/shim layouts in `tests/install/run.sh`, `tests/live/project_lane_private_origins.sh`, and `tests/live/project_lane_binding.sh`.

- **Install gate (`npm dedupe` / `npm prune` older differential path, ticket 2882).** The lock-diff projection (`safe_gate_npm_lockdiff_preflight`) and its npm configuration probes (`safe_gate_npm_lockdiff_effective_config`, `safe_gate_npm_lockdiff_config_parity`, `safe_gate_npm_lockdiff_registry_hosts`, via `safe_gate_npm_probe_run`) now resolve npm with `safe_gate_resolve_delegate` and launch it through `safe_gate_npm_delegate_run` (the real `mise` under `npm`'s `argv[0]` when `npm` on `PATH` is a mise shim bound to the gate's `mise` wrapper), matching the lockfile-only route and the real command. Previously those calls ran the resolved shim directly; on machines where `mise reshim` bound `npm` to the gate's `mise` wrapper, the projection re-entered `safe gate npm` in the scratch directory (no `node_modules`) and failed closed with `lock-diff projection failed with exit 100`. The projection therefore runs in the real command's environment (the same script-policy scrub and scanner variable), and the configuration audit of ticket 2828 models it so: a reference, in the operator's own npmrc, to a script-policy variable the gate removes no longer reads as a difference between the two runs, since it is removed for both. Tests: `case_npm_lockdiff_runs_npm_as_the_delegate` in `tests/install/run.sh`; `L_lockdiff_d4_scrubbed_script_env_agrees_in_both_runs` and `L_lockdiff_d4_scrubbed_token_reaches_neither_run` in `tests/live/lockdiff_config_audit.sh`.

- **Install gate: `@npmcli/config` configuration audit on the older differential and lockfile-only npm paths (ticket 2828).** Replaced the text-scanning `safe_gate_npm_lockdiff_hidden_config_guard` in `lib/gate-lib.sh` for both remaining callers — the older differential path of `npm dedupe`/`npm prune` (their one-shot route, or with `install.project_lane` off) and the lockfile-only remediation route (`npm install|update --package-lock-only` with `install.project_lane` off) — with a bounded in-Node `@npmcli/config` audit (`config-lockdiff` mode of the shared probe, 15-second `timeout --kill-after=2s` deadline). The probe's input document (carrying the caller's command line) travels on an anonymous pipe and is never written to a file; the audit subshell sits outside every deadline-killed child process group and removes its temporary probe directory from `EXIT`, `HUP`, `INT`, and `TERM` traps (normal exit, refusal, timeout, and signals alike, leaving no traps on the gate's main shell). The lookup of the npm runtime before it (a version manager is asked which npm it runs when the npm on `PATH` is its shim or its launcher) runs under the same deadline in a process group of its own, which the deadline (TERM, then KILL) and those same traps stop: a manager that never answers outlives neither the deadline nor an interrupted gate. `safe_gate_npm_lockdiff_config_parity` is kept after the in-Node audit at both sites to observe the launcher's own public view in the project and scratch directories (catching directory-dependent settings as well as a version-manager shim starting another npm or environment inside the scratch; its refusal wording now covers both causes). References (`${VAR}`, set or unset) in the operator's default `user` or `global` npmrc now pass for any variable and setting when the project load and the scratch projection load agree key by key (including keys npm omits from `npm config list --json`, and modelling each run's real environment: `PWD`, `OLDPWD`, `SAFE_GATE_LOCKDIFF_PROJECTION`, `AUBE_SECURITY_SCANNER`, and scrubbed script-policy variables), superseding the older guard left pending by ticket 2767. Reference detection on these two paths observes both npm's `env-replace` text substitution and the parsed value under two sentinels (so Date-typed `before` and path-typed settings cannot hide an active expansion, while literal values such as `before=2026-01-01` and escaped `\${...}` still pass). Both paths refuse (exit 100, single stderr line via dedicated lockdiff cause wording, `safeLabel` key redaction, zero config/env values in files or diagnostics and zero command-line values written to disk, no prompt, identical with and without `CLAUDECODE=1`) on: an unreadable configuration file (`unreadable_config`, naming the `project`, `user`, or `global` layer); a mismatch between the in-Node project load and the launcher's project report on `npm-version`, `prefix`, `globalconfig`, or `userconfig` (`runtime_mismatch`, naming the key); any differing loaded key (hidden or visible, or `PWD`-sensitive); **any** active `${...}` expansion — visible or hidden, including Date-typed `before`, JSON-escaped `"\u0024{...}"`, and non-identifier `npm_config_//host/:...` — in `project`, `env`, or `cli` layers; expansions from alternate `userconfig`/`globalconfig` files; any non-empty relative `certfile`/`keyfile` (bare or per-registry); a launcher parity divergence inside the scratch; or an npm launcher the runtime resolver cannot follow. **Behavior changes and ways out:** visible `${...}` expansions in project `.npmrc`, `npm_config_*`, or CLI options are now refused on these two paths (way out: write a literal value or move the reference to the operator's default `user` or `global` npmrc), and npm must resolve to npm's own CLI file with Node beside it or a version manager's launcher the gate follows. The npm project lane and `safe doctor` are unchanged. Tests: new loopback live suite `tests/live/lockdiff_config_audit.sh` (registered in `tests/run-all.sh`, across npm 12.2.3 and npm 11.20.0, including the cross-Node earlier-`node`-on-`PATH` anchor check, Date-typed `before` references and literal, and all legacy hidden-guard inputs), plus updated and new hermetic cases in `tests/install/run.sh` (`case_npm_lockdiff_refuses_cwd_dependent_config`, `case_npm_lockdiff_parity_catches_launcher_divergence_in_scratch`, `case_npm_lockdiff_refuses_hidden_config_expansion`, `case_npm_lock_only_remediation_config_audit`, `case_npm_lockdiff_config_audit_infra_and_bounds`, `case_npm_lockdiff_config_audit_interrupt_and_no_disk_argv`, `case_npm_lockdiff_config_audit_hanging_manager_is_bounded_and_stopped`).

- **Doctor: npm project lane readiness (ticket 2831).** When `install.project_lane` is on, `safe doctor` now runs an offline, bounded (15-second `timeout --kill-after=2s` deadline) readiness reading (`safe_gate_lane_readiness` in `lib/gate-lib.sh`, calling the same launcher, capability, session-environment, read-only private-storage, private-registry-store, and `@npmcli/config` discovery/audit/selection functions the lane itself runs, sharing configuration-cause wording via `safe_gate_lane_config_cause_detail`, held structurally by `tests/contract/lane_lint.py` R16 and `tests/contract/drift.sh` and behaviourally by the hermetic and live agreement tables) for this machine and this session. The directory `safe doctor` is run in only tells the version manager which npm to name: it is never judged as a project, so the reading gives the same answer from a home directory, which holds safe's own roots, as from anywhere else. Temporary probe scratch lives under the cache root's `tmp`; the `safe doctor` process owns it from outside the process group the deadline kills and removes it whatever ends the reading (normal end, `HUP`/`INT`/`TERM`, the deadline's `KILL`). Registry-scoped key labels (`//...`) emitted by the Node probe now redact any user part and non-empty path (`//registry.example/.../:_authToken`, `//host/:_authToken`, or `(unprintable)` if unparseable), and a key that holds a `/` without being a registry key (one written with a scheme, say) is `(unprintable)`, in both `safe doctor` and the lane's own refusals, so a token carried in a key name is never printed. `safe doctor` reports `on, ready (npm <version>)` when clear, or `on, NOT READY for this machine` with each cause code, redacted key/layer/variable name (never any configuration or environment value), and its specific machine fix, followed by one line pointing to `docs/configuration.md` for the other ways out; `safe doctor --json` exposes the structured reading under `.features.npm_project_lane_readiness` while keeping `.features.npm_project_lane` (`"on"` / `"off"`) and exit `0` unchanged. When the lane is off, the reading does not run and the line is unchanged. `install.sh` prints one warning line with the number of causes pointing to `safe doctor` after installing wrappers when the lane is on and the machine is not ready, stays bounded by the doctor's deadline, stays silent when ready or off, and never fails installation.

- **npm project lane (ticket 2829).** Under `mise activate` (the Node installation's own `bin` directory on `PATH`, with no shim in front), `bin/npm` is mise's own bash launcher, neither a shim nor npm's CLI file, and the lane refused every npm project command (exit 100, "an npm launcher the lane cannot follow"). When the `npm` found is neither form, the lane now asks the real version manager once, in the project, which npm it runs there. The answer only confirms that the file found on `PATH` is the manager's launcher: it must be an absolute path to that same file (same device and inode), and nothing of its spelling is used afterwards. The lane then runs the file found on `PATH` as it is, with the Node beside it and the npm directory of that path; a link to the launcher placed elsewhere (in the project, say) brings no Node or npm of its own. Another file, a relative path, no answer, a failing or absent manager keep today's refusal, byte for byte: a project cannot move the lane to another npm this way. The shim route is unchanged; both routes share one question to the manager. Tests: `case_project_lane_a_managers_launcher_on_path_is_followed_when_the_manager_names_it` in `tests/install/run.sh` (including a symbolic and a hard link to the launcher inside the project, beside a recording Node and npm that never run), and the `mise activate` case of `tests/live/project_lane_private_origins.sh` (a copy of mise's real launcher, a credential from the user npmrc authenticated byte for byte, no leak).

- **npm project lane (ticket 2830).** A project `.npmrc` that names the canonical public registry without its trailing slash (`registry=https://registry.npmjs.org`, common in real repositories; `@scope:registry` alike) is admitted: it was refused (exit 100) when uncommitted and sent to the one-shot route, where the closure is not judged, when committed. The registry decision on npm's own answer takes the same two spellings as one registry. A value that only resembles it (another host, a path, a port, `http`, userinfo) is still refused. Tests: `TestCanonicalRegistryWithoutTrailingSlash`, `case_project_lane_the_canonical_registry_without_its_trailing_slash_stays_on_the_lane`, live case L1r of `tests/live/project_lane_private_origins.sh`.

- **npm project lane (ticket 2767).** Operator npmrc settings can take registry credentials from exported variables, including exactly `NPM_TOKEN` and `NODE_AUTH_TOKEN`. Refusals of control-variable references ask the operator to rename the variable. The lane learns which names npm actually expands, carries set values by anonymous pipe, and audits every loaded setting, including keys npm hides. It checks configuration parity in staging and refuses unsafe startup inputs, control-variable references and relative client certificate or key paths. The older guard still applies to one-shot `npm dedupe` and `npm prune` pending ticket 2828.

- **Project lane: on by default (ticket 1641).** `npm install`, `update`, `ci`, `dedupe` and `prune` in a project now go through the project lane on a machine with no configuration at all: the command is judged on what it introduces (an advisory already present that is not a malware record never refuses; a malice signal anywhere in the graph (a blocklist entry on any artifact; a malware advisory or a blocking Socket result on a public one), an introduced blocking or high advisory, a graph safe cannot bind or a version inside the cooldown does), it installs exactly what was judged, and it runs no install-time script (the report names the ones left unrun). The lane was behind `install.project_lane` (off); the key stays as the operator's off-switch, and **only** a run configuration that is exactly one JSON object with `"install": {"project_lane": false}` turns it off (no file, no key, a file that does not parse, several documents, `"false"`, `0` and `null` leave it on). With it off, an npm project command takes today's gate and says so on stderr, once for each pass of the gate (`[lane: one-shot, the operator turned the project lane off in the configuration …]`): once for a command, under `mise exec -- npm …` too, and a second time where mise then runs the gate's own npm wrapper. A configuration that already holds `"project_lane": false` (the example of the earlier documentation showed it) keeps the lane off: remove the key to get the lane. `safe doctor` says the state in one line; the closure confirmations of a signed export (ticket 1711) now travel by default, and a follower on 1.76.0 or 1.77.0 ignores that member and keeps its own default (the lane off): `tests/run/host_allow_follow.sh` plays both against such a statement.
  **Before agents meet it on a machine, the operator checks three things**, because the lane refuses what it cannot carry instead of falling back: the npm that will run (11.17.0 or later), the host's npm configuration (the canonical public registry, no install strategy other than hoisted, no `legacy-peer-deps`, no cache or log destination inside a project; the refusal names the setting), and safe-core installed beside the dispatcher (`install.sh`). The ways out, in order: remove the cause; `safe run one-shot-project add` for a project (operator terminal); `install.project_lane: false` for the machine. A refusal that precedes any evidence reading can also be confirmed once at the operator's terminal; the table of every refusal and its way out is in `docs/configuration.md`. **Not changed**: global installs, `npm exec`, `npm uninstall`, the `install-test` families, every other tool, and the one-shot route (`npm dedupe` and `npm prune` keep their older differential path there). The cooldown on what a lockfile someone else committed makes this machine fetch is not applied by the lane (ticket 1712). The standing rulings in `AGENTS.md`, the agent contract (`safe explain`) and the documents describe this gate; the critical advisory is no longer listed among malice signals.

- Project lane (npm, ticket 2330): with npm 12 a command whose resolved graph holds a package with bundled dependencies (`nuxt`, `aws-cdk-lib`) is no longer refused with `EALLOWREMOTE`. npm 12 defaults `allow-remote` to `none` and its complete ideal tree (what `--package-lock-only` builds) opens such a package's registry tarball through a path with no registry exemption. The projection now carries `--allow-remote=all` when the selected npm defines the option, read from its own definitions by the capability probe, never from its version (every npm the lane serves defines it: the working floor is 11.17.0); the frozen check, the configuration probes and the frozen installation are given no value. The command-line value outranks the caller's environment and configuration files; the caller's own `--allow-remote` is refused, as is a project `.npmrc` that sets it. Before the graph is admitted, the projection now requests the tarball of every package with bundled dependencies, keeps it in the lane's npm cache and reads its bundled members from a temporary directory there, with no script run. A tarball that is the registry artifact the binding expects is then admitted, bound and installed with its bundled members (held live under npm 11.20.0, 12.2.1 and 12.2.3 by case G1 of `tests/live/project_lane_private_origins.sh`, which runs the gate itself). A URL dependency found by resolution, which the same permission lets npm request and cache, ends as the lane's own refusal with nothing written (`kind_not_admitted`, exit 102; held live by cases G2 and G3). A packument that names its tarball somewhere else is requested too, and refused by the binding with nothing written (`kind_not_admitted`, `origin_not_canonical` or `private_origin_mismatch`; the binding's own tests and one case of the install suite, no live one). Of a refused tarball nothing is unpacked into the project, recorded or run. A request to a registered private registry carries its token as that registry's packument requests do, under npm's own redirect policy (read from npm's source, not measured: ticket 2757). The live suites no longer keep their own copy of the argument: they ask `safe_gate_lane_remote_args` (`tests/lib/lane-npm-args.sh`).
- Project lane (npm): the tree verifier no longer refuses an ordinary project for the entries npm's own projection writes with `extraneous: true` and a frozen installation does not install (`node_modules/argparse: missing; node_modules/js-yaml: missing`, exit 100, on a project that holds jest 30 beside `webpack-cli`: `webpack-cli`'s optional peer on `js-yaml` 4 or 5 conflicts with the `js-yaml` 3 of jest's coverage loader, so `npm install --package-lock-only` writes `js-yaml` 5 and what only it needs where only that optional peer reaches them, flagged extraneous, and `npm ci` prunes them) (ticket 2339). The verifier proves their absence from the judged lockfile alone, as npm computes it (`calc-dep-flags.js`): the set is every entry that no project node (the root, a workspace member) reaches through edges that are not optional peers. An absent entry is excused only when it is in the set **and** carries `extraneous: true`; the flag on an entry the project needs excuses nothing, an unreachable entry without the flag keeps the stale-lockfile refusal and its advice, and a present one is verified like any entry. Such entries stay in the judged graph (evidence, cooldown, decision), and nothing is recorded for an artifact the verified tree does not hold. A lockfile entry may carry `extraneous` only as `true` or `false`, in that one spelling. Tests: `internal/projectlane/extraneous_test.go` (the obligations on small graphs, a workspace, npm's hidden lockfile, the cost of 100 000 flagged entries in one chain, and the oracle: on the lockfiles npm 12.2.3 wrote, the computed set is exactly the entries npm flagged, two of 948 and none of 208); the real-tree oracle of ticket 2296 now holds that the two flagged entries its tree contains may be absent.

- Project lane (npm): an npm alias dependency of an installed lockfile entry (`"string-width-cjs": "npm:string-width@^4.2.0"`, as `@isaacs/cliui` under `glob` 10 and `pretty-format` of jest 30 write it) is a registry package under another directory name and is admitted, where the lane refused every such graph at admission (`lockfile[node_modules/@isaacs/cliui].dependencies.string-width-cjs: a dependency that is not a registry package (alias)`, exit 100) (ticket 2327). Admitted when the target of `npm:` is one valid package name with a registry version, range or tag, or none, and the entry the edge resolves to is that package under its real name (not another package, not a link); a nested alias, a file/URL/git target, an invalid name or a spelling npm rejects still refuse, with the reason. Both names enter the registry rules (private namespaces, case folding) and the blocklist is read on the real name and on the directory's (104, naming which package the directory is). Evidence, cooldown, the Socket request, the difference and the binding are of the real identity; the report lists the directories an artifact is installed as (`installed_as`, only when there is one) and the refusals name both (`string-width@4.2.3 installed as string-width-cjs: origin_not_canonical`). Unchanged: an alias in the root manifest, a workspace member's manifest, an override or on the command line (a committed manifest's takes the one-shot route with its line). Tests: `internal/projectlane/alias_test.go` (small lockfiles, the real `optionalset-large` lockfile with its five alias entries bound under their real names and each alias directory removed alone `missing`), five lane cases in `tests/install/run.sh`.
- Install gate (npm, lockfile-only route of ticket 2479): the route's own npm runs in the copy (the configuration and the version it asks of npm, and the projection) are now launched as the delegate is, through `safe_gate_npm_delegate_run`, which the project lane's npm question now shares: the real mise under npm's name when npm's delegate is a mise shim. The route ran the shim itself, and where mise shims are bound to the gate's wrapper (the installed layout) the shim's dispatch sent the projection's `npm install` back into the gate and into the route again; live, it recursed until killed, writing nothing.
- Install gate (npm, lockfile-only route of ticket 2479): an `npm:` alias whose target is a registry package (`@isaacs/cliui`'s `string-width-cjs`, in most trees) no longer stops the route: the alias dependency of an installed lockfile entry is admitted by the project lane's own rule (ticket 2327, above: one reading of an alias target, and the entry the edge reaches must be that package), and `safe-core project-admit --allow-registry-aliases`, used by the route only, extends the same reading to an alias in a manifest and in the lockfile's root and member entries; the registry rules are checked on both names, and lockdiff audits what the alias introduces under the target's name. An alias to a git, file or remote source, a nameless or nested alias, and an alias in `overrides` stay refused; the project lane still admits no alias of the root's or of a workspace member's own. Every entry of the lockfile the route would write, changed or not, must now be bindable by the project lane's rule (`safe-core project-graph`) with the public registry as the only expected host: a tarball with its integrity at the canonical registry.npmjs.org location of the name and version the audit and the scans read, or a bundled entry its bound parent covers. A `resolved` or an alias's `name` that points elsewhere, a tarball on a registry configured for a scope, an entry with no integrity, or any other source (a link or a local directory included) stops the route (102) instead of being judged as another package. Admission (both lanes) reads a `$name` override reference as npm does: the first non-empty spec in devDependencies, optionalDependencies, dependencies, then peerDependencies.
- Install gate (npm, `install.project_lane` off): a lockfile whose critical finding made the project scan refuse every npm command in a session with no operator (exit 102), the command that would remove it included, no longer traps agents into editing lockfiles by hand. A lockfile-only `npm install` or `npm update` (`--package-lock-only` on the command line, read so by npm) is judged on the lockfile it would write, before anything is written: every source the arguments, the manifest and the lockfile name is a registry package (`safe-core project-admit`, before the projection and on its result), and the project is not a workspace root; the npm that projects is 12 or later (older npm runs a git dependency's preparation scripts during resolution despite `--ignore-scripts`); the root lockfile itself carries the critical (a scan of the root files alone); it is projected in a scratch copy as dedupe and prune are (same configuration guards, scripts off) with git off (`--git=/bin/false --allow-git=none`, as the project lane runs npm), after npm, asked `npm prefix` with the command's own arguments in the copy, names the copy; the projected lockfile is scanned afresh (`--no-cache`) and must carry no critical finding in npm dependencies (nor unattributed), with osv-scanner having read it, npm's audit run at its root (its own rows counted too) and complete coverage; every artifact it introduces passes the ordinary audit. The judged `package.json` and `package-lock.json` are then published by `safe-core project-bind --files-only` (refused when a project file changed meanwhile); npm does not run in the project, nothing is installed and no script runs. A result that still carries a critical keeps the 102 refusal; the operator's terminal keeps its prompt; `npm ci`, a plain install, the install-test families, `--prefix`, workspaces, a shrinkwrap and `mise exec` keep today's behaviour. The agent contract names the route (ticket 2479).
- Audit: a machine whose host word starts with a dash (a configured `host` in `machines.json`, or a `--machine` name taken as the host) is refused with one line where the machine is resolved (`machine-audit`, `ioc`, `diff`, `setup`), before `ssh` or `scp` starts; `ssh` would have read it as an option (`-oProxyCommand=<program>` starts that program). `ssh` and `scp` also get the host after an end-of-options marker (ticket 2107).
- Runner: the post-sandbox SBOM is made with `mktemp` under safe's own scratch (`<cache root>/tmp`), removed on every exit path, instead of a fixed name in `/tmp` derived from the container id that another process could place first; a suite lint holds that no program names a fixed file in a shared temporary directory (ticket 2106).
- Signed export: an install receipt whose `verdict` is not a string (a list such as `["GO"]`) is no longer selected as an install allowance; the verdict is compared for equality with each exportable verdict (`IN(...)`) instead of a jq `index` sub-list search. A follower already skipped such an allowance by name and kept the good entries of the same statement; that is now held by a case (ticket 2130).
- Audit & lane: `install.cooldown_days` is read one way by the auditor and the project lane (`safe_cooldown_policy_read`, identical in both, drift-guarded), before any arithmetic: a JSON number by value (`36500.0` is 36500, `4e3` is 4000), a digit string as decimal (`"08"` is 8, no longer an arithmetic error). A value above 36500 days (19 digits included, which the auditor's shell arithmetic wrapped into a disabled or arbitrary cooldown) is a configuration error naming the key: `safe audit package-audit` exits 30 and decides nothing (the gate refuses 100), the lane refuses 100 as before. Note: a whole number written with a decimal point or an exponent (`2.0`, `1e0`) was read as the default 3 by the auditor and is now read by value, as the lane already read it (ticket 1681).
- Audit: the scan cache key hashes `setup.cfg` and `setup.py` at each project root: pip-audit resolves a pyproject's dynamic dependencies from them, so a change there alone no longer replays a stale pip-audit verdict (ticket 313).
- Install gate: the project scan's coverage line is decided from each scanner's status, the producer's rule, never from its note: a scanner whose status is not `ok` (on an ecosystem audit row, nor `covered`) is named with its status word (`safe install: scanner coverage: osv-scanner partial, syft unavailable; that coverage is missing — safe doctor`), a tool the scan went without under `--allow-missing-tools` included; a coverage section that cannot be read is said as unknown. The line replaces `scanner failure (...)`; the install still proceeds (ticket 1695).

- Project lane (npm): the tree verifier no longer refuses an ordinary front-end project for the packages npm leaves out together with a platform-excluded optional package (`@emnapi/core`, `@emnapi/runtime`, `@napi-rs/wasm-runtime`, `tslib`, ... below `@rolldown/binding-wasm32-wasi`; `node_modules/@emnapi/core: missing`, exit 100) (ticket 2296). It now proves their absence from the judged lockfile alone, as npm's optional set: the entries a stated platform excludes are the seeds; the set is what only they need (every package with a non-optional edge to a member joins, unless that reaches the root or a workspace member; then what no package outside the set depends on). An absent entry is excused only when it is in the set and carries `optional: true`; a present one is verified as before. The platform must be stated, as before. Limit kept as a refusal: an optional package npm drops because its `engines` reject the running Node or npm stays `missing`.

- Project lane: the operator's `[y]`/`[a]` answer for a dependency the command did not name (an introduced adverse advisory, a cooldown wait) is recorded after a verified publication as a closure confirmation (`safe audit record-installed --verdict CLOSURE_TTY_OVERRIDE`, operator terminal only; `closure_confirmed` in `install-known.json`: the advisory identifiers shown, at most 64, and whether the wait was answered; default registry, bundled members under their covering artifact). The prompt says so before the question and a line after the publication says what was recorded, or that it could not be and the answer stays local (ticket 1711). `safe run host-allow export --sign` carries the records as `closure_allowances` (only while `install.project_lane` is on; an entry that is not exactly what `record-installed` writes is skipped with one line); `follow` validates them strictly and keeps them in the follower's ledger per origin, bound to the signer (`closure_allowances`; never re-exported, never an install allowance, never exit 21). A follower's project lane clears exactly the listed advisories and the wait of that exact version, never a Socket outcome, a blocking advisory, malice, a blocklist hit, missing evidence or a package the command names. `lane-revoke` keeps a local record while the operator's own approval still clears the artifact. Followers of 1.77.0 and older ignore the new member. A closure record is held to ONE definition of what `record-installed` writes, used by its merge, by the export and by the removal and held identical by `tests/contract/drift.sh` (it accepts only what the writer can produce: the advisories sorted with none repeated, two dates that exist); a malformed earlier entry is replaced by the answer alone, never promoted; duplicates of an artifact in a statement are read before any other check and drop every entry of it; no byte of a malformed entry reaches the terminal (entries are named by position, store keys are redacted or only counted); the package-name grammar of a closure record is ASCII on the Go and jq sides (one shared table); without the Socket document, which names the command's roots, the core clears nothing for a followed closure confirmation and writes no closure record. New suite `tests/install/project_lane_closure_records.sh`, including the chain from the origin's prompt to the follower's unattended install.

- Audit & gates: npm workspace members whose `package.json` has no lockfile beside it are now reported as `status: "covered"` (with fixed note `covered by the workspace root's lockfile` and a `covered_by` field naming the enclosing root relative to the scanned tree) instead of a false `npm-audit: unsupported` coverage gap when an enclosing npm lockfile (version 2 or 3) inside the scanned tree lists the member's exact case-sensitive relative path (with a `node_modules/*` `link` entry resolving to it, no symbolic links on the path, manifest, or lockfile), the member's manifest dependencies (`dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`, bundled dependencies, and matching `name` when both declare one) are held in step by that lockfile entry, every dependency the member declares (the four dependency maps; a peer only when `peerDependenciesMeta` does not mark it optional) has a resolved record in that lockfile, found as Node resolves (`<member>/node_modules/<name>`, each ancestor directory's, then the root's; the first key present decides and must be a version with no `link` member or `false`, or a `link: true` to a local record that is not itself a link and not under a `node_modules`), the root's own `.npmrc` names no workspace, and the enclosing root's own `npm-audit` row is `ok` (ticket 2132). A member whose declared dependency the lockfile does not resolve stays `unsupported` with the fixed note `workspace member declares a dependency the workspace root's lockfile does not resolve: these npm dependencies are not audited`. A project `.npmrc` beside the root lockfile can make the root's audit read some workspaces only (`workspace`, `workspaces`, `include-workspace-root`): when that file is not a regular readable file, or a line of it holds the word `workspace`, a backslash or a `$` before its first `=`, every member stays `unsupported` with the fixed note `workspace root npm configuration may select workspaces, so its audit may not read this member: these npm dependencies are not audited`. The check covers the member's own declared dependencies only: the dependencies of those records are not walked (a lockfile that omits a transitive record is audited as written, for a member as for the root), and it does not test that the resolved version satisfies the declared spec. Apart from those three workspace settings, what the root's `npm audit` reads is decided by the project's own npm configuration for a member exactly as for the root's own dependencies (a `.npmrc` that omits development dependencies or names another registry narrows both the same way).
  When a listed member's manifest is out of step with the root lockfile or the root's `npm-audit` row did not return `ok`, the member stays `unsupported` with a fixed note (no repository path in any note); non-members, unlisted members, v1/unreadable lockfiles, prefix/case/symlink lookalikes, standalone member scans, and pnpm/yarn/bun workspaces keep `unsupported` as before. Each enclosing lockfile and candidate member manifest is read once per scan. `covered` rows stay excluded from `audit_totals`, are grouped cleanly in `safe audit`'s summary, are cacheable (`scan_cache_key` also hashes file kind and, under `--filter-private-npm`, the on-disk root lockfile alongside its filtered copy), and are treated as non-gaps by the npm project lane (`safe-core project-scan-summary` stops printing false `scanner coverage: npm-audit unsupported; that coverage is missing` lines on covered workspaces), by `safe install --project` (no false `not run: npm-audit`), and by today's live `npm dedupe`/`npm prune` lockdiff preflight when `install.project_lane` is off (turning a false exit-100 `projected dependency scanner failure (npm-audit)` refusal on covered workspaces into a pass). Because the key gains each evidence file's kind, a scan result cached by an earlier release is not reused: the first scan of a project after the upgrade runs in full.

- Project lane: `safe_gate_lane_clean` no longer replaces ordinary package names (`basic`, `token`, `bearer`, `jsonwebtoken`, `csrf-token`, `secret-stack`, `password-prompt`, `apikey`, `@scope/token`) or their trailing versions, peer package names, or manifest/tree error reasons with `***`, except where the credential-shape limit applies: after a bare lower-case scheme word or a package-shaped name, a word of 16 characters or more with both a letter and a digit (such as a long version `1.2.3-beta.123456` or a long lower-case package name with digits `longpackage1234567`), or any word with an upper-case letter, is still printed as `***` (ticket 1694).
  The redaction stage moved from bash/sed into Go as `safe-core lane-redact` (`internal/laneredact`), operating on raw bytes without Unicode case folding so invalid UTF-8 passes through unchanged outside redacted values; every redaction rule runs in linear time in the length of the line. The five core rules keep their `origin/main` order — headers ending in `authorization` with any prefix and no exception, space-separated scheme words (`bearer`/`basic`/`token`), URL userinfo, URL query/fragment (fixing the `[?\#]` backslash bug), and `key=value`/`key: value` settings — followed by two additive rules for quoted JSON/JS/YAML credential keys and credential-carrying CLI options with separate-word values (`--_auth`, `--_authToken`, `--_password`, `--//host/:_authToken`, `--otp`, etc.). Key-shaped names hide any value; only package-shaped names (all-lower-case keyword preceded by a lower-case letter or digit, or `-`, `.`, `/` after a lower-case letter or digit) and bare lower-case scheme words restrict hiding to values containing a credential-shaped run (6+ chars with an upper-case letter, or 16+ chars with both a letter and a digit). `safe_gate_lane_clean` keeps `safe_gate_lane_clean_controls` in bash and fails closed with a fixed breakage notice pointing to `rerun install.sh` whenever `safe-core` cannot run, exits non-zero, or does not write exactly one non-empty record terminated by a single newline.
  Control-character and one-line cleaning (`safe_gate_lane_clean_controls`) is used only at the four call sites whose tokens are already constrained to a character set (`SAFE_GATE_NOPT_UNSTABLE[0]` and post-`clear` bound `name@version` labels); uncontrolled text (including revoke and cooldown report lines) stays on `safe_gate_lane_clean`.
- Gate: hold the operator's npm script policy on `rebuild`, `edit`, `link`, `patch`, `uninstall`, and `audit` (with their aliases, camel-case spellings, and abbreviations) and gate npm's script-approval commands (`install-scripts`, `approve-scripts`, `deny-scripts`) (ticket 1693).
  When the operator's own npm configuration (user/global files, queried from an empty scratch directory of the gate's own with `HOME` set to the record's home and without caller `npm_config_*`, `PREFIX`, `DESTDIR`, or `NODE_OPTIONS`) sets `ignore-scripts=true` — or when a `false` answer cannot be established independently of the session because a `builtin`, `user`, or `global` file listed by `npm config list` or named by `userconfig`/`globalconfig` in the JSON answer interpolates an environment variable other than `HOME` (`${HOME}` / `${HOME?}`) or holds a backslash escape that npm could decode into one (any backslash other than `\\`, `\n`, `\r`, `\t`, `\"`, `\/`, `\b`, `\f`, `\;`, `\#`; npm reads a quoted `\u0024{NAME}` as `${NAME}`), a `userconfig` entry appears anywhere in the listing, or the configuration cannot be verified — those commands run with `npm_config_ignore_scripts=true` in the delegate environment (with a notice naming the file and the two ways out, never a line or value; nothing is added when the operator's value is `false` or absent and no inspected file interpolates) — holding the policy above project `.npmrc`, `userconfig=`, `--userconfig`, `--prefix`, `-C`, `PREFIX`/`DESTDIR` global files, and `package.json#allowScripts` by construction. Widening `npm_config_*` script-policy environment variables are removed with a notice naming the operator's lane; a caller's narrowing values (`npm_config_ignore_scripts=true`, `npm_config_dangerously_allow_all_scripts=false`, `npm_config_strict_allow_scripts=true`) are kept in their canonical lower-case underscore spelling on both these verbs and gated installs (winning over a conflicting widening spelling). A script-policy option on the command line (every spelling of `allow-scripts`, `strict-allow-scripts`, and `dangerously-allow-all-scripts`, and `ignore-scripts` when false, resolved through npm's nopt option reader for every dash count, negation chain, separated value, and abbreviation before `--`, also closing `-ignore-scripts=false`, `--no-ignore-s`, and odd `--no-` chains on gated installs; `--ignore-scripts` passes) or a script-approval write (`install-scripts approve|deny|prune` without `--dry-run`, `approve-scripts` without `--allow-scripts-pending`, `deny-scripts`, or unknown subcommands) requires deliberate confirmation at an operator terminal (`/dev/tty`, never `--yes`; exit 102 unattended, exit 100 on decline); plain commands and read-only listings (`install-scripts ls|list`, `approve-scripts --allow-scripts-pending`, `install-scripts prune --dry-run`) pass through unchanged. `scripts-allow` grants remain global-only.
- Project lane (npm): confirmed and tolerated install receipts survive later decisions cleared by the operator's own authority (ticket 2116).
  Until now every decision with an introduced adverse advisory, an adverse Socket outcome or a cooldown wait unconditionally revoked the artifact's receipt even when the operator's own local approval or standing tolerance cleared it, dropping the allowance from the next signed export after a later unattended run, `--dry-run`, `--package-lock-only` or unnamed re-introduction. Now the decision says of each such artifact whether the operator's own authority on this machine clears it (`own_cleared`: true only when every adverse signal on that exact artifact and on the bytes it covers is an adverse advisory, an adverse Socket outcome or a cooldown wait that the local exact approval or a standing tolerance clears; judged for the one artifact, so a sibling version of the same package that nothing clears stops the command without counting against the approved version; never true with malice, a blocking advisory, a signal nothing clears or one only a followed authority clears) and `safe audit lane-revoke` (still remove-only) keeps operator-decision receipts (`WARN_TTY_OVERRIDE`, `GO_SOCKET_DECLINED`, `GO_PENDING_CONFIRMED`, `WARN_TOLERATED`) when `own_cleared` is true while always removing clean `GO` receipts (read by the timeout fallback as clean evidence), `GO_PENDING_SOCKET`, followed verdicts and unknown verdicts. Also: a named root whose Socket reading was `rate_limited` or `unavailable` and passed on a command override (not a standing tolerance) no longer produces a confirmed record even when another adverse class on the same root was confirmed in the same command.
- Project lane (npm): workspace roots (`package.json` `workspaces` array or `{"packages":[...]}` object) are now covered behind `install.project_lane` (ticket 1654). Commands run from the workspace root with `-w`/`--workspace`, `--workspaces`/`--ws`, `--no-workspaces`, `--include-workspace-root`/`--iwr`, and `--no-include-workspace-root`/`--no-iwr`; `-w` matches exact member names, clean relative member paths, or members one segment below a parent directory (glob/escape characters, absolute paths, and `..` refuse). Running from a member of a workspace root above the project (walking to `/` without consulting `.git`) refuses naming the root and `-w <member>` (a project the root does not select is served, ticket 2123), `-ws` refuses naming `--ws` or `--workspaces`, `npm update --save`/`-S` in a workspace refuses naming cross-workspace manifest rewrites, and workspace selections from `npm_config_*` or `.npmrc` refuse before npm runs. Candidate member manifests are snapshotted without following links (`safe-core project-workspaces`, bounded by 20,000 dirs / depth 16 / 512 members / 16 MiB per manifest) and resolved by npm's own `@npmcli/map-workspaces` via the lane probe (distinguishing project errors like `EDUPLICATEWORKSPACE` / `EWORKSPACESCONFIG` / `EJSONPARSE` from probe failures). Resolved member paths follow one ASCII character rule (`ValidWorkspaceRel`); every member manifest is admitted with structured `file`/`route` fields (`directories.bin` and invalid `bin` paths including any `..` segment as written refuse), committed member manifests are verified segment-by-segment in `HEAD`, projection changes outside the manifests permitted by the verb and selection refuse, and `project-bind` / `project-tree` / `project-scripts` verify and publish the root and per-member `node_modules` trees together (staging non-published 0-byte stubs for validated live member `bin` files without changing live file permissions). Selection carries to projection on every verb and to frozen materialisation on `ci` only (other verbs materialise the full judged lockfile; use `npm ci -w <member>` for a partial tree). Dropped members that satisfy `ValidWorkspaceRel` and still hold a `node_modules/` are named once on stderr, left untouched, and not verified; old lockfile link targets outside `ValidWorkspaceRel` are withheld from admission so the baseline refuses rather than silently dropping them. Named-package Socket ties and `present_direct` checks resolve `<member>/node_modules/<name>` first, else hoisted `node_modules/<name>`, never another member's tree.
- Project lane (`install.project_lane`): trusted private npm origins (ticket 1653). `safe-core` now reads the private-registry stores directly from the installation's roots record (failing closed 100 on unreadable stores or a malformed `follow.signers` setting before npm runs); project `.npmrc` admits `@scope:registry` mapped to a registered canonical origin while keeping default `registry` public; a new `registries` mode in the lane's Node probe reads npm's `@npmcli/config` across snapshot, projection, and frozen runs with inline credentials stripped inside Node; ruling a43 blocks (104) before projection when any registered scope is unmapped or mismapped; registered private namespaces are appended to `--min-release-age-exclude` and asserted back; private artifacts (and bundled members they cover) never enter public advisory, Socket, publish-time, or post-publication scan requests (`safe audit repo-audit` gains `--filter-private-npm`, filtering npm lockfile/manifest inputs through `safe-core project-filter-lockfile` for `osv-scanner`, `npm audit`, and staged `syft`/`grype` inputs while still scanning and reporting every other ecosystem in the project, recording `private_npm_filter` in the scan document and lane report, and failing closed on filter errors; the filter covers every npm lockfile `npm audit` reads in a project root, a symbolic link or a file the project's `.safe-audit` ignores included, and a namespace answer of another shape fails the scan); private-origin violations block (104, `private_origin` malice) before anything is written with a per-command typed override at an operator terminal warning that no public evidence is read; conflicting trusted origins or bundled private packages stop as `private_origin_review` (102 unattended, `[y/N]` once at an operator terminal); trusted private artifacts log `ALLOWED_VIA_PRIVATE_REGISTRY` and a `private_registry` JSONL event after verified publication and record host-only entries in the report document. Also updates stale project-lane outcome texts that still referenced the now-landed operator-terminal and overrides tickets.
- Project lane (npm): standalone projects (declaring no `workspaces` of their own) kept under an ancestor npm workspace root outside its `workspaces` patterns are now served as their own projects behind `install.project_lane` (ticket 2123). When an ancestor `package.json` exists (walking to `/` without consulting `.git`), `safe-core project-workspaces --ancestor` and npm's `@npmcli/map-workspaces` resolve every ancestor workspace root's members while skipping ancestor shapes npm itself ignores (dangling symlink, directory, special file, `EACCES`/`EPERM`, non-JSON, non-object JSON, falsy `workspaces`); projects without an ancestor `package.json` take the pure-bash fast path with zero extra processes. Resolved members still refuse naming the nearest matching workspace root and `-w <member>` (even with `--no-workspaces`/`--workspaces=false`); unverifiable ancestors (symlink to regular file, UTF-8 BOM, malformed truthy `workspaces`, discovery cap exceeded, or `@npmcli/map-workspaces` failure) refuse accurately without falsely claiming the ancestor is a workspace root. For served standalone projects under any ancestor `package.json`, the lane pins every npm invocation whose cwd lies under the project's ancestors (frozen config probe, frozen `ci --dry-run`, projection, and `project-bind` `npm ci`) with CLI `--no-workspaces`, verifies `workspaces == false` in the frozen config probe (allowing only `"workspaces"` in config-parity diff while pinned) and `workspaces` in `safe_gate_lane_capability`, and preserves the invariant that no pinned npm invocation reifies onto an existing `node_modules`. A nested workspace root (own manifest declares `workspaces`) keeps the conservative rule (`--strict-ancestor`): plain non-workspace ancestors skip, ancestor workspace roots refuse naming the outer root (and `-w <member>` when a member), and unreadable/symlink/malformed ancestors refuse naming `<ancestor>/package.json`. The gate's listing keeps what it saw of each ancestor entry and `safe-core project-workspaces` names the shape it read (`skipped`); an entry the two do not see alike (listed and gone, a link whose target is away, no longer regular or readable) refuses for a project and for a workspace root alike, with a line that says what changed and a way out that is to retry: it is never read as "declares no workspaces". A directory that can be searched and not opened refuses without claiming a change. The content is read once; a regular `package.json` that appears or is rewritten above the project while the command runs is not held (ticket 2134).
- Install gate (`package-audit --gate install`): confirmed and tolerated install receipts survive later checks cleared by the operator's own authority, matching the project lane's rule (ticket 2126).
  Until now an unattended install that passed on an operator's local approval (exit 22, `ALLOWED_VIA_LOCAL_APPROVAL`) first revoked the confirmation's receipt on an adverse `WARN` — and a clean `GO` or pending-Socket (`GO_PENDING_SOCKET`) check overwrote the confirmation's receipt before a later adverse check revoked the `GO` — dropping the allowance from the origin's next signed export while the origin kept letting the artifact pass. Now both `safe audit package-audit --gate install` and `safe audit lane-revoke` share one decision-receipt predicate (`WARN_TTY_OVERRIDE`, `GO_SOCKET_DECLINED`, `GO_PENDING_CONFIRMED`, `WARN_TOLERATED`, matched strictly with `IN` on exact ecosystem, name, version and source). Before deciding an arm, `package-audit --gate install` marks the slot protected when the check resolved one version, is not `BLOCK`ed, passed the blocklist, has the operator's own local authority standing (local approval or a local non-followed `host-allow` pin on the default source), and holds one of those four decision receipts: adverse `WARN` revocation and every non-terminal slot writer (`GO`, `GO_PENDING_SOCKET`, `WARN_TOLERATED`, and the receipt writes of followed passes — while keeping their audit-log events, stderr lines and exits 16/21) leave a protected receipt untouched. Clean `GO` receipts (the only receipts the timeout fallback reads), `GO_PENDING_SOCKET`, followed verdicts and unknown/malformed verdicts are still removed on adverse evidence; every `BLOCK` (including an advisory-only `BLOCK` that passes locally on an approval), an unreadable blocklist, the operator's own authority gone (neither a matching local approval nor a matching local non-followed `host-allow` pin on the default source), another source or version, or a followed-only pass without local authority still removes or replaces the receipt. Passing runs promoted to exit 22 from 10, 17 or 20 no longer print refusal or terminal-confirm hints (`host-allow add`, `operator review required`, recorded-block notice) before `ALLOWED_VIA_LOCAL_APPROVAL`; refusals (10, 20, 11, 12, non-reusable 15 and 17) and audit-infrastructure recovery lines on 11/12 are unchanged. Cost: while a confirmation's receipt is protected, a clean check of that exact artifact records no `GO`, so the timeout fallback does not serve that artifact (it still reads `GO` only). Limit: no confirmation receipt is ever written without an operator terminal, so a confirmation's receipt already removed (lost before this change, cleared by a blocking advisory that later stops blocking, removed by an unreadable blocklist, or evicted by another version of the same package in the single `.packages` slot per `ecosystem:name`) is not written again; the origin keeps passing on its approval without prompting.

## 1.77.0 - 2026-12-02

- Upgrading to this release (ticket 1682, the four parts below): what an operator has to know before the first command.
  - A machine whose layout was given by a variable (`SAFE_CONFIG_DIR`, `SAFE_DATA_DIR`, `SAFE_BIN_DIR` and the others, or a `HOME` that is not the account's) is refused until `install.sh` has been re-run at a terminal with the layout as arguments (`--config-dir`, `--data-dir`, `--bin-dir`, ...): the roots are one record beside the dispatcher.
  - What safe takes from the environment is the short list in `share/env.list` (`safe doctor` shows which of its names are set). Any other `SAFE_*` name changes nothing and is named on one line; a proxy and a certificate bundle are the configuration keys `install.network.proxy`, `install.network.no_proxy` and `install.network.ca_file`.
  - A Socket token exported in the environment is ignored: the credential is the operator's, the vault mapping read by the credential helper or `socket login`. A machine whose only Socket credential was an exported token loses authenticated scores until its operator stores the credential one of the two ways.
  - A deadline variable can lengthen its deadline, never shorten it: a shorter value is dropped with one line that says so.

- Gate: where safe keeps its configuration, stores, receipts, logs, caches and state is one record beside the dispatcher, and no environment variable, `HOME` or `XDG_*` variable names it (ticket 1682, B2).
  Until now `SAFE_CONFIG_DIR=<dir> safe ...` (and `SAFE_RUN_CONFIG_DIR`, `SAFE_DATA_DIR`, `SAFE_AUDIT_*_DIR`, `SAFE_BIN_DIR`, `SAFE_AUDIT_SOCKET_CACHE_DIR`, `SAFE_RUN_SEED_DIR`, ...) or a `HOME` that a project
  file could set decided which host-allow, scripts-allow, blocklist and follow ledger the gate read; the blessing token `SAFE_RUN_TRUST_OVERRIDE`, the canonical-versus-redirected comparison and the
  blocklist union for a redirect existed to defend that, and are gone with it (one root, nothing to bless). `install.sh` writes the record `safe-roots` (`~/.local/bin/safe-roots` on a default machine:
  `home`, `config`, `data`, `bin`, `completions`, `cache`, `zshrc`) from the passwd home of the user who runs it, and `safe`, `safe-run`, `safe-audit` and `safe-core` each read the record beside their
  own resolved location. A machine installed by an earlier release changes nothing: the default record names today's directories and no store is moved, copied or removed. A record that is missing
  (an installed layout), unreadable, malformed, a symbolic link or that names a relative path refuses 100 on one line; a program never falls back to another location. A development checkout with no
  record keeps its roots in `.safe-dev-roots` inside the checkout (git-ignored), never in your home.
  **What you see.** A variable that used to name a root or a component and is still set gets ONE stderr line from the dispatcher, before anything else, naming every such variable and what replaces it
  (`SAFE_AUDIT_SOCKET_CACHE_DIR` -> the configuration key `install.socket.cache_dir`; the roots -> the installer's arguments); `HOME` and `XDG_*` get none. A value equal to the record's still earns the
  line. `safe status`, `safe doctor` and `safe doctor --json` print the roots, say when they are not the defaults of the passwd home, show the Socket cache directory in use and where it comes from,
  and list the ignored variables (`doctor --json`: new keys `roots` and `ignored_variables`; no key renamed or removed).
  **What the installer does now.** `install.sh` and `uninstall.sh` take another layout as ARGUMENTS (`--home-dir`, `--bin-dir`, `--config-dir`, `--data-dir`, `--completions-dir`, `--cache-dir`, `--zshrc`,
  `--agent-skill-dir`) and read none of `SAFE_BIN_DIR`, `SAFE_CONFIG_DIR`, `SAFE_DATA_DIR`, `SAFE_RUN_*_DIR`, `SAFE_AUDIT_*_DIR`, `SAFE_ZSH_COMPLETION_DIR`, `SAFE_ZSHRC`,
  `XDG_CONFIG_HOME` or `HOME` (`SAFE_AGENT_SKILL_DIRS` is gone too; it follows the rule below): a root variable that is set and equal to what it chooses has no effect (this is what the release updater of earlier releases passes), one that differs is refused on one
  line naming the variable, both values and the arguments, and a `HOME` that is not the passwd home is refused unless `--home-dir` names the home. A `config`, `data` or `cache` root that is `/`, the home, an ancestor of the home, or is or contains another root is refused (the installer before it writes, the uninstaller before `--all` or `--purge` removes); `--purge` of roots that are not the defaults takes a typed confirmation that lists what it removes; a record that is there and cannot be read is never a fallback to the defaults. Changing the roots of an installation that is there
  (a record naming other roots, or a dispatcher with no record while the arguments are not the passwd home's defaults) needs a typed confirmation at an operator terminal that names the old and the
  new roots (exit 102 anywhere else); nothing is moved. `--print-record` prints the record and writes nothing. The record is written before the programs and removed last. The files safe generates
  (`install-wrappers.zsh`, the completion) carry absolute paths; the systemd units keep `%h` for the default roots and name absolute paths otherwise, and the units go under `<home>/.config/systemd/user`
  (`XDG_CONFIG_HOME` is not read); for a home that is not the passwd home the installer never calls the service manager.
  **What a relocated machine must do.** A machine whose roots were relocated by exporting `SAFE_CONFIG_DIR` (or its siblings) at install time is refused by the first release that carries B2 until the
  operator re-runs the installer with arguments at a terminal (`./install.sh --config-dir <dir> --data-dir <dir> --bin-dir <dir> ...`): the release updater of earlier releases passes the variables it read, they
  differ from the defaults, and the installer says so on one line with the way out. From then on `safe release follow` hands the record's roots to the installer of each verified release as arguments,
  installs into, and probes, the directory the running dispatcher is in. If you exported `SAFE_AUDIT_SOCKET_CACHE_DIR` in your shell profile to share the Socket cache between machines, set
  `install.socket.cache_dir` in `<config>/run/config.json` first (a leading `~/` is the record's home), or the machine goes back to a local cache.
  Also: `SAFE_RUN_SEED_DIR` is removed (a store was seeded from a directory the caller named); `GNUPGHOME`'s default for the release updater is `<home>/.gnupg` of the record (the keyring the signature is verified
  against is a staging one holding only keys exported by pinned fingerprint, as before); the scanners' probe directories and the exports under `~/Sync/state` follow the record's home, and the
  Go core reads the record beside it (the standing decision store and `tools-scan`), not `HOME`.
  **Also in this release.** A relative `install.socket.cache_dir` is refused (it would be the caller's current directory, where an entry written by hand in a project could decide a verdict): the default under the cache
  root applies and `status`, `doctor` and `doctor --json` (`roots.socket_cache.origin`) say so. The four readers of the record (the three programs and the core) refuse a record with a carriage return, a
  record that is not a regular file (checked before it is opened), and one larger than 4096 bytes. The installer prepares the upgrade before it replaces the first file (the core is built into a staging file,
  every file is staged beside its destination) and then replaces the record, the library, the programs and the dispatcher by renames back to back, so a failed build leaves the installation whole; the library
  called by a dispatcher of an earlier release that read no record refuses on one line (100, "safe is being upgraded"). `uninstall.sh --all` and `--purge` and `install.sh` refuse a config, data or cache root that
  is `/`, the home, an ancestor of the home, or is or contains another root, and `--all` or `--purge` over roots that are not the defaults asks for a typed phrase listing what it removes (102 without an operator terminal); a record that is there and cannot be read
  is never a fallback to the defaults. The installer writes only a record its readers accept (checked before anything is replaced). In the upgrade window the library refuses (100, one line) when its roots are unset, empty or exported by the caller, because a dispatcher of an earlier release assigns none. `release follow`'s printed operator override carries the record's roots when they are not the defaults.
- Gate: the programs run under a PATH of their own, and a program a caller puts first on PATH is no longer one of the tools of the gate (ticket 1682, B1). A `timeout`,
  `jq`, `sed`, `curl` or `git` placed first on `PATH` by a project file or a shell profile could replace the tool the gate runs (a `timeout` shim bypassed the
  audit; a `socket` or an `osv-scanner` could answer for the check). Now `safe`, `safe-run` and `safe-audit` assign `PATH=/usr/bin:/bin` before their first external command
  and keep the caller's PATH aside for what is the caller's own. `share/tools.list` (installed as `~/.local/bin/safe-tools.list`) is the one list: **plain** tools (`jq`, `timeout`,
  `curl`, `podman`, `python3`, …) come from `/usr/bin` and `/bin` only, and a missing one refuses 100 naming the tool, the two directories and the package (`install.sh` checks the
  list before it installs); the **package managers** a gate fronts and **node** beside npm are the caller's own and are found on the caller's PATH, and run with it;
  the **scanners** (`socket`, `osv-scanner`, `syft`, `grype`, `govulncheck`, `cargo-audit`, `pip-audit`) are found in the tool cache, then the install directories, and never on the
  caller's PATH. A machine whose scanner was found only through the caller's PATH no longer finds it: the scan says it is missing as before, and `safe doctor` / `safe status` name a
  scanner that is on the caller's PATH and not found by a scan; to have a scan find it, install it in a directory the gate looks in (`/usr/bin`, `/bin`, the install directories, the probe directories). Detection, and every other shell the auditor starts on this machine, no longer runs in a login shell: it started the profile of whatever `HOME` named (a repository's environment file can set it), after the gate had judged the command. The cost: a scanner that only a login profile put on the PATH is no longer seen by detection, and `safe audit setup` does not record it. Move it into `~/.local/bin`, `~/.cargo/bin`, `~/go/bin`, `~/.npm-global/bin`, mise's shims directory or a system directory (`/usr/bin`); `safe doctor` and `safe status` name it meanwhile, while it is on the PATH of the shell that runs them.
  `safe status` prints the tools line, `safe doctor` the path each tool resolved to, and `safe doctor --json` a `tools` object (name, class, path, package, present) for each tool.
  Deadlines are accepted from 5 to 99999 seconds (the scanner adapter's in milliseconds, from 5000 to 25000, the range it runs in: it capped a larger value silently); a value
  outside gives the default and one line on stderr. What an operator now reads: a missing plain tool refuses 100 with `safe: BLOCKED — <tool> is missing: safe looks for its tools only in
  /usr/bin and /bin; install <fedora package> (Debian: <debian package>), then retry; details: safe doctor` (it named the tool itself, `install mkdir`, for thirty coreutils tools);
  `install.sh` refuses only for a tool the gate cannot start without and warns, naming the feature, for one a feature needs (it refused the whole install for a missing `podman`,
  `gpg`, `systemctl` or `ps`); `safe status`, `safe doctor`, `safe doctor --json`, `safe audit tools-report` and `--version` work with a plain tool missing and say which (one stderr line),
  except `jq`, `mkdir`, `basename`, `touch`, `cat` (the rows the list marks `needs`: the reports cannot be made without them) and `readlink` (which locates the program's own siblings) (the refusal, one line, no output before it; a missing `dirname` or `readlink` used to end every command with bash's own 127); the JSON rows carry `package_debian`, `when` and `needed_by`; `doctor --json` no longer probes `python` and `shasum`
  (`dependencies.verify.python` and `.shasum` are gone; `zsh` is a row of the list). A mise wrapper runs no command by name before it hands over (a `readlink` placed first on
  the caller's PATH decided which program ran as `safe-run`).
- Gate: safe's programs start under a system bash with `-p`, and the environment cannot change what that is (ticket 1682, B1). Until now a caller could
  switch the audit off through the shell itself: `BASH_ENV` naming a file that defines a function `timeout`, an exported function of that name,
  `SHELLOPTS=noexec` (the gate exited 0 and audited nothing), or a `bash` placed first on `PATH` all changed the gate; `SHELLOPTS=xtrace` printed a
  3,600-line trace of it. `install.sh` now writes `#!/usr/bin/bash -p` (the first bash in `/usr/bin`, then `/bin`) as the first line of `safe`, `safe-run`,
  `safe-audit` and every wrapper, and refuses, installing nothing, when neither exists. Each shell the programs start themselves for a command string is `"$BASH" --norc --noprofile -p -c` (the release updater starts the installer, a script, as `"$BASH" --norc --noprofile -p install.sh`): `-p` alone does not stop a `bash -c` that takes bash's remote-shell path (stdin a socket, or `SSH_CLIENT` set) from sourcing `$HOME/.bashrc`.
  A reinstall rewrites the lines; nothing else changes for you.
- Gate: no directory of programs comes from the caller's environment (ticket 1682, B1). `SAFE_AUDIT_SCANNER_DIR=<dir> npm install` made a `grype` placed in `<dir>` run as the project
  scan's scanner (the variable was looked in first, put on the `PATH` of a remote scan, and handed to the remote copy as a variable): it is read by no program now, and the remote
  copy gets its scanner directory as an argument of its invocation. `safe-run`'s scanner lookup uses the operator's own home (the passwd entry), like the auditor's, and not `HOME`.
  If you exported `SAFE_AUDIT_SCANNER_DIR` to point a scan at a scanner, install it where `safe audit setup` looks instead.
- Auditor: no value is put unquoted into text that a shell reads (ticket 1682, B1). `safe audit ioc` took its search root from `SAFE_AUDIT_IOC_ROOT` (then `SAFE_AUDIT_REMOTE_ROOT`) and put it unquoted into the command
  strings it hands to a shell: `SAFE_AUDIT_IOC_ROOT='<dir>; <command>; #'` ran the command (on `main` too). The root is a quoted word now, like every other value of those strings (the IOC values, the scanner
  paths, the remote paths); with no root named it is still the home of the user the shell runs as.
- Auditor: a scanner (osv-scanner, syft, grype, govulncheck, cargo-audit, pip-audit) is started with the probe directories first, the system directories next and the caller's `PATH` last (ticket 1682, B1). It
  was started with the caller's first, so that a scanner that is a version manager's shim resolved, through safe's own mise wrapper, to the first `mise` on the caller's `PATH`, and `pip-audit` ran under it.
  A package manager and a project's own tool keep the caller's `PATH` first.
- Installer: `install.sh` and `uninstall.sh` start protected: their first line is the absolute `#!/usr/bin/bash -p`, so `./install.sh` imports no exported function and ignores `SHELLOPTS` and `BASH_ENV`; started any
  other way (`bash install.sh`) they start themselves again under `/usr/bin/bash --norc --noprofile -p` before they do anything (a `BASH_ENV` file that already ran cannot be undone: run `./install.sh`; the documents and the
  updater's override line say so). They also run under `/usr/bin:/bin` like the three programs (ticket 1682, B1). A `tail`, an `install` or a `jq` first on the `PATH` of the session that ran them could decide the text of the
  gate they wrote. The plain tools they run are rows of `share/tools.list` (`ln`, `touch`, `install` and `env` become `start` rows), `uninstall.sh` checks them before it removes anything, and the caller's `PATH` is read only
  to find the Go toolchain, which runs with it. Nothing changes for a machine whose Go is behind a version manager's shim.

- Gate: safe's own components come from where the installer put them, and the environment does not choose them (ticket 1682, part A). One variable
  used to switch the audit off: `SAFE_AUDIT_BIN=/bin/true npm install -g <blocked package>` exited 0 with no audit (so did `SAFE_AUDIT_PATH`,
  `SAFE_GATE_AUDIT_BIN`, `SAFE_GATE_LIB` naming a file that defines the gate's entry, a directory holding a `gate-lib.sh` named by `SAFE_CONFIG_DIR`, a
  `safe` ahead on `PATH`; and `SAFE_AUDIT_PATH` through `safe install --host`), and a project's own configuration (a trusted `mise` `[env]`) can carry such a variable into the shell of whoever works in the
  repository. Now the dispatcher, the library, the auditor, the runner and the core are found from the resolved location of the program that needs
  them (`readlink -f`), and nothing else names them: `SAFE_AUDIT_BIN`, `SAFE_AUDIT_PATH`, `SAFE_GATE_AUDIT_BIN`, `SAFE_GATE_LIB`, `SAFE_CORE_BIN` and
  `SAFE_RUN_PATH` select nothing and are not read; no directory under `HOME` or `SAFE_CONFIG_DIR` is searched for the library; no component is looked up on
  `PATH`. `install.sh` now lays the gate library beside the dispatcher (`~/.local/bin/safe-gate-lib.sh`, written before the dispatcher; the copy earlier
  releases kept under `~/.config/safe/gate-lib.sh` is removed once the new dispatcher is installed), writes the wrappers with the absolute path of the
  dispatcher (`exec /…/bin/safe gate npm -- "$@"`, never the name `safe`; a wrapper already installed runs the new dispatcher at its next call, which finds its
  library beside itself), and renders the Bun scanner adapter, beside the dispatcher, with the absolute path of the installed auditor; the agent contract moves beside the dispatcher too
  (`~/.local/bin/safe-agent-contract.json`; `safe explain` no longer reads `SAFE_AGENT_CONTRACT` or the configuration root, so a project file cannot hand an
  agent a doctored statement of the gate; the adapter and the contract copies earlier releases kept under `~/.config/safe` are removed, like the library's,
  once the new dispatcher is installed: until then an earlier dispatcher still serves commands and finds them only there). Over an
  existing installation three files move, from `~/.config/safe` to `~/.local/bin`: `gate-lib.sh`, `scanner.mjs`, `agent-contract.json`, now written beside the dispatcher as `safe-gate-lib.sh`, `safe-scanner.mjs`, `safe-agent-contract.json` — the names carry safe's own, since `~/.local/bin` is shared with everything else you install. In the contract,
  the exit-127 note and `no_partial_load` now say what a wrapper does when its dispatcher is missing (127, the shell's own line naming it) or not
  executable (126). The gate's own state (`SAFE_GATE_*`,
  `SAFE_REUSE_*`, `SAFE_INSTALL_*`) is assigned by the gate: what a process inherited under those names is dropped at the dispatcher's start (an inherited
  `SAFE_REUSE_STAGING` was a path removed at exit; an empty `SAFE_GATE_AUDIT_BIN` was "no auditor installed, skipping"). A development checkout runs its own
  `bin/safe`, which finds `lib/gate-lib.sh` and its siblings in `bin/` (the core is built there: `go build -o bin/safe-core ./cmd/safe-core`); it can no
  longer point an installed `safe` at another auditor. The suites no longer name a component by a variable: one helper (`safe_test_layout`,
  `tests/lib/safe-core.sh`) lays out copies of the components with the fixtures beside them; `tests/contract/gate_components.sh` holds it with a lint of the
  four programs and one case per bypass on a real installation. The directories of configuration and stores, the deadlines and the tools looked up on
  `PATH` are unchanged (part B of the ticket).
- Project lane (behind `install.project_lane`): a cache of the advisory reading (ticket 1671). The reader (`safe audit scanner-batch --evidence`,
  the evidence mode only; the mode today's gate uses is unchanged) keeps the classified reading of one advisory record, per advisory, the
  modification stamp the service gave with the membership answer, and the package, in the lane's state directory (`advisory-records/`, the
  checks of the publish-time store, one writer: two new core commands, `project-advisory-get` and `project-advisory-put`). Which advisories
  each identity carries is still asked of the service on every command (a known-malware record or a new advisory is seen by the next command),
  now in calls of up to 1,000 identities (it was 100), and the blocklist is read once for all names instead of name by name (the per-name
  reading still decides every name found). A reading is trusted for one day at most, never when dated in the future; 10,000 entries at most; a
  failed, malformed or unclassifiable record stores nothing; without the state-directory argument the gate now passes, there is no cache. The
  gate names nothing of the cache (lane lint R14). Review round 1: no bulk value is a process argument in the evidence mode (a request of 1,000 long
  names lost its whole reading, and the base failed at 2,500 identities); the gate binds the reader to the core it verified; every stamp seen for an advisory
  (batch and pages) stays until the cache decides; a `withdrawn` that is not a timestamp is a malformed record; a stamp is one structured value from the key
  asked to the key stored; the store, its two commands and the reader's reading of the answer are strict (new `project-advisory-check`); the writer makes
  room before it writes and removes only its own leftovers.
  Review round 2: a withdrawal date must convert back to the text it was given (29 February 2025 withdrew an advisory); the request goes from stdin to a
  file and no document of the mode rests in a variable, every local is `local +x` (a caller's export no longer fills the environment), a name over 214
  characters or a version over 256 is malformed input; a stamp that could not be noted leaves the cache alone for the command; one writer at a time on the
  store (a lock), room for the NEW keys only; stamps are counted in bytes on both sides and a key the store cannot hold is left out of the question; the
  check command refuses two revisions of one advisory and reads its request under its bound. `lane_instrument` of the install suite copies the library as a directory of its own.

- Project lane (behind `install.project_lane`): the lane and the real auditor (ticket 1884). The gate required of the Socket cache reader's and the Socket
  roots reader's answer a member (`untied`) that the real reader never writes, so with the real auditor every lane command whose graph held a public
  identity ended 102 ("the Socket cache could not be read"); every suite drove the lane with a stand-in that wrote the member. The gate no longer requires
  it (the operands the gate could not tie are its own statement, not the reader's). A joint contract suite (`tests/contract/lane_auditor.sh`) runs every
  entry of the auditor the lane calls, for real and in an isolated home, and gives its answer to the gate's own consumer; the members and types of each
  answer are defined once (`tests/lib/lane_auditor_shapes.json`) and the stand-ins of the install suite and of the live binding suite are held to the
  same definition (the live stand-in lacked `cve_scan`). A live scenario runs the real auditor end to end.
  Review round 1: the definition of the answers is no longer written by hand: the suite computes it from the real answers (fixtures that fill every
  array) and generates `tests/lib/lane_auditor_shapes.json`; each case gives the real answer to the gate's real consumer and asserts an outcome that
  depends on its content; the writers are called as the gate calls them; the live scenario builds its environment from nothing, with no `socket`
  program reachable (the machine's own is never run), stdin closed and a home per case; the final answer of the Socket reader and the rows it wrote on
  the way must agree or the root is unavailable; the audit a host-allow grant runs joins the list; the scan's `unsupported` status is named by the
  summary; the gate no longer sends `untied` to the reader.
  Review round 2: every request the lane sends (the cache alone, which is what `npm ci` asks; the named roots; the consent re-read) is built and
  read by one function the lane and the suite both call, goes to the real reader and on to the gate's consumer and the decision (a reader that loses
  `cache_gap` when no root is asked now fails a named case); a stand-in is held by what it does to the consumer (the same documents, decision, exit and
  line as the real entry for each situation it scripts), the shape comparison being a first net that reads each row; `LANE_SHAPES_UPDATE=1` shows the
  change, writes nothing when a case failed and always ends the run red; the approval and grant writers are reached with the variables the lane binds
  and asserted by their own refusal lines; the no-Socket premise reads the directories the reader falls back to, the login shell's PATH and an
  unreadable cache; the document of the roots refuses an untied statement that is missing or empty and reads no more rows than were asked; every case
  of the suite stands alone. Live scenario I2 asserts what the lane owes on every npm line (npm 12 breaks its explanation over two lines).
- Gate: what a program of safe takes from its caller's environment is a short list, and nothing else of that environment changes what the gate checks, what it scans, which program answers for a check or what a tool of the gate loads (ticket 1682, B3).
  Until now a `.jq` in the home a caller named (a syntax error turned a BLOCK, 104, into "safe audit failed with exit 3", 100), a `.curlrc` or `https_proxy` (the advisory, registry and KEV queries went through the caller's proxy), a git configuration that starts a program, a Python or Node start-up variable, a certificate-bundle name, the shell's own variables (`BASH_COMPAT`, `FUNCNEST`, ...), a `TMPDIR` that does not exist (a BLOCK read as a WARN with the host-allow hint) and about thirty `SAFE_*` names (`SAFE_AUDIT_SCAN_MODE=deps`, `SAFE_AUDIT_CISA_KEV_URL`, `SAFE_AUDIT_SOCKET_CONSENT`, `SAFE_AUDIT_RESULT_OUT`, ...) could change an outcome.
  `safe`, `safe-run` (under every runner name) and `safe-audit` now start by keeping the caller's environment aside and building the one their tools run in: their own `PATH`, `HOME=/dev/null`, a scratch directory of safe's own under the cache root, the C locale. Every exported variable that is not on `share/env.list` (installed as `safe-env.list`; `safe doctor` shows which of its names are set) is removed from the process; the package manager the command asked for, and the programs of safe a program starts, get the caller's environment back (the delegate exactly as it came: `HOME`, `TMPDIR`, a name that is not an identifier included).
  **What you see.** A `SAFE_*` name that is not on the list and is set earns the one `safe: ignoring ...` line from the dispatcher (now every such name, with what replaces the ones that had a use; `SAFE_TEST_*` is reserved for the harness and is silent), and so do a proxy or certificate name (`HTTPS_PROXY`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, ...: they are the configuration keys `install.network.proxy`, `install.network.no_proxy` and `install.network.ca_file` now) and `AUBE_SECURITY_SCANNER` (the scanner adapter beside safe is always the delegate's scanner when it is installed; with none installed your value is left). Removed, with their replacement: `SAFE_AUDIT_SCAN_MODE` (`--deps-only`/`--full`), `SAFE_AUDIT_SCAN_NO_CACHE` (`--no-cache`), `SAFE_AUDIT_ALLOW_MISSING_TOOLS` (`--allow-missing-tools`), `SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS` and `SAFE_AUDIT_GRYPE_DB_MAX_AGE_DAYS` (constants, 24 h and 7 days), `SAFE_AUDIT_CISA_KEV_URL` and `SAFE_AUDIT_LOCAL_MACHINE` (constants), `SAFE_AUDIT_IOC_ROOT` and `SAFE_AUDIT_REMOTE_ROOT` (`safe audit ioc --root DIR`), `SAFE_AUDIT_SETUP_VALIDATE_PATH` (`safe audit setup --validate-path DIR`), `SAFE_AUDIT_DEFAULT_SCAN_ROOT`, `SAFE_REPO_DIR` (`report-fp` writes into the checkout safe runs from, or the one the release-follow record names), `GNUPGHOME` (the operator's keyring is `<home>/.gnupg` of the record), `SAFE_VERSION`, `SAFE_DIR`, `SAFE_CALLER_PATH`. The channels between safe's programs are arguments now: `SAFE_AUDIT_RESULT_OUT` is `--result-out`, `SAFE_AUDIT_ARTIFACT_LOCKFILE` is `--artifact-lockfile`, `SAFE_AUDIT_SOCKET_CONSENT` is `--socket-consent` (only the gate passes it, after the operator's yes; it grants only that one Socket check), `SAFE_AUDIT_NO_INIT` and `SAFE_RUN_NO_INIT` are `--no-init`, `SAFE_RUN_RUNNER_ARGV0` is `--runner-name`, `SAFE_GATE_TTY_MIRROR` is read from the parent process (a gate nested under a delegate mirrors again). A harness that exports one of these now sees the ignored-variable line and no effect.
  A result file that cannot be created in the scratch directory is audit-infrastructure breakage (the gate refuses 100 "failed with exit 3 (fail closed)"), never a BLOCK read as a WARN with the host-allow hint.
  **What it does not hold.** A variable that makes the dynamic loader inject code into every process (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`) acts before the first line of any program of safe, and an exported shell function is imported by a shell one of safe's tools starts: neither can be closed from the inside. The contract (`safe explain`) says so, and `safe doctor` and `safe doctor --json` (`environment.unheld`) show them when the session has them. `doctor --json` also gains `environment.list` and `environment.set` (additions only).
  **The scanners run under the operator's home.** A tool of the probed class (the scanners, the Socket tool, the credential helper) runs under the operator's own home, the record's, through one function in the auditor (`safe_probed_run`) and in the runner (the post-sandbox scan): a version manager behind a scanner's shim keeps its trust state in the home, and a toolchain its caches, and under the home that holds nothing they printed nothing or could not build. The package managers the auditor starts for a project (`npm audit`, `composer audit`, `cargo audit`) and the operator's own update command of `safe vendor update` get the caller's environment as it came; every other tool keeps the home that holds nothing. The remote audit's `ssh` and `scp` run under the record's home and take the caller's `SSH_AUTH_SOCK`, which is on the list for them alone.
  **`doctor --json`.** `components` shows the record the installer wrote (`present`, `readable`, `schema`, `components`); podman's version is probed as the runner runs it (the record's home), so `dependencies.sandbox.podman.version` is kept.
  **A caller can lengthen a deadline, never shorten it.** The six deadlines of the list (`SAFE_AUDIT_SOCKET_TIMEOUT`, `SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT`, `SAFE_AUDIT_SSH_CONNECT_TIMEOUT`, `SAFE_INSTALL_TIMEOUT_SECONDS`, `SAFE_HOST_ALLOW_REVIEW_TIMEOUT`, `SAFE_RUN_PREFLIGHT_TIMEOUT`) now have a floor, the value safe uses when the name is not set (15, 90, 10, 730 s for the audit's leash, 90, 90): a shorter value is dropped with one line that says so. A shorter deadline made the evidence time out, and where an infrastructure cause is tolerated an outage is a pass. The budgets the gate computes for each audit reach the auditor as the arguments `--socket-budget` and `--fresh-budget` (the auditor applies the same floor to them: a caller who passes them to `safe-audit` directly can lengthen a deadline and nothing else, and a shorter value is dropped with one line). A harness that exports a shorter deadline now sees the line and the default; the tests lay their copies out with `safe_test_layout --floor N`, which lowers the floors in the copy.
  **The Socket credential is the operator's.** A `SOCKET_SECURITY_API_TOKEN` (or any other token name of the Socket tool: `SOCKET_CLI_API_TOKEN`, `SOCKET_CLI_API_KEY`, `SOCKET_SECURITY_API_KEY`, `SOCKET_API_TOKEN`, `SOCKET_API_KEY`) in the caller's environment is no longer honoured, and no `SOCKET_*` name (its API base URL, its proxy, its configuration) reaches the Socket tool: the credential is the vault mapping read by the credential helper, or the tool's own stored login, both under the record's home. The caller's token chose the account, so its quota and whether the call authenticates at all: an exhausted or invalid one turned the Socket evidence into an outage. The ignored-variable line names every `SOCKET_*` name the caller sets and says where the credential comes from. A machine whose only Socket credential was an exported token loses authenticated scores until its operator stores the credential one of the two ways (`socket login`, or the `bw-env` mapping). `doctor --json` keeps `environment.socket.token_env_set` (now true when the session holds one of the token names, read from the caller's copy) and adds `token_env_ignored` (always true); the wiring verdict of `safe doctor` no longer counts an exported token as wiring.
  **A dispatcher with no auditor beside it (ticket 1949).** `install.sh` now writes `safe-components` beside the roots record, in the same staged unit: `schema=1` and `components=` the programs the installation holds (`audit,run,wrappers`; a later partial run keeps what an earlier one recorded; `uninstall.sh` removes it). A dispatcher that finds no auditor reads it, and only then: a record that does not list `audit` (a wrappers-only installation, the operator's choice) keeps the notice "safe audit not installed, skipping pre-install check"; a record that lists it, or no record that can be read, is a broken installation and asks for a deliberate confirmation at the operator's terminal (102 anywhere else; exit 100 is unchanged). A machine installed by B2 has no record until its installer runs again: a missing auditor there is "broken", the answer for a machine that records no choice. A missing `safe-run` refuses 100 with the way out.
  **The installer's build.** `install.sh` no longer reads `GOCACHE`, `GOMODCACHE` or `GOPATH` (a build cache decides what the core is made of) nor the caller's `TMPDIR` for the core's build: the caches are under the record's home or `--go-cache-dir D` (new; the updater and the tests pass theirs), and the scratch is a directory made beside the programs.
  Tests: `safe_test_layout` gains `--strict-env`, `--seam NAME` and `--kev-url`; `tests/contract/env_lint.sh` (derived from the code) and `tests/contract/env_inherit.sh` hold the rule.
## 1.76.0 - 2026-11-28

- Project lane (behind `install.project_lane`): reports, third pass (ticket 1639, last). Nothing this ticket added can refuse a command: a
  `ci` entry count that cannot be read gives the line without its number. The facts that allow the document are set as soon as the decision
  is validated (a signal during the revocation step leaves a document); the command's status is settled when the document's writing starts
  and the process ends with the status the document holds, a later signal changing neither; a signal on a dry run after the decision is
  `interrupted`; a signal during the scan stops the scan and every process of it at once (the scan is recorded as not completed because it
  was interrupted); the deferral that protects the binder ends when the binder returns, so a signal during the scripts reading is not lost.
  The Socket scoring answer is recorded as given (a `n` was recorded as accepted). The document: a bundled member's row names the artifact
  that supplies its bytes, a waiver and a wait keep the advisories they remediate, the dropped artifacts are counted, a piece that could not
  be read is named (`pieces_unread`) and its count is null, not zero, a binder piece lost after a publication still gives a document, a
  cooldown reading that was not made is `skipped`, not judged and not missing (line and document). A scan result with no coverage section is
  unreadable coverage. A writer never removes its own file. The lane lint holds the finishing path to no early end before the document and to
  one start per caller. From the coordinator's verification: a signal that ends the command after a verified publication says so in one
  line (the command ended 130/143/129 with the judged tree in the project and nothing said); the writer of a command that ends on a signal
  noted during the scan is bounded to two seconds, as on the other signal path (it was thirty); and the gate refuses a clear decision that
  still carries a `skipped` publish time (the reading is neither a wait nor missing evidence in the decision, so nothing else would stop a
  path that acted on one).
- Project lane (behind `install.project_lane`): the report document (ticket 1639, 2/2; round two of the review). One document per
  command, written once by ONE path every end goes through (unlock, scan, document, scratch; a handled signal included, with the write
  bounded to two seconds and no scan), for every end at or after the decision, by `safe-core project-report write` (new; `check` is for
  the tests). Schema 1: typed values only, every string from a closed list or a grammar (what is outside is counted, never kept), no
  location, no free text. It names what was judged: the digests of the judged target and of the baseline (taken while the lane held
  them), the differential's identities (counts only for `ci`), each decision class, the cooldown's waits and waivers with their dates,
  the Socket outcome of each named root (a block is a block), the missing evidence per cause, the scripts of ONE reading, the answers
  by class. Its status is the command's public status; an end that reads as a pass exists only with status 0 (a dry run that ends in a
  refusal is `refused`). The gate no longer makes or names the reports directory: an unusable one gates nothing (a clean install still
  exits 0 with one line, a refusal keeps its status and last line); the writer establishes its directories (0700, no link under the data
  root) and writes `<data>/project-lane/reports/<key>/<time to the microsecond>-<pid>-<random>.json`, 0600, synced and renamed; names sort
  in the order of the writes, the last 50 per project are kept (own files only, never through a link); past 8 MiB the document is not
  written and one line says so; every failure to write (a missing writer, an unreadable decision piece included) is one line and
  changes no status. Lane lint R12/R13 now hold the whole file: the reports directory is named nowhere in the gate, the writer is started
  once, the scan and the writer are called only from the finishing path.
- Project lane (behind `install.project_lane`): the whole-project scan becomes a report (ticket 1639, rule 5 of the differential
  ruling). After a verified publication (lockfile-only included), once the project's lock is released, the lane runs the scan of the
  project under one deadline that reaches its children and prints at most three lines: the ecosystems with a critical finding (npm
  included, with the count) and the findings it could not attribute to an ecosystem of its known set; the scanners that gave less than
  their whole coverage by the producer's own rule (a status that is not `ok`: `partial`, `skipped`, `unavailable`, `error`; no note is
  read; coverage that cannot be read is said as unreadable, never as zero gaps); a line when the lockfile the scan read is not the one
  this command published; or one fixed reason when it did not complete. Nothing it wrote is printed, a scanner an environment variable
  names is never run, and **the scan never changes the command's exit status**. It is not run after a refusal, a dry run, a signal or a
  hand-over to today's gate. `safe-core project-scan-summary` (new) reads the scan's result document under a bound. `ci` no longer says
  "N packages added" (it has no differential): it says the lockfile holds N entries and ci installs the ones npm selects; the
  publish-times line is printed when a reading failed, not when it was skipped because the command was already stopped.
- Project lane (behind `install.project_lane`): the lane runs no lifecycle script and says which ones it did not run (ticket 1638). A
  separate script step was tried on npm 11.20.0 and 12.2.1 and cannot be shown to run what today's policy runs, so none runs. After a
  verified publication one section says, from the judged lockfile and the published tree only (`safe-core project-scripts`, new), what
  is on disk and nothing about what npm would do with it: the packages the command put into the tree whose own files hold a
  `preinstall`, `install` or `postinstall` script or a `binding.gyp` file (a bundled member with its outermost host, introduced when
  that host is; "not declared by its lockfile entry" as a fact next to the package), the packages it could not read apart, one
  `npm rebuild` with the path of every listed package, and the one clause every measure agrees on (npm decides what it runs and can
  skip a script a lockfile entry does not declare); for a bare `install` and `ci` the project's own install-time scripts as one `npm
  run <event> --ignore-scripts` per defined event (measured to run the named event alone) and the project's own `binding.gyp` as a
  fact. The lines are held to a grammar token by token, anchored on the whole string, fail as a whole when one token is outside it, the
  document must be exactly one of this schema version, and they are printed as they are (the diagnostic cleaner turned `basic`, `token`,
  `bearer` followed by a path into `***`); an unreadable or oversized previous record, a reader that fails or prints nothing is said,
  with what failed. A dry run says what the lockfile declares, not what the command would introduce. A command that introduces
  nothing with scripts says nothing; at most 25 packages per list are listed. Live suites: `tests/live/project_lane_no_scripts.sh` (a
  local registry of marker fixtures, the lane's projection and binder, npm 11.20.0 and 12.2.1, every npm status checked, with the
  measures the report rests on) and scenario K of `tests/live/project_lane_binding.sh` (husky@4.3.8 through the real gate: the report,
  and no git hook written; no test runs a registry package's lifecycle scripts). The lane lint (R11) refuses an npm of the lane without
  `--ignore-scripts`, a bare `npm`, and script words outside the report's text function, which is held to being one jq program with one
  jq. The tree reader opens a manifest without blocking on a FIFO.
- Project lane, standing decision: the route's one deadline reaches a question in flight. No step of the route runs
  under `timeout`, which puts its command in a process group of its own: an npm started late would have outlived the
  deadline that stops the route's group, and written in a scratch directory already removed.
- Project lane (still behind `install.project_lane`): the standing decision per project. `safe run one-shot-project add|remove|list`
  turns the lane OFF for a project: a command npm will run on it goes to today's gate with the one-shot line before the lane looks at
  anything (`dedupe` and `prune` to the older differential path); no approval, receipt or baseline. The store is read and written only
  by `safe-core one-shot-store`, which checks the operator's terminal itself (a direct call from an agent session or without a
  terminal is 102 and touches nothing), on verified directories, as one strict bounded document, with a checked lock, a staged file
  created with its final mode, and "not recorded" told apart from "committed, durability uncertain"; an entry is the physical path
  with device and inode. The lane asks in two steps, before any lane-specific refusal: data alone (this directory or an ancestor is a pin; else no
  npm is run), then two read-only npm answers (`npm prefix` and `npm root`, the command's own arguments, put to the npm that will run in the environment
  its delegate gets, with npm's cache and logs directory pointed at a scratch directory of safe's own by the first arguments of the
  command line, the caller's files and environment untouched, the whole route under one deadline), honoured only when the root is exactly
  `<prefix>/node_modules` and the prefix is a pinned directory; not used under `mise exec`. The writer's only anchor is `HOME`. `list` creates
  nothing and exits 3 when the store cannot be trusted. A graph the lane cannot bind names this way out. Agent contract: an
  operator-only flow, relayed only when the operator asks for a standing decision.
- Project lane (still behind `install.project_lane`): the operator sends ONE command to the one-shot route. Every refusal of the
  lane records itself and returns, and the final line is printed once at the lane's top level, after the lock and scratch are freed. A
  refusal is confirmable only when its site gives it an explicit kind from a closed list (a command form, a project shape, an npm
  capability, a baseline from history, an ordinary npm setting) and it was raised before the first evidence reading; an input npm or Node
  would load at start-up, a storage destination, a link or special file where a regular one is needed, a live lockfile that is unsafe or
  not completely decoded, the lane's own safety and the reused guards never are. At the operator's terminal the lane asks once (a failed
  read is 102 and no answer; an agent session is never asked; asked whether or not the command is a dry run, since it writes nothing);
  yes ends the lane at once and today's gate runs the command exactly as with the switch off. `dedupe` and `prune` go to the older
  differential path, which refuses what it cannot judge and has no override of its own. A hand-over returns through the same non-zero
  path as a refusal. The core's lockfile admission reports every finding by code (an undecodable entry no longer hides an unsafe key).
  Agent contract: the agent rule and exit codes 100 and 102 describe the one-command confirmation, conditional on an eligible refusal and
  on `install.project_lane` being on. A graph the lane cannot bind has no confirmation for one command; its way out is the standing per-project decision. The structural lint reads shell commands, rejects a refusal in a pipeline, substitution or subshell, and
  keeps its known mutations as fixtures.

- Project lane (still behind `install.project_lane`): standing acceptances and install records, **no terminal prompt**. The
  decision takes the operator's standing acceptances (a local exact approval or pin, a followed grant, a followed install
  allowance, a followed advisory override with its signer, generation, ecosystem and source checks, the
  `install.auto_allow_tolerate` tolerance), read by safe's own read-only reader (`safe audit lane-acceptances`: the same
  functions as today's install gate, default registry host only) from the stores where the lane reads its switch, for the
  artifacts a first decision leaves outstanding. A local approval clears a blocking advisory; a followed install allowance does
  not; a followed override clears it only when it covers every blocking advisory under the bytes of the artifact (a bundled
  member's included); a tolerance clears a wait or a Socket warning only on an artifact with no affecting advisory; adverse
  advisories, waits and Socket outcomes on a named root are cleared by the authorities of today's adverse warning; nothing
  clears malice, an unbound graph or missing evidence. **The lane writes no record itself and takes no verdict from its
  caller.** After a verified, published tree (never for a refusal, a failed materialisation, `--dry-run` or
  `--package-lock-only`) it asks today's auditor to audit, by its ordinary path, each named root the decision left eligible
  and the tree holds; that audit records or does not by its own rules (clean receipts switched off, Socket not consulted, a
  tolerance, a followed authority), and the lane reports what the store holds. When the decision establishes adverse evidence
  on an artifact, the receipts of that identity and of the artifact whose bytes carry it are removed by a local operation that only
  removes (`safe audit lane-revoke`: it never audits and cannot create, promote or refresh a receipt; no limit on their
  number); the audits that can write run only after a verified publication, for the named roots the binder reports present in
  the tree it published (`verification.present_direct`), at most 16 per command, with the publish time required only when a
  cooldown is set. A followed override must cover every blocking advisory under the bytes once one is introduced; the tolerance
  is vetoed by an advisory on a bundled member; the report says whether the audit wrote, left unchanged or removed a receipt,
  and a block seen on a root just installed is a finding of its own.
  Nothing is recorded for a transitive package nobody named, nor for another authority's decision, so a follower never
  re-exports an authority. The operator-confirmed named root is the operator-terminal ticket's.

- Project lane (still behind `install.project_lane`): Socket on the named roots. The projected root is scored by Socket
  as today's per-root audit scores it (each named operand tied to its direct occurrence in the projected lockfile, so
  `pkg@1.0.0+build.1` scores `1.0.0`; an operand that cannot be tied is missing evidence): one call of the auditor
  installed beside safe's dispatcher in its evidence-only mode (`safe audit package-audit --evidence-only`; one
  process whatever the number of roots; never for a private-origin artifact), with the core installed beside it and
  the Socket tool from the operator's tool configuration, never `PATH`. The mode asks nothing and writes nothing, from
  a cold start (no registry, log, cache entry or audit-log event). The lane validates the answer (one consistent row
  per identity asked; anything else is missing evidence, 102) and bounds both calls with a deadline (expiry is 102; a
  block already established still decides). A result that is not clear is a new decision class after the cooldown's
  wait and before missing evidence, with today's exits and diagnoses: an adverse finding 100; a rate limit, a consent
  ask, a pending score or an unavailable audit infrastructure 102. A critical supply-chain-risk alert on a named root,
  or one already in Socket's cache for any public artifact of the target graph (bundled members included; each
  requested entry looked up on its own, a block kept whatever else fails), is malice (104); the rest of the graph is
  read from the cache alone and no call is made for it; an unreadable or future-dated entry is missing evidence
  (102). **There is no terminal prompt in this change:** the consent ask and the rate-limit approval are stops that
  name an action that works now (retry later, or run the same install with `install.project_lane` off), and the
  host-allow hint of the install gate does not clear a Socket result on the lane until the acceptances are wired. A
  command that does not complete records nothing. The normal paths of `package-audit` and the switch-off behaviour
  are unchanged. Second review: a named operand the projection cannot tie is a coverage gap (102), the reader's original
  bytes are validated (one document, no repeated member, the complete envelope; a malformed block row is a gap beside the
  whole ones), each evidence call owns a private temporary directory removed whatever ends it, cached blocks are judged
  even when the advisory reading failed, an inaccessible cache path is a gap (only ENOENT is absent), the mode is set by
  the parsed flag only, a batch keeps the roots it completed before a deadline and no reader runs without a deadline
  utility, and the credential helper is resolved from the operator's locations.

- Project lane (still behind `install.project_lane`): the cooldown. npm's release-age filter is on the command line of
  every npm run of the lane at `install.cooldown_days` (with the exact versions the command names excluded by name),
  and the configuration probe reads the window, the exclusions and the absence of a `before` date back (positively and
  typed), so no configuration can widen it. The decision is safe's own reading (`safe-core project-releases`): the
  publish time of every introduced registry version, from one complete answer of the bound registry (the full metadata
  document, for the package asked, listing the version; a version listed without a time is bounded by the document's
  last-modified time), read as a stream over a transport the caller does not steer, cached per exact version in the
  lane's own store under the checks of the recorded lockfiles; an introduced version younger than the cooldown is the
  Wait class (exit 100, naming the package, the version, its publish time and the instant it becomes installable,
  rounded up). Anything else that leaves a time unread is missing evidence (102), after what the evidence already
  establishes: a known block is decided (104) before any publish time is read. A named exact version is waived
  under `cooldown_security_fix=exempt` only when it replaces, at the same place in the graph, a baseline version that
  a removed advisory affects (and waits under `enforce`); another young version of the same name and a young entry
  of a lockfile on disk that is not the baseline wait; a version already in the baseline is not judged. The lane's
  advisory reader is the one beside safe's dispatcher, never one the caller names, and a withdrawn advisory is removed
  by it. `install.cooldown_days` is read by value (`4e3` is 4000; at most 36500, a value the lane cannot honour is a
  configuration error, never capped or wrapped). The lane's npm must define `min-release-age-exclude` (npm 11.17.0
  or later). A dated invocation (`npm_config_before`) is refused: the window outranks every `before`.

- **Fix: a bypass of the installed gate for npm `=`-form options.** npm's parser reads `--flag=value` as
  `--flag value`, and a Boolean-typed flag leaves a value other than `true`/`false` as a positional argument:
  `npm --json=install evil` runs `install evil`, `npm install --json=evil` installs `evil`, `npm exec
  --json=evil` fetches and runs it, and the short forms and clusters do the same. The gate skipped every
  `=` form as unambiguous and never audited the package (with `install.project_lane` on or off). The `npm`
  wrapper now applies one rule before any scanner reads the arguments: a value npm consumes goes on as before;
  one npm leaves as an argument, or re-reads as an option (`--tag=-g`), refuses (100, one line, write the option
  without the value); an option name the snapshot of npm's option types does not know is read both ways and
  goes on only when both readings give the same, ungated command. It covers abbreviated names, shorthands and
  clusters, `npm exec`/`x`, and the audit-only pass under `mise exec -- npm`. Global mode is read from the same
  reading (`-gf`, `--local false`, `--cache -g`). Found by the differential oracle against npm's own parser
  (`tests/live/npm_option_oracle.sh`): `npm exec --yes true evil` audited `true`; `npm install --filter
  evil` / `--@scope:registry http://…` skipped the package (options npm does not define are switches there);
  `-p` is `--parseable`, not `--package`, in `npm exec`; `npm exec --no-package=evil` fetched a package no
  scanner looked for (refused: `--no-` on an option that takes a value); `npm exec --package -- evil` made npm
  fetch the package `true` (refused). An option name the snapshot does not know is read both ways, so an
  unknown plain `--name=value` before a command the gate audits now refuses (scoped and nerf-darted keys such
  as `--@scope:registry=…` and `--//host/:_authToken=…` are not affected; the refusal's way out is the
  environment, `npm_config_<name>=<value>`, and the route's refusal of an unknown space-form flag says so for
  npm). A shorthand cluster that leaves a word over or gives one option another's flag as its value (`npm
  install -Cq evil` also installs a package named `warn`) is refused at the front door.
  Second review round: the front door reads the vector whenever an argument before the terminator starts with a
  dash; an option name is known only when exact, abbreviations and unknown names are read both ways (every
  combination up to four); literal values (`--color=always`) are read in nopt's order; a package selector or call
  string before the `exec` verb, a value of an interpreted option (`location`, `global`, `package`, `call`,
  `prefix`, `registry`, `workspace`) that is empty, padded, unlisted or missing, two disagreeing settings of
  global mode, a line break or padding in a package argument and a lone `-` all refuse. No refusal prints a
  value, every refusal is one line and its way out works. `safe install --host --manager npm` is covered by the
  gate's reading after its own extraction. The differential oracle now compares exact identities, the
  delegation, the scan decision and global mode, can fail (self-test), and fails when it evaluated fewer cases
  than it was given.
  Version-dependent options: the snapshot is a union over npm 8.1 to 12.2, and an option only some versions define
  is read differently by them (npm 8.1 and 10.9 install `evil` for `npm install --allow-git evil`; npm 11.20
  consumes it as the option's value). Such options, abbreviations of their names included, are now read under every
  combination of their readings (up to four; five refuse) and the command goes on only when every reading agrees on
  the command, the packages and global mode; the way out is the value attached (`--install-strategy=nested`). The
  space forms of the newer options (`--install-strategy nested`, `--cpu x64`, `--os linux`) therefore refuse; the `=`
  forms pass. An npm older than the oldest reference version (8.1.0) is outside what the snapshot can vouch for.
  Third round: `--location=global`, in any spelling, refuses on a gated command and never decides global mode (npm
  8.1.0 parses it and does not act on it; the way out is `-g`); a negated value option followed by a word
  (`--no-local-address 127.0.0.1 pkg`) refuses (the word before the option, or `--local-address=<value>`); the
  line-break, padding and lone-dash checks read only what a gate extractor reads (`npm exec -- node -e '<two
  lines>'` passes again); no refusal on the npm path prints a value, the exec auditor's attached call string
  included, and the printed ways out work. The differential oracle compares the audited identities as exact sets in
  both directions, requires zero delegations on a refusal, derives each reference's global mode from what that npm
  does, and fails when its corpus producer fails.
- Project lane: `npm ci`, `npm dedupe` and `npm prune` (still behind `install.project_lane`). `ci` has no
  projection: its plan is the lockfile on disk, checked against the manifest by npm's own frozen check (`npm
  ci --dry-run`; a lockfile out of step or missing is npm's own error, shown as npm's, with npm's status),
  judged against the baseline rules (a lockfile identical to the committed or a recorded one introduces
  nothing, so a fresh clone installs without stopping on the advisories its committed lockfile carries and
  the report lists them; any other lockfile is judged against the committed one), with malice read over the
  whole graph every time (blocklist, known-malware records), every entry bound, and one frozen `npm ci` in
  staging that replaces an existing tree. Its report says how many entries were checked for malice (it
  counts the target's distinct identities and says so when some were not read), which baseline was used and
  how many advisories are already present, by severity. `ci --package-lock-only` refuses as undefined;
  `--dry-run` decides and writes nothing. `dedupe` and `prune` take their plan from npm's own lockfile-only
  run in the scratch copy and are judged and bound the same way, in one process for the whole closure
  instead of one audit per introduced artifact. Nothing stands in for npm's own `dedupe`: a lockfile npm
  wrote is the plan; when it wrote none (no name is duplicated), the plan is the lockfile on disk, byte for
  byte, after npm's own frozen check, and a lockfile out of step refuses with npm's diagnostic and status.
  With no lockfile `dedupe` and `prune` refuse (npm would work from the installed tree, which the lane does
  not read), and `prune --package-lock-only` refuses. A lockfile entry the frozen install does not build is
  refused by the binder's verification before publication, with a way out. `ci`, `dedupe` and `prune` name
  no packages. A verb is the lane's only when the selected npm itself resolves the caller's first argument
  to it (its own `deref`, asked through one offline Node run): `npm clean`, `install-c` and ambiguous
  prefixes are left to npm, never run as `ci`; a token npm resolves to another command than safe's table
  does refuses; an option before the verb refuses before npm is asked (`npm --json=prefix de`: npm takes
  `prefix`). npm's own error (code and message, wherever they are in its output; no log noise or usage text)
  is shown, the final line is neutral about the cause and the exit status is npm's; the runs whose output
  the lane reads carry a fixed heading, no colour and a log level that shows errors (the selected npm must
  define them), and when no error line can be read the end of npm's output is shown and the final line says
  so. An established shape the lane cannot judge goes to today's gate for `ci` and refuses for `dedupe` and
  `prune`, which have no other gate; a global `dedupe`/`prune` is refused at the boundary the global rule
  uses. The older differential path stays reachable only with the switch off (its deletion is listed in the
  code for the cutover); the lane never calls it. Live: the lane's `dedupe` result is compared with npm's
  own `dedupe --dry-run`, `prune` drops the lockfile entries nothing needs, and a fresh clone's `ci`
  installs. The passing `ci` fixtures are graphs npm would build, checked with npm's offline modules where a
  node is at hand.
- Project lane routing (still behind `install.project_lane`). The lane runs in a subshell; its parent
  forwards a cancellation to it and waits for its terminal result, and otherwise acts only on its exit
  status (253 hands the command to today's gate). Nothing is assigned when the library is sourced and the
  lane's own variables never carry an export attribute, so with the switch absent or false (or on a
  hand-over) the delegate's environment is the caller's. A command the lane cannot judge is decided ONCE,
  after every check (the frozen probe and the platform selection included): an *established* project shape
  (every file the cause comes from committed at the head of the git work tree and unchanged: a recognised
  legacy lockfile, committed non-registry dependencies, a committed `.npmrc` outside the allow-list) goes
  to today's gate exactly as with the switch off after one `[lane: one-shot, <reason>]` line; the
  `install-test` families always do. Everything else refuses with the lane's line, naming the cause and
  the way out: a flag or environment setting (`PREFIX` and `DESTDIR`, which select where npm reads its
  configuration, refuse by name before the environment is replaced), any npm configuration the lane cannot
  carry (global mode included), an npm without the capabilities the lane needs (the refusal says the
  operator can put the project on the one-shot lane; the version manager's sources are no longer read), a
  failed guard or probe, an uncommitted or non-git shape, mixed causes, `npm ci`/`dedupe`/`prune`. A
  lockfile with any unsafe finding refuses whatever it declares: every reason of every entry is reported,
  a link is judged on the path it resolves to, and only a recognised legacy lockfile (version 1, or none
  declared with the legacy dependency map and no package map) takes the one-shot route; any other version
  refuses. A lockfile of version 2 or 3 with no package map is undecodable (102). Global mode is read from
  the arguments alone, in the plain form (`-g` or `--global`); no npm run decides the route, and any
  other spelling that selects or negates it refuses. `mise exec -- npm <lane command>` refuses with the way
  out (run npm in the project directory); non-lane inner commands are as before. Capability metadata that
  is malformed is a failed probe. No refusal suggests turning the lane off.
- Project lane baseline, closing reviews: safe records, per project path, the lockfiles it
  judged clear on complete evidence, each under its own digest, before the binder runs (full or
  files-only; a record that cannot be written refuses 102 and publishes nothing; at most 16 are
  kept, pruned best effort). A record is a baseline ONLY when the lockfile on disk is
  byte-identical to it: there is no fallback to "the most recent record" (a plan judged clear
  whose installation failed must not become the baseline of its own retry). The rule: the
  committed lockfile is read first (a present one must decode, else 102); the lockfile on disk
  equal to it is `committed`, equal to a trusted record `recorded`; otherwise the committed
  lockfile, else empty, and what the disk adds is introduced. A record that does not hash to its
  name or is not a private regular file is ignored and named. Also: the committed lockfile is
  read by a git that is probed to support `--no-lazy-fetch` (2.45.0 or newer; else 102), with
  the repository discovered once in one process and pinned, literal pathspecs, exactly one
  NUL-delimited entry of the path asked for, a raw tree reader that validates every entry and
  refuses a tree it did not read whole, reference absence decided by `git show-ref --exists` and
  the raw mode checked; the binder's own lockfile admission runs on the lockfile on disk before
  the projection; the private-store matcher (case-folded, for refusing only) is the same at every
  call site and every identity of the evidence request must have an exact version (checked as a
  whole string); a project path with a newline refuses; the report counts the entries added on
  disk that are still in the judged target. A successful publication needs an empty `retained`
  list and both files. The agent contract is unchanged.
- Project lane baseline (still behind `install.project_lane`): the lane no longer
  requires the lockfile on disk to be the committed one. The baseline is the lockfile
  committed at the head of the git work tree, or a lockfile safe itself judged clear and
  recorded (outside the project, under its digest); a lockfile on disk that is neither is
  judged against the committed one, else the most recent record, else an empty baseline, and
  its entries are introduced. Two commands in a row before a commit, a first install with no
  lockfile, a hand-edited lockfile and a project outside git now work; a committed lockfile
  that exists and cannot be read is missing evidence (102). `npm install|update
  --package-lock-only` publishes the judged files and installs nothing (`safe-core
  project-bind --files-only`, the same checks and atomic exchange without the staged tree).
  The report names the baseline used and how many lockfile entries added on disk were judged
  as introduced. New `safe-core project-baseline`. The live test runs two commands in a row
  and a lockfile-only command on the real npm.
- Project lane hardening, second part (still behind `install.project_lane`): the
  project's own `.npmrc` is read by safe as text, before any npm runs, against a
  short allow-list (`docs/configuration.md`); every npm command of the lane carries
  an explicit cache and log destination in safe's private directory and
  `--replace-registry-host=never`, and the operator's destinations in the
  environment may not point into the project; the selected npm's own definitions
  must define the options the lane relies on and its own parsers must agree with
  safe's admission (an npm that only echoes `allow-git` refuses; floor 11.12.1);
  the Node is the one beside the resolved npm's own launcher and `NODE_ENV` is
  carried; platform and omissions are computed once by the selected Node; the
  private check does not run its own npm and refuses a project that touches a
  registered namespace; consumed fields of every document are checked and a
  committed lockfile that cannot be parsed is missing evidence (102); one renderer
  cleans every child diagnostic; the signal handler is held until the binder's
  report is delivered; a known block outranks an unsupported dependency edge. The
  live test now asserts the ordered npm calls against the projection the gate made.
- Project lane hardening (still behind `install.project_lane`, off by default; with
  it off nothing changes): one Node and one npm for every phase, resolved once in
  the project's context and run directly with one allow-listed environment
  (documented in `docs/configuration.md`; a Node preload option refuses); admission
  by npm's own rules in Go (`safe-core project-admit`: arguments, manifest ranges,
  typed overrides, the lockfile's dependency edges, scopes and registries by parsed
  identity, the delegated npm's git options shown to work before projecting),
  checked against npm's classifier by `tests/live/npm_spec_oracle.sh`; nothing is
  written into the project before publication (npm's cache and logs, safe's
  storage, a special-file `.npmrc`, `git replace`); malformed output of every
  producer refuses and an unreadable committed graph is missing evidence (102); the
  platform selection comes from the selected Node runtime, exactly; everything npm
  and the binder print is cleaned at the lane's boundary and a signal to the shell
  is forwarded to the binder. The live test now makes the registry answer
  differently between projection and materialisation and fails a lane that
  resolves again.
- Project lane, first end-to-end pass for npm, behind the new `install.project_lane`
  switch (default off; with it off nothing changes). With it on, `npm install`
  (bare or exact `name@version` specs) and `npm update` in a project whose
  `package-lock.json` is the one committed at HEAD are judged on what they
  introduce and installed exactly as judged. The gate takes one exclusive lock on
  the project directory, works on one snapshot of the manifest, lockfile and
  `.npmrc`, admits sources before npm runs, projects in a scratch copy with one
  npm (the one the delegate would run, reached without re-entering the gate, with
  Node's start-up options removed and git disabled), decides with `project-diff`,
  `scanner-batch --evidence` (now also given every name of the target graph for the
  blocklist, and accepting an empty request) and `project-decide`, then hands the
  judged files to `safe-core project-bind` (staging, strict verification,
  publication: the project is untouched until the verified tree is published). A
  lane command reached in audit-only mode (`mise exec`) refuses; a command npm's
  effective configuration says is global is not the lane's. Refusals end on one
  sanitised line naming `[lane: project]`; what the binder left or retained is
  shown. No prompt, install record or script yet. The switch is read from the
  operator's canonical run configuration only; the lane's runner state is local to
  one invocation (an inherited `SAFE_GATE_LANE_*` value changes nothing, with the
  switch off or on); a private-registry refusal keeps its status and never
  prompts; a decision or bind document that is not whole and consistent is
  refused; a genuine global install goes to the older gate before the lane
  locks or refuses a terminator. Spec: Safe Lanes slice 1.
- Project-lane binding transaction, groundwork only: no installed gate calls it
  yet. `safe-core project-bind` (Linux) builds the judged tree in a private
  staging directory inside the project (frozen install as a child with a given
  environment; once it exits its process group is killed and waited for),
  verifies it against the judged lockfile and only then publishes it: the judged
  manifests and lockfile by atomic exchange (the displaced object inspected for
  bytes and permission bits, an edit that landed since exchanged back), then the
  tree by atomic exchange, then a last check of everything. It works relative to
  held directory descriptors and follows no symbolic link. There is no journal and
  no replay: every interruption of the process leaves the old tree, no tree
  (only when there was none) or the verified tree, and each file either the old
  or the judged bytes (not a power-loss guarantee); undo and cleanup never delete
  an object they cannot identify (it is retained, named in the document, and the
  staging directory is kept and marked so in safe's record); a leftover staging
  directory is removed by a later run only on a valid, not-kept record in safe's
  own state directory (`--state-dir`, private to the user), any other
  `.safe-bind-*` directory is left and named. It requires the caller's exclusive
  lock on the project directory and refuses a symbolic-link tree root,
  symbolic-link or set-id inputs, inputs that changed since they were judged, a
  tree root that appears during the run, lockfiles with links or escaping paths.
  An install that selects no tree publishes (no tree, or an empty one replacing
  an old one). It exits with its outcome (30 refused, 31 install failed, 32
  verification failed, 33 inputs changed, 34 interrupted, 35 publication failed,
  36 install unsettled: completion could not be established) and its document
  states its assumptions and limits (the install command is trusted, payload
  integrity rests on npm, a lockfile whose flags lie yields an incomplete tree
  and never a foreign or an extra package). `safe-core project-tree` is its
  strict verifier on its own: no symbolic link followed, hidden extras refused,
  `.bin` links required to be the text npm writes for a declared command,
  absence excused only on the lockfile's own flags and the platform (never below
  a present occurrence), npm's hidden lockfile compared strictly. Lockfiles,
  installed manifests and the hidden lockfile are read by exact, case-sensitive
  member names, in the judging core's loader too (every entry, the root
  included): a repeated member, a second spelling of a field that matters (such
  as a differently cased `Resolved` beside `resolved`), a null identity field or
  content after the document refuses; a byte-order mark and merge-conflict
  markers refuse too (compatibility limits). `project-decide` now exits with its
  outcome's status (0 clear, 100, 102 or 104) and reads the standing acceptances
  from a separate `--acceptances` document: the evidence document no longer
  carries an `acceptances` member (a document that does is refused), so nothing
  merges or re-encodes it.
- Project-lane judging core, groundwork only: no installed gate calls it yet and
  nothing about an install command changes. `safe-core` gains `project-graph`
  (an npm lockfile's artifact graph and whether safe can bind every artifact),
  `project-diff` (what a target lockfile introduces over a baseline, with the
  exact identities an advisory reading must cover) and `project-decide` (the
  decision report over two lockfiles and a strict, versioned evidence document:
  malice, blocking advisory, adverse advisory and missing evidence, with their
  precedence and standing acceptances). `safe audit scanner-batch --evidence`
  is the structured mode of the OSV batch path that feeds it: each validated
  answer and its coverage per exact identity, kept when a later chunk, page or
  detail fails (a page failure keeps the hits of the pages before it, one
  malformed result loses only itself, a repeated member is a gap); the plain
  batch output is unchanged. Binding judges the lockfile's resolved string as
  written, a bundled entry is bound only by a bound registry artifact that
  covers it and is keyed by it, and the core takes binding hosts and
  public-evidence hosts as two inputs; a bundled entry with a location of its
  own keeps its own source and key, and a standalone approval has no authority
  over bytes a covering artifact carries. Spec: Safe Lanes slice 1.

## 1.75.0 - 2026-11-18

- A project scan with no verdict is one terminus (operator ruling 2026-11-17).
  The install gates used to refuse only when `safe audit repo-audit` failed
  outright; a scan that exited 0 without a readable result document, or a gate
  with nowhere to write that document, warned and let the install through —
  for an agent too. All three now behave alike: the operator's terminal says
  the project was not audit-gated and proceeds, and a session with no operator
  is refused with exit 100 (`audit-infrastructure breakage, not a package
  finding`). `safe audit` also fails a scan whose result document it could not
  assemble, instead of exiting 0 with an empty one.
- Gate verb parsing sweep (six inbox findings):
  - `mise exec -- <tool> <verb>` classifies the inner command exactly as the
    direct gate does. The audit-only exec used to return where the direct
    gate delegates, so `mise exec node@X -- pnpm run check:docs` audited
    `check@docs` and `pnpm pack --pack-destination <dir>` audited `<dir>` as
    packages. Same for npm, yarn and bun inner commands.
  - `bun -e <code>`, `--eval <code>`, `-p <code>` and `--print <code>` take a
    separate value, like their `=` forms, instead of refusing.
  - `pkg@catalog:` / `pkg@catalog:<name>` on `pnpm` and `bun` resolve against
    the workspace catalog (`pnpm-workspace.yaml`, root `package.json`) and are
    audited as the version they name; an unreadable entry keeps the refusal.
  - uv's `--requirements` is handled wherever `-r` is (project scan, remote
    refusal, local-artifact route); `--constraints`, `--overrides` and
    `--build-constraints` join the constraint files. `--only-binary` /
    `--no-binary` take their value on pip and `uv pip install` (`:all:` is no
    longer read as a package) and stay switches on `uv tool install`/`run`.
  - pnpm verbs that run something (`exec`, `run`, `test`, `start`, bare
    `<script>`) can no longer install on their own: the gate sets
    `pnpm_config_verify_deps_before_run=warn` for the delegate (also behind
    `mise exec`) unless the command or environment already sets a
    non-installing value. An explicit installing value gates the verb as a
    project install, like `pnpm install`.
- safe now owns the `npx`, `bunx` and `uvx` runner links. `install.sh` creates
  them in `~/.local/bin` (ahead of mise shims), keeps or adopts a link that
  already points at `safe-run`, moves a uv-installed `uvx` aside like `uv`,
  and never overwrites another file. A bare `bunx` previously resolved through
  the mise shim to the raw bun binary, ungated. The mise wrapper now also
  routes a shim named `npx`, `bunx` or `uvx` to `safe-run`. `safe doctor`
  (`runner_links`) and `safe status` report what each runner resolves to on
  the host, flagging an ungated one; `uninstall.sh` removes only the links
  listed in `~/.config/safe/runner-links`.
- `safe audit` no longer hands jq unbounded data as an argument on two more
  report paths: the source-risk findings of a `--full`/source scan and the
  stderr of a failing `grype db status` now reach jq through a file, so a large
  project cannot hit the kernel's per-argument limit (128 KiB,
  `jq: Argument list too long`). The project-scan assembly itself was fixed in
  #198; behavior when a project audit fails for another reason is unchanged.
- Standalone `safe run host-allow add` / `update` show their audit warning and
  the flagged-package question (`add to host-allow anyway?`, the typed
  `--accept-block` confirmation, the update confirm) on the operator's terminal
  when a parent captures stderr: safe-run mirrors its stderr to `/dev/tty` at
  those entries and asks through `safe_gate_tty_printf` (operator ruling
  2026-11-02). The captured stream keeps the diagnostics, never the question;
  the agent-marker checks and the terminal predicate are unchanged. The two
  helpers join the byte-identity drift guard.

## 1.74.0 - 2026-11-17

- Agents hand the operator the original command to run at their terminal
  instead of relaying the `safe run host-allow add` hint (operator ruling
  2026-11-17): at a terminal safe re-runs the full audit and offers the
  override, while a host-allow grant tolerates the finding without it. The
  contract's rules, exit-code actions and harness snippet say so; the hint
  is relayed only when the operator asks for a standing grant.
- The agent skill keeps only what an agent acts on (rules, gate refusal
  codes, the commands it runs) and points to `safe explain --json` for the
  rest: 6.5 KB instead of 15 KB. Allow flows an agent runs carry
  `"agent": true` in the contract.

- Ship the agent skill with safe. `share/agent/skills/safe/SKILL.md` tells an
  AI coding agent how to read a refusal, hand the operator a command, use
  exact versions, the allow flows and worktree reuse; its contract sections
  are rendered from `docs/contract/agent-contract.json` (drift-guarded like
  `docs/agents.md`). Every install puts it in
  `~/.local/share/safe/skills/safe`; the new `install.sh --agent-skills`
  links it into `~/.claude/skills` and `~/.codex/skills` for each harness
  present, never over an entry it did not create. `safe release follow`
  repeats the flag; `uninstall.sh` removes the skill and only its own links.

## 1.73.0 - 2026-11-17

- A package manager's project gate weighs only its own ecosystem's critical
  findings (operator ruling 2026-11-17). `safe audit repo-audit` adds
  `audit_totals.by_ecosystem`, the same counts per ecosystem (osv, grype and
  the ecosystem audits; unattributed findings under `other`). npm, pnpm,
  yarn and bun gate on npm findings, composer on composer, pip and uv on
  python, cargo on rust, go on go — plus `other`. A `yarn install` in a
  Laravel project no longer stops on PHP advisories; they are named on
  stderr. A document without the breakdown, or whose breakdown does not add
  up, gates on the total.
- `yarn --version`, `yarn -v`, `yarn --help` and `yarn -h` pass through: a
  flag-only `yarn` with a version or help flag is not an install and no
  longer runs a project audit.

- Composer reuse no longer stops on different root autoload rules. The
  copied autoloader encodes the root project (its autoload rules, those of
  path-repository packages, and with `optimize-autoloader` a class map of
  the source branch's classes): project code, not a dependency, and stale
  even when the rules match. Every Composer reuse now ends with
  `next: composer dump-autoload` (required when the root rules differ),
  recorded in the receipt as `root_autoload` and `next_steps`. A path
  repository that holds another package in the target is still a gap.

- `safe install --reuse` covers Node projects (operator ruling 2026-11-17).
  A worktree's missing `node_modules/` is copied from another checkout of the
  same repository whose lockfiles are byte-identical, whatever manager
  installed it: npm (`package-lock.json`, `npm-shrinkwrap.json`), Yarn
  classic and Berry with `nodeLinker: node-modules` (`yarn.lock`), pnpm
  (`pnpm-lock.yaml`) and bun (`bun.lock`; `bun.lockb` is binary and is an
  operator decision). A new `safe-core node-tree` checks the installed tree
  against the lockfile from the `package.json` files on disk: a stale tree,
  a missing required package or a dangling workspace link is an evidence gap
  (102 unattended, operator decision at the terminal); optional and
  platform-conditional packages may be absent. Workspace `node_modules`
  directories and Yarn Berry's install state are carried; tool caches
  (`.cache`, `.vite`) are not. Root lifecycle scripts do not run and are
  named in the output. A project with both `vendor/` and `node_modules/` is
  reused in one run; an ecosystem already present in the target is left as
  it is. Yarn Plug'n'Play installs are refused with the install lane. The
  status is `reused-existing-node-modules`.
- Composer reuse no longer copies or baselines pest's
  `vendor/pestphp/pest/.temp` (code-coverage and test-result caches): a test
  run in the source checkout no longer reads as a changed tree at the next
  reuse. Baselines recorded with those files still match.

- The mise gate now models `mise use --tool-option` and `--postinstall`
  instead of refusing them as unrecognized flags. Option keys bind to the
  tool that follows them (mise's own attribution) and are classified like
  bracket and configured options: identity-neutral keys keep the audit,
  anything else takes the not-audit-gated notice path, and unattributable
  or malformed options fail closed. `allow_low_downloads` joins the
  neutral set on every surface — it lifts only the installer's own
  download-count reputation threshold, so the exact package still gets
  safe's audit. This unblocks the approval command mise itself prescribes
  for low-download tools (`mise use --tool-option
  allow_low_downloads=true <tool>@<version>`), previously unreachable
  through the gate.

- Gate prompts reach the operator when a parent captures output. The
  operator terminal is now stdin-is-a-terminal with no recognized agent
  session; stdout and stderr may be piped (for example a script running
  `uv sync` with `capture_output=True`). Prompts and the findings they ask
  about go to `/dev/tty` when stderr is captured, so the repo-audit
  critical override, WARN overrides and the other gate confirmations no
  longer end in an unanswerable `102`. In that mode the gate mirrors its
  stderr (audit reports, BLOCK/WARN explanations, refusals) and the
  repo-audit report to the terminal while the parent keeps its captured
  streams. `safe run host-allow add` and its other trust escalations use
  the same operator-terminal test, so the `[a]` grant works there too.
  Recognized agent sessions are now non-interactive on every gate prompt
  and trust escalation, even with a PTY.

## 1.72.0 - 2026-10-29

- Reuse local exact host-allow grants and source-bound operator install
  confirmations across installs and mise use, without duplicate terminal
  approval. Keep approval provenance operator-only, retain followed-grant
  revocation, and preserve malware, supply-chain and integrity blocking.

## 1.71.1 - 2026-10-28

- Remove the three-package limit for unattended install commands. Any number
  of exact pinned targets now reaches the normal audits and installer; audit
  refusals, operator-terminal consent and grant requirements remain active.

- Preserve large repository-audit findings, scanner records and scan deltas
  without passing bulk JSON through process arguments. Reports that exceed
  the operating system's argument-size limit now retain their complete
  evidence, counts and verdict instead of failing to produce a result.

## 1.71.0 - 2026-10-13

- Breaking: operator grants no longer carry a `reason` (operator ruling
  2026-10-13). `safe run host-allow add|update`, `scripts-allow add`,
  `block add` and `private-registry add` lose the `--reason` flag
  entirely; entries in `host-allow.json`, `scripts-allow.json`,
  `blocked.json` and `private-registries.json` no longer store the
  field, and signed host-allow/registry statements no longer carry it.
  install.sh strips the legacy key from existing stores (signed
  statement files are left untouched — re-sign exports after followers
  take this release, or pre-removal followers skip the entries).
  Readers ignore a legacy `reason`. Attribution remains the append-only
  audit log. `safe vendor update --reason` is unchanged (it annotates
  a one-off mutation, not a standing grant).

## 1.70.0 - 2026-10-13

- Policy: advisories below High severity no longer gate installs
  (operator ruling 2026-10-12). When every advisory affecting the
  resolved version is moderate or low — and none blocks via
  `install.block_severities` and none is a malware record — the
  verdict engine emits an `INFO (… all below high severity —
  informational, not gating: …)` OSV line naming them, records them
  in the receipt, and adds no WARN cause, so the install proceeds
  without a terminal confirmation (the Encre frozen-lockfile update
  refused at 102 solely for a Medium `devalue` advisory). The lane
  requires complete OSV data: a partial answer still WARNs. High
  stays an adverse WARN, critical/malware keep blocking, and an
  unreadable severity still WARNs; a present-but-unbandable CVSS v3
  vector now floors at high like v4, and `install.block_severities`
  values are spelling-normalized (`medium`/`Moderate` now mean
  `moderate`). The recorded install-known reasons say
  `osv_below_high_only` instead of claiming a clean OSV check, while
  the verdict token stays GO — evaluated-and-ruled-non-gating counts
  as GO evidence (stale fallback, followed allowances), unlike
  missing evidence (inbox 2026-10-12; review round 1).
- Fix: `pip install -r <file>` with any basename other than
  `requirements.txt` / `requirements-*.txt` (or spelled with a path)
  reached pip with no audit of the packages it names. Any `-r` file now
  routes through the project scan, and the named `-r`/`-c` files ride
  into the scan's pip-audit lane via the new `repo-audit
  --pip-requirement` flag (also part of the scan-cache evidence, and
  enough on its own to trigger the python ecosystem audit). A remote
  requirement file refuses with a download-locally recovery; a missing
  local file still delegates to pip's own error (inbox 2026-10-11).
- Fix: a bare-relative local wheel path (`pip install dist/x.whl`) was
  misparsed as an unresolved package name and refused; archive arguments
  (`.whl`, `.tar.gz`, `.tgz`, `.zip`) spelled as paths now take the same
  local-artifact route as the `./` spelling, for pip, `uv pip install`
  and `uv tool install`. Local-artifact installs also leave an
  `install:python | <path> | LOCAL_ARTIFACT` gate audit line with the
  resolved path and sha256, instead of only the generic delegation line
  (inbox 2026-10-10, both notes).
- Followed install allowances (operator ruling 2026-10-13: a follower
  installs what the origin allowed). The signed host-allow statement now
  also carries `install_allowances` — the exact versions safe allowed to
  install on the origin (clean GO, tolerated WARN, and operator-confirmed
  gate outcomes, which the gates now record through the new
  `safe audit record-installed` plumbing; default-registry-source entries
  only), derived from install-known at signing time. `host-allow follow`
  rewrites the ledger's per-origin `installed` identities from each
  verified statement, bound to its signer. A follower installs such an
  exact version unattended as gate exit 21
  (`ALLOWED_VIA_FOLLOWED_INSTALL`, `INSTALL_UNATTENDED_FOLLOWED_INSTALL`
  in the `safe install` lane) in place of a fresh-release consent ask, a
  pending Socket score, a tolerated pass, or a WARN on that one version —
  no host-allow pin required, no host-execution trust granted, and never
  clearing a BLOCK (the follower's own audit still runs). This closes the
  fleet stall where a fast-moving mise tool installed cleanly on the
  origin was refused hourly on every follower until it aged out of the
  Socket fresh window. Allowances refresh on every signed export (any
  host-allow change on an origin republishes as before); unsigned
  `import` ignores the field.

## 1.69.2 - 2026-10-11

- The private-registry Python lane accepts uv named indexes on the command
  line (`--index <name>=<url>`, `--default-index <name>=<url>`): for a
  private name, the URL after `<name>=` is the source it checks. The name
  selects `UV_INDEX_<NAME>_*` credentials, which the isolated delegate keeps,
  so a private index authenticates without a plaintext netrc. Before, a named
  index never matched the registry origin and the install was refused (104).
  Public audits keep the selector verbatim.

## 1.69.1 - 2026-10-11

- Fix: `go list` and `go vet` no longer run the project scan. The scanner's
  own Go cataloger runs `go list` through the gate, so on a host with a Go
  private registry declared every scan started another without end (1.69.0).
  Both still check the private-registry routing; `go build`, `go test`,
  `go mod download` and `go mod tidy` scan as before.
- Fix: the private-registry lane finds npm and go behind mise shims that
  install.sh binds to the mise wrapper. It resolves the real binary through
  the real mise in the project directory instead of refusing with "npm could
  not report its registry" (exit 19, 102 unattended).

## 1.69.0 - 2026-10-11

- Add operator-managed trust for owner-controlled private registries (npm, Go,
  PyPI) as trusted origins (operator ruling a37). `safe run private-registry
  add` declares that a namespace resolves only from one canonical origin; a
  package of that namespace the package manager fetches from that origin is
  trusted like a local artifact. It proceeds unattended as gate exit 18
  `ALLOWED_VIA_PRIVATE_REGISTRY`, with one audit line naming registry,
  origin, name and version, and never consults OSV, Socket or public publish
  dates for the private name. There is no per-version pin, integrity record
  or revocation. The guardrail is origin binding, decided by asking or
  controlling the manager:
  - npm: `npm config get @scope:registry` (with the command's config files
    and argv selectors) must map every registered scope to its origin (an
    unmapped scope BLOCKs every npm install/ci, ruling a43), and every
    lockfile entry whose path, name or alias target is private (v1, v2, v3)
    must resolve under the origin;
  - Go: `go env` in the command's context must route each registered
    namespace to its origin on every module-downloading command; local
    `file://` GOPROXY entries may come first;
  - Python: `pip install` / `uv pip install` of explicit specs delegate with
    their configuration switched off (`PIP_CONFIG_FILE=/dev/null`,
    `UV_NO_CONFIG=1`) and the source environment dropped, so an argv index
    at the origin is checked against the whole source set; other argv
    indexes and PyPI are probed for a namesake.

  BLOCK class `private` (20/104, typed override at a terminal, never
  recorded) covers any other source: a scope mapped elsewhere, a lockfile
  entry resolved elsewhere, Go routed around the origin, a missing origin
  index, a namesake on another index, argv find-links or `--no-index`. Gate
  exit 19 asks the operator (102 unattended) for a namespace claimed by two
  origins, a non-exact spec, and routes the lane does not model (bun, uv run
  and uv tool, mise `pipx:`, requirements files, `uv --config-file`,
  pnpm/yarn/bun projects, npm workspace roots, lockfile-redirecting flags,
  lockfile entries without a resolved URL). Credentials stay with each
  client; safe never reads or logs them.
- The private lane keeps the local blocklist for every named private Go module
  and npm private entry, walks Python requirement files through their
  `-r`/`-c` includes (bounded; an unreadable, remote or out-of-bounds
  include asks; other files keep baseline public handling), checks Go remote
  `replace` destinations against the blocklist, never counts an observed
  source with `.`/`..` path segments as under the origin, binds npm v3
  alias entries to their private targets, prints sources without userinfo,
  query or fragment in every sink, and logs an audit line for every bypass
  (a Go namespace or npm name with no identity yet gets a `command=` line; an
  allow without a line is refused).
- Fleet propagation of that trust. An origin republishes a signed
  `private-registries.<host>.json` with every change, and `safe run host-allow
  follow` follows it. A newer statement replaces the origin's previous one, so
  removals propagate, and `follow-signer remove` withdraws a key's statements
  at once. The trust core is `safe-core private-trust` (`internal/privtrust`).
  See `docs/private-registries.md`.
- `safe run host-allow add|update` of a private name is refused: its origin is
  trusted already, and the public registry's integrity would describe another
  artifact.
- Safe audits the packages an operation names, not what a package manager
  pulls in beside them (a pre-existing limitation, now documented with its
  follow-up). A private root is treated like any audited public root.

## 1.68.1 - 2026-10-07

- `safe release follow` advances a checked-out default branch with its index
  and working tree. It used to move only the branch ref, which left the
  checkout showing the reverse of the release as staged changes and made every
  later pass warn that the checkout was dirty. Local commits that only add
  files under `inbox/` are replayed on the release instead of blocking the
  advance; a capture whose path the release history already holds is dropped.
  A default branch already at or past the release is left alone without a
  warning.

## 1.68.0 - 2026-10-07

- Add `safe audit tools-scan` (`safe-core tools-scan`, `internal/toolscan`):
  High and Critical advisories affecting the mise tools installed on this
  machine, for versions a tracked config still references. One cached syft
  SBOM per version directory, rematched by grype after a database update.
  `--publish` writes `~/Sync/state/tool-vulns/<host>.json` (schema
  `tool-vulns/1`, for Vigie) and prints nothing; a run that cannot scan still
  publishes its error and exits 3. `install.sh --tools-scan-timer` installs
  the daily `safe-tools-scan.timer`. The capabilities payload gains
  `tools-scan`. See `docs/tools-scan.md`.
- `safe release follow` accepts a recorded `--tools-scan-timer`. A timer step
  in `install.sh` that cannot reload or enable the user systemd unit (as under
  release follow's `env -i`) now installs the units and warns with the enable
  command instead of failing the install; before, a recorded `--review-timer`
  would have made every follow refuse.

## 1.67.0 - 2026-10-06

- Remove `safe audit binary-audit` and its `release-review` composite
  (`safe-core release-review`, `internal/releasereview`) with their only
  consumer, machine-setup's external-binary reviewer: release binaries are
  installed through mise backends, which check checksums and, where the
  backend supports them, signatures and attestations. `safe audit
  binary-audit` now exits 1 and says where release binaries went. The
  capabilities payload drops `binary-audit.release-review` and its
  `binary-audit` group, and `versions` is now `{}`; `safe doctor` drops the
  `release_review` feature and the `cosign` probe.
- A trust change on an origin republishes its signed export in the same
  gesture (operator ruling 2026-10-05): on a host whose own signed export
  already exists, `host-allow add`, `update` and `remove` (including the
  install gate's `[a]` grant and `--accept-block`) run `export --sign` right
  after writing the trust store. A declined or failed signature, or a change
  without an operator terminal, keeps the change and warns with the recovery
  command. `follow.auto_export: false` keeps the export manual; a host without
  its own export never starts publishing one.
- The mise gate summarizes release-binary tools in one line per command
  instead of one notice per tool: specs on the `aqua`, `github`, `gitlab`,
  `forgejo`, `http`, `s3` and `packslip` backends (mise checks the asset's
  checksum where one is available, and signatures/attestations only where the
  backend supports them, natively on `aqua`)
  print `safe: mise: N release binaries not advisory-audited (mise
  checksum/signature checks only): …`. Verdicts are unchanged: these specs
  still pass without an advisory audit. Plugin backends (`asdf`, `vfox`) and
  `ubi` keep the per-tool "review manually" notice.
- A followed operator-signed grant installs without a second confirmation
  (operator direction 2026-09-29): when the exact resolved version is pinned
  by a grant this machine took through `safe run host-allow follow`, the
  install gate proceeds unattended (new gate exit 16,
  `ALLOWED_VIA_FOLLOWED_GRANT`) in place of the terminal requirement of a
  host-allow WARN pass (15), a fresh-release consent ask (13) or a pending
  Socket score (14). Every WARN cause is covered; a BLOCK still refuses 104,
  and another version is still gated. The grant holds only while the local
  pin exists, the follow ledger lists the identity and its signer stays
  pinned, so `follow-signer remove` now also withdraws unattended passes for
  grants already taken. Never logged as green.
- `host-allow follow` records, per origin, the verified signer fingerprint and
  the `granted` identities (`<ecosystem>:<pkg>@<version>`) of the statement it
  just verified, in `follow-state.json`; an existing ledger gains them on the
  next verified run. Until then its grants keep asking for a terminal. A
  followed identity in another ecosystem than the local pin is a conflict,
  never "already present".
- `host-allow review` counts followed-grant installs as usage of the entry.
- Add `safe install --reuse [--reuse-from <checkout>] [--dry-run]` (operator
  rulings 2026-09-30): fill a worktree's missing Composer `vendor/` by copying
  the installed tree of another checkout of the same repository with the same
  `composer.lock`. It copies what is already on the machine and runs no audit,
  no `php`, no package manager and no network access. Identity mismatches
  (repository, lockfile, root autoload rules, existing target) refuse 100;
  evidence gaps (inventory, missing package directories, missing autoloader,
  links leaving the project or reaching an absent or different path
  repository, a tree changed since its trust-on-first-use baseline) refuse
  102 unattended and are the operator's
  decision at the terminal. Only what the inventory describes is copied (the
  rest is listed as skipped). The copy is staged, re-checked and published
  atomically with a required receipt; the status is `reused-existing-vendor`.
- Add the per-host rule `install.reuse.enabled` (default `false`): `true` lets
  reuse run unattended; otherwise the operator confirms each reuse at a
  terminal and other sessions refuse 102.
- A BLOCK now has an operator override (operator rulings 2026-09-30). At an
  operator terminal, a BLOCK on one exact resolved version installs once when
  the operator types `<pkg>@<version>`; agents and non-interactive shells
  still get 104. An advisory-only BLOCK can be recorded — `record
  <pkg>@<version>` at the prompt, or `safe run host-allow add <pkg>@<version>
  --reason "..." --accept-block` — and covers later installs only while every
  blocking advisory is one it accepted. Locally that is new gate exit 17
  (terminal confirm, 102 unattended); signed exports carry the override and
  followers install the accepted version unattended (exit 16,
  `covered:block_override`) from the follow ledger's `block_overrides`,
  rewritten from each verified statement and honored only for a pin taken
  from that origin; `follow --dry-run` previews override changes.
- `host-allow follow` records the SHA-256 of each accepted statement; a
  different signed statement for an already-accepted `exported_at` instant is
  a collision, refused without changing the ledger (ask the origin for a
  newer export, or review it with `host-allow import`). Malware and blocklist BLOCKs are never recorded.
- `safe audit package-audit` results carry `package` and `block: {class,
  advisories}`; the install gates read the decided result through
  `SAFE_AUDIT_RESULT_OUT` instead of re-running the audit.

## 1.66.1 - 2026-09-22

- Allow unattended all-green installs in the `safe install` lane (operator
  direction 2026-09-22): a GO with a final Socket answer or a ruled
  out-of-scope skip installs without a terminal and logs
  `INSTALL_UNATTENDED_GREEN`; interactive terminals keep the explicit
  confirmation.
- Give a pending fresh-release Socket score its own gate code (exit 14,
  `GO_PENDING_SOCKET` receipt): not all-green, so unattended shells refuse
  102 and interactive terminals confirm as before.
- A WARN pass through a host-allow entry or `auto_allow_tolerate` gets its
  own gate code (exit 15): a deliberate grant, not all-green — unattended
  shells refuse 102 and interactive terminals confirm as before. A mixed
  batch never goes green off its final package. Consequence:
  `auto_allow_tolerate` no longer clears installs unattended; the operator
  confirms at a terminal.
- `scripts/release check` now validates the `bin/safe-audit` version
  constant too — a release bump that misses it skewed every audit to exit 30.

## 1.66.0 - 2026-09-22

- Scope the Socket behavioral tier to fresh npm/Python releases (operator
  ruling 2026-09-22): under `install.socket.mode: auto` (the default), a live
  Socket call is spent only for npm/Python releases younger than the new
  `install.socket.fresh_window_days` (default 7), and only after the install
  gate asks at the TTY (default Y; `n` proceeds without the check; a
  non-interactive shell refuses 102). Releases at or beyond the window, and
  ecosystems outside the new `install.socket.ecosystems` (default
  `["npm","python"]`), skip the tier silently with a disclosed `out_of_scope`
  state — advisories, blocklist and release age decide; go/cargo/php audits
  no longer draw `socket_not_found` WARNs, and Maven audits no longer warn
  `socket_disabled` by default. An unknown release age fails closed into the
  consent branch; a cached score replays without prompting.
- Add the fresh-release consent terminus (gate exit 13): the verdict stays a
  decidable GO, no clean receipt is minted before the operator answers, and
  `mode: always` preserves the pre-scope unconditional-call behavior with no
  prompt.
- Add the sandbox fallback at the Socket-failure terminus (2026-09-22): where
  `safe run` can carry the install faithfully (npm, project-local, via
  `safe install`), the prompt proposes the sandbox first (default Y); `n`
  installs directly as the operator's confirmation. Other lanes keep their
  existing deliberate confirms.
- Add the verdict log (`~/.local/share/safe/audit/audit-log.jsonl`,
  `SAFE_AUDIT_AUDIT_LOG` override): one JSONL line per audit recording the
  socket state, scope/consent outcome and verdict, measuring the real share
  of useful Socket calls across the scope change.
- Document the Socket scope, consent and sandbox-fallback flow
  (`docs/safe-audit.md`, `docs/configuration.md`).

## 1.65.0 - 2026-09-18

- Add unattended `safe release follow`, which fetches and verifies the highest
  signed descendant release from the recorded checkout, installs its exact
  archive bytes with the recorded installer flags, and logs the result.
- Have `install.sh` record its local checkout path and normalized component
  flags for release following.
- Verify the extracted release tree before installation and expose the last
  release-follow outcome through `safe status` and `safe doctor --json`.
- Keep dry runs write-free on the no-newer path, isolate Go workspace
  selection, anchor fetch rejection repairs, and record refusals uniformly.

## 1.64.1 - 2026-09-17

- Re-derive generation-bearing follow refusals before each comparison, while
  keeping equal and older generations refused; empty local versions now fail
  closed without blocking valid sibling entries.
- Let a TTY update to the refused version clear generation-less refusal memory;
  document repeated WARNs for generation-bearing refusals and add a registry
  retry hint to failed host-allow add/update verification.
- Explain the primary fingerprint when `follow-signer add` receives a signing
  subkey, while continuing to refuse the subkey.
- Require `host-allow add` and `update` to verify the exact registry version
  and integrity before writing the trust store.
- Test runners and standalone suites now create scratch HOME, XDG, GnuPG, and
  safe state roots, with a contract tripwire and runtime guard preventing test
  state from reaching a contributor's real home. Package-manager config
  variables (`npm_config_*` and siblings) are neutralized. The four live probes
  stay in the release gate and keep real tools through a narrow opt; on a
  machine whose only npm is safe-gated the two npm oracles skip with a reason.

## 1.64.0 - 2026-09-17

- Signed `host-allow follow` pins replace different local pins, recording the
  old and new pins, origin host, and generation in the audit trail and local
  follow ledger. Followed entries retain their accepted generation so the
  newest signed statement wins across origins; stale statements warn and remain
  retryable. The first follow after upgrade derives generations for followed
  entries from the local ledger, and refused older/equal identities remain
  refused for that generation until a newer statement arrives. Dry-run previews
  replacements; unsigned `import` keeps its conflict behavior.

## 1.63.0 - 2026-09-16

- Harden signed follow with `GOODSIG` and adverse per-signature status checks;
  refuse revoked/expired primary admission while allowing a healthy signature
  when an unrelated subkey expires or is revoked.
- Serialize host-allow removal and grant writes, with 10-second lock waits and
  clear contention errors. Validate/fetch registry evidence before taking the
  commit lock (10-second HTTP timeout), then recheck the ledger and local pins.
- Track per-origin `{accepted, applied:["pkg@version"]}` in local
  `follow-state.json`. Equal generations retry unapplied entries after outages;
  fully applied re-reads return 0 with one quiet info line. Applied identities
  remain skipped after removal; older generations warn and return non-zero.
  Dry-run never changes state. Individual marks precede grant publication and
  roll back on reported write failure; interruption between the two atomic files
  may require operator recovery for that identity. Legacy generation-only records
  require operator review/migration.

- Add operator-TTY `safe run host-allow export --sign [--out <dir>]`, writing
  schema `/2` host/timestamp metadata and a detached armored GPG signature;
  unsigned stdout exports retain schema `/1`, and import accepts both.
- Add TTY-only `host-allow follow-signer add|remove <fingerprint>` and unattended
  `host-allow follow [--dry-run] [--from <dir>]`. Follow verifies only pinned
  primary keys and their signing subkeys in an isolated keyring, shares import's
  entry validation and registry-integrity checks, and merges by UNION with
  original dates and `followed_from` provenance. It never removes grants or
  replaces a different local pin; grant writers lock and recheck before writing.
  Signature skips, invalid entries and conflicts return non-zero with the
  existing operator-TTY import/update recovery path. No `--yes` override.

## 1.62.0 - 2026-09-13

- Accept Socket rate-limit-only warnings once per operator install command; keep all audits active and refuse agent/non-interactive consent.
- Refuse unattended installs naming more than three packages before package audits. Require exact pinned versions in agent installs and operator handoffs; forbid splitting larger tasks to evade handoff.

## 1.61.1 - 2026-09-12

- **Project audits keep their SBOM when nested repositories or `.safe-audit`
  ignores are present.** Syft rejects any exclusion pattern not beginning with
  `./`, `*/`, or `**/` — and one rejected pattern failed the whole SBOM scan,
  leaving Grype to scan an empty document. Nested-repo roots and config ignores
  are now composed in Syft's grammar: nested roots are anchored (`./path`) with
  glob metacharacters in real directory names escaped (`clone[1]` is a
  directory, not a character class; `clone{a,b}` is not alternation), and each
  `.safe-audit` ignore is emitted inside that config's own directory subtree —
  a bare name matches at any depth under the config (`./cfg/**/name`), an
  explicitly authored prefix keeps its shape (`./x` at the config's root,
  `*/x` one level below, `**/x` any depth under the config's directory), and a root
  config's `./x` stays root-only. The generated remote helper composes the
  same patterns; a new parity regression asserts local and remote arguments
  agree, and an opt-in live probe (`tests/live/syft_exclude_oracle.sh`) checks
  the composed set against a real Syft.

- Project audits no longer recurse through `cargo update --workspace` when a
  Rust manifest has no local lockfile. Cargo-audit reads `Cargo.lock` explicitly;
  missing lockfiles produce a coverage warning without generating dependencies.
  Local and remote scans use the same behavior; older scan caches are invalidated.

- The install test suite now handles inherited `no-new-privs` correctly, with
  deterministic coverage of both podman probe decisions using a fake executable.
  Restricted agent sessions no longer need an operator to rerun this test.

## 1.61.0 - 2026-09-12

- **Project audit reports show critical/high advisories before the install
  decision.** Each entry names the advisory ID, affected package/version,
  scanner, and upstream summary when provided. OSV summaries/details and Grype
  descriptions survive normalization and caching; older cache entries still
  show IDs with an explicit unavailable-summary fallback. Repeated unsupported
  ecosystem audits collapse to one line per scanner/reason with a root count.

- **The changelog is cut into dated per-version sections.** Releases
  1.13.0–1.60.0 had accumulated un-sectioned under one `## Unreleased` block;
  each now carries its own dated `## x.y.z - date` header. A pure
  re-sectioning — no release note was reworded or dropped.
- **Free-prose docs are now drift-gated.** Twelve new `drift.lock` bindings tie
  the load-bearing docs (install-wrappers, configuration, integration-flows,
  index, command-reference, safe-audit, dependencies, agents) to the code they
  describe, and a new hard gate — `tests/contract/docs_drift.sh`, registered in
  `tests/run-all.sh` — fails the aggregate suite when a bound doc goes stale or
  a markdown link breaks. It is the enforceable twin of the fail-open
  `.githooks/pre-commit` drift hook, and refuses to skip itself when `drift` is
  absent under `SAFE_TEST_STRICT=1`.
- **Docs refreshed to the shipped gate.** `mise` (the 12th gate tool, gated
  since 1.56.0) is now listed across the wrapper and tool-family lists and the
  `12/12` wrapper count; the exit-code enumerations gained `11` (infra-only gate
  WARN), `30` (audit could not run), `101` (pin mismatch), `103` (invalid
  package name) and the interactive adverse-/infra-WARN operator overrides; the
  README wrapper model is corrected to PATH executables; the config tree lists
  the machine-local host-allow review digest.
- **The Go parity belt calls the toolchain directly, not through the gate.**
  `tests/lib/safe-core.sh`, `tests/go/run.sh` and `tests/install/run.sh` built
  and ran Go with an unqualified `go`, which on a safe-gated machine is the
  `~/.local/bin/go` gate wrapper — routing the belt's own build through the live
  gate (audit + host-allow-log side effects, and a hard failure under a
  read-only `$HOME`). A new shared helper `tests/lib/real-tool.sh` resolves the
  first non-wrapper `go` on PATH (detection mirrors gate-lib's
  `safe_gate_is_wrapper`), and the belt uses it. Closes the PR #141 review's
  audit-lane finding.

## 1.60.0 - 2026-09-07

- **An interactive operator install blocked on an adverse WARN now offers a
  direct at-the-terminal override instead of only the host-allow copy-paste**
  (1.60.0). Previously a WARN with a real finding about the package (low Socket
  score, a critical/high alert, an unclassifiable alert, an affecting advisory)
  dead-ended at "to allow: ask the operator to run: safe run host-allow add …" —
  a copy-paste-a-command-with-a-placeholder-reason-and-retry hoop, with no
  override lane at the terminal. At an interactive terminal the install gates
  (`bin/safe`, `gate-lib`) now print the finding and offer the operator a
  deliberate choice: `[y]` install once, `[a]` install and also record a
  standing host-allow grant (so agents can reinstall it unattended — host-allow's
  actual purpose), or `[N]` cancel. `[a]` is offered only for npm/python — the
  ecosystems host-allow supports; a cargo/go/composer grant would silently mint
  a phantom npm entry, so those get `[y]`/`[N]` only. The `[a]` reason is canned
  (an acknowledgment, not a justification — the operator never types one). Implements safe/AGENTS.md
  "Operator override is mandatory at every terminus" for the adverse-WARN gate.
  - **The agent path is unchanged.** A non-interactive shell (an agent, CI, or
    `mise upgrade` without `--raw`) still refuses with exit `100` and the
    host-allow hint — an agent asking the operator to pre-authorize a package is
    exactly what host-allow is for. `--yes` never reaches the override (it reads
    `/dev/tty`, never stdin), so an agent cannot turn a WARN into an install on
    its own — no silent auto-pass.
  - **`[a]` on an adverse WARN re-confirms once.** `safe run host-allow add`
    re-audits host-side and, because the finding is real, asks a second `[y/N]`:
    granting *host-execution* trust to a flagged package is a bigger step than a
    one-time install and earns its own deliberate confirm. The infra override
    (exit 11) is unchanged and never offers `[a]` (a host-allow entry must not
    vouch for a non-event).
  - **`mise upgrade` needs `--raw` to reach the prompt.** mise captures the
    child's stdio by default, so the gate sees no TTY and refuses (102/100).
    Run `mise upgrade --raw <spec>` for the interactive override to appear.

## 1.59.0 - 2026-09-07

- **An install blocked only because the audit infrastructure is down now offers
  a deliberate operator override instead of a misleading host-allow** (1.59.0).
  When Socket (or OSV) is unreachable, the package audits WARN with no finding
  about the package — but the install gate refused with "to allow: host-allow
  add <pkg>", which records a permanent *package vouch* for a version that was
  never the problem. safe-audit now signals a WARN whose causes are ENTIRELY
  audit-infrastructure outages as a distinct gate exit code (`11`), and the
  install gates (`bin/safe`, `gate-lib`) turn it into a deliberate per-instance
  TTY confirmation — "proceed without the behavioral signal? [y/N]". Declining,
  or a non-interactive shell, refuses with exit `102` (operator TTY needed);
  the misleading host-allow hint is gone from this path.
  - **Never a silent pass on this path.** The override is TTY-only and
    per-instance: `--yes` does not accept it, and a pre-existing operator
    host-allow entry is still honored (a prior deliberate grant) but never
    *suggested* here. Implements safe/AGENTS.md "Operator override is mandatory
    at every terminus". (Known open item, unchanged here: a standing
    `install.auto_allow_tolerate` listing an infra cause still auto-passes it
    before this path — a separate operator decision, disfavored by the ruling.)
  - **The infra-cause set is shared and drift-guarded.** safe-audit's
    `GATE_INFRA_WARN_CAUSES` and safe-run's `HOST_ALLOW_REVIEW_INFRA_CAUSES`
    must stay byte-identical (`tests/contract/drift.sh`), so both gates agree on
    what counts as an outage.

## 1.58.0 - 2026-09-04

- **A repository nested inside the scan target is no longer audited as part of
  it** (1.58.0). `repo-audit` walked into linked git worktrees and nested
  clones, so a project with 11 worktrees under `.task/` was audited twelve
  times over: 4356 packages, 72 CVE criticals where 6 were real, and an
  install gate refusing on "92 critical finding(s)" that were the same handful
  of advisories counted once per copy. Discovery now skips a directory
  carrying `.git` when another directory at or below the target — the target
  itself included — carries one too.
  - **Submodules are kept.** Their `.git` file points into `.git/modules/`,
    their lockfiles are the parent's dependencies, and they were always meant
    to be audited with it. Only worktrees (`.git/worktrees/`) and nested
    independent clones are skipped.
  - **A `machine-audit` scan root still finds everything.** The rule is
    ancestry, not "carries a `.git`": a scan root holding independent
    repositories side by side gives none of them a `.git`-carrying ancestor,
    so all of them stay discovered. A flat rule would have emptied that scan.
  - **The prune reaches every walk**, including the SBOM (skipped roots become
    syft excludes, so `--full` skips them too), the staged source scan, the
    `.safe-audit` config walk, and both remote helpers — the remote scan
    helper's lockfile walk had no prunes at all and also read every lockfile
    under `vendor/`. A scan that skipped anything says how many; `--verbose`
    lists them.
- **A composer project with no installed tree falls back to its lock file**
  (1.58.0). `composer audit` refuses a project whose dependencies were never
  installed (`No installed packages found ... pass --locked`) — every path
  package in a monorepo, every checkout audited before its build — and safe
  reported that refusal as a broken scanner. It now reruns with `--locked` and
  notes `audited composer.lock (no installed packages)`, because a lock-file
  audit and an installed-tree audit are not the same coverage. With no lock
  either, the refusal stays an error: nothing was audited.
  - **The installed tree stays the primary evidence.** `--locked` reads a
    different package set, and a deployed checkout whose lock has drifted can
    carry an installed advisory the lock does not mention: on such a fixture
    the default run reported six advisories including one critical while
    `--locked` reported none. The lock is read only when there is no installed
    tree, never in preference to one.
  - **An installed-tree composer result is never cached**, because nothing can
    key it. `composer audit` reads `vendor/composer/installed.json` and then
    drops every recorded package whose install directory is absent, so two
    unhashable things decide its answer: a `vendor/` rebuilt from another
    branch changed the verdict under an unchanged lock, and creating one empty
    package directory turned a clean result into one critical while every
    hashable byte stayed identical. Both were demonstrated as suppressed
    criticals on `--deps-only`, the mode the install gate runs. Each composer
    record now carries `evidence` — `installed`, `lock`, or `none` — and the
    scan cache stores only the last two. A refusal raised while installed
    metadata exists counts as `installed`: the install paths decided it, not
    the lock. **The cost**: a PHP project with a vendor tree re-runs the
    dependency scan at every install preflight. Lock-audited projects — path
    packages, checkouts before their build — still replay.
- **A composer project with no dependencies is a clean result, not an error**
  (1.58.0). `composer audit` exits 0 with empty stdout and `No packages -
  skipping audit.` on stderr, which safe reported as `output validation
  failed`. It is now `ok` with zero advisories and a note saying so, the same
  way osv-scanner's `No package sources found` is handled. A dependency-free
  project is not lost coverage.
- **Every ecosystem-audit record carries the root it ran in** (1.58.0). A
  monorepo runs the same scanner once per package, and the summary printed one
  identical line per run — `composer-audit 23 (...)` ten times over, joined by
  semicolons, with no way to tell which package any of them described. Records
  on `.ecosystem_audits[]` and `.audit_totals.ecosystem[]` now carry `.root`
  (relative to the target; `.` is the target itself), the CVE-block one-liner
  names each scanner once with counts summed and `across N roots` when it ran
  in more than one, and the detail block prefixes each line with its root.
- **Cached scan results from before 1.58.0 are retired** (1.58.0). The scan
  cache key records the machine, target, mode and evidence hashes but no safe
  version, so the schema is what retires stale semantics — and this release
  changes them twice over: ecosystem records gained `root`, discovery began
  pruning nested repositories, and the composer lane changed which package set
  it audits. The schema moves 1 -> 2, so every earlier entry misses and
  rescans. Without it a pre-1.58 result would replay under 1.58 rules: the
  live cache held 90 such entries, 7 still inside the 24h TTL.
- **Nested-repository detection deliberately stops at derived directories**
  (1.58.0). A repository under `vendor/` or `build/_deps/` is a
  source-installed dependency (`composer install --prefer-source`, a CMake
  fetch), not a second copy of the project, so it is not reported as nested and
  `--full` catalogs it as the dependency it is. Documented and locked with a
  test rather than changed.
- **A trailing slash on a remote target no longer disables the prune**
  (1.58.0). The remote helper compared paths against its raw target, so
  `--project /srv/app/` built a `//` prefix that matched nothing and reported
  zero nested repositories where `/srv/app` reported three. The helper
  normalizes its target once, up front.
- **The gate stopped warning about null bytes on every `go`, `cargo` and `bun`
  invocation** (1.58.0). Since 1.56.0 the wrapper-marker probe ran `sed` over
  the resolved delegate unconditionally, and for a real tool that delegate is
  an ELF binary: bash printed `warning: command substitution: ignored null
  byte in input` to stderr on every gated run. The probe now refuses
  non-wrappers up front, and both marker probes read a bounded prefix with NUL
  bytes stripped — so a binary can neither produce a warning nor pull megabytes
  of its first "line" into a shell variable.

## 1.57.0 - 2026-09-01

- **The weekly host-allow review digest is machine-local state now, not a note
  in the safe repo's inbox** (1.57.0). `--digest` wrote
  `inbox/<date>-safe-host-allow-digest.md` into the safe checkout, which was
  wrong twice over: the inbox is a capture lane for asks that get consumed and
  deleted, not a channel for a report that regenerates every week, and the
  timer only produced anything at all on a machine that happened to have the
  repo cloned. The digest now lands at
  `~/.config/safe/audit/host-allow-digest.json` with a rendered
  `host-allow-digest.md` beside it, so the weekly timer produces the same
  surface on every machine and nothing is written into a git tree.
  - **It is a status surface, so it is always current.** Both files are
    rewritten on every run, including a run that finds nothing actionable —
    the old note skipped writing when there was nothing to report and refused
    to overwrite an existing note for the day, which meant yesterday's
    findings could outlive the review that cleared them. Each file is staged
    beside its target and renamed, so a concurrent reader never sees a
    half-written digest.
  - **`safe status` reports it.** The status output now carries the removable
    and review-urgent counts with the review date when there is something to
    act on, a one-liner when there is not, and says plainly when no review has
    ever run. A digest that cannot be read shows as unreadable rather than
    passing for "no findings".
  - **A handled decision stops nagging.** `safe run host-allow remove <pkg>`
    drops that entry from the digest and recomputes the counts, mechanically —
    no re-audit, no network — so status follows the operator's action instead
    of waiting a week for the next review. A digest that is absent, unreadable,
    or never carried the entry is a no-op there; the digest is a convenience
    surface and can never fail a removal.

## 1.56.0 - 2026-09-01

- **Package installs reached through a mise shim were completely ungated, and
  now enter the gate** (1.56.0). mise's shims are symlinks to whatever `mise`
  resolved to at reshim time, which on a gated machine is safe's own mise
  wrapper — and that wrapper's argv[0] dispatch, written to keep the shim fleet
  alive through a gate bug (2026-08-02), forwarded EVERY non-`mise` argv[0]
  straight to the real binary without auditing. When the shim's name was itself
  a gated tool, that was a silent bypass:
  `~/.local/share/mise/shims/npm install <pkg>` ran the real npm with zero
  audit while `npm install <pkg>` through `~/.local/bin` audited normally. Any
  PATH that puts the shims dir ahead of `~/.local/bin` — `mise activate` in a
  non-interactive shell, an agent harness environment, `mise exec -- yarn …` —
  therefore installed unaudited by default, and two full 500+-package
  `yarn install` runs went through that way before it was noticed. The gate's
  coverage claim was false on exactly the spelling mise users reach for first.
  A gated argv[0] now enters the gate under its own tool name and fails closed
  if safe is broken, the same as the plain `npm` wrapper beside it; every other
  shim name (node, java, …) keeps the self-contained forward to the real mise,
  so a gate bug still cannot take the whole shim fleet down. The gated list is
  spliced from the installer's tool table, never hand-maintained twice.
  - **Install re-points mise shims at the gate wrapper.** Coverage depends on
    the shims resolving to the wrapper at all: a shims directory left bound to
    the real mise never runs it. `install.sh` now re-points those symlinks and
    reports the counts. Regular files in that directory are left alone, and
    nothing is re-pointed unless `~/.local/bin/mise` is safe's own wrapper.
  - **Uninstall puts the shims back.** Because that binding is now the default
    on every install, removing the wrapper without restoring them would leave
    every mise-managed tool — node and java included, not just the gated ones —
    a dangling symlink until someone thought to run `mise reshim`. Removing the
    gate must not uninstall the tools it was gating, so `uninstall.sh`
    re-points the shims bound to the wrapper it is removing at the first
    non-wrapper `mise` on PATH. When none resolves it leaves them in place and
    says to reshim; it never deletes a shim.
  - **The gate's mise-shim delegate no longer goes through the shim.** When the
    real tool safe resolves to is a mise shim, the gate now execs the real mise
    under the tool's argv[0] directly — doing what the shim's dispatch did,
    without the round trip that would otherwise loop back into the gate
    forever. The loop is broken structurally; there is still no re-entry
    env-var, which would be a forgeable bypass.

## 1.55.0 - 2026-08-31

- **govulncheck coverage was structurally broken on every real Go project, and
  now works** (1.55.0). The lane validated `govulncheck -json` as NDJSON —
  split on newlines, every non-blank line must parse — but govulncheck emits a
  stream of concatenated PRETTY-PRINTED documents, one object spread across
  many lines, and always has. A clean scan of this repo (172 documents, exit 0)
  had 14,105 of its 14,492 lines rejected, so the lane reported
  `govulncheck: error (govulncheck failed (exit 0))` and the gate warned that
  govulncheck coverage was missing. Every live Go scan hit this; the hermetic
  stubs emitted single-line records, which is why the suite stayed green. The
  stream is now slurped as the concatenated documents it is (`jq -s`, compact
  documents included), which keeps the property that mattered: a run that died
  mid-document is still a parse failure and still an error, never a confident
  "zero findings".
  - **A scanner that exited 0 no longer reports as having failed.** The
    ecosystem-audit error note read `<scanner> failed (exit 0)` whenever the
    output — not the scanner — was what could not be validated, which reads as
    the tool having broken when it had not. That path now says
    `<scanner> output validation failed (scanner exit 0)`; the status stays
    `error` and the nonzero-exit wording is unchanged. It applies to every
    ecosystem lane, since they share the renderer.

## 1.54.0 - 2026-08-31

- **The scanner cache is replaced atomically, so a concurrent scan can no
  longer refuse on scanners that are installed** (1.54.0). `safe audit`
  intermittently failed the gate closed with `missing required scanners:
  syft|osv-scanner` on hosts where both were installed and working — reliably
  reproducible under parallel test runs, where many gated builds audit at
  once. The cache (`~/.config/safe/audit/tools.json`) was staged in `$TMPDIR`
  and moved into the config directory. Those are different filesystems on a
  normal setup ($TMPDIR a tmpfs), and a cross-device `mv` is not a rename: it
  is copy-then-unlink, so a reader landing inside the copy saw a truncated
  cache. From there the failure was fully deterministic — the truncated file
  looked invalid, the cache normalizer reset it to `{}`, every scanner lookup
  came back empty, and the scan refused for missing scanners. The staging file
  is now allocated beside the cache, which makes the replace a `rename(2)`:
  a reader sees the whole old file or the whole new one.
  - **A refresh that changes nothing no longer writes.** Detection runs on
    every scan, and in the steady state it reproduced the cached entry and
    rewrote it anyway. It now compares the fresh entry against the cached one
    and skips the write when they are equal. This is rarity, not silence:
    a machine whose PATH resolves a scanner somewhere other than the cache
    records differs on every scan and writes on every scan.
  - **A cache that cannot be read is breakage, not a missing scanner.** The
    read feeding the missing-scanner decision mapped every failure to "empty",
    so an unreadable cache — a directory in its place, a config directory safe
    cannot write — refused the scan by naming scanners, sending the operator
    to reinstall tools that were never gone. Those refusals now say
    `audit-infrastructure breakage, not a package finding` and name the
    repair, matching every other infrastructure failure in safe. A cache that
    reads fine and genuinely does not name a scanner keeps the missing-tools
    flow unchanged.
  - **The same non-atomic replace is fixed everywhere it touched shared
    state**: the published scan result (`results/<machine>/<date>-scan.json`),
    the published SBOM (`sbom/<machine>/<date>-sbom.cdx.json`, which `safe
    audit diff` and external readers consume), the install-evidence receipts,
    `safe run`'s host-allow, scripts-allow, blocklist, sandbox-known and config
    files, and `install.sh`'s legacy-state migrations — both the merges and the
    first-time seeds, including the ones that create and merge `tools.json`
    itself while gated builds could be reading it. Creating a shared file
    needed this as much as replacing one: a plain `cp` publishes the path
    first and fills it afterwards, so a reader in between finds it present and
    empty, which for a trust store reads as "no grants". All stage beside their
    destination and rename now. Per-process temporary files are unaffected. A
    staging failure on the install receipts is now fatal rather than a silent
    skip: skipping a revoke would leave clean evidence standing against the
    adverse knowledge that had just superseded it.
  - **The unreadable-cache refusal is one line, not two.** The startup
    normalizer wrote its reset as `> "$FILE" 2>/dev/null`, and bash applies
    redirections left to right — so the failed open printed its own diagnostic
    to a still-live stderr before safe's refusal followed it. Silencing stderr
    first restores the single-final-line refusal contract.

## 1.53.0 - 2026-08-31

- **npm dedupe/prune: the lock-diff projection now mirrors the project's
  config and workspace state** (1.53.0). The projection resolved in a scratch
  directory carrying only the root `package.json`, the lockfile, and the
  project `.npmrc`, so three kinds of state diverged between what the gate
  vouched for and what the delegated command installs (#244).
  - **The target platform is npm's, not the argv's.** The reify-candidate set
    exempts an optional package whose `os`/`cpu` exclude the platform npm is
    installing for, and that platform used to be read by scanning the command
    line for `--os`/`--cpu`. npm resolves it from every config source, so
    `npm_config_os=aix` (any case) or an `os=aix` line in `.npmrc` moved the
    real install while the gate still audited against the host and exempted
    the very optional the command was about to fetch. The gate now reads the
    effective `os`/`cpu` off the same `npm config list --json` probe that
    already decides `package-lock`/`ignore-scripts`, and the argv scanner is
    deleted. An unreadable `os`/`cpu` is audit-infrastructure breakage (exit
    100); a target npm reports as empty leaves the host platform standing,
    which is what npm itself does — `npm-install-checks` resolves an entry's
    constraint against `environment.os || currentEnv.os()`.
  - **A relative `--userconfig`/`--globalconfig` refuses** (exit 100). npm
    resolves those paths against the cwd, which is the project for the
    delegate and the scratch for the projection, so one spelling names two
    different config files and the projection could vouch for an artifact
    fetched under settings it never read. Both argv spellings and the
    environment forms (read case-insensitively, as npm reads them) are
    checked. Only two spellings resolve identically from either directory and
    pass: an absolute path, and a `~/`-led one, which npm expands against
    `$HOME`. Every other non-empty value refuses — npm expands ONLY the `~/`
    prefix, so `~root/.npmrc`, `~foo` and a bare `~` are ordinary
    cwd-relative names to it.
  - **Config npm hides from its own report refuses when it carries a
    `${...}` reference** (exit 100), and the lock-diff lanes were made
    environment-identical so fewer references can diverge at all. npm
    substitutes `${VAR}` into config values from the environment of whichever
    process reads them, including the secret-bearing keys it omits from `npm
    config list --json`. The contract is now: visible config is verified
    semantically by npm itself, because the parity check below compares
    npm-RESOLVED values and therefore covers any expansion syntax, present or
    future, for every key npm reports; config npm HIDES from that report
    refuses on any `${` occurrence, because no lane-safe verification exists
    for a value that cannot be observed. No expansion spelling is modeled
    anywhere — earlier attempts to enumerate them were defeated in turn by an
    argv surface, by npm's `${VAR?}` form, and by falsely refusing an escaped
    `\${VAR}`. Secrecy is decided by observation: a setting is hidden exactly
    when npm's own report omits its key. Surfaces are the project `.npmrc`,
    the effective userconfig and globalconfig, every `npm_config_*`
    environment value, and the command line. **Behavior change:** an
    `_authToken=${NPM_TOKEN}` line now refuses on `dedupe`/`prune`; the
    previous design permitted it by classifying that reference as
    lane-shared, and maintaining such a classification is what kept failing.
    Use a literal value in the config file for these two commands.
    Lane hygiene landed with it: each probe and the projection re-assert the
    ambient `OLDPWD` after their `cd`, so an `${OLDPWD}` reference is
    lane-invariant and mirrors faithfully instead of needing a rule, and the
    projection no longer exports the five `npm_config_*` copies of its own
    invariant flags — argv already asserts those settings at higher
    precedence, and the environment copies existed only in that lane.
  - **Workspace members are mirrored, and a lost member refuses.** At a
    workspace root the scratch had no member manifests, so `npm dedupe
    --package-lock-only` silently succeeded and dropped every workspace entry
    from the projected lockfile: the diff then showed removals only — which
    are never audited — and a member's own dependencies were materialized
    unaudited. Every in-project `package.json` outside `node_modules` is now
    copied into the projection at its project-relative path, which mirrors
    member discovery by superset rather than by reimplementing npm's
    `mapWorkspaces`. A `workspaces` pattern reaching outside the project root
    (`../outside`, which npm accepts) refuses with exit 100, as does a
    `workspaces` field that is not a list of patterns. After the projection, a
    belt requires every non-`node_modules` key of the project's lockfile to
    survive into the projected one; a member that vanished refuses with exit
    100 rather than being read as an empty delta — a member legitimately
    deleted refuses too, because a faithful drop and a discovery failure are
    indistinguishable without reimplementing that discovery. Member-level
    `.npmrc` files are deliberately not mirrored: npm's config chain is
    root-only.
  - **Config that resolves differently inside the projection refuses** (exit
    100). Copying the config files does not copy what they resolve to: npm
    expands `${PWD}` and resolves relative paths against the cwd of the
    process reading them, so the same `.npmrc` or the same absolute
    `--userconfig` hands the projection different settings than the delegate
    gets — a different registry, cache, CA file, or even a different target
    platform. The gate now runs its effective-config probe a second time from
    inside the prepared scratch and compares the two objects whole, naming the
    keys that differ. The comparison is generic, so it catches spellings
    nothing else in the gate models; it starts with no exemptions, because a
    stock project resolves identically from either directory. Secret-bearing
    keys are the one blind spot — npm omits them from that output — and the
    transports that could make them diverge are refused above: a cwd-relative
    `--userconfig`, and any `${...}` reference in a setting npm does not
    report. Cost: one additional `npm config list` per
    `dedupe`/`prune`.
  - **In-project `file:` dependencies stop failing the projection.** The same
    manifest sweep carries their `package.json` into the scratch, so a project
    depending on `file:./local-pkg` no longer refuses with a false "lock-diff
    projection failed".

## 1.52.0 - 2026-08-30

- **npm dedupe/prune: a partial node_modules no longer reifies packages the
  lock diff never saw** (1.52.0). The lock-diff gate audited the delta between
  the project's lockfile and the projected one, which is the whole story only
  when the tree already carries every entry both lockfiles agree on. It often
  does not: a node_modules subdirectory deleted by hand, an install interrupted
  mid-write, a tree carrying a different version than the lockfile names. On
  such a tree `npm dedupe`/`npm prune` fetches those entries while the delta
  stays EMPTY — and an empty delta returned 0 and delegated, so the fetch was
  never audited (the partial-tree half of the PR #70 review F3 residual; its
  absent-node_modules half already refuses outright). The gate now
  also computes the **reify-candidate set** — every artifact the projected
  lockfile names that the tree does not already carry at that version, or
  carries only behind a symlink — through
  the new `safe-core reify-candidates`, and unions it into the audited set. An
  empty delta delegates only when the candidate set is empty too; a
  non-registry candidate refuses with exit 100 the way a non-registry delta
  target does; an analysis that cannot run is audit-infrastructure breakage
  (exit 100), never a silent pass. Deliberately never installed artifacts stay
  exempt so the gate does not refuse over a package that was never going to
  arrive: an entry is skipped when it is a `link` lockfile entry (local
  content, not a fetch) or when it is `optional` **and** its `os`/`cpu`
  constraints exclude the platform npm is installing for, matched with npm's
  own `checkPlatform` semantics including negations and `any`. That platform
  is npm's effective target, not this machine: `--os`/`--cpu` on the command
  line move it, and the gate reads them off npm's own argv (both spellings,
  last one wins) so an `--os=aix` run audits the aix-only optional it will
  actually install. A path the tree carries only through a **symlink** — an
  `npm link` checkout, a hand-linked package, a symlinked `node_modules` root —
  is a candidate rather than evidence of presence: npm replaces a linked
  actual node with the ordinary package during reify, so its manifest
  describes the link target and not what npm will put there. Everything else
  is audited, `dev` entries included — a tree installed with `--omit=dev` is
  over-audited rather than under-audited. Cost: on a partial tree these
  commands now run a projected project scan and a package audit per candidate
  where they previously delegated straight through.

## 1.51.0 - 2026-08-30

- **release-review `tuf`: the bootstrap mirror is served through a containment
  cage** (1.51.0). The `tuf` check serves the operator-supplied mirror to cosign
  over a loopback HTTP bridge, and that bridge used `http.Dir`, which follows
  symlinks — the same defect class 1.43.0 closed at the hash-read sink, at a
  second sink. A mirror entry symlinked out of the tree could hand cosign
  out-of-mirror bytes during `cosign initialize`, content cosign then caches as
  trusted TUF material, before any of the caged blob reads run. The bridge now
  serves through an `os.Root` rooted at the mirror, which refuses any resolution
  that leaves it — at the requested file or at any directory component of the
  request path. An escaping request fails the fetch (HTTP 500), so cosign fails
  to initialize and the check reports the existing `bootstrap_failure` BLOCK:
  fail-closed, and distinguishable from a merely absent blob (404). Semantics
  match the 1.43.0 cage: containment, not link-refusal — a relative in-tree
  symlink is still followed and served (an absolute link target is refused
  outright, even one pointing back beneath the mirror — `os.Root` rejects
  absolute targets rather than resolving where they land, erring fail-closed),
  and a mirror root that is itself a symlink still
  resolves, since that path is the operator's declaration rather than
  mirror-supplied content. Defense-in-depth on an operator-supplied mirror; no
  legitimate mirror changes verdict.

## 1.50.0 - 2026-08-30

- **Trust stores are anchored to the canonical config root; an
  environment-redirected store can no longer grant escalation** (1.50.0).
  `SAFE_RUN_CONFIG_DIR` / `SAFE_CONFIG_DIR` relocate the config root — a
  documented convenience, but also the one lever a gated agent (allowed to
  invoke runners only *through* safe) could pull to point safe at a store it
  controls and thereby escape the sandbox. safe now honors a **trust
  escalation** (host-allow host execution, `scripts-allow` lifecycle scripts)
  and a **trust write** (`host-allow add`/`update`/`import`, `scripts-allow
  add`) only from the canonical `~/.config/safe/run` store. A redirected root
  **fails safe on reads** (the grant is declined; the package still runs
  sandboxed) and **hard-refuses writes with exit 100**. The anchor spans every
  trust-authority surface — `safe run` (`bin/safe-run`) and the whole install
  gate (`bin/safe-audit`, which every `npm`/`pnpm`/`yarn`/`bun`/`pip` lane
  calls, plus its `bin/safe` and `lib/gate-lib.sh` callers) — so a forged
  host-allow cannot authorize a host install, and the canonical blocklist is
  unioned in on the install path too, so a redirect can never *hide* a malice
  signal. Trust reads and writes go to the literal canonical path, immune to a
  symlink flip on the config root between check and use. An
  operator who genuinely relocates config sets `SAFE_RUN_TRUST_OVERRIDE=1` to
  bless the redirected store; that override is deliberately loud and logged (a
  bright tripwire on the surface operators watch). This is a bash-level
  hardening, not a hard boundary — `HOME` redirection remains a floor, and the
  non-forgeable operator check plus a root-owned store are tracked for the Go
  migration.

## 1.49.0 - 2026-08-27

- **`safe run` regains a real host-side unknown-package audit preflight**
  (1.49.0). PR #82 removed a sandboxed preflight that fetched an unpinned
  `safe-audit` npm name inside Podman and never once produced a verdict on a
  real machine (404, "inconclusive", continue). This restores a *working*
  preflight that reuses the **installed** `safe-audit` on the host — no
  container, no npm fetch — the same probe shape as `host_allow_review_probe`
  (`SAFE_AUDIT_NO_INIT`, closed stdin, timeout leash via
  `SAFE_RUN_PREFLIGHT_TIMEOUT`, default 90s). Before an **unknown** package is
  sandboxed, safe re-audits it: a **BLOCK** verdict (Socket BLOCK or a critical
  advisory on the resolved version) now refuses with **exit 104** before the
  package runs — it can refuse installs that succeed today. A **WARN** with a
  real package finding warns and continues into the sandbox; audit-infrastructure
  breakage (Socket/OSV unavailable/auth/rate-limit) and any inconclusive or
  unparseable result degrade honestly (warn + continue, never a CVE signal).
  The non-TTY unknown path still refuses early with exit 102 and runs **no**
  audit — the hottest refusal lane in agent shells adds no latency or quota
  burn. A new **`--force`** flag (operator TTY, logged) overrides a preflight
  BLOCK into the **sandbox only** — never host exec — and overrides nothing
  else: the blocklist, host-allow pin mismatch, and every other refusal stay
  fail-closed. The trust-escalation grants (`host-allow add`/`update`,
  `scripts-allow add`) also regain a grant-time preflight: a WARN/BLOCK
  requires an explicit interactive confirmation, while `--reason` stays
  unconditionally required regardless of verdict (a clean GO does **not** skip
  it). The shared exec core (`_safe_audit_run_json`) backs both the run-lane
  and review probes so their incantation cannot drift. This is a genuine gate
  activation, not a cleanup: the old preflight never fired live, so the gate
  now audits uniformly on every machine (host-side needs no podman). A forced
  BLOCK runs once in the sandbox but is NEVER persisted as sandbox-known (so a
  later non-TTY run cannot silently re-run the blocked package unaudited); the
  preflight binds to the `safe-audit` installed beside `safe run` (dispatcher
  pins the same sibling), so a PATH-shadowed `safe-audit` cannot author a
  verdict; the probe passes `--installer` so a bunx preflight models bun's
  resolution, not npm's; and a grant-time rc-0 result without a corroborating
  GO warns as inconclusive rather than passing silently. Fibery #86.

## 1.48.0 - 2026-08-27

- **mise `-C`/`--cd` lane enters the target with physical `cd`** (1.48.0). The
  mise routing surface entered the caller's `-C`/`--cd` directory with a bare
  `cd` at both the audit lane (`safe_gate_mise_check_with_env`) and the
  inner-exec scan lane, which processes `..` lexically: a `-C` value reaching
  through a symlinked `..` collapsed to a different directory than mise's own
  `chdir()` (Rust `set_current_dir` → `chdir(2)`, verified physical against
  real mise 2026.8.7), so safe could audit or scan a clean directory while mise
  installs into the real one. Both sites now enter with physical, CDPATH-free
  `CDPATH= cd -P --` (`2>/dev/null`, so an unenterable target keeps its single
  refusal line), matching mise's `chdir()` exactly as the composer helpers
  already do (1.25.0/1.44.0). The `CDPATH=` closes the same divergence for a
  RELATIVE `-C` value: Bash's `cd` searches an exported `CDPATH` (and echoes
  the hit to stdout) while mise's `chdir(2)` never does, so `mise -C project`
  could otherwise send safe to a same-named directory elsewhere. Same defect
  class as the #94/#95 composer fixes; this was
  the third instance — the mise routing surface — parked out of the #95 slice
  and now closed. An ordinary route (whose logical and physical resolution are
  identical) is unaffected; only a route reaching through a symlinked `..`
  changes which directory is audited — now the one mise actually enters.

## 1.47.0 - 2026-08-27

- **release-review `vuln`: package/ecosystem scoping and compound-range
  parsing** (1.47.0). Two hardening fixes on the advisory check, grounded in
  openai/codex's GHSA-w5fx. (1) The check was package-blind: it matched an
  advisory's version ranges against the subject whatever package the advisory
  named, so an advisory published against a repo's npm wrapper or VS Code
  extension could match the Rust binary beside them. A vuln spec may now declare
  `checks.vuln.packages` — the advisory-package identities that describe the
  subject; an advisory whose entries all name a different package is ruled
  not-applicable and recorded in one aggregated `advisory_out_of_scope` GO note.
  Absent, the check stays package-blind exactly as before; an empty `packages`
  array is the honest "no advisory package here tracks this artifact". Two edges
  fail closed: an entry naming no package is read anyway, and an advisory with no
  entries stays ambiguous. Matching is case-insensitive (the ecosystem is free
  text, e.g. `"vs code"`). (2) `versionMatchesRange` now reads GitHub's
  space-separated two-sided bound `A <= B` as `>= A, <= B` (both inclusive) — the
  spelling of codex's npm range `0.2.0 <= 0.38.0`, previously ambiguous and
  resolved only by its `patched_versions`. Additive only: no range that already
  decided changes meaning. **The release-review `spec_version` rises 2 → 3**: both
  this `packages` field and 1.46.0's `checks.release.allow_unsigned_commit` are
  optional fields a strict-decoding older build refuses as unknown, so the
  advertised spec_version must rise for a consumer to preflight them (1.46.0
  shipped its field without the bump — 3 covers both). safe-core and the
  `safe audit capabilities` payload now advertise `spec_version: 3`; a consumer
  pinned to 2 is told to bump in lockstep rather than silently rejected mid-spec.

## 1.46.0 - 2026-08-27

- **release-review `release`: read the release history in small early-stopping
  pages, and accept an unsigned commit when the spec allows it** (1.46.0). Two
  live-usage fixes surfaced reviewing openai/codex. (1) The release-history
  listing was read at `per_page=100` and walked to the page cap regardless of
  need. codex publishes over a thousand releases whose bodies run to hundreds of
  KB, so one page was ~27 MB — past the in-memory body cap — and the review
  failed to run (`metadata_unavailable`). It now reads small pages, against a
  page budget of its own (~250 releases, so a smaller page did not shrink how far
  back a review can reach) and stops once the predecessor is resolved and it has
  read past the release's publication day. A recent release resolves from the
  first page. `same_day_churn` stays a best-effort positive detector: GitHub
  orders the listing by the tagged commit's date, so a same-day release built
  from an older commit can sort deep and go unread — a known limitation, carried
  as a known risk, not a completeness proof. (2) A new
  `checks.release.allow_unsigned_commit` accepts a tagged commit GitHub reports as
  `unsigned` as a visible `commit_unsigned_allowed` GO note instead of a
  `commit_unverified` BLOCK — for a subject whose upstream never signs its tags
  and whose sigstore workflow attestation covers the same risk. It narrows to the
  plain `unsigned` reason; any other unverified state (`invalid`, a bad author
  email, an unknown key) still BLOCKs.

## 1.45.0 - 2026-08-26

- **release-review `vuln`: resolve an unreadable advisory range by its
  `patched_versions`, and compare the subject tag by its version core**
  (1.45.0). An advisory whose `vulnerable_version_range` this check cannot parse
  used to BLOCK every version forever (`version_mapping_ambiguous`) — which is
  what a repository publishing an advisory for an *adjacent* package (its npm
  library, its editor extension) with a nonstandard range did to an unrelated
  binary release. Two changes: (1) the subject version, which is the GitHub tag
  the `release` check looks up, is reduced to its numeric core before advisory
  comparison (`rust-v0.149.1` → `0.149.1`; a tag with no digit stays whole and
  cannot be placed), so comparisons are numeric rather than string-collated; (2)
  when a range is unreadable, the entry's `patched_versions` is consulted as a
  second signal — a single parseable fix version decides (at or above it, not
  affected; below it, affected). Strictly a resolver, not a loosening: a
  readable range stays authoritative and is never overridden; a comma-separated
  patched list does not resolve; a digitless candidate does not resolve; and
  when neither range nor patched version can place the advisory it is still
  `version_mapping_ambiguous` and still fails closed.

## 1.44.0 - 2026-08-26

- **composer global scan enters selected projects with physical `cd`**
  (1.44.0). The global composer scan lane
  (`safe_gate_composer_scan_targets`) entered each selected project with a
  bare `cd`, which processes `..` lexically: a target reaching through a
  symlinked `..` collapsed to a different directory than Composer's PHP
  `chdir()` resolves, so the audit could scan a clean directory while
  Composer installs into the real one. It now enters with physical `cd -P --`
  (`2>/dev/null`, so an unenterable target keeps its single BLOCKED stderr
  line), matching Composer's `chdir()` exactly as the non-global helpers
  already do (1.25.0). Same defect class as the #94 non-global fix; this was
  the parked global sibling. An ordinary route (whose logical and physical
  resolution are identical) is unaffected; only a route reaching through a
  symlinked `..` changes which directory is audited — now the one Composer
  actually enters.

## 1.43.0 - 2026-08-26

- **release-review `tuf`: physical containment of mirror reads against
  symlinked entries** (1.43.0). The `tuf` check already refused a `..`-bearing
  or absolute TUF target name and a non-hex trusted-metadata digest, but those
  rules are lexical and `os.Stat`/`os.Open` follow symlinks — so a mirror entry
  that was itself a symlink out of the targets tree could still steer the
  hash-read at an out-of-tree file. The mirror blob and the materialized
  candidate are now read through an `os.Root` cage rooted at the targets tree,
  which refuses any resolution — at the blob, at a `targets` directory that is
  itself a symlink out of the mirror, or at any parent component of a path-like
  name — that leaves it. An escaping entry is a new BLOCK,
  `trusted_mirror_target_escapes_tree`; other resolution failures (missing blob,
  symlink loop, non-directory component) keep the existing missing-blob reason;
  an in-tree symlink (mirrors legitimately dedup content-addressed blobs) still
  resolves normally, within the platform's symlink-resolution depth limit.
  Defense-in-depth on an operator-supplied mirror; no legitimate mirror changes
  verdict.

## 1.42.0 - 2026-08-26

- **Ranged install-gate: a primary-only host-allow pin no longer covers a
  warned sibling** (1.42.0). On a ranged/multi-version operation (e.g. `--op
  update` resolving two majors), the warn-cause list is a single aggregate with
  no per-version attribution. A host-allow entry pinning only the PRIMARY
  version was read as "matches every warned resolved version" and allowed the
  whole range — even when the version that actually produced the Socket WARN
  was a resolved SIBLING, not the pinned one. Socket-derived (and other
  unattributed) WARN classes now require the host-allow to cover the WHOLE
  resolved set; the single-entry schema cannot express a multi-version range,
  so a ranged op is deliberately non-host-allowable and routes to
  `install.auto_allow_tolerate` as its aggregate override. A single-version
  install is unchanged (its resolved set is just the primary). The matching
  refusal no longer dangles a `host-allow add` hint that could never match a
  ranged set — it names the tolerate lane instead. Fail-closed tightening of a
  gate override; surfaced as proposal P1 during the 2026-08-14
  socket_not_found review (pre-existing on main, not introduced there). Adds a
  ranged gate/host-allow regression to `tests/audit/socket_tier.sh`.

## 1.41.0 - 2026-08-26

- **`safe audit` subprocess scratch is reclaimed, not left in `$TMPDIR`**
  (1.41.0). Several audit-path helpers created working files with a bare
  `mktemp`, which lands the file directly in `$TMPDIR` where the process-exit
  cleanup trap — which only reclaims directories registered through
  `new_scratch_dir` — never sees it, so the scratch survived every exit path
  including a clean rc 0. The grype db-health check (`raw` status capture, its
  stderr sibling, and the health JSON), the scan-result snapshot, and the three
  `safe audit ioc` helpers now route their scratch through the registry, so a
  clean run leaves nothing behind. Observed live by the setup-new-machines
  release-review verification (scratch accumulating per candidate across a
  post-update sweep). Behavior-neutral to every verdict; hygiene only.

## 1.40.0 - 2026-08-26

- **`release-review` learns detached signature verification** (`spec_version`
  → 2, 1.40.0). The `signature` check now accepts a detached
  `certificate`+`signature` pair (the `<checksums>.pem` + `<checksums>.sig`
  shape a release publishes beside its checksum file) alongside the existing
  Sigstore `bundle`. The pair signs the **checksum file**, not the artifact, so
  a verified detached signature vouches for an artifact through the digest the
  `checksum` check matches against that same file: detached evidence therefore
  requires the artifact to carry `evidence.checksum_file` and the `checksum`
  check to be enabled, enforced at spec validation. This unblocks releases like
  trufflehog that ship detached sigstore material and no bundle. `spec_version`
  rose to 2, so a consumer preflighting the advertised
  `binary-audit.release-review` capability must move in lockstep — a build
  advertising `spec_version` 2 will refuse a `spec_version` 1 spec, and a
  consumer pinned to 1 must bump before installing this release. Report
  `schema_version` is unchanged (1): detached mode adds reason codes
  (`certificate_missing`, `certificate_unreadable`, `signature_missing`,
  `signature_unreadable`, `verification_infrastructure_unavailable`), not report
  shape.
- **A cosign trust-root outage no longer reads as a signature verdict**
  (`release-review` signature check, 1.40.0). Detached verification needs a live
  Sigstore-TUF and Rekor lookup that a bundle bakes in, so a review run while
  those are unreachable would fail cosign with a network error. That is
  audit-infrastructure breakage, not a signer the policy disallows: the cascade
  now classifies cosign's own trust-bootstrap failure phrasing as
  `verification_infrastructure_unavailable` (ERROR) and stops, at every probe,
  rather than emitting a `signature_failure` BLOCK. The same classifier guards
  the bundle path, where a cold trust-root cache with no network is the same
  outage — closing a latent false-malice case there too. The classifier reads
  only cosign's fatal error line and excludes its evidence-load and
  identity-mismatch lines, so neither the non-fatal trusted-root warning nor the
  caller-supplied evidence path or cert SAN that cosign echoes can steer a
  genuine signature failure into it; an unrecognized fatal line falls through to
  BLOCK (fail-closed). Detached mode uses
  cosign's deprecated `--certificate`/`--signature` flags (a known risk, parked
  with the feature; no bundle synthesis, and `--insecure-ignore-tlog` stays
  rejected).

## 1.39.0 - 2026-08-25

- **Scanner discovery and OSV coverage stop misreporting two benign states as
  breakage** (1.39.0). (1) A `tools.json` scanner cache that is empty (a
  truncated write) or otherwise not a JSON object no longer poisons every audit
  into "all scanners missing": `ensure_tools_file` normalizes it to `{}` before
  any read or write, so a broken cache self-heals on the next run, and
  `tool_cache_set` now validates its jq output before replacing the file —
  previously jq read zero documents from a 0-byte cache, ran no filter, and
  wrote an empty file while exiting 0, clobbering the cache for good.
  `install.sh` guards the same clobber in its legacy-migration merge and
  normalizes an imported empty/truncated `tools.json`. The cache is
  re-derivable (detection re-probes), so overwriting a broken file loses
  nothing. (2) A project whose lockfiles hold zero packages no longer reads as
  `osv-scanner failed` (a degraded WARN indistinguishable from a finding):
  osv-scanner exits nonzero with empty stdout and `No package sources found` on
  stderr for a dependency-free scan, which safe now classifies as a clean empty
  result, in both the machine-audit and repo-audit osv paths. The signal is the
  same positive stderr phrase `osv_probe_format_support` already trusts; a real
  crash prints a different error, so a future osv reword degrades safely to the
  conservative "failed" and never suppresses a real error.

## 1.38.0 - 2026-08-25

- **`release-review` hardens three input paths against traversal, mis-mounting,
  and byte-order-decided verdicts** (defense-in-depth, no change to a verdict on
  any legitimate input). (1) A TUF trust target name that is absolute or carries
  a `..` segment is refused at spec validation, and a non-hex trusted-metadata
  digest is refused at the check — both are joined into the paths the `tuf` check
  hashes, where `filepath.Join`'s `Clean` would resolve `..` out of the mirror
  tree. (2) An `exec` artifact whose directory path contains a `:` is `ERROR`
  (`artifact_path_unmappable`): podman splits a `-v` spec on `:`, so such a path
  would mis-split the bind mount and the sandbox cannot be built safely. (3)
  `safe-core package-verdict` now refuses an evidence document that names the same
  member twice: `encoding/json` keeps the last occurrence silently, so two
  conflicting values for one fact would resolve by byte order. These are
  divergences 16–17 in the release-review ledger plus a shared
  `internal/strictjson` check; the evidence document is machine-assembled, so (3)
  is belt-and-suspenders.

## 1.37.0 - 2026-08-25

- **A non-interactive install gate now fails closed when the project audit
  cannot run.** The install preflight (`safe_gate_scan_project`) already refused
  critical findings in a non-TTY shell (exit 102); a scan that failed *outright*
  — most commonly required scanners missing, which returns a non-zero exit — was
  the one no-verdict path that still warned and proceeded. In a non-interactive
  shell there is no operator to weigh that warning, so it now refuses with exit
  100 ("audit-infrastructure breakage, not a package finding; fix the scanner and
  retry"), mirroring the projected-dependency scan guard. Interactive shells are
  unchanged: the operator still sees the warning and proceeds. Scope note: this
  is the missing-scanner / outright-failure path only; the sibling no-verdict
  sites (an unwritable result destination, or a scan that exits 0 with an
  unreadable document) still warn-and-proceed and are parked to the audit lane.

## 1.36.0 - 2026-08-25

- **`safe run host-allow export` / `import` replicate a reviewed allow set to a
  fresh machine.** The host-allow set is per-machine by design, so bringing up a
  second machine used to mean rediscovering the first's whole WARN-verdict allow
  set one failed install at a time. `export [--json]` dumps the set as a portable
  JSON document (`schema: safe-host-allow-export/1`) — `name@version`, ecosystem,
  the public registry integrity hash, reason, and date; no secrets. `import
  <file> [--dry-run]` applies a reviewed set in one explicit operator-run action:
  it is TTY-gated exactly like `add`/`update` (a real apply refuses non-TTY with
  exit 102 and initializes no state before that gate; `--dry-run` is the
  read-only preview an agent may run). It accepts only exact version pins — never
  a range, dist-tag, or npm source spec (`file:`/`git+…`) — writes an entry only
  when that exact version verifies against the registry (re-fetching integrity
  rather than trusting the file's hash), never overwrites a divergent local pin,
  and preserves each grant's original date. The allow set is deliberately not
  auto-synced between machines — import keeps the human review in the loop.

## 1.35.0 - 2026-08-25

- **JVM/Maven dependencies are now OSV-covered, without command-gating.** `safe
  audit repo-audit` sweeps `pom.xml` and `gradle.lockfile` through OSV like any
  other lockfile, and `safe audit package-audit --ecosystem Maven <group:artifact>@<version>`
  is a documented single-coordinate preflight (`Maven`, `maven` and `gradle`
  all map to the OSV `Maven` ecosystem). Gradle and Maven are declarative —
  dependencies resolve at build time with no discrete install verb to PATH-wrap
  the way `npm install <pkg>` is — so there is no `mvn`/`gradle` shim and no
  per-ecosystem JVM auditor: coverage without auto-gating is the honest end
  state, not a stepping stone. Socket has no Maven tier, so a JVM audit is
  OSV-only and its behavioral tier degrades to a disclosed `Socket has no Maven
  tier` skip — never a false GO, and never an infrastructure-outage signal. A
  qualified Maven version OSV cannot range-match (`1.0.0.RELEASE`) resolves to a
  WARN with a pin-hint rather than a silent pass.

## 1.34.0 - 2026-08-25

- **The six `binary-audit` bash sub-lanes are deleted; `release-review` is the
  one binary-audit command.** `safe audit binary-audit release github`,
  `vuln github-release`, the three `verify` lanes (`release-asset`,
  `sigstore-bundle`, `tuf-bootstrap`) and `exec` no longer exist — the Go
  `release-review` composite has done their whole job since 1.32.0, and keeping
  them was dual maintenance. Their capability keys are withdrawn: `safe audit
  capabilities` now advertises only `binary-audit.release-review` under the
  `binary-audit` group (`SAFE_AUDIT_VERSION` → 0.3.0), and `safe doctor` reports
  one `release-review` feature (ready when `cosign` and `podman` are present —
  the composite's only external tools; checksum, TUF mirror, release and vuln are
  pure Go, and the sub-lanes' `timeout` and `python` dependencies are gone). The
  parity corpus that diffed the two lanes retires with them; the verdict-affecting
  divergences it checked are now in-process Go goldens
  (`internal/releasereview/ledger_test.go`), and a systematic differential golden
  froze the bash version comparator before its deletion
  (`version_test.go`). No release verdict changes.

## 1.33.0 - 2026-08-25

- **`release-review` now pins `GITHUB_TOKEN` to the base URL's origin and puts a
  deadline on its `cosign` subprocesses.** The `release` and `vuln` checks make
  two of their requests to absolute URLs GitHub itself returns — a `Link`
  rel="next" target and an annotated tag object's address — and the bearer token
  is now attached only when such a URL shares the base URL's origin (scheme, host,
  and effective port), so a compromised or proxied response cannot steer the
  credential elsewhere. The pin covers redirects too: the client installs its own
  redirect policy, because Go's default forwards the header to any
  same-host-or-subdomain target by hostname alone — dropping scheme and port. The
  `signature` and `tuf` checks run their `cosign` invocations under the same
  Go-context deadline the `exec` check uses; a cosign that runs past it — or that
  exits while a descendant holds its output pipe open — is `ERROR`
  (`verification_timeout` / `bootstrap_timeout`), never the `BLOCK` a real
  verification or bootstrap failure produces: a tool that never answered is the
  review failing to run, not a finding about the release. Both are deliberate
  divergences from the bash sub-lanes (ledger entries 14 and 15) and carry Go
  regression tests. No verdict on any well-formed release changes.

## 1.32.0 - 2026-08-24

- **`release-review`'s version comparison now cuts file suffixes with gnulib's
  actual forward-scan `file_prefixlen`.** The earlier port used a backward scan
  that could cut a version string's prefix to empty and cut trailing runs the
  real `filevercmp` leaves whole, so on degenerate-but-parseable shapes it
  decided a `vuln` advisory range opposite to the `sort -V` bash oracle — e.g.
  `1.2.V.` compared as `1.2`, dropping an advisory the oracle matched
  (fail-open). The comparison of every well-formed version is unchanged; the
  captured regression pairs in `version_test.go` pin the corrected edge cases to
  the bash oracle's verdicts.

- **`release-review` is now advertised as `binary-audit.release-review` in
  `safe audit capabilities`.** A capability key is a promise that the surface
  behind it is whole, and with all six checks live it is. The advertisement
  carries the contract as well as the key: a new `versions` object states the
  `spec_version` the composite accepts and the `report_schema_version` it emits,
  so a consumer preflights both instead of discovering them from a refusal.
  Those numbers are what `safe-core release-review --versions` prints, and
  `tests/audit/release_review_forward.sh` fails if the advertisement and the
  engine ever disagree — a capability promising a schema its engine does not
  accept would be worse than no capability at all. The capabilities payload
  gaining a key and an object is a change to that surface, so
  `SAFE_AUDIT_VERSION` moves to `0.2.0`; it versions the capabilities command
  and is independent of `SAFE_VERSION`. The six `binary-audit` sub-lanes stay
  advertised beside the composite: they are still callable, and a key is
  withdrawn when its command is deleted, not when a successor lands.

- **The `exec` sandbox no longer runs the release binary through a shell.** The
  bash lane wrapped it in `sh -c 'exec /artifact/<name> "$@"' sh` to forward its
  arguments, which spliced a spec-supplied file name into shell program text: an
  artifact named `x|touch PWNED` executed the second half of its own name inside
  the container. It was contained — the injected code ran under the same
  `--network=none --read-only --cap-drop=ALL` sandbox as the untrusted binary
  the check runs by design — but the name becomes attacker-chosen the day a
  consumer smokes a binary under the name an archive gave it. Go passes argv as
  argv, so the wrapper bought nothing; podman is now handed the artifact path as
  one argv entry followed by its arguments.

- **A fixture-parity corpus (`tests/corpus/`) runs the same releases through
  both the bash sub-lanes and the composite and diffs their verdicts.** The
  composite is a surface the bash suites cannot exercise through their own CLIs,
  so this is its parity belt, and it stays until those sub-lanes are deleted.
  Both lanes are driven over real HTTP from one local fixture server — bash
  through curl, the composite through `net/http` — because mocking each side
  separately would compare two different fixtures and call the result parity.
  Twelve cases assert the lanes agree; eight assert they differ in exactly the
  way the divergence ledger records, so a ledgered divergence that quietly stops
  happening fails the suite as loudly as one that appears. That covers every
  verdict-affecting ledger entry, including the ones inherited from earlier
  slices — a missing `cosign` or `podman`, and a missing `exec` artifact, were
  claims about how the composite differs from bash that nothing checked until
  now.

- **`release-review` implements `release` and `vuln`, completing all six
  checks.** Both are native Go against the GitHub REST API — no `curl`, no `jq`,
  no subprocess. `release` reads the release's channel, its age, whether it
  carries the asset the spec names, whether other releases were published the
  same day, what changed against its predecessor, and whether GitHub reports the
  tagged commit as signed; every adverse answer is `BLOCK`, because every one of
  them is a fact about the release. `vuln` matches the version against the
  repository's published advisories: high or critical is `BLOCK`, lower is
  `WARN`, and an advisory whose affected range cannot be read is `BLOCK` — a
  mapping that might cover the version fails closed. Version comparison is a
  port of GNU version sort, the semantics `sort -V` gave the bash lanes, so a
  release candidate still sorts above its release exactly as it did there; the
  port's tables were captured by running the bash functions rather than written
  from memory. `checks.release.asset` is required when the check is enabled.
  **Three deliberate divergences from the bash sub-lanes, all ledgered in
  `docs/release-review.md`:** a GitHub that cannot be read is now `ERROR` (exit
  30) rather than `BLOCK` — only a `404` is evidence about the release, and its
  message names the private-repository-without-`GITHUB_TOKEN` case, because
  GitHub answers 404 rather than 403 for a read it will not authorize; paginated
  listings follow the `Link` header instead of silently deciding on the first
  page of 100, with a 10-page bound that is always reported; and an advisory
  naming no readable version range is ambiguous rather than absent, closing a
  fail-open where the bash lane read it as "does not affect this version".
  `GITHUB_TOKEN`, when set, is sent as an `Authorization` header and reaches
  nothing else — no URL, no report, no reason, no error message.

## 1.31.0 - 2026-08-24

- **`release-review` implements `signature`, `tuf` and `exec`, and can now
  return a top-level `GO`.** Four of the six checks are live; `release` and
  `vuln` remain schema-only and refused if enabled, and the composite stays
  unadvertised in `safe audit capabilities` until they land. `signature`
  verifies each artifact's Sigstore bundle with `cosign verify-blob` against the
  spec's identity policy, and re-probes a failure with wildcard identity and
  issuer so the report distinguishes a bundle that does not verify at all
  (`signature_failure`) from one signed by the wrong identity or the wrong
  issuer — both, when both are wrong. `tuf` bootstraps `cosign initialize`
  against a pinned root over the spec's local mirror and compares each named
  trust target against the trusted metadata. `exec` runs the release binary
  under the same podman sandbox the bash lane used — no network, read-only
  artifact bind, every capability dropped, tmpfs scratch — and reports how it
  behaved, capturing at most 64 KiB of each output stream so a binary that
  floods its output cannot grow the reviewer's memory until it is OOM-killed
  mid-review (the bash lane bounded the same flood on disk instead). **`checksum_only_verification` earns its retirement**: a matched
  digest no longer warns when an enabled `signature` check verified that same
  artifact (matched by position, since a spec may repeat an asset name), so a
  verified release exits 0 for the first time. Signature *metadata* alone still
  does not suppress it — presence of a bundle path is not verification.
  Three severities deliberately diverge from the bash sub-lanes: a missing
  `cosign` or `podman` is `ERROR` (exit 30, audit-infrastructure breakage with
  an install as its recovery) rather than `BLOCK`/`WARN`, and a missing `exec`
  artifact is `BLOCK` rather than `WARN`, because the same observation must not
  be classified two ways inside one composite. Three external dependencies
  disappear in the port: the python HTTP bridge (the mirror is served by a
  loopback listener from Go's own stdlib), the `sha256sum`/`shasum` preflight
  (hashing is native), and coreutils `timeout` (the deadline is a Go context
  with SIGTERM and a 5s kill delay). `docs/release-review.md` carries the new
  reason taxonomy per check and a full divergence ledger.

## 1.30.0 - 2026-08-24

- **`safe audit binary-audit release-review --spec PATH` reviews a whole
  release from one spec and emits one report.** Judging a release meant running
  the six `binary-audit` sub-commands in sequence and stitching their JSON
  together caller-side, which put the aggregation logic — the part that decides
  what a release is worth — in every consumer rather than in `safe`. The
  composite takes a spec naming the subject, its artifacts, the evidence
  collected for each, and which checks to run; it returns a single report
  (`schema_version` 1) with a per-check breakdown and one top-level verdict.
  Exit codes are 0/10/20 as elsewhere, plus 30 for a review that broke
  (audit-infrastructure breakage, never a release finding) and 3 for a spec
  that cannot be read or validated, which is never a verdict. Advisory checks
  may warn but never decide the run, and their own uncapped verdict still
  appears in the report. The spec is decoded strictly: unknown fields anywhere,
  anything appended after the first JSON document, and a member repeated inside
  one object are all refused, so a stale or ambiguous spec fails immediately
  rather than halfway through a review — or, worse, silently resolving to
  whichever of two contradictory values came last. This build implements the
  `checksum` check only — `signature`, `release`, `vuln`, `tuf`, and `exec` are
  named in the schema and refused if enabled, and the composite is deliberately
  not advertised in `safe audit capabilities` until they land. One consequence
  is deliberate: since nothing here verifies a checksum file, a verified
  artifact still warns with `checksum_only_verification` and this build cannot
  return a top-level `GO`. Signature metadata in the spec does not change that
  — presence of an unverified bundle path is not verification.
  `docs/release-review.md` carries
  the spec, the report schema, the reason taxonomy, and the one deliberate
  divergence from the bash checksum lane (a single-entry checksum file answers
  for an unnamed asset; a multi-entry one reports "no entry" instead of
  mislabeling it as a mismatch).

## 1.29.0 - 2026-08-21

- **`verify sigstore-bundle` accepts `--identity-regexp` as an alternative to
  the exact `--identity`.** GitHub attestation-style per-asset bundles — the
  shape openai/codex publishes — are signed by a tag-bound workflow identity
  (`https://github.com/openai/codex/.github/workflows/...@refs/tags/<tag>`),
  which changes on every release and therefore cannot be pinned as an exact
  identity. The flag maps to cosign's `--certificate-identity-regexp` and is
  used for the main verification pass and the identity probe alike, so a
  regexp-mode policy failure still classifies as `identity_mismatch` rather
  than a blanket signature failure. It is mutually exclusive with `--identity`
  and one of the two is required. `verify release-asset` already exposed
  `--certificate-identity-regexp`, so this closes an inconsistency inside the
  binary-audit lane rather than adding a new capability: whichever flag was
  given is what the JSON payload reports (`expected_identity` and
  `expected_identity_regexp`, each null when unset).

## 1.28.0 - 2026-08-15

- **The Socket cache location is now a first-class config knob.** The cache root
  was resolvable only via `SAFE_AUDIT_SOCKET_CACHE_DIR`, an env var the docs
  framed as test-only, even though relocating the cache to a shared/synced path
  is a legitimate recurring need (pay Socket's ~per-package scoring once
  fleet-wide instead of on every machine). `install.socket.cache_dir` now sits
  beside `install.socket.cache_ttl_days` as a supported, documented setting; a
  leading `~/` expands to `$HOME`. Precedence is env override →
  `install.socket.cache_dir` → the `~/.cache/safe/socket` default, so existing
  setups and the test suite are unchanged. No verdict behavior changes: cache
  entries are per-package JSON keyed by purl (no secrets), atomically written,
  and TTL-bounded, which is what makes a synced cache dir safe to share across
  trusted machines.

## 1.27.0 - 2026-08-14

- **Socket "no record of this package" is no longer conflated with a Socket
  outage.** A package Socket has never scored (a 404/`not_found`) produced the
  `socket_error` cause — the same one a real timeout, auth failure, or 429
  outage produces — so it could not be tolerated without also tolerating genuine
  outages, and ecosystems with no host-allow lane (go, cargo) had no override at
  all. `not_found` now carries its own `socket_not_found` cause. It stays a WARN
  by default (a package Socket has never seen can be a fresh typosquat in an
  ecosystem Socket fully indexes, like npm/PyPI), but it is independently
  tolerable via `install.auto_allow_tolerate` — opt-in, per machine — which is
  the only override lane for go/cargo, where host-allow does not apply. Sibling
  versions on a ranged update are classified the same way. This is what lets a
  vetted `go install golang.org/x/vuln/cmd/govulncheck@<pinned>` (OSV and
  blocklist PASS; Socket simply has no record) be allowed on a Go box without a
  blanket bypass. Socket does index Go and Rust — this is per-package absence of
  data, not a structural ecosystem gap, so an indexed module still gets its real
  behavioral score.

## 1.26.0 - 2026-08-14

- **Non-global Composer installs honor `--working-dir`/`-d` when scanning.** A
  non-global `composer install`/`update`/`require`/`reinstall` — and a
  package-less `create-project` — run with an effective working directory
  (`-d <dir>`, `-d<dir>`, `--working-dir <dir>`, `--working-dir=<dir>`, at either
  argument position) now runs its project presence check and dependency scan in
  THAT directory rather than the process cwd. Previously the scan targeted the
  caller's cwd, so `composer install -d /path/project` from an unrelated
  directory skipped the project scan (or audited the wrong tree) before
  delegating. An existing working directory that cannot be entered now refuses
  (exit 100) instead of delegating unaudited; a nonexistent one has nothing to
  scan and delegates (Composer rejects it). A repeated working-dir option
  resolves first-wins (`--working-dir=A --working-dir=B` audits A, matching
  Composer), and the directory is entered with physical path semantics so a
  symlinked `..` resolves to the same project Composer's `chdir` reaches. The
  effective directory is also threaded to safe-audit as `--project-dir`, closing
  the same gap for the glued `-d<dir>` form. The leading glued form
  (`composer -d<dir> install`) stays fail-closed as before.

## 1.25.0 - 2026-08-13

- **Composer `reinstall` and `create-project` are now gated.** Both fetch remote
  artifacts but were recognized-but-passthrough. `reinstall` re-fetches the
  locked tree, so it is audited as an install-class project scan (covering both
  `reinstall` and `reinstall vendor/pkg`). `create-project` audits only its
  first positional package as the root package; Composer's explicit `[version]`
  positional overrides a version fused into the name, and the `[directory]`
  positional is never a package. Any `--require` additions are audited on top of
  the root. A `create-project` with no root but a `--require` addition, or a
  bare one, is install-class: safe scans the current project (and audits the
  additions), or fails closed when there is no project. `--stability`/`-s` (a
  candidate selector safe-audit cannot model) and ambiguous multi-character
  short-option bundles (e.g. `-nd`, which Symfony parses as `-n` plus a
  `-d<dir>` that shifts the package boundary) both refuse with a pin/unbundle
  hint rather than audit a guess. Because Composer binds command options lazily,
  a `--stability` or `--require` placed *before* the subcommand
  (`composer --require=… create-project …`) is caught too — it refuses rather
  than fetch unaudited. Value-taking flags (`--repository`,
  `--repository-url`, `--working-dir`, …) can no longer be mistaken for the
  package, and `--repository-url` reaches the audit as the custom source.
  Abbreviations of both commands (`composer creat`, `composer reins`) now refuse
  with a canonical spelling instead of passing through unaudited — closing a
  bypass where Symfony would expand the prefix and fetch before the gate saw it.

## 1.24.0 - 2026-08-13

- **`safe doctor`'s mise-shim warning is now actionable.** When mise shims are
  bound to the gate wrapper, doctor printed "repoint the shims at the real mise
  binary" — whose obvious execution, a bare `mise reshim`, rebinds them to the
  wrapper again (the wrapper shadows the real mise on PATH), recreating the very
  drift it warned about. It now prints a runnable repair that strips safe's bin
  dir from `PATH` for the reshim, so mise relinks the shims to the real binary.
  The gate bin dir is exposed in `safe doctor --json` under
  `environment.install_wrappers.bin_root`.

## 1.23.0 - 2026-08-13

- **`safe doctor` now reports the ecosystem auditors it was blind to.**
  `govulncheck`, `pip-audit`, `cargo-audit`, and `composer` are needed only
  when a project of that ecosystem is audited, so doctor never listed them —
  and answered "no missing prerequisites" on a box that had none of them. They
  now appear as a distinct advisory ("ecosystem auditors — present only matters
  when auditing that ecosystem") reporting each present/absent, and surface in
  `--json` under `features.ecosystem_auditors`. They are deliberately NOT
  missing prerequisites: a machine that never touches Go does not owe
  `govulncheck`, and a `repo-audit` that needs one already WARNs and names it.

## 1.22.0 - 2026-08-13

- **A partly-failed ecosystem audit no longer hard-refuses the install.** The
  project gate classed a scanner as broken infrastructure by matching
  `/fail|error/` against its free-form note, so a `pip-audit` that covered
  `requirements.txt` and only broke on `requirements-dev.txt` — status
  `partial`, note `pip-audit failed for: …` — was refused with exit 100 as if
  nothing had been checked, a dead end no allow could rescue. "broken" is now
  the structural `status == "error"` alone; a `partial` run (real, if
  incomplete, coverage) is disclosed on the `not run:` line and WARNs the
  verdict like any other degraded tier. The same note-regex also misfired on
  lockfile paths containing "fail"/"error". Only a scanner that returned
  nothing usable refuses.

  As part of the same move, `syft_status` now distinguishes its own markers: a
  `syft failed` (the executable ran and exited nonzero, leaving an empty SBOM
  that grype then scans) statuses `error` and refuses, while `syft unavailable`
  (absent) stays a disclosed skip. Collapsing both to `skipped` — harmless
  while the note-regex still caught "failed" — would otherwise have let a real
  syft execution failure pass under `--yes` once the regex was gone.

## 1.21.0 - 2026-08-13

- **Removed a latent typosquat vector: the sandboxed audit "preflight."**
  `safe run` built an audit command as `npx --yes safe-audit package-audit …`
  inside a Podman sandbox — an unpinned fetch of a public npm package named
  `safe-audit` that this repo has never published (the name is 404 on the
  registry). On every real machine the fetch failed, the preflight returned
  "inconclusive," and execution continued — so the check never produced a
  verdict. But had anyone registered that name, `safe` would have run their
  code (inside the confinement) *and* let it author a gate verdict. The whole
  preflight path is removed; the sandbox's own confinement is unchanged.

- **`host-allow add`/`update` and `scripts-allow add` now always require
  `--reason`.** That requirement previously lived only in the preflight's
  always-taken "inconclusive" branch, so removing the preflight would have
  silently dropped it. A trust escalation carrying an operator reason is the
  audit trail for bypassing the sandbox default; it is now unconditional,
  matching `block add`. (The audit-gated affordance where a clean verdict let
  you skip the reason only ever worked against a mocked audit; restoring it
  the honest way — auditing on the host — is tracked for a follow-up.)

## 1.20.0 - 2026-08-13

- **Fixed — a Go repo lost its entire OSV tier, silently.** Discovery handed
  osv-scanner `go.sum`, which its Go extractor has never read (it reads
  `go.mod`). osv-scanner treats a file it cannot extract as fatal for the
  *whole batch*: it exits nonzero, writes nothing, and discards the lockfiles
  it had already read. So a Go repo got no OSV coverage at all, and in a mixed
  repo the Go file took the npm results down with it — 54 advisories were
  invisible in the repo that surfaced this — while the audit still printed
  `repo-audit: finished`.

  What safe hands the scanner is now translated first: `go.sum` resolves to its
  sibling `go.mod`, `bun.lockb` to its sibling `bun.lock`, and a file with no
  readable stand-in is dropped and reported rather than passed in to kill the
  batch.

- If the osv batch fails anyway, each lockfile is rescanned on its own and the
  results merged. One unreadable file now costs its own coverage instead of the
  whole tier; the tool status becomes `partial` and names the file.

- Lost coverage is stated where the operator reads it. `repo-audit` and
  `machine-audit` close with `finished ... with degraded coverage: <tiers>`
  instead of a clean `finished`, and the install gate's `not run:` line now
  includes core tiers, not just ecosystem audits. The result JSON already
  carried this in `tool_status`; nothing surfaced it.

- **`bun.lock` and `bun.lockb` are discovered.** Bun projects were invisible to
  `repo-audit`: no lockfile found, so nothing was audited. `bun.lock` is read
  by osv-scanner directly; `bun.lockb` is binary and has no extractor, so it
  counts as dependency evidence but is never handed to the scanner.

- **New: `safe audit lockfile-support [--json]`**, which probes the installed
  osv-scanner against every lockfile format safe hands it and reports any it
  can no longer read. `safe doctor` runs it and lists dropped extractors under
  missing prerequisites, so a scanner upgrade that strips a tier is visible
  before it costs a scan. This defect shipped in an osv-scanner release and was
  caught by a user, not by a check.

## 1.19.0 - 2026-08-12

- **Breaking — `safe audit` subcommands renamed to four narrow surfaces.**
  `check` → `package-audit`, `scan --project <path>` → `repo-audit [<path>]`,
  `scan` → `machine-audit`, and `binary`/`verify`/`release`/`vuln` → subverbs
  of `binary-audit`. The old spellings are gone; there are no aliases. Each
  surface now has one role and one vocabulary, over the same shared internals
  (`scan_machine` is unchanged).

  The reason is a defect the shared entrypoint kept producing: `scan` served
  both a project audit and a fleet audit from one body, iterating machine
  targets unconditionally, so auditing a directory printed fleet vocabulary —
  `scan: finished rainbow project '/home/…'`. `repo-audit` has no machine
  dimension at all; it resolves the local machine only because `scan_machine`
  needs an execution context, and never names it. Auditing a project on a
  remote host stays available as
  `safe audit machine-audit --project <path> --machine <name>`.

  `repo-audit` also takes its target as a positional path defaulting to `.`
  rather than `--project`, and rejects `--all`/`--machine` with a message
  naming `machine-audit`.

- `safe audit package-audit` exits **30** when it could not produce a verdict at all —
  the verdict engine is missing, version-skewed, or failed, or the evidence
  could not be assembled. Previously this shared exit 20 with a genuine BLOCK,
  so broken tooling was indistinguishable from a real refusal about the
  package. 30 carries no evidence about the package and is repaired, not
  retried; through the gate it refuses with exit 100 and a message naming the
  breakage rather than offering an allow entry. `docs/contract/agent-contract.json`
  documents the new code.

## 1.18.0 - 2026-08-12

- The verdict decision now lives in Go (`internal/verdict`, exposed as
  `safe-core package-verdict`). `bin/safe-audit` still gathers all evidence —
  version resolution, Socket scoring, OSV classification, release age,
  registry trust, blocklist state — and advisory classification stays in bash
  because it needs semver range matching. Only the decision moved, so there is
  one implementation of the policy rather than a bash copy that drifts. No
  verdict changes: the existing 338 golden cases pass unmodified.

- `safe-core` is now required for every audit, not just `npm dedupe`/`prune`.
  A missing or version-skewed `safe-core` refuses as audit-infrastructure
  breakage with a "rerun install.sh" recovery path, never as a package
  finding, and never as a verdict. `install.sh` already rebuilds and
  reinstalls `safe-core` on every run, and `safe doctor` already reports skew.

## 1.17.0 - 2026-08-12

- `install.socket.mode=never` no longer produces a clean GO on its own. Since
  Socket became the only behavioral tier, a check that skips it has gathered
  no behavioral evidence, and declining to look does not make an artifact
  safer — so the skip warns and is recorded as `socket_disabled`, distinct
  from the causes that mean Socket failed. The skip stays free: no request, no
  timeout. Operators who want that posture routinely can add `socket_disabled`
  to `install.auto_allow_tolerate`, which passes the gate and records
  `WARN_TOLERATED` rather than `GO`.

## 1.16.0 - 2026-08-12

- GuardDog has been removed from the install gate. Socket is now the primary
  behavioral tier for every check unless `install.socket.mode=never` is set.
  A critical `supplyChainRisk` alert BLOCKs; critical vulnerability, high
  alerts, and scores below 70 WARN. The retired behavioral-ack override lane
  and its configuration have been removed. Validated successful Socket results
  now cache for seven days by exact resolved package identity; expired entries
  are context only and never decide a verdict.
  Every resolved version is scored, not only the primary one, so a clean
  version can no longer carry a flagged sibling through a ranged update; a
  version that cannot be scored is reported unproven rather than assumed
  clean. Alert classification is exhaustive: a critical alert in a category
  safe does not recognize is treated as unresolved, never as clean. Socket
  error bodies are classified into fixed reason codes and their text is
  discarded — provider responses can carry account context and never reach a
  receipt, cache, or terminal.

## 1.15.0 - 2026-08-12

- npm gate routing covers install, update, ci, exec, and lock-diff aliases and
  abbreviations before delegation. It uses a checked-in full command/alias
  snapshot with exact alias priority, so non-fetch aliases such as `c` and
  `un` stay passthrough while abbreviated fetch routes (including alias
  prefixes such as `ad` and `dd`) are audited; camel-case normalization is
  covered too.
- Composer accepts only canonical `install`, `update`, and `require`
  spellings, plus exact `global`, on its gated surface, case-insensitively to
  match Symfony. Aliases targeting those commands and gated-looking prefixes
  refuse before delegation with a canonical spelling plus `composer run-script`
  escape hatch. The Unix-only global-home resolver ignores Windows-shaped
  environment variables. An accepted Composer-global route scans the resolved
  global home plus the first absolute `--working-dir` project; relative working
  directories and package-less `require` forms refuse before an interactive
  selection can bypass audit. Require option values never become package
  operands. Original tokens remain unchanged on every delegated path.

## 1.14.0 - 2026-08-11

- Fresh releases whose initial Socket score times out now receive one bounded
  patience retry (`install.socket.fresh_scan_budget_seconds`, default 90s).
  If Socket still has no score, receipts record `PENDING`; a clean OSV and
  blocklist verdict may proceed with that disclosed note, while any incomplete
  or adverse companion evidence remains WARN/BLOCK.
- Socket low-score detection now reads the current Socket CLI score envelope
  (`data.self.score.overall`), so an overall score below 70 again produces the
  existing `socket_low_score` WARN.
- Package-level OSV pagination keeps its accumulating advisory corpus in
  scratch files instead of passing it through jq arguments, preventing
  `E2BIG` from disabling the cooldown security-fix waiver for large advisory
  histories.

## 1.13.0 - 2026-08-11

- `safe run <tool> [args...]` now silently delegates a bare wrapped tool name
  (for example `npm` or `go`) to its verified PATH gate wrapper, so the normal
  audited package-manager lane handles the operation instead of treating the
  tool itself as an npx-style package at `latest`. Versioned specs stay on the
  package lane. Command paths and missing, unmarked, or self-referential
  targets refuse with exit 100 rather than bypassing the gate.

## 1.12.0 - 2026-08-10

- npm gate: `npm dedupe` (including `ddp`) and `npm prune` now project their
  package-lock-only mutation into a scratch directory before delegation. An
  empty lock diff delegates directly; added and changed-to registry package
  versions receive the normal per-target install audit, while pre-existing
  findings on untouched packages do not block the operation. The projected
  dependency scan, npm projection, or lock-diff parse failure fails closed as
  audit-infrastructure breakage rather than a package finding. This first
  version covers npm only; pnpm, yarn, and bun equivalents remain outside the
  lane.
- bootstrap: added the stdlib-only Go `safe-core` binary and its initial
  `lockdiff` subcommand for npm lockfileVersion 2/3 package-map diffs.
  `install.sh` now requires Go, builds `safe-core` with the safe version, and
  installs it alongside the bash binaries; `safe doctor` reports missing or
  version-drifted safe-core as a repair warning.

## 1.11.1 - 2026-08-10

- gate/mise: a bare tool name the registry cannot resolve but the mise
  config pins under exactly one backend now refuses with the configured
  spec to rerun (`rerun with the full spec 'npm:@scope/tool'`, preserving
  the version and options the operator typed) instead of
  misframing the spelling as safe/mise infrastructure breakage. mise itself
  does not act on the bare form of a backend tool, so safe never resolves
  and proceeds — the audit would vouch for an artifact the delegate never
  touches. Ambiguous (two backends, one name) and truly unknown names keep
  the infrastructure refusal.
- gate/mise: a leading-@ npm scope in a bare spec is no longer read as a
  version separator — `mise use @scope/tool` was refused as a malformed
  tool spec; it now takes the normal resolution (and hint) path.

## 1.11.0 - 2026-08-04

- Behavioral acknowledgement (operator FP lane, ruled 2026-08-04 after
  GuardDog's popular-package behavioral false positives reached BLOCK tier:
  graphifyy, prettier, qwen-code). `safe run host-allow add <pkg>@<version>
  --acknowledge-behavioral --reason "..."` (TTY-gated) records the exact
  GuardDog rule set from a check receipt as operator-reviewed false
  positives for that exact version. `safe audit check` then downgrades a
  GuardDog high-risk BLOCK to a host-allowable WARN
  (`guarddog_high_risk_acknowledged`) only while ALL of: the live rule set
  stays a subset of the acknowledged one (new rules veto), OSV reports
  nothing affecting the version and is reachable (any affecting advisory or
  OSV outage voids the ack), and Socket — force-consulted as the second
  opinion whenever the ack is a candidate, tier-3 skip suspended — reports
  nothing high/critical. Blocklist, MAL-* records and OSV-critical stay
  unoverridable; multi-version resolutions never match; `host-allow update`
  drops the ack (it never carries to an unreviewed version). Gate BLOCK
  refusals for behavioral findings now name the lane; the agent contract
  documents it as operator-only (agents relay, never run).

## 1.10.2 - 2026-08-04

- GuardDog invocations no longer run under `ulimit -f` (RLIMIT_FSIZE):
  the limit bound every file the process tree writes — including the
  package tarball GuardDog downloads before scanning — so any npm package
  whose tarball (or any single extracted file) exceeded 16 MiB died
  mid-download as `download-package: [Errno 27] File too large`, silently
  zeroing behavioral coverage for large packages (found live on
  `@qwen-code/qwen-code@0.21.5`, 24.6 MB; GuardDog v3.1.0 itself imposes no
  file-size limit — source audit). Both output streams are now live-capped
  by `head -c` pipes on what safe keeps: runaway JSON still fails with the
  same legible per-stream-limit note, a stderr flood stops at the limit
  instead of running its wall-clock budget against the scratch filesystem,
  the scan's own exit status is carried through the pipe structure (a
  failing capture — e.g. `head` on a full filesystem — is named "check
  free space" via an in-memory note instead of masking GuardDog's status
  or being written to the very filesystem it diagnoses). GuardDog's
  internal writes are bounded by its own archive-bomb limits and the
  wall-clock budget — the same disk-exposure class its workdir always had.

## 1.10.1 - 2026-08-04

- Gate audit leash is now computed from the audit's sequential worst case
  (Socket sub-budget × 2 attempts + GuardDog budget × (version probe + up
  to 4 resolved versions) + 80s paginated OSV per version and cooldown
  re-query + 120s bounded-fetch overhead; 1150s with defaults) instead of a
  flat 30s that
  was smaller than the Socket probe's own 30s timeout — a hanging Socket
  backend consumed the entire leash and every uncached install died as an
  illegible `TIMEOUT_FAILCLOSED` that host-allow cannot rescue (live during
  the 2026-08-04 Socket scoring outage). The gate now also hands the audit
  child a 15s Socket budget (`SAFE_AUDIT_SOCKET_TIMEOUT`, caller value
  wins), so a Socket hang degrades to its legible per-component infra WARN
  inside a completed audit. `SAFE_INSTALL_TIMEOUT_SECONDS` still overrides
  the leash absolutely; timeout values are accepted only in 1..99999s —
  out-of-range or malformed values fall back to defaults rather than being
  passed to `timeout(1)`, where garbage fails every audit and an
  arithmetic-wrapped 0 disables the backstop entirely. The gate leash and
  the Socket score leash both escalate TERM to KILL (`--kill-after=2s`): a
  TERM-only timeout is no backstop against a TERM-resistant child. The
  shell's own job-death diagnostic on KILL escalation is suppressed so the
  refusal stays the single final stderr line.

## 1.10.0 - 2026-08-04

- Bun Security Scanner API integration: `safe audit scanner-batch` (stdin
  package set → Bun-shaped advisory array; local blocklist + version-scoped
  OSV querybatch with per-advisory severity classification honoring
  `install.block_severities`; MAL-* records fatal unconditionally) plus the
  `share/scanner.mjs` adapter, installed to `~/.config/safe/scanner.mjs`.
  Hosts implementing Bun's scanner contract — mise's embedded aube
  installer (`AUBE_SECURITY_SCANNER`), bun >= 1.3 — get fail-closed
  install-time scanning of the fully resolved dependency tree. The gate
  injects `AUBE_SECURITY_SCANNER` into every delegate when the adapter is
  deployed and the caller has not set its own. Infrastructure failure
  (OSV unreachable, malformed responses) exits nonzero without advisories:
  the host blocks the install and the cause reads as audit-infrastructure
  breakage, never as a package finding.

## 1.9.2 - 2026-08-03

- Gate delegate discovery accepts a mise shim that a reshim re-linked onto
  our mise wrapper (a `<tool>` file whose marker says `tool=mise`): its
  argv0 dispatch still reaches the real mise, so it is the version-manager
  shim the gate wants to delegate to. Previously it was classified as one
  of our wrappers and skipped, leaving every node-family tool with zero
  non-wrapper candidates — `safe gate pnpm` (and npm, npx, …) exited 127
  even though the audit returned GO.

## 1.9.1 - 2026-08-03

- `safe doctor` no longer execs `podman --version` from a no-new-privs
  process (Codex/bwrap sandboxes): the SELinux domain transition podman
  needs is denied there, so every probe logged an AVC (setroubleshoot storms
  during sandboxed test runs) and doctor misreported podman as broken.
  Sandboxed runs answer from PATH lookup and report
  `present, probed: false` with the reason; unsandboxed probing is
  unchanged.
- `tests/run-all.sh`: parallel suite runner — 15 hermetic suites,
  wall-clock ≈ the slowest suite (~2 min) instead of the serial sum
  (~7 min).

## 1.9.0 - 2026-08-03

- `install.cooldown_security_fix` (`exempt` default, `enforce`): a resolved
  version inside the release-age cooldown that FIXES a published advisory
  (an OSV record whose `fixed` event equals that version) is waived by
  default — a cooldown that blocks the release remediating a CVE recreates
  the catch-22 the gate exists to end. The verdict line and the receipt
  (`release.remediates`, `release.security_fix_policy`,
  `release.cooldown_waived`) name the advisory ids; `enforce` keeps the wait
  and the refusal says the fix exists and which setting held it back. The
  package-level OSV lookup runs only inside the cooldown window and never
  feeds verdict classification.
- host-allow grants now work outside npm (graphifyy regression): all three
  gate matchers were npm-only while `safe run host-allow add --ecosystem
  python` happily recorded grants — the operator pin existed but was never
  consulted, so a WARN-tier cause (cooldown, GuardDog findings) refused a
  host-allowed python package. Matchers now compare ecosystems with spelling
  normalization (`py`/`uv`/`pipx`/`pypi` ≡ `python`, `bun` ≡ `npm`; an npm
  pin can never authorize a same-named python package), and refusal hints
  offer the ecosystem-qualified `host-allow add` command for the python
  family instead of steering non-npm to operator review.

## 1.8.0 - 2026-08-03

- Socket is demoted to tier 3 (`install.socket.mode`, default `auto`): it is
  consulted only when the GuardDog behavioral tier produced no complete
  verdict (not installed, disabled, unsupported ecosystem, unresolved
  version, error/partial) or when the operator forces `always`. A clean
  GuardDog verdict skips Socket entirely — a Socket outage can no longer
  degrade those checks — and the skip is recorded honestly in receipts and
  install-known reasons (`socket_skipped_tier3`/`socket_disabled`, never
  `socket_ok`). `never` disables Socket outright.
- `install.guarddog.sandbox` (`auto` default, `required`, `off`): GuardDog
  extracts archives inside a kernel sandbox and refuses to scan when that
  sandbox is unavailable — on hosts where its sandboxed child cannot start
  that meant zero behavioral coverage, which silently kept Socket
  load-bearing. `auto` retries once with `--no-sandbox` (never over a
  shape-valid result, and within the same wall-clock budget), discloses the
  weaker isolation on every surface — human output, receipt
  `guarddog.sandbox.fell_back`, `safe report-fp`, and a distinct
  `guarddog_clean_for_versions_nosandbox` install-known reason — and binds
  the result to a separate cache profile so it can never replay as a
  sandboxed result. `required` keeps the hard failure; `off` never
  sandboxes.
- Release-age cooldown (`install.cooldown_days`, default 3): a resolved
  version published fewer than N days ago WARNs (`release_too_new`,
  overridable via exact host-allow pin or `auto_allow_tolerate`) — the
  compromised-release window. A failed publish-date lookup skips the check
  with a disclosed note, never a refusal; `0` disables.

## 1.7.0 - 2026-08-03

- `safe audit check` adds GuardDog as the npm/PyPI behavioral tier. Exact
  resolved versions are scanned with GuardDog's correlated risk model:
  formed `low`/`suspicious` risks WARN with named rules, while `high_risk`
  source behavior BLOCKs; raw capability matches that form no risk remain GO.
  Complete results are cached permanently per public-registry artifact
  integrity and GuardDog version; missing integrity scans without caching. A
  missing binary is an explicit non-adverse skip while Socket remains
  always-on, but a present scanner that fails or times out is reported as
  infrastructure breakage. Receipts, install-known reasons, configuration,
  refusal hints, and `safe doctor` expose the tier. Safe currently accepts
  GuardDog 3.1.0, scrubs its behavior-changing ambient variables into a
  cache-bound safe profile, force-terminates overrunning scans, and bounds each
  scanner output stream at 16 MiB.

## 1.6.0 - 2026-08-03

- `safe audit check`: OSV `MAL-*` records (OpenSSF malicious-packages) are
  now blocklist-class. They usually carry no CVSS, so the severity ladder
  ranked them `unknown` — an overridable WARN. A MAL record affecting the
  resolved version now BLOCKs unconditionally: `install.block_severities`
  cannot downgrade it, host-allow never overrides it, and the refusal names
  the malware record instead of suggesting an allowlist pin. On the
  degraded unresolved-version path, a MAL record anywhere in the package's
  history BLOCKs (same fail-closed rule as historical criticals). First
  slice of the tiered-scoring direction (make Socket optional, not
  load-bearing).

## 1.5.1 - 2026-08-03

- Socket scores for non-npm ecosystems reach the API again: the socket CLI
  takes a purl type, and safe passed its own ecosystem names, so `python`,
  `rust`, `go`, and `php` produced `pkg:python/...` etc. — a 400 Bad Request
  that degraded every non-npm score to an infra-WARN. They now map to
  `pypi`/`cargo`/`golang`/`composer` (npm was already correct).

## 1.5.0 - 2026-08-03

- `safe run scripts-allow`: operator-reviewed lifecycle-script grants for
  exact npm identities. `add` (TTY-only) displays the package's install
  scripts before confirmation and snapshots them with the registry
  integrity hash; on a gated `npm install -g` of a granted identity the
  gate injects npm 12's per-command policy (`ignore-scripts=false`,
  `allow-scripts=<granted identities>`, `strict-allow-scripts=true`) so
  exactly the reviewed scripts run and unreviewed script-bearing
  dependencies fail the install — the global `ignore-scripts` default
  never changes. npm < 12 gets a legible manual fallback. `safe audit
  check --gate install` now hints when a resolved version declares
  install scripts without a grant, and records `has_install_script` in
  the check receipt. Closes the manager-neutral lifecycle-scripts gap
  (originally observed via Volta).

## 1.4.0 - 2026-08-03

- `safe run host-allow review`: read-only staleness report for host-allow
  entries — age, observed usage (executions + install-gate overrides), and a
  re-audit of each pinned version (`removable` / `keep` / `review-urgent` /
  `unknown`; audit-infrastructure failure is always `unknown`, never
  staleness evidence). `--json` for machines, `--digest` writes a dated
  inbox note into the safe repo when it finds removable or review-urgent
  entries, `--no-audit` skips the probes. `install.sh --review-timer`
  installs an opt-in weekly systemd user timer running `review --digest`.
  Removal stays operator-only (TTY-gated).

## 1.3.0 - 2026-08-03

- CVSS v4.0 vectors now use a self-contained port of the pinned FIRST
  calculator, so v4-only critical advisories reach BLOCK while malformed
  vectors retain the fail-closed high floor.

## 1.2.1 - 2026-08-02

- The mise gate wrapper is argv0-aware: mise shims are symlinks to whatever
  `mise` resolves to on PATH, and a `mise reshim` run while the wrapper
  shadowed the real binary bound all 36 shims to the wrapper, which dropped
  argv[0] — every shimmed tool (node, npm, acpx, …) executed mise bare.
  A shim dispatch (argv[0] ≠ mise) now reaches the real mise with argv[0]
  intact and never enters the gate; `safe doctor` reports shims still bound
  to the wrapper (functional but one exec slower) for repair.

- npm override resolution: a single top-level exact-version `overrides` entry
  with no conflicting direct dependency now resolves (`override-pin`, no
  fetch) instead of degrading to the package-level WARN; override ranges,
  nested/qualified overrides, and requested-range-beside-override still
  degrade fail-closed.
- Sandboxed installs (`safe run install`) announce up front when the strict
  sandbox has networking disabled, and trailer a failed install with the
  DNS/network cause and the `-n/--network` recovery — a registry `EAI_AGAIN`
  no longer reads as a broken install with no hint.

## 1.2.0 - 2026-08-02

- Scanners and helper CLIs (osv-scanner, socket, jq, …) resolve through the
  machine tool cache (`audit/tools.json`) with caller PATH taking precedence,
  so a caller whose PATH lacks the mise shim directory no longer sees a
  missing-scanner WARN that reads like a supply-chain signal. `uv` joins the
  gated tools: `install.sh` displaces the real binary to `uv.original` and
  installs a gate wrapper, with rollback if any wrapper write fails, and a
  hard error naming every tool left ungated.
- The agent contract became a single machine-readable source
  (`docs/contract/agent-contract.json`): `safe explain --json` emits it
  verbatim, `safe explain` and the docs render from it, and a drift suite
  fails when they diverge. New `safe report-fp <spec>` files a suspected
  false positive as an evidence note in safe's inbox — it re-runs the check,
  records the receipt, and can never quiet the gate or touch trust state.
- The effective-source derivation behind the trust floor now models Cargo,
  Composer, and Bun selectors, keyed by the installer that actually reads
  them: cargo registry names resolve through `CARGO_REGISTRIES_<NAME>_INDEX`
  or become the trustable opaque identity `cargo-registry:<name>`; composer
  repositories in `$COMPOSER_HOME/config.json` are read directly (every
  dist/source endpoint, packagist-disable shapes included); bun installs
  judge bun's own registry chain (`BUN_CONFIG_REGISTRY`, npm env forms,
  its two npmrc files) via `--installer bun`, and resolution fetches the
  packument from bun's registry. mise-only selectors (`cargo.registry_name`,
  `pipx.registry_url`) translate into the same argv plumbing, so those
  backend installs get real verdicts instead of the not-audit-gated notice
  (only `CARGO_HOME` keeps it — an unread config.toml). Per-invocation
  config injection fails closed: `cargo install --config` and bun
  `--config=<file>` on gated subcommands are refused. Cargo argv-name
  identities changed shape (`explicit:<name>` →
  `explicit:cargo-registry:<name>`): old install-known entries for named
  cargo registries stop matching and re-audit fresh; `trusted_registries`
  entries for cargo names need the `cargo-registry:` prefix.
- The socket score call is wall-clock bounded everywhere
  (`SAFE_AUDIT_SOCKET_TIMEOUT`, default 30s), including the vault-injected
  retry; with no `timeout` binary the call is not started at all and the
  WARN names the lost coverage. A wedged socket CLI used to hang a direct
  `safe audit check` for minutes with zero output.
- The contract documents the preflight surface: exit codes 0/10/20 are
  `safe audit check` verdict codes (not refusals), a direct WARN/BLOCK
  check prints the same next-step hints the gate prints, refusals are
  defined as the final `safe: BLOCKED` stderr line, advisory+infra hints
  firing together resolve infrastructure-first, and an affecting list
  longer than three IDs says `+N more`.

- `safe install` gains a project mode: with no package named and a manifest in
  the current directory (`package.json`, `requirements.txt`, `pyproject.toml`,
  `Cargo.toml`, `composer.json`, `go.mod`), it bulk-audits what the project
  already depends on instead of printing a usage error. `--project` forces the
  mode. It runs `safe audit scan --deps-only --project .` and prints a
  one-screen summary — audited manifests, package count, findings by severity,
  verdict, and the top critical/high findings with package and advisory id.
  The mode audits only and never runs a package manager. Critical findings
  refuse with exit 104 even under `--yes` (`--yes` accepts WARNs only); a WARN
  verdict prompts interactively and refuses with 102 in a non-interactive
  shell; a clean verdict exits 0 quietly there. A scan that fails or leaves no
  readable result document fails closed with exit 100 rather than reporting a
  clean project. Decisions are recorded in the safe-run audit log as
  `install:project`.

- Lockfile-keyed scan cache for `--deps-only` scans: when the dependency
  evidence hashes to a set already scanned within 24 hours, the recorded result
  is replayed (`[safe audit] scan cache hit (<age>)`) with the same verdict and
  exit code instead of re-running osv-scanner, syft, and grype — a repeat scan
  of an unchanged tree drops from tens of seconds to well under one. Entries
  live in `~/.local/share/safe/audit/scan-cache/`, keyed on machine, target,
  mode, and each evidence file's own hash, so touching any lockfile or manifest
  forces a real scan. `safe audit scan --no-cache` bypasses the lookup and
  `SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS` overrides the TTL. The cache can only
  skip work, never invent a verdict: missing, expired, corrupt, or
  unrecognizable entries fall through to a real scan, evidence-free scans are
  never cached, and source/`--full` scans are excluded entirely (they stage
  arbitrary files the evidence hash does not capture).

- The wrapper project-scan preflight now runs `safe audit scan --deps-only`, so
  a bare `npm ci` / `pnpm install` in an unchanged tree costs a cache hit
  instead of a full scanner run.

- Scan results carry `audit_totals`: the CVE-scan counts plus every ecosystem
  audit that ran (`npm audit`, `composer audit`, `cargo-audit`, `govulncheck`,
  `pip-audit`), with a per-scanner breakdown. Those advisory counts previously
  reached the result document but no verdict — a critical only `npm audit` saw
  left the scan at `GO`. The verdict and `safe install --project` both read the
  aggregate now. The counts are scanner *reports*, not deduplicated advisories
  (only osv and grype carry comparable ids), so anything shown to a human is
  broken down per source rather than summed.

- Ecosystem audits are normalized properly, which wiring them into the verdict
  made load-bearing. Previously every runner emitted `status:"ok"` regardless
  of what happened: a scanner that could not reach its advisory database was
  reported as a successful zero-finding scan — indistinguishable from a clean
  project. Now each runner keeps the exit status and validates the output
  shape, and unreadable output is `status:"error"` (which also makes the scan
  verdict `WARN` and blocks caching). Counts moved from containers to
  advisories: `pip-audit` lists one entry per *dependency* with its advisories
  under `vulns`, so a clean Python project used to score one `medium` per
  installed package; `composer audit` keys advisories by package, so its
  findings were invisible; `cargo audit` severities now come from the CVSS
  vector RustSec actually ships; `govulncheck` findings are deduplicated by
  OSV id. A severity that cannot be determined counts as `unknown` — it warns,
  it does not invent a band. An unrecognized scanner name is a configuration
  error rather than a silent skip. The remote scan helper carries the same
  normalizers, and a test compares the two copies verbatim.

- Scan cache hardening. An entry stores its schema, key, machine, target and
  mode, and every field is validated against the current request before replay,
  so an entry belonging to another project — or written by a safe that scored
  verdicts differently — misses instead of answering. Validation happens in a
  single jq predicate: a malformed timestamp used to be read into bash
  arithmetic, where `08` is a fatal error, which aborted the scan (exit 1) and
  read to a PATH wrapper as a scan failure it was willing to proceed past.
  Evidence is re-hashed after the scanners finish, so a result whose lockfiles
  changed mid-scan is not filed under the key those lockfiles produced. Results
  including a `govulncheck` run are never cached at all: it reads Go source,
  which no evidence hash covers. Nor is anything cached when an ecosystem or
  core scanner did not return `ok` (missing coverage is not a cacheable
  answer), or when a project holds known evidence that discovery did not hash
  — a symlinked lockfile, for instance, which `npm audit` reads and the file
  walk skips: those are hashed directly now, alongside the project-root
  `.npmrc` (which selects the registry `npm audit` queries) and `.safe-audit`
  (which decides what is audited at all). `npm-shrinkwrap.json` is recognized
  as evidence. Evidence paths enter the key relative to the scan root rather
  than by absolute path, so a staged target derives a stable key. A malformed
  TTL disables the cache rather than silently defaulting. Known residuals: the
  cache is a local-target feature (a staged remote scan cannot select the core
  scanners and is never stored), user-level npm/pip configuration outside the
  project root is not keyed, and the advisory-database window is bounded only
  by the TTL.

- The PATH-wrapper project preflight decides from the scan's result document
  instead of its exit code. A scan that finds a critical advisory exits 0 (the
  verdict lives in the document), so the preflight treated every finding as a
  clean scan and ran the package manager. It now refuses on a critical count
  (interactive confirm, exit 102 non-interactive) and names a scanner that ran
  and failed while still proceeding, per the documented policy that only
  critical findings stop an install.

- `safe audit scan --allow-missing-tools` turns an uninstalled ecosystem
  auditor from an abort into a reported gap, and both gating callers pass it.
  Without it a Rust or Go project on a machine without cargo-audit or
  govulncheck could not be audited from any non-interactive shell at all: the
  scan refused to run, and `safe install --project` reported it as a broken
  scan rather than the documented "not run" WARN.

- `npm audit` needs an npm lockfile, so a pnpm, Yarn or not-yet-locked project
  is reported as coverage it structurally cannot provide rather than as a
  broken scanner — and that state leaves the verdict alone, so a pnpm project
  is not pushed behind an operator prompt for an answer npm was never going to
  give. Absent tools still warn; failed ones still warn and block caching.

- `pip-audit` audits every declared target instead of the first one found: a
  vulnerable dependency present only in `requirements-dev.txt` was never
  submitted. A `pyproject.toml` project is audited by path — a bare
  `pip-audit -f json` audits the active Python environment, not the project.
  Advisories are merged across targets and deduplicated by package and id.

- `govulncheck` output is rejected whole if any non-blank line fails to parse
  or the stream is not govulncheck's: tolerating an unparsable tail turned a
  process that died halfway into a confident "zero findings".

- The scan cache keys the **scanner set** as well as the evidence: each tool's
  presence, path, size and mtime. Removing `pip-audit` (or installing it) now
  misses instead of replaying a verdict produced by a different set of tools —
  neither event touches an evidence file. Evidence is also re-enumerated after
  the scan, not just re-hashed, so a `.safe-audit` created mid-scan (switching
  an ecosystem off) cannot be stored under the key of the project that did not
  have it.

- Ecosystem coverage has explicit machine-readable states. `unsupported` is a
  scanner that structurally cannot read this evidence — `npm audit` facing a
  pnpm or Yarn lockfile — which osv-scanner covers anyway, so it neither warns
  nor defeats the cache. `partial` keeps the advisories a run did find when
  another target failed: a critical in `requirements.txt` no longer disappears
  because `requirements-dev.txt` broke. A `package.json` with **no lockfile at
  all** now WARNs instead of reporting `GO`: neither osv-scanner nor npm audit
  can read it, so a clean verdict would mean "we looked at nothing".

- `govulncheck` must exit 0. In `-json` mode findings are reported in the
  stream, so a nonzero exit means the run failed — and the complete-looking
  prefix it had already written used to be normalized to zero findings.

- The wrapper preflight never proceeds on silence. If it cannot allocate a
  private result destination it falls back to safe's own state directory, and
  if that fails too it says the project was NOT audit-gated instead of reading
  a scan's exit 0 as "clean". A failed scan is described as a failed scan:
  the old heuristic labelled any scan exiting >= 2 "critical findings", which
  is exactly the infrastructure-as-vulnerability conflation the refusal
  contract forbids.

- `--result-out` and `--allow-missing-tools` are completable, and the
  completion test now derives its expectation from `--help` instead of pinning
  a literal list that passed *because* new flags were missing.

- `safe audit scan --result-out <file>` hands the caller its own copy of the
  result document, and scans now assemble that document privately before
  publishing it. The per-machine result path is one file per day: a concurrent
  scan of another project could replace it between the scan and the read, so
  `safe install --project` grades its own copy instead of parsing a path out of
  the rendered summary.

- `safe install --project` no longer swallows an install request. Combining it
  with package arguments or with `-g`/`--host`/`--manager`/`--trust-host` is a
  usage error instead of an audit-only exit 0 that installs nothing;
  auto-detection applies only to a bare `safe install`. A scanner that ran and
  failed now refuses with exit 100 naming the scanner and a recovery path
  (`--yes` could previously accept it as an ordinary WARN), an unknown verdict
  string refuses instead of being treated as acceptable, and a missing
  `safe audit` refuses with the `BLOCKED` contract rather than a bare exit 1.
  Scanner diagnostics go to a log file named in the refusal, keeping refusals
  to the contractual single stderr line — as does the audit-log write, whose
  own failure could previously add a second line. The refusal names the actual
  failure (nonzero exit, absent result, unreadable verdict) rather than always
  claiming no result was produced, and a critical refusal attributes the
  advisories to the scanners that reported them.

- Gate `mise` backend installs: `mise install`/`up`/`use`/`exec` previously
  installed registry packages (`npm:*`, `pipx:*`, `cargo:*`, `go:*` backends,
  lifecycle scripts included) with no audit at all. A `mise` PATH wrapper now
  routes through `safe gate`: explicit backend specs are audited like any
  install; bare `mise install`/`up` preflights the configured tools (via
  `mise ls --current --json`) and audits not-yet-installed entries — plus
  floating-version entries on `up` (a pinned installed entry cannot change
  without a config edit, so a fully pinned manifest audits nothing); a gated
  command behind `mise exec --` gets the full routing/audit pass with the
  exec left to mise (which owns the tool env). Official runtime installs
  (`node@22`) pass through untouched; non-registry backends (aqua/ubi/gem)
  pass with an explicit not-audit-gated notice. Review round: bare
  shorthands (`mise install prettier`) resolve through `mise registry` to
  their effective backend before the runtime-vs-package call (registry
  shorthands were installing npm packages unaudited); the audited identity
  is canonicalized (tool `[options]` stripped; `pipx:owner/repo` GitHub
  shorthands and `git+`/URL forms take the notice path instead of a false
  registry audit); enumeration and env-derivation failures refuse as
  infrastructure breakage instead of falling open; install/up/use/exec get
  exact flag tables (a value flag's value no longer reads as a tool spec,
  `-C`/`-E` thread into the preflight, `--monorepo`-class scope flags
  refuse, unknown equals-forms fail closed, `--locked` and friends are
  legal); non-exact pins ("3", ranges) count as floating on `up` and
  `up --bump` audits everything; `mise exec` preflights configured tools
  unless `exec_auto_install` is verifiably off; audits run under mise's
  project `[env]` package-source variables; `mise exec -c` and bare
  interactive `mise use` fail closed with rewrite hints (launcher first
  words behind `exec --` stay a documented residual). Second review round:
  every helper query (`registry`/`ls`/`env`/`settings`) runs under the
  delegate's full context, including `--no-config`/`--no-env`/`--no-hooks`,
  and the audit runs from the `-C` directory so directory-scoped config
  files count as source; tool options are allowlisted rather than
  discarded (`npm_args`-class options take the notice path instead of
  vouching for a redirected install); env values travel base64-framed with
  strict typing (a newline in one value could otherwise export a second
  variable, and a non-string source value now refuses instead of auditing
  the default); `mise ls` entries require their fields (a missing
  `installed` no longer reports a package verdict for unreadable output)
  and jq diagnostics stay internal; `install --force` audits every
  configured tool, `upgrade --exclude` drops excluded targets,
  `--minimum-release-age` refuses non-exact targets; `--help`/`--version`/
  `--dry-run` pass through; counted verbosity (`-vvv`) is legal again;
  Cargo/pipx/composer registry variables joined the source allowlist.
  Third review round: `package_manager` is no longer treated as
  identity-neutral (it selects an installer with different registry
  inputs), and the bare preflight reads each configured entry's options
  via `mise tool --json` since `mise ls` hides them; a mise-selected
  Cargo/pipx/Composer/Bun registry takes the not-audit-gated notice path
  instead of a verdict computed against the default public source (safe's
  effective-source derivation covers npm/Python/Go only — extending it is
  tracked separately); env values round-trip byte-exactly (a trailing
  newline was being stripped by command substitution) and a value that
  cannot survive intact refuses; `requested_version` is required rather
  than defaulted; exclusion matching is backend-aware so an npm scope is
  not mistaken for a version; `use` honors `--minimum-release-age` like
  install/upgrade; `upgrade --interactive` declines with an
  explicit-target hint (same class as bare `mise use`); a leading global
  `--help`/`--version` passes through; and an unusable `-C` directory
  refuses with a real one-line message instead of a silent exit.

- Second review round (PR#29 delta findings): custom package sources
  (`--registry`, `--index-url`, `--find-links`, `--no-index`, composer
  `--repository`) now floor the verdict at WARN for every ecosystem — exact
  versions included — because public advisory data cannot vouch for a
  private artifact of the same name@version; the operator lifts the floor
  per source via `install.trusted_registries` (or per version via a pinned
  host-allow). `safe install` and the uv wrapper thread the same selectors.
  OSV pagination rejects non-string/repeated tokens (a malformed
  completeness token no longer reads as zero advisories). SemVer prerelease
  identifiers compare per spec (identifier-by-identifier, numeric before
  alphanumeric) instead of lexically, and version-qualified `overrides` keys
  (`"pkg@^2.0.0"`) degrade resolution like bare ones. An adverse advisory
  result revokes recorded clean install-known evidence even when a pinned
  host-allow permits the current invocation, and the stale readers use the
  canonical ecosystem key (cargo/composer entries are findable again).

- Install gating now works in **every shell**, not just interactive zsh. The
  zsh wrapper functions are retired and replaced by executable PATH wrappers
  (`~/.local/bin/{npm,pnpm,pnpx,yarn,bun,pip,pip3,uv,cargo,go,composer}`), each
  a three-line shim that execs the new `safe gate <tool> -- <args...>`
  subcommand. Previously `bash -c 'npm i evil'`, a Makefile recipe, a CI step,
  or an agent harness bypassed the gate entirely by hitting the version-manager
  shim directly. All routing lives in `lib/gate-lib.sh` (installed at
  `~/.config/safe/gate-lib.sh`), a faithful bash port of the reviewed zsh
  routing tables, so gate upgrades ship with `safe` and the wrappers are never
  rewritten. The real tool is the first non-wrapper executable of that name on
  PATH, so mise/asdf shims and per-project tool versions keep working.
  `install.sh` refuses to overwrite an unmarked file of a wrapped name (it
  reports and skips); `uninstall.sh` removes only marked wrappers.
  `safe status` and `safe doctor --json` now probe every wrapper in the set
  (`installed` / `shadowed` / `not-on-path` / `missing` / `foreign`) instead of
  shell function state, and report the set healthy only when every tool
  resolves to its own wrapper — `not-on-path` covers the cron/service shape
  where the wrapper files exist but `$SAFE_BIN_DIR` is not on PATH, so nothing
  is actually gated.
  `lib/install-wrappers.zsh` remains, as a stub that defines no wrappers and
  warns once in an interactive shell when gating is absent.
  Two consequences of the process model: the "safe audit not installed" warning
  is now once per command rather than once per shell, and the degraded-mode
  guards are gone — an executable wrapper cannot be half-loaded. The Volta
  wrapper is retired (no `volta` wrapper is installed). The version/help
  switches (`--version`, `-v`/`-V`, `--help`, `-h`) are now classified as the
  valueless switches they are, so `npm --version` and friends pass through
  instead of failing closed. Volta's dead shim-backup resolution is deleted
  from `bin/safe-run`; `safe run link` clears stale Volta runner paths and
  host-allow exec resolves the real runner through `mise which` at exec time.

- Orthogonal-review hardening of the version-aware gate (PR#29 findings):
  version-scoped OSV results are server-authoritative — the local range
  comparator annotates but can never downgrade a hit to GO; OSV pagination is
  followed (a token-only page no longer reads as zero advisories, anomalies
  fail closed); target-altering selectors are threaded into the audit
  (`--tag` → dist-tag resolution, `--registry` → packument source,
  `--prefix`/`--working-dir` → project dir; custom pip/uv/cargo/composer
  indexes degrade to the unresolved refusal instead of auditing the default
  registry); the npm resolver follows npm-pick-manifest's latest-tag
  preference, no longer globs range tokens against cwd files, and degrades
  when root `overrides` mention the package; a WARN/BLOCK check revokes any
  stale install-known entry for that version and the timeout fallback only
  accepts verdict-GO evidence; severity now normalizes from qualitative
  labels AND standard CVSS v3 vectors (computed base score, most severe
  wins; v4-only floors at high); `cargo`/`composer` ecosystem labels map to
  their resolvers and OSV names, and `cargo install --version X` audits the
  pinned crate.

- Version-aware install verdicts: `safe audit check` now resolves the version
  the package manager would actually install (exact spec as-is; npm dist-tag
  for installs; the **in-range** target from `package.json`/lockfile ranges
  for `--op update`; registry latest for pip/uv, cargo, composer, go) and
  matches OSV advisories against that exact version's affected ranges.
  Previously the query sent `version:"latest"`, OSV returned every advisory
  ever filed, and the verdict was a version-blind count — which WARN-blocked
  the very bumps that remediate a CVE (inbox 2026-07-31, third occurrence).
  Advisories are classified `affecting`/`remediated`/`unfixed`/`ambiguous`;
  only affecting ones drive the verdict, with `install.block_severities`
  (default critical) escalating to BLOCK. Resolution failure degrades to a
  package-level audit with a WARN floor (`version_unresolved`), and an OSV
  outage now fails closed (it used to count as zero CVEs). Exit codes and
  plain `check` semantics are unchanged for consumers.

- New install gate mode (`safe audit check --gate install`), used by the zsh
  wrappers and `safe install`: GO proceeds with no operator terminal and
  records the pinned resolved version in machine-written
  `~/.config/safe/run/install-known.json` (evidence pointing at the check
  receipt; consulted only as an offline fallback when the audit times out,
  within `install.auto_allow_ttl_days`). WARN proceeds only on a pinned
  host-allow entry matching the **resolved** version — fixing the dead end
  where `npm update` audited `pkg@latest` and a pinned allow could never
  match — or via the opt-in `install.auto_allow_tolerate` causes. Refusal
  hints are always pinned (`host-allow add <pkg>@<resolved>`); nothing ever
  suggests `@latest`. Socket scoring failures refuse with an explicit
  infrastructure-failure message and recovery path (`socket login`,
  `safe doctor` now reports the Socket CLI/token wiring), clearly
  distinguished from a package finding. Wrapper and `safe install` gate
  decisions now leave a persistent record in the safe-run audit log
  (`install:<ecosystem> | ... | GATE | ... | PROCEED/REFUSED_*`).

- Add `safe vendor update --preset <vendor>` for claude, gh, op, uv, and
  codex: fills `--name`, `--path` (auto-detected on PATH), and `--version-cmd`
  so a native vendor update needs only `--reason` and the command; explicit
  flags still override. New `docs/vendor.md` collects the recipes, the
  trust calculus, and per-tool auto-update disablement.

- Close a universal bypass in the zsh install wrappers: every wrapper read
  its subcommand as `$1`, so a leading global flag hid the real command
  (`npm --loglevel=error install evil`, `yarn --cwd sub add evil`,
  `pnpm --filter=x dlx cmd`) and slipped the whole gate. A shared resolver
  now finds the first non-flag token, skipping leading global flags:
  `=`-form flags are unambiguous, per-tool value/boolean tables are skipped
  correctly, and any unrecognized space-form flag fails closed with a
  legible exit-100 refusal (escapable as `--flag=value`). Tables are kept
  small and are load-bearing (a MISclassified flag bypasses; a gap only
  over-refuses); `go` accepts no pre-command flags so any leading flag fails
  closed. Degraded-mode guards are unchanged (they match `$1` only, the
  conservative broken-shell fallback).

- Wrapper parity with `safe run`: the `npm exec`/`bun x` bare-name local-bin
  passthrough now walks `node_modules/.bin` from the physical cwd upward
  (npm's own bin resolution), so hoisted monorepo tools pass through instead
  of being audited as remote fetches. Builtin-only walk, immune to shell
  function/PATH shadowing, mirroring `find_local_project_bin` in safe-run.

- Extend the `safe run` local-bin tier to walk parent directories for
  `node_modules/.bin/<name>` (nearest first), matching npm's own bin
  resolution so hoisted monorepo workspaces resolve their installed tools
  instead of falling into the sandbox pipeline (`npx envsub` from a
  workspace subdirectory previously prompted to sandbox and then failed to
  fetch under strict no-network). Guards unchanged: bare unversioned
  unscoped names only, blocklist first; the audit log records the resolved
  bin path.

- Fix a false positive that broke husky-era pre-commit hooks: `npx
  --no-install lint-staged ...` was parsed with the flag as the package name
  and refused as exit 103 "invalid package name". Runner-native flags are now
  handled explicitly: `--no-install`/`--no` run the local
  `./node_modules/.bin` binary or refuse legibly (modern npx ignores the flag
  and fetches anyway; `safe run` restores its never-fetch meaning),
  `-q`/`--quiet`/`--silent` are dropped, npm-exec selector flags
  (`--package`, `-c`, workspace flags) refuse with exit 100, and any other
  unrecognized flag before the package fails closed with a legible exit-100
  refusal instead of a bogus 103.
- Add a local-bin decision tier to `safe run` (npx/bunx): a bare, unversioned
  name backed by `./node_modules/.bin` runs the already-installed local
  binary directly with no fetch, mirroring the install-wrapper rule. The
  blocklist still wins, and versioned or scoped specs stay in the audit
  pipeline.
- Gate exec-style fetch-and-run subcommands in healthy wrappers: `npm
  exec|x`, `pnpm dlx`, `yarn dlx`, `bun x`, `uv run --with|-w`, `uv tool
  run`, and `go run <module>@<version>` now audit the named package via
  `safe audit check` before delegating (GO proceeds, WARN/BLOCK refuse with
  the BLOCKED contract).
- Identify the exec package by `--package`/`--from` value or the first
  positional (npm's greedy parser also honors `--package` after the command,
  so it is audited there too); an unrecognized space-form flag before the
  command fails closed with a legible refusal (rewrite as `--flag=value`).
  `uv --with`/`-w` extras are audited; `--with-requirements <file>` fails
  closed since its packages can't be vetted inline. Per-tool flag tables are
  validated against each tool's `--help` and are load-bearing (a
  misclassified known flag can bypass), so they must track upstream.
- Audit versioned/aliased exec specs (`tool@1.2.3`, `tool@npm:other`) even
  when a same-named `./node_modules/.bin` binary exists; only a bare command
  name backed by a local bin passes through.
- `go run` classifies build flags (value vs switch, per `go help build`) and
  fails closed on an unrecognized flag before the target, so a space-form
  value flag (`-C`, `-mod`, ...) cannot hide a later `module@version` fetch.
- Gate update families like project installs: `npm update|u|up|upgrade|udpate`,
  `npm it|install-test`, `pnpm update|up|upgrade`, `bun update`, `yarn
  up|upgrade|upgrade-interactive`, `yarn global upgrade`.
- Document passthrough-by-design commands that never fetch registry
  packages (`pnpm exec`, `composer exec`, `volta run`, `uv run` without
  `--with`, local `go run`). Degraded-mode guards are conservative but
  parity-aligned: `pnpm exec`/`composer exec`/`volta run` no longer blocked,
  `uv run` blocked only when `--with`/`-w` appears, `go run` only when an
  argument contains `@`.

- Fix silent exit-127 wrapper failures in agent shells: rename
  `_safe_install_*` helpers to `safe_install_*` so harness shell snapshots
  (Claude Code strips single-underscore functions) keep them loaded.
- Add an inlined degraded-mode guard to every public wrapper: when helpers
  are missing, install/exec-ish subcommands refuse with a legible
  `safe: BLOCKED` line (exit 100) and everything else passes through.
- Standardize wrapper refusals to one stderr line — `safe: BLOCKED <cmd> —
  <reason>; to allow: <operator command>; details: safe explain` — with
  policy exit codes 100/102/104 instead of a generic 2.
- Add `safe explain`: prints the agent contract (gates, refusal format,
  exit codes, operator-only allow flows), plus a new Agent Contract docs
  page.
- Make `safe run host-allow add/update` operator-only: non-TTY invocations
  refuse with exit 102 so agents can suggest but never execute trust
  escalations.
- Document policy exit codes in `safe run` help and the command reference.
- Apply the same refusal contract to `safe install` host installs: audit
  WARN/failure exit 100, audit BLOCK exits 104, non-TTY confirmation exits
  102, each with a `safe: BLOCKED` line (previously generic exit 1).
- Format `safe run` invalid-package-name rejections as `BLOCKED` with the
  `safe explain` pointer (still exit 103).
- Extend degraded-mode gated lists with update/exec aliases (`npm
  x|it|install-test|update|up|upgrade`, `pnpm update|up|upgrade`,
  `bun update`, `yarn up|upgrade|upgrade-interactive`).

## 1.1.3 - 2026-06-29

- Make `safe audit scan` default to `source` mode: dependency evidence plus
  first-party source while skipping installed dependency trees and generated
  output.
- Add `safe audit scan --deps-only`, `--full`, and `--verbose` scan controls.
- Make project and default machine scans discover package ecosystems, require
  the matching audit tools, and fail closed instead of reporting missing tools
  as zero CVEs.
- Preserve valid `osv-scanner` JSON results when OSV exits nonzero because it
  found vulnerabilities.
- Fix scan result assembly for non-empty OSV and Grype findings.

## 1.1.2 - 2026-06-09

- Prefer `safe run`, `safe audit`, and `safe install` across docs, help,
  status, version, and wrapper output.
- Route install wrappers through the `safe audit` dispatcher command.
- Make `safe audit help` show audit help instead of erroring.

## 1.1.1 - 2026-06-08

- Preserve symlinked `.zshrc` files when installing, migrating, or uninstalling
  safe shell integration lines.

## 1.1.0 - 2026-06-04

- Add audited `safe install -g` host installs with confirmation before
  delegating to the package manager.
- Add global install translation for npm, pnpm, yarn, bun, and Composer.
- Add exact-version `--trust-host` support and post-install trust prompts for
  npm packages while refusing to trust `latest`, omitted versions, dist-tags,
  or ranges.
- Update help, completions, and docs to prefer `safe run` and `safe audit`
  over legacy hyphenated command names.

## 1.0.1 - 2026-06-02

- Harden `safe audit setup` so it no longer downloads scanner binaries, runs
  upstream installer scripts, or runs language package installers.
- Make scanner setup fail closed unless required scanners already exist or an
  explicit local scanner bundle is provided.
- Treat Socket CLI as optional for scanner setup.

## 1.0.0 - 2026-06-02

- Initial public release baseline.
