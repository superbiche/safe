# Installation

You need Bash 5+ and a local Go toolchain that meets the version in the
`go` directive of `go.mod` at the root of your checkout. The installer
builds one static program offline without downloading modules or a
newer compiler. For the npm project lane, use npm 11.17.0 or newer and
check readiness with `safe doctor`.

Inspect and scan the checkout before running the installer.

```bash
git clone https://github.com/superbiche/safe.git safe
cd safe
safe audit repo-audit .
./install.sh
```

If `safe` is not already available on the machine, run equivalent local scanners
before installing. Treat this repository like any other supply-chain input.

`install.sh` is a short script: it finds Go, builds the program in a directory
of its own under `<home>/.cache`, and starts it. The program that was built is
the installer, and the file it installs is itself. A failed build changes
nothing.

Default install mode is `--all`. It installs:

- in `~/.local/bin`: the program `safe-core`, and the links `safe`, `safe-run` and `safe-audit` to it. The name a program is started under selects what it does;
- beside them, the roots record `safe-roots`, the list of components `safe-components`, and the Bun scanner adapter `safe-scanner.mjs`;
- the PATH gate wrappers in `~/.local/bin` for the gated tools, and the `npx`, `bunx` and `uvx` runner links;
- the stores that are missing under `~/.config/safe/run` and `~/.config/safe/audit`. A store that is there is yours and stays;
- the bash completion `~/.local/share/bash-completion/completions/safe`, which the `bash-completion` package loads by itself;
- the agent skill `~/.local/share/safe/skills/safe`.

What the programs read of safe itself (the tool list, the environment list, the
agent contract) is built into the program.

When wrappers are installed and the npm project lane is on, the installer asks
the new `safe doctor --json` whether this machine is ready for it. If it is not,
one warning line gives the number of causes. This never fails the installation.

The installer is idempotent. It refreshes installed files, creates only missing stores, and preserves existing data.

It also writes `<config>/release-follow.json`
(`~/.config/safe/release-follow.json` with the default roots): the absolute path
of the checkout and every component option this installation was given so far. A
later run with fewer options extends that list and never narrows it.
`safe release follow` reads it. It is not a synced file and holds no signer
trust. An existing record that cannot be read stops the installer before it
changes anything.

### Pinning Go for signed release updates

`safe release follow` starts the signed installer with `PATH=/usr/bin:/bin`.
By default the build uses the system's Go. On a host with an older system Go,
provision one local mise toolchain and put its exact version on one line
in `<config>/release-follow-go` (for example `1.26.11` followed by LF).
Keep the file local to that host with mode 0600.

The installer then starts `<home>/.local/share/mise/installs/go/1.26.11/bin/go`
directly for this example. The pin trusts that local toolchain. It checks the
version the toolchain reports, and leaves the system PATH, the offline build
settings and the release signer checks as they are. No shim, moving alias or
arbitrary path is accepted. The config directory, the pin, the version directory,
its `bin` directory and the executable must be owned by the installing user, free
of symlinks and protected against group and other writes.

An invalid pin or a missing compiler stops the update, and nothing changes.
Correct the pin, or remove the file to go back to the system's Go.

The pin applies when the installer is told which checkout releases are followed
from (`--checkout`), which is how the follower starts it. A direct `./install.sh`
uses the caller's Go. A dry run of the follower only checks the signed candidate,
so it does not exercise the compiler.

## Install Modes

```bash
./install.sh --all
./install.sh --run
./install.sh --audit
./install.sh --wrappers
./install.sh --no-wrappers
./install.sh --review-timer
./install.sh --tools-scan-timer
./install.sh --agent-skills
./install.sh --help
```

Every mode installs the whole program and its three links: they are one file.
`--run` and `--audit` select which stores are created, `--wrappers` installs the
gate wrappers and the runner links, and `--no-wrappers` is `--run --audit`. A
gate wrapper that could not be written fails the run (exit 1) and names the tools
that are not gated.

`--review-timer` and `--tools-scan-timer` add opt-in systemd user timers: the
weekly host-allow staleness review ([safe-run](safe-run.md)) and the daily
[tools-scan](tools-scan.md) publication, followed by the
[Socket prefetch](safe-audit.md#scores-ahead-of-the-installs). When the user's
service manager cannot be reached, the installer writes the units and warns with
the `systemctl --user enable --now` command instead of failing. systemd starts no
program whose path has a quote or a backslash: with such a bin directory the
timer is not installed, and the installer says so.

The agent skill (`SKILL.md`) is what an AI coding agent needs to read a refusal,
hand the operator a command and use the allow flows. It is rendered from the same
agent contract as `safe explain`, so it changes with the release that changes the
gate. `--agent-skills` links it into `~/.claude/skills/safe` and
`~/.codex/skills/safe` for each harness present. It never replaces an entry it
did not create (it names it and leaves it), `safe release follow` repeats the
option, and `uninstall.sh` removes the skill and only its own links.

### How the files are replaced

Everything that can fail or take time comes first. Each new file is written whole
beside the one it replaces. The renames then follow each other: the record, the
components, the adapter, the program, the links, and the dispatcher's link last. A
wrapper, a runner link and a mise shim are replaced by a rename too, so at no
moment does a tool's name lead to nothing.

An existing file of a wrapped name that is not safe's is kept and named: that tool
stays ungated. `uv` and `uvx` install themselves at the very path their wrapper
needs, so they are moved aside to `<name>.original`, where the gate finds the real
one. If a `<name>.original` is there already, safe cannot tell which of the two is
the real one: it leaves both and says that the tool is not gated.

### Upgrading from an earlier release

Run `./install.sh` from the new checkout, or let `safe release follow` do it.
Nothing is moved: the stores, the logs and the caches keep their places and their
formats. The installer then removes what earlier releases installed and this one does
not use:

- `safe-gate-lib.sh`, `safe-agent-contract.json`, `safe-tools.list`, `safe-env.list` and `safe-install` beside the programs;
- `install-wrappers.zsh`, `gate-lib.sh`, `agent-contract.json` and `scanner.mjs` under `~/.config/safe`;
- the zsh completion `_safe`, and the lines safe wrote in your `.zshrc`. The rest of the file, its mode and a link that leads to it stay as they are. The installer writes nothing into a shell's startup file.

Wrappers and open shells need no restart: a wrapper is a file that is read at each
call.

A machine on an earlier release upgrades with its own `safe release follow`. The
reverse is refused: the follower only installs a release that is newer than the
installed one and descends from it.

## The roots

Where safe keeps its configuration, stores, receipts, logs, caches and state is named by **one file**, the record `safe-roots`,
which the installer writes beside the programs (`~/.local/bin/safe-roots` on a default machine): `key=value` lines, one key for the home, the
configuration root, the data root, the bin directory, the completions directory, the cache root and the `.zshrc` that lines of earlier releases are
removed from. Every program of safe (`safe`, `safe-run`, `safe-audit`, `safe-core`) reads the record beside its own resolved
location; no environment variable, no `HOME` and no `XDG_*` variable names a root. The defaults are `~/.config/safe`, `~/.local/share/safe`,
`~/.local/bin`, `~/.local/share/bash-completion/completions`, `~/.cache/safe` and `~/.zshrc`, under the **passwd home** of the user who runs the installer.

Another layout is given to the installer as **arguments**, never as variables:

```bash
./install.sh --home-dir D --bin-dir D --config-dir D --data-dir D --completions-dir D --cache-dir D --zshrc F [--agent-skill-dir D]...
./install.sh --print-record          # prints the record this run would write; installs nothing
./uninstall.sh --bin-dir D           # removes what the record in D names
```

Two more arguments are about the build and the checkout. `--go-cache-dir D` puts Go's caches under `D` instead of the record's home
(`.cache/go-build` and `go/pkg/mod`). `--checkout D` names the checkout that later releases are followed from, when it is not the one `install.sh` is in.
`safe release follow` gives both, because it installs from an archive of the signed commit.

`safe-components` holds `schema=1` and the programs this installation was asked for (`components=audit,run,wrappers`; a later partial run keeps what an earlier one
recorded). A dispatcher that finds no auditor beside it reads it, and only then: a record without `audit` is the operator's choice, and keeps the notice; a record
that lists it, or no record that can be read, is a broken installation, and the gate asks for a deliberate confirmation at the operator's terminal (102 anywhere
else). A missing runner refuses 100 with the way out.

- A `HOME` that is not the passwd home (compared on resolved paths) is refused unless `--home-dir` names the home: `HOME` decides nothing here, and an
  installer started under a harness that only isolates `HOME` fails instead of installing into the real home. No other argument lifts the refusal.
- A variable that named a root once (`SAFE_BIN_DIR`, `SAFE_CONFIG_DIR`, `SAFE_DATA_DIR`, `SAFE_RUN_CONFIG_DIR`, `SAFE_RUN_DATA_DIR`, `SAFE_AUDIT_CONFIG_DIR`,
  `SAFE_AUDIT_DATA_DIR`, `SAFE_ZSH_COMPLETION_DIR`, `SAFE_ZSHRC`) and is **equal** to what the installer chooses has no effect (the release updater of earlier
  releases passes them); one that **differs** is refused on one line naming the variable, both values and the arguments. `SAFE_AGENT_SKILL_DIRS` follows the same
  rule with `--agent-skill-dir`; the agent skill is linked into `<home>/.claude/skills` and `<home>/.codex/skills` unless that argument names others. The systemd
  units go under `<home>/.config/systemd/user`.
- A `config`, `data` or `cache` root must be a directory of safe's own: the installer refuses (100, before it writes anything) one that is `/`, the home, an
  ancestor of the home, or that is or contains another root, and the uninstaller refuses the same before `--all` or `--purge` removes anything
  (`--config-dir ~/.config` is not the way to name the configuration directory: it would make `--purge` remove `~/.config`).
- `--all` and `--purge` of the uninstaller remove the config, data and cache roots with everything in them. When one of them is not the default of the record's home,
  the run lists every directory it removes and asks for the typed phrase `remove roots` at an operator terminal (102 anywhere else, nothing removed first). Default
  roots are removed unattended.
- A record that is there and cannot be read is never a fallback to the defaults: the uninstaller refuses (100, nothing removed) unless every root is given as an
  argument, and the installer treats writing a record over it as a change of roots.
- **Changing the roots of an installation that is there** (a record that names other roots, or a dispatcher with no record while the arguments are not the passwd
  home's defaults) needs the typed phrase `change roots` at an operator terminal, after the old and the new roots are printed, and is refused with exit 102 anywhere
  else (an agent session holding a terminal is not the operator). Nothing is moved or copied by it. A fresh install into an empty bin directory with arguments is
  unattended. So is the move of the completions directory from the zsh default of earlier releases to the bash one.
- `./install.sh --print-record` prints the record the arguments name and exits 0 whatever the installation there holds. It refuses where the installer itself would.
  When the roots differ from that installation's it says on one stderr line that an install would need the typed confirmation.
- A machine whose roots are **relocated** and whose release is older than the record refuses in its own updater the first time it meets a release that carries the
  record, and the way out is on the line: re-run the installer at your terminal with the arguments of the layout, once. From then on `safe release follow` hands the
  record's roots to the installer of each verified release as arguments.
- The systemd units keep `%h` for the default roots and name absolute paths otherwise. For a home that is not the passwd home the installer never calls the service
  manager: it says that the units were written and not enabled.

## The tools

safe is installed and runs without `jq`, `sed`, `awk` or any other tool of the shell. The installer looks for the system tools of `share/tools.list` in `/usr/bin` and
`/bin`, like the programs of safe, before anything changes. Without `bash`, which the wrappers run under, it refuses in one line that names its package,
and nothing is installed. Another missing tool (`curl`, `git`, `podman`, `gpg`, `systemctl`, `ssh` ...) is a warning that names the feature that needs it, and that feature refuses
when it is used. The uninstaller needs none of them. See [dependencies](dependencies.md#the-tools-of-the-system) for what needs each tool, and
[configuration](configuration.md#what-the-gate-looks-up-and-where) for the classes of tools, the missing-tool refusal and the deadlines.

`install.sh` itself needs `bash` and five tools of coreutils to build the program (`readlink`, `mkdir`, `mktemp`, `rm`, `stat`), and refuses in one line without one. It runs under `/usr/bin:/bin` too. The caller's `PATH` supplies only Go: the first `go` on an absolute entry that is not safe's own
wrapper, run with that `PATH` so that it finds its compiler, or its version manager. A machine whose Go is behind a version manager's shim needs
nothing more.

The build is Go and nothing else: `GOFLAGS=-buildvcs=false` (no revision stamping, which would start `git`), `CGO_ENABLED=0` (no C compiler),
`GOTOOLCHAIN=local`, `GOPROXY=off`, `GOWORK=off` and `GOENV=off` (no download, no workspace, no `go.env` of the caller's), under a cleared environment.
`GOCACHE`, `GOMODCACHE`, `GOPATH` and `TMPDIR` of the caller are not read: a build cache decides what the program is made of. The scratch directory is
under `<home>/.cache`, because `/tmp` can be mounted without the right to run a program, and it is removed at the end. safe has no module dependency:
it is the standard library only. Its network client uses Go's own resolver (`/etc/hosts`, `/etc/resolv.conf` and the usual `nsswitch.conf` sources) and
not libc's: a name that only an NSS module resolves is not resolved.

## The interpreter

The programs of safe are one static binary. No shell starts them, and the dynamic loader has no part in them: `LD_PRELOAD`, `LD_LIBRARY_PATH`,
`BASH_ENV`, `SHELLOPTS` and exported functions of the caller do not reach them, and they give the tools they start an environment of their own.

What stays a shell file is each PATH wrapper, `install.sh` and `uninstall.sh`. Their first line is `#!/usr/bin/bash -p`. The installer writes the
absolute path of the first bash found in `/usr/bin`, then `/bin`, into the wrappers, and installs nothing when neither exists. A shell that starts with `-p`
imports no exported function, ignores `SHELLOPTS` and does not read the file `BASH_ENV` names, and an absolute path is not changed by a `bash` placed first on
`PATH`.

**What a wrapper leaves open.** The bash of the wrapper is a dynamic program. Loader variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`) act on it before its
first line runs, and code loaded that way can replace the start of safe, or start the package manager directly. Only a program that already sets the
environment of your shell can do that, and it can as well put its own `npm` first on `PATH`. To go past the wrapper from a script you control, start the
static program itself: `~/.local/bin/safe gate npm -- install`.

`install.sh` and `uninstall.sh` are executable, so `./install.sh` starts protected. Started any other way (`bash install.sh`), they start themselves again
under `/usr/bin/bash --norc --noprofile -p` before they do anything, which drops an exported function and `SHELLOPTS`. What a re-start cannot undo is
a `BASH_ENV` file that already ran: run `./install.sh`.

## mise Shims

Wrapper installation also normalizes the mise shims directory
(`${MISE_DATA_DIR:-~/.local/share/mise}/shims`) when it exists. mise's shims
are symlinks to whatever `mise` resolved to at reshim time, and gate coverage
under mise depends on them resolving to safe's mise wrapper: a shims directory
still bound to the real mise lets a tool reached through it install unaudited.
The installer re-points those symlinks at the wrapper and reports the counts.

`safe doctor` counts links to the wrapper in `environment.install_wrappers.mise_shims_bound_to_wrapper`
and other links, including broken ones, in `mise_shims_unbound`. Keep Safe's bin
directory first on PATH when running `mise reshim`. If links need repair, rerun
`./install.sh --wrappers` with your usual installation options.

If `node --version` through a shim prints the mise version after a Linux
mise upgrade, rerun `./install.sh --wrappers` from the updated checkout.
The [wrapper](install-wrappers.md) handles the executable path check introduced
in mise 2026.12.10. Existing shim links can stay in place.

Regular files in that directory are left alone — they are not something mise
generated — and nothing is re-pointed unless `~/.local/bin/mise` is safe's own
wrapper, so a skipped or foreign `mise` never becomes the target of the whole
shim fleet.

`uninstall.sh` puts them back: shims bound to the wrapper it is removing are
re-pointed at the first `mise` on the caller's PATH that is not safe's. The
symlinks stay in place, with one line that gives the reason and the
`mise reshim` hint, when there is no such `mise`, when it was found through an
empty or relative PATH entry (a shim would lead to another file in each
directory), or when a `mise` before it could not be read (it may be safe's own
wrapper). The uninstaller never skips to a later candidate and never deletes a
shim.

## First Run

After installation:

```bash
safe status
safe doctor
safe audit setup
```

`safe audit setup` detects already-installed scanners or installs scanners from
an explicit local bundle. It does not download scanners or run upstream
installer scripts.

Scanner dependency policy and upstream project links are documented in
[External Dependencies](dependencies.md).

The installer owns the `npx`, `bunx` and `uvx` runner links in `~/.local/bin`
(symlinks to `safe-run`, ahead of mise shims on PATH) and lists them in
`~/.config/safe/runner-links`. A reinstall keeps a link that already points at
`safe-run` (a hand-made one is adopted), moves a uv-installed `uvx` aside to
`uvx.original` as it does for `uv`, and leaves any other existing file alone
with a warning. When `uvx` cannot be linked, or its real path cannot be recorded
in `~/.config/safe/run/config.json`, it goes back where it was and the install
exits 1. The mise wrapper also routes a shim named `npx`, `bunx` or
`uvx` to `safe-run`. `pnpx` and `bun x` are gate routes through the `pnpx` and
`bun` wrappers. `safe doctor` and `safe status` report which runners really
resolve to the gate on the current PATH. `uninstall.sh` removes only the links
listed in that manifest that still point at `safe-run`. If you replaced such a
link, yours stays, and a line names the `uvx.original` that was not put back.

An install with the wrappers (the default) needs no `safe run link`. That command additionally replaces runners found elsewhere on PATH with safe shims where supported. It is transactional and backs up originals before linking.

## Uninstall

Remove the programs, the wrappers, the runner links, the completion, the skill and safe's timers, and keep config and data:

```bash
./uninstall.sh
```

Remove config, data and caches as well:

```bash
./uninstall.sh --all
```

`--purge` is another name for `--all`.

`uninstall.sh` starts the installed program, which knows what it installed, and
builds one only when there is none. It calls `safe run unlink` first, removes only
the runner links of its list that still lead to `safe-run`, removes only the
wrappers that carry its marker, and gives each tool that was moved aside its place
back. When a tool was installed again in the place of its wrapper, both files
stay and one line names them. A file that could not be removed is named, and the run then
ends with exit 1. The roots record goes last.
