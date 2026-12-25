# Installation

Use Bash 5+, `jq` and a local Go toolchain that satisfies the checkout's
`go.mod` (Go 1.26.0 for safe 1.80.0). The installer builds `safe-core`
offline. It cannot download a newer compiler. For the npm project lane,
use npm 11.17.0 or newer and check readiness with `safe doctor`.

Inspect and scan the checkout before running the installer.

```bash
git clone https://github.com/superbiche/safe.git safe
cd safe
safe audit repo-audit .
./install.sh
```

If `safe` is not already available on the machine, run equivalent local scanners
before installing. Treat this repository like any other supply-chain input.

Default install mode is `--all`, which installs:

- `safe`, the matching `safe-core` and compatibility component binaries, to `~/.local/bin`;
- seed config under `~/.config/safe/run` and `~/.config/safe/audit`;
- `~/.config/safe/install-wrappers.zsh`;
- PATH gate wrappers in `~/.local/bin` for the gated tools;
- zsh completion `~/.local/share/zsh/site-functions/_safe`;
- `.zshrc` source and completion `fpath` lines when missing.

When wrappers are installed and the npm project lane is on, the installer checks machine readiness via `safe doctor --json` and prints one warning line with the number of causes pointing to `safe doctor` if this machine is not ready (silent when ready or off; never fails installation).

The installer is idempotent. It refreshes installed files, seeds only missing config, and preserves existing data.

After a successful install, it also writes the machine-local
`<config>/release-follow.json` record (`~/.config/safe/release-follow.json` with the default roots) with the absolute checkout path
from which that installer ran and the union of normalized component flags. A
later component-only install extends the record instead of narrowing it. The record is
used by `safe release follow`; it is not a synced artifact and contains no
signer trust.

The installer computes the union with its newly installed core and checks
the complete ordered list against jq. If the results disagree, installation
reports an error and leaves the old release record in place. Components
already installed stay in place.

### Pinning Go for signed release updates

`safe release follow` starts the signed installer with `PATH=/usr/bin:/bin`.
By default the build uses system Go. On a host with an older system Go,
provision one local mise toolchain and put its exact version on one line
in `<config>/release-follow-go` (for example `1.26.11` followed by LF).
Keep the file local to that host with mode 0600. The installed dispatcher
can predate this feature because the incoming archive supplies the installer.

The installer invokes `<home>/.local/share/mise/installs/go/1.26.11/bin/go`
directly for this example. The pin trusts that local toolchain. It verifies
the reported version and leaves the system PATH, offline build settings and
release signer checks intact. No shim, moving alias or arbitrary path is
accepted. The config directory, pin, version directory, bin directory and
executable must be owned by the installing user, free of symlinks and
protected against group and other writes.

An invalid pin or missing compiler stops the update. Correct the pin or
remove the file to restore system Go. A direct `./install.sh` still uses
the caller's Go. A dry run of the follower only checks the signed candidate,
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
```

`--review-timer` and `--tools-scan-timer` add opt-in systemd user timers: the
weekly host-allow staleness review ([safe-run](safe-run.md)) and the daily
[tools-scan](tools-scan.md) publication, followed by the
[Socket prefetch](safe-audit.md#scores-ahead-of-the-installs).
When `safe release follow` runs the installer without session variables,
the installer supplies systemctl with `/run/user/<uid>`. If the user manager
is still unreachable, it installs the units and warns with the
`systemctl --user enable --now` command instead of failing.

Every install also installs the agent skill, `~/.local/share/safe/skills/safe`
(`SKILL.md`): what an AI coding agent needs to read a refusal, hand the operator
a command and use the allow flows, rendered from the same agent contract as
`safe explain`, so it changes with the release that changes the gate.
`--agent-skills` links it into `~/.claude/skills/safe` and
`~/.codex/skills/safe` for each harness present. It never replaces an entry it
did not create (it names it and leaves it), `safe release follow` repeats the
flag, and `uninstall.sh` removes the skill and only its own links.

`--no-wrappers` installs the run and audit tools without generating the
PATH gate wrappers. The gate library
(`~/.local/bin/safe-gate-lib.sh`, beside the dispatcher) is written together with the `safe`
binary — the dispatcher and its routing library are one upgrade unit: the installer prepares everything (the core is built into a staging file, every file is staged beside its
destination) before it replaces the first installed file, so a failed build leaves the installation that was there whole, and then replaces the files by renames, back to back, the record first and the dispatcher last.
In the few renames between the library and the dispatcher the two can differ: the library of this release, called by a dispatcher of an earlier release that read no roots record, refuses on one final line
(exit 100, "safe is being upgraded": retry, and re-run `install.sh` at your terminal if it lasts) and runs nothing.

**Upgrading from an earlier release.** The first `install.sh` run over an installation that kept the library under
`~/.config/safe/gate-lib.sh` writes the library beside the dispatcher (in the same run of renames, before the new dispatcher), rewrites each of its
wrappers with the absolute path of the dispatcher instead of the name `safe`, renders the Bun scanner adapter
(`~/.local/bin/safe-scanner.mjs`, beside the dispatcher) with the absolute path of the installed auditor, installs the agent
contract beside the dispatcher too (`~/.local/bin/safe-agent-contract.json`), and, once the new dispatcher is in place, removes the
three old copies under `~/.config/safe` (the library, the adapter and the contract): until then an earlier dispatcher still serves
commands, and it finds them only there. A
command that starts while the old files are still in place is not affected, and a wrapper that has not been rewritten yet
(it names `safe` through `PATH`) runs the new dispatcher, which finds its library beside itself. Nothing is read from
`~/.config/safe/gate-lib.sh` any more, so a stale copy there is inert, not authoritative. Wrappers and shells need no restart:
a wrapper is an executable read at each call, and the retired zsh wrapper functions of releases before the PATH wrappers
never loaded this library.

## The roots

Where safe keeps its configuration, stores, receipts, logs, caches and state is named by **one file**, the record `safe-roots`,
which `install.sh` writes beside the dispatcher (`~/.local/bin/safe-roots` on a default machine): `key=value` lines read by a loop and never
sourced, one key for the home, the configuration root, the data root, the bin directory, the completions directory, the cache root and the
`.zshrc` the installer edits. Every program of safe (`safe`, `safe-run`, `safe-audit`, `safe-core`) reads the record beside its own resolved
location; no environment variable, no `HOME` and no `XDG_*` variable names a root. The default record names today's directories
(`~/.config/safe`, `~/.local/share/safe`, `~/.local/bin`, `~/.local/share/zsh/site-functions`, `~/.cache/safe`, `~/.zshrc`), taken from the
**passwd home** of the user who runs the installer, so a machine installed by an earlier release changes nothing: no store is moved, copied or removed.

Another layout is given to the installer as **arguments**, never as variables:

```bash
./install.sh --home-dir D --bin-dir D --config-dir D --data-dir D --completions-dir D --cache-dir D --zshrc F [--agent-skill-dir D]...
./install.sh --print-record          # prints the record this run would write; writes nothing
./uninstall.sh --bin-dir D           # removes what the record in D names
```

The build of `safe-core` takes no cache directory from the environment (`GOCACHE`, `GOMODCACHE` and `GOPATH` are not read: a build cache decides what the core is made of): its caches are under the record's home (`.cache/go-build`, `go/pkg/mod`), or under `--go-cache-dir D` (the release updater and the tests pass theirs), and its scratch is a directory made beside the programs, never the caller's `TMPDIR`.

The installer also writes `safe-components` beside the record, in the same unit: `schema=1` and the programs this installation holds (`components=audit,run,wrappers`; a later partial run keeps what an earlier one recorded). A dispatcher that finds no auditor beside it reads it, and only then: a record without `audit` is a wrappers-only installation, the operator's choice, and keeps the notice; a record that lists it, or no record that can be read, is a broken installation, and the gate asks for a deliberate confirmation at the operator's terminal (102 anywhere else). A missing runner refuses 100 with the way out.

- A `HOME` that is not the passwd home (compared on resolved paths) is refused unless `--home-dir` names the home: `HOME` decides nothing here, and an
  installer started under a harness that only isolates `HOME` fails instead of installing into the real home. No other argument lifts the refusal.
- A root variable that is still exported (`SAFE_BIN_DIR`, `SAFE_CONFIG_DIR`, `SAFE_DATA_DIR`, `SAFE_RUN_CONFIG_DIR`, `SAFE_RUN_DATA_DIR`, `SAFE_AUDIT_CONFIG_DIR`,
  `SAFE_AUDIT_DATA_DIR`, `SAFE_ZSH_COMPLETION_DIR`, `SAFE_ZSHRC`) and **equal** to what the installer chooses has no effect and stops nothing (the release updater
  of earlier releases passes them); one that **differs** is refused on one line naming the variable, both values and the arguments. `SAFE_AGENT_SKILL_DIRS` follows the same rule (set and equal to the list the run uses: no effect; set and different: refused on one line naming `--agent-skill-dir`; the agent skill is linked
  into `<home>/.claude/skills` and `<home>/.codex/skills` unless `--agent-skill-dir` names others). `XDG_CONFIG_HOME` is no longer read (the systemd units go under `<home>/.config/systemd/user`).
  A `config`, `data` or `cache` root must be a directory of safe's own: the installer refuses (100, before it writes anything) one that is `/`, the home, an ancestor of the home, or that is or contains
  another root, and the uninstaller refuses the same before `--all` or `--purge` removes anything (`--config-dir ~/.config` is not the way to name the configuration directory: it would make `--purge` remove `~/.config`).
  `--all` and `--purge` both remove the config, data and cache roots with everything in them: when one of them is not the default of the record's home for its key, the run lists every directory it removes and asks for the typed phrase `remove roots` at an operator terminal (102 anywhere else, nothing removed first; the message names the flag given). Default roots are removed unattended.
  A record that is there and cannot be read is never a fallback to the defaults: the uninstaller refuses (100, nothing removed) unless every root is given as an argument, and the installer treats writing a record
  over it as a change of roots (the typed confirmation, 102 elsewhere).
  `install.sh --print-record` prints the record the arguments name and exits 0 whatever the installation there holds (it writes nothing), but it refuses where the installer itself would (a missing `start` tool, or arguments such as a config, data or cache root that is not a directory of safe's own); when the roots differ from that installation's it says on one stderr line that an install would need the typed confirmation.
- **Changing the roots of an installation that is there** (a record that names other roots, or a dispatcher with no record while the arguments are not the passwd home's
  defaults) needs a typed confirmation at an operator terminal that names the old and the new roots, and is refused with exit 102 anywhere else (an agent
  session holding a terminal is not the operator). Nothing is moved or copied by it. A fresh install into an empty bin directory with arguments is unattended.
- A machine whose roots are **relocated** is refused by the release updater of earlier releases the first time it meets a release that carries the record, and the way out is
  on the line: re-run the installer at your terminal with the arguments of the layout, once; from then on `safe release follow` hands the record's roots to the
  installer of each verified release as arguments.
- The two lines the installer adds to the operator's `.zshrc` keep today's spelling for the default roots (the file may be shared between machines) and name the
  absolute paths for any other root, single-quoted (a `$`, a backquote, a quote or a space in a path stays what it is at every shell start; the uninstaller strips the same text). The files safe generates (`install-wrappers.zsh`, `_safe`) carry absolute paths written at install time; the systemd units keep `%h`
  for the default roots and name absolute paths otherwise, and for a home that is not the passwd home the installer never calls the service manager (it says the units were
  written and not enabled).

## The tools

`install.sh` and `uninstall.sh` run under `/usr/bin:/bin` like the programs: the plain tools they use (`tail`, `install`, `chmod`, `mv`, `jq`, `sed`, ...) are rows of the same list, so a program of that name first on the `PATH` of the session that runs them
decides nothing of what they write. For direct installs the caller's `PATH` supplies the Go toolchain (the first `go` on it that is not safe's own wrapper, run with that
`PATH` so that it finds its compiler and helpers, or its version manager). A machine whose Go is behind a version manager's shim sees no change. The core is built with the Go toolchain and nothing else: `GOFLAGS=-buildvcs=false` (no revision stamping, which would start `git`),
`CGO_ENABLED=0` (no C compiler), `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOWORK=off` and `GOENV=off` (no download, no workspace, no `go.env` of the caller's), under a cleared environment that keeps `HOME`, `TMPDIR` and
the three directories a build may be given; the release updater builds the same way, because it runs this script. The core has no module dependency and is standard library only; the one package of it with a cgo path is
`net` (the HTTP client of the release reader), which then uses Go's own resolver (`/etc/hosts`, `/etc/resolv.conf` and the usual `nsswitch.conf` sources) and not libc's: a name that only an NSS module resolves is not
resolved by the core. When the build fails the installer says it runs offline with the local toolchain, so that a message about a module or a toolchain it would have downloaded reads as what it is. `install.sh` and `uninstall.sh` start protected: their first line is the absolute `#!/usr/bin/bash -p`, and they are executable, so `./install.sh` starts under a shell that imports no exported function, ignores
`SHELLOPTS` and does not read `BASH_ENV`. Started any other way without `-p` (`bash install.sh`: the caller's bash, which has already read `BASH_ENV`), they start themselves again under
`/usr/bin/bash --norc --noprofile -p` before they do anything, which drops an exported function and `SHELLOPTS`. What a re-start cannot undo is a `BASH_ENV` file that already ran: run `./install.sh`. The release updater
starts the installer as `"$BASH" --norc --noprofile -p install.sh`.

`share/tools.list` is installed beside the dispatcher as `~/.local/bin/safe-tools.list`. Before it reads the roots or installs anything, `install.sh` checks the plain
tools of the list in `/usr/bin` and `/bin`: one the gate cannot start without (a `start` row) is a refusal, naming the tool and its packages (Fedora and Debian), and nothing is installed;
one a feature needs (`podman`, `gpg`, `systemctl`, `ps`, `ssh` ...) is a warning that names the feature, which refuses with the same line when it is used. `uninstall.sh` runs the same `start`-tool check before it reads the roots or removes anything, from `share/tools.list` beside the script or `$BIN_DIR/safe-tools.list`, and refuses on one line naming both checked lists when neither is readable or holds any `start` row (nothing is removed). Both scripts find their own directory for every form of the call, including bare `bash install.sh` and a symlink to the script. The programs look for those tools only in the two directories; see
[configuration](configuration.md#what-the-gate-looks-up-and-where) for the four classes, the missing-tool refusal and the deadlines.

## The interpreter

`safe-audit` is a link to the compiled `safe-core`. `install.sh` writes the first line of `safe`, `safe-run` and every wrapper as `#!/usr/bin/bash -p` (or
`#!/bin/bash -p`): the absolute path of the first bash found in `/usr/bin`, then `/bin`. It refuses, and installs
nothing, when neither exists (install the distribution's bash package). A shell that starts with `-p` imports no
exported function, ignores `SHELLOPTS` and does not read the file `BASH_ENV` names, and an absolute path is not
changed by a `bash` placed first on `PATH`. Where a program starts a shell of its own (`bash -c`) it starts
`"$BASH" --norc --noprofile -p -c`: a `bash -c` reads `BASH_ENV` when it is started by a script (every start of the gate is) or has no
socket on its input, and when its input is a socket, or `SSH_CLIENT` is set at the shell level it was started from, it takes bash's "started by a
remote shell" path and sources `$HOME/.bashrc` instead; `-p` stops neither the `.bashrc` of that path nor the profile of a login shell, and
`--norc --noprofile` stops both. The auditor's local runner is no longer a login shell. Commands sent to a remote machine (`ssh … bash -lc`) and
the shell inside the sandbox container are that machine's and that image's own. The wrapper marker on the second line
is unchanged, so a reinstall still recognises its own wrappers. Before this release the lines read
`#!/usr/bin/env bash`: a reinstall rewrites them, and nothing else changes for the operator.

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
The new [wrapper and gate library](install-wrappers.md) handle the executable
path check introduced in mise 2026.12.10. Existing shim links can stay in place.

Regular files in that directory are left alone — they are not something mise
generated — and nothing is re-pointed unless `~/.local/bin/mise` is safe's own
wrapper, so a skipped or foreign `mise` never becomes the target of the whole
shim fleet.

`uninstall.sh` puts them back: shims bound to the wrapper it is removing are
re-pointed at the first non-wrapper `mise` on PATH only when it was found
through an absolute PATH entry (reading every entry of the caller's PATH as a
shell reads it — an empty entry is the current directory wherever it stands,
including an empty PATH — and without a command substitution that would drop a
trailing newline), so removing the gate does not uninstall the tools it was
gating and never binds shims to a relative path. If no such `mise` resolves, or
if the first non-wrapper `mise` came through an empty or relative PATH entry,
or if a `mise` before it could not be read (so it may be safe's own wrapper; the
line names the file), the symlinks are left in place and the uninstaller says so
with the `mise reshim` hint — it never skips to a later candidate and never
deletes a shim. An execute-only `mise` counts as the real one, as it does for the
gate.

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

`install.sh` owns the `npx`, `bunx` and `uvx` runner links in `~/.local/bin`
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

Remove binaries (the gate library, the scanner adapter and the agent contract beside them included) and completions while preserving config and data:

```bash
./uninstall.sh
```

Remove config and data as well:

```bash
./uninstall.sh --all
```

`--purge` also requests source-line cleanup. The uninstall path calls `safe run unlink` first when possible.
