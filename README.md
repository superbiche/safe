# safe

`safe` checks package installs, runs tools and audits dependencies. Its
PATH wrappers forward supported commands to a single static Go binary,
`safe-core`.

In an npm project, `install`, `update`, `ci`, `dedupe` and `prune` use the
[project lane](docs/architecture.md#project-lane-the-binding-transaction)
by default. It checks the proposed lockfile, installs the graph it judged
without lifecycle scripts, and verifies the result. Existing advisories are
reported so an update can fix them. Malware and blocklist checks still apply
across the graph. Use `safe doctor` to check readiness on this machine.

## Documentation

Read the [guide for this checkout](docs/index.md) or browse the
[published versions](https://superbiche.github.io/safe/).

Use [Sas and Relais](docs/sas-relais.md) to check a priority tool before
its cooldown ends or assess a security fix for a deployed application.
Sas shares signed checks on public releases. Relais compares the candidate
with the installed version and verifies the result in service. Both run
in observation mode. They grant no exceptions and install nothing.
For a maintenance batch, [select exact versions before resolution](docs/sas-relais.md#choose-versions-for-a-maintenance-campaign)
and recheck the resolved manifest and lock with `safe audit relais campaign`.

## Quick Start

```bash
git clone https://github.com/superbiche/safe.git safe
cd safe
safe audit repo-audit .
./install.sh
safe audit setup
safe status
safe install -g cowsay@1.6.0
```

If `safe` is not already available on the machine, inspect the clone and run
equivalent local scanners before installing. This project is not exempt from its
own zero-trust model: clone it, scan it, then install it.

Project and machine scans default to dependency evidence plus first-party source
files, while skipping installed dependency trees such as `node_modules/` and
`vendor/`. Use `safe audit repo-audit . --verbose` to see the resolved
target, scan mode, staged files, and scanner inputs.

When a required scanner or detected project ecosystem audit tool is missing, the
scan stops by default and prints install guidance instead of reporting missing
coverage as zero CVEs.

The installer is idempotent. Reruns refresh binaries and wrappers while preserving existing config and audit data.

## Core Commands

```bash
safe run repomix@1.19.0 -- --help
safe audit repo-audit .
safe audit repo-audit . --deps-only
safe audit repo-audit . --full
safe audit package-audit left-pad@1.3.0 --ecosystem npm
safe install -g cowsay@1.6.0
safe install --sandbox --allow-scripts native-addon@1.0.0
safe install --trust-host -g cowsay@1.6.0
safe setup
safe doctor --json
safe explain
```

Refusals are agent-legible. They start with `safe: BLOCKED` or `safe run: BLOCKED`, name the reason plus the operator command that allows, and exit with dedicated policy codes (100, 102 or 104). `safe explain` prints the full agent contract so coding agents surface blocks to the operator instead of bypassing them; see [`docs/agents.md`](docs/agents.md).

`safe run` protects ad hoc package execution. `safe audit` scans packages, projects, machines, and IOCs. `safe install -g` audits npm packages, asks for confirmation, then delegates to `npm install -g` with flags preserved. Exact npm versions can be added to `safe run` host-allow after install with the trust prompt or `--trust-host`. Only exact pins can be trusted. Use `--manager` or shortcuts such as `--yarn` and `--composer` to translate `-g` for other supported package managers. The install wrappers are PATH executables in `~/.local/bin` that run `safe gate` for supported package manager commands when the wrappers come first on PATH.

## Requirements

Install from source with Bash and a local Go toolchain that meets
[go.mod](go.mod). The installer builds `safe-core` offline. The npm project
lane requires npm 11.17.0 or newer. The wrappers work in any shell that
finds them first on PATH. The installer also provides bash completion.

Recommended: `curl` for the advisory and registry checks, `git` for the
project lane, Podman for sandboxed execution, `ssh` to audit another machine,
and user-managed scanner binaries such as `osv-scanner`, `grype`, `syft`,
and `govulncheck`.

`safe audit setup` detects already-installed scanners or installs scanners from an explicit local bundle. It does not download scanners or run upstream installer scripts.

Scanner dependency policy and upstream links are documented in
[`docs/dependencies.md`](docs/dependencies.md).

Run:

```bash
safe doctor
```

to see the local readiness of sandbox, audit, verifier, and wrapper features.

## Local Docs

Full MkDocs-ready documentation lives in [`docs/`](docs/index.md).

Build or serve it with MkDocs when available:

```bash
scripts/docs build
scripts/docs serve
```

Versioned GitHub Pages publishing is documented in
[`docs/publishing.md`](docs/publishing.md).

## Status

This is personal security tooling. It is designed to fail closed in the most sensitive paths, but it is not a substitute for reviewing what a package, binary, or installer will do on your machine.
