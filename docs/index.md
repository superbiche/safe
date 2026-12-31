# safe

`safe` is a local security layer for package managers and external binaries.

It combines three workflows:

- `safe run`: sandboxed package execution for `npx`, `bunx`, `uvx`, and `pipx`-style workflows.
- `safe audit`: dependency, SBOM, vulnerability, and IOC checks across local and SSH-accessible machines.
- install wrappers: executable PATH wrappers (`~/.local/bin/npm` and friends) that route supported installs, updates, and exec-style fetches through `safe gate` in every shell — interactive or not — before the real command runs.

The repo installs one static program, `safe-core`, with the links `safe`, `safe-run` and `safe-audit` to it, the scanner adapter `safe-scanner.mjs` beside it, the PATH wrappers and runner links, one config tree under `~/.config/safe`, one data tree under `~/.local/share/safe`, and one bash completion file.

For [Sas and Relais](sas-relais.md), start with a public watchlist at
the collection origin. A host can verify the signed result offline and
assess a fix against its own installation before the resolver filters out
young releases. This workflow leaves the local install gate in control.

## Start Here

Clone, inspect, scan, then install:

```bash
git clone https://github.com/superbiche/safe.git safe
cd safe
safe audit repo-audit .
./install.sh
```

If `safe` is not already available on the machine, run equivalent local scanners
before installing. The project is part of the same zero-trust model it enforces.

Check local readiness:

```bash
safe doctor
safe status
```

Run a package in a sandbox:

```bash
safe run repomix@1.19.0 -- --help
```

Scan the current project:

```bash
safe audit repo-audit .
```

Project and machine scans default to dependency evidence plus first-party source
files, while skipping installed dependency trees such as `node_modules/` and
`vendor/`. Use `safe audit repo-audit . --deps-only` for lockfile and
manifest evidence only, `safe audit repo-audit . --full` for the complete
tree, and `safe audit repo-audit . --verbose` to inspect the resolved scan
scope.

Guard persistent package installs. `install.sh` writes PATH wrappers to
`~/.local/bin`, so every shell — interactive or not — routes package managers
through the gate once that directory precedes the real tools on PATH:

```bash
safe install -g cowsay@1.6.0
safe status
npm install express@5.3.0
```

## What happens on npm projects

By default, the [project lane](architecture.md#project-lane-the-binding-transaction)
compares the proposed graph to the baseline for `install`, `update`, `ci`,
`dedupe` and `prune`. An advisory already present on a package can remain in
the report while you update that package. A newly introduced high or critical
advisory can stop the command. Malware and blocklist signals still gate the
whole graph. The lane installs the judged graph without lifecycle scripts
and reports scripts it left unrun.

Run `safe doctor` to see which lane is active and whether npm is ready.
See [configuration](configuration.md#the-npm-project-lane-where-each-refusal-leaves-the-operator)
for recovery steps and [installation](installation.md) for prerequisites.

## Main Safety Idea

Unknown package code should not get host access by default. `safe` prefers sandboxed execution, explicit pinned host allowlists, package checks before install, and auditable records of decisions.

Release binaries are installed through mise backends, which verify checksums and, where supported, signatures; the mise gate reports them as not advisory-audited.

For vendor-native tools that update themselves outside package managers, use
`safe vendor update` to record intent, command, rollback note, and binary hashes
before and after the updater runs.
