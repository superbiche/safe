# Integration Flows

This page shows how the pieces fit together in real workflows.

## New Machine Onboarding

```bash
git clone <repo-url> /path/to/safe
cd /path/to/safe
./install.sh
safe doctor
safe audit setup
safe status
```

`safe audit setup` only detects scanners or installs from an explicit local
bundle. Install scanners manually after verification before this step, or use
`safe audit setup --bundle <scanners.tar.gz>`.

Then review machine config:

```bash
$EDITOR ~/.config/safe/audit/machines.json
safe audit setup --all
safe audit machine-audit --all
```

Install protection is active as soon as `install.sh` has written the PATH
wrappers — no shell integration and no sourcing involved. Each wrapper in
the bin directory of the roots record (default `~/.local/bin`) execs the dispatcher by the absolute path the
installer wrote (`<dir>/safe gate <tool>`, never the name `safe` through PATH), which loads
the routing tables from the `safe-gate-lib.sh` beside it and delegates to the real
tool. What activates it is PATH order: that directory must precede the
directory holding the real package managers (a version-manager shim dir, for
instance). Verify with:

```bash
safe status   # wrappers: ok (12/12 installed in ~/.local/bin)
```

`~/.config/safe/install-wrappers.zsh` is a compatibility stub for existing
`.zshrc` lines. It defines no wrapper functions and cannot enable protection;
it only prints a one-time warning in an interactive shell when the wrappers are
missing.

## Unknown Package Execution

```bash
safe run create-vite@9.3.4 -- my-app
```

Flow:

1. `safe run` normalizes the package and checks `blocked.json`.
2. If not host-allowed, it tries `safe audit package-audit` in an isolated audit container.
3. `BLOCK` refuses execution.
4. `WARN` logs the warning and continues only in the sandbox path.
5. Unknown TTY execution prompts; unknown non-TTY execution blocks.
6. Sandbox execution uses strict defaults unless flags relax them.

## Host-Allow Promotion

```bash
safe run host-allow add pnpm@10.11.0
```

Flow:

1. `safe run` validates the exact package version.
2. It asks `safe audit` for a package verdict.
3. It records the pinned version, ecosystem, integrity where available, and reason.
4. Future executions of the exact version run on the host.
5. Host executions are appended to `~/.local/share/safe/audit/host-allow-log.jsonl`.

Use host allow sparingly. It is for tools that need real host access, not for convenience.

## Persistent Install Guard

```bash
npm install express
```

Flow:

1. The PATH wrapper execs `safe gate npm`, which detects a package install.
   Package count alone does not require an operator terminal; normal audits apply.
2. If the current directory looks like an npm project, it runs `safe audit repo-audit .`.
3. It extracts package specs and runs `safe audit package-audit <pkg> --ecosystem npm --gate install`.
4. Only a passing gate or applicable deliberate operator override proceeds.
   A fresh npm/Python release inside the Socket window asks the operator
   first (gate-only exit 13: Y runs the behavioral check, n proceeds without
   it; agents receive exit 102 and hand over the pinned command). Pure
   Socket rate limits can be accepted once for this command; all package
   audits continue, and other outages/findings retain their own decision paths.
   An exact version covered by a followed operator-signed grant proceeds
   unattended (gate-only exit 16) in place of exits 13, 14 and 15, and in
   place of a BLOCK its origin overrode for the same advisories. An exact
   version the origin allowed to install (followed install allowance,
   gate-only exit 21) likewise proceeds unattended in place of 13, 14, 15
   and a one-version WARN, but never in place of a BLOCK. At an
   operator terminal a BLOCK on one exact version takes a typed override; an
   existing local exact approval uses gate-only exit 22 without another prompt.
   Gate confirmations bind the package source as well as ecosystem and version;
   malware, blocklist and supply-chain BLOCKs stay enforced.
   A name on an operator-authorized private registry is decided by the
   private lane instead: trusted when npm fetches it from its origin, it
   proceeds unattended (gate-only exit 18), asks the operator (19) or
   BLOCKs (20, class `private`) — see [private registries](private-registries.md).
5. The real command runs through the first non-wrapper `npm` on PATH.
   On the older differential path of `npm dedupe` and `npm prune` (their
   one-shot route, or the lane off), it runs instead the Node and npm the
   route resolved once in the project and judged with (ticket 2881).
   One exception, with `install.project_lane` off: a lockfile-only
   `npm install` or `npm update` in a project whose lockfile carries a
   critical finding, in a session with no operator, is judged on the
   lockfile it would write, and the judged files are published without npm
   running in the project ([install wrappers](install-wrappers.md)).

Equivalent gate routing exists for pnpm, pnpx, yarn, bun, uv, pip, pip3, cargo, go, composer, and mise (Volta is retired).

On the project lane (the default for npm project commands unless the operator switched it off), `npm install`, `update`, `dedupe` and `prune` in a
project are judged on what they introduce over an established baseline (the committed
lockfile, or the one safe stored after its own last command) and installed
exactly as judged (a staged, verified tree published by `safe-core project-bind`).
`npm ci` introduces nothing: its lockfile is read whole for malice and installed the
same way; see [configuration](configuration.md). The lane asks nothing of the project scan and does not wait for it:
after a verified publication, at most once a day for a project, it leaves a process behind that runs the scan with `--filter-private-npm` (filtering private npm entries
out of npm scanners, with `npm audit` run in a fresh directory holding only the filtered lockfile
and manifest and no `.npmrc`, while still scanning every other ecosystem in the project) and the next command prints what
it found, as a report that never changes a status.
Each lane command that reaches its decision also leaves one report document in safe's data directory, written once at
the end by `safe-core project-report` and never read by the gate (see [configuration](configuration.md)).

The same lane exists for pnpm 11 and 12 (`internal/lane/pnpm`), in front of the compiled pnpm gate. No installed command reaches it yet:
`safe gate pnpm` keeps the gate above until a release installs the compiled one. What it judges, and what it leaves to that gate, is in
[configuration](configuration.md#the-pnpm-project-lane).

The same lane exists for Yarn 3.3 to 4 (`internal/lane/yarn`), in front of the compiled gate only, which no release runs yet:
`safe gate yarn` keeps the gate above. See [configuration](configuration.md#the-yarn-berry-project-lane), also for what it does
with a `node_modules` that is already there.

The same lane exists for Bun 1.4 and 1.5 with a text lockfile (`internal/lane/bun`), in front of the compiled gate only: `safe gate bun` keeps the
gate above. See [configuration](configuration.md#the-bun-project-lane).

Go and Cargo have it too (`internal/lane/golang`, `internal/lane/cargo`), also in front of the compiled gate only. A build whose lockfile was
judged before starts at once, with no scan and no network; one that brings new modules or crates is judged before anything compiles. See
[configuration](configuration.md#the-go-project-lane).

And uv (`internal/lane/uv`: `uv sync`, `add`, `remove`, `lock` and `run` in a project), on the same terms: dependencies are installed from
wheels, and `.venv` is published only when it is the judged plan. See [configuration](configuration.md#the-uv-project-lane).

## Release Binaries

Release binaries (GitHub, GitLab and similar release assets) are installed
through mise backends (`aqua`, `github`, `gitlab`, `packslip`, …), which check
the asset checksum and, where the backend supports it, its signature or
attestation. `safe` has no release-review lane: the mise gate passes these
specs with one summary notice per command, `safe: mise: N release binaries not
advisory-audited`.

## CI Or Script Integration

Use `safe audit capabilities --json` before relying on a command:

```bash
if safe audit capabilities --json | jq -e '.capabilities["package-audit"]'; then
  safe audit package-audit left-pad@1.3.0 --json
fi
```

Use `safe doctor --json` for local readiness:

```bash
safe doctor --json | jq '.features'
```

Avoid parsing human status output in automation when JSON is available.
