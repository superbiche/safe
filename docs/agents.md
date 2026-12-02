# Agent Contract

Coding agents (Claude Code, Codex, local LLM harnesses) hit safe's gates
constantly. This page is the machine-facing contract: what is gated, what a
refusal looks like, and how to get unblocked without bypassing the safety
net.

The same content is available on any gated machine, in two forms:

```bash
safe explain          # human/agent-readable text
safe explain --json   # the contract as data
```

> **Single source.** Everything below marked as generated comes from
> `docs/contract/agent-contract.json`, which is also what `safe explain`
> renders at runtime. Edit the JSON, then run `scripts/render-contract.sh`.
> Do not hand-edit generated blocks — `tests/contract/drift.sh` fails on it.
>
> That suite also cross-checks the contract against the code, but only
> partially: it compares documented exit codes against the `refuse` calls in
> `bin/safe` (not `bin/safe-run` or `lib/gate-lib.sh`) and checks that every
> wrapped tool is documented (not that every documented tool is wrapped). A
> claim can still drift in the directions it does not cover.

## The one rule

A refusal is policy, not breakage. If a package-manager command fails with a
line starting with `safe: BLOCKED` or `safe run: BLOCKED`, the toolchain is
working as designed. Agents must not work around a refusal — no direct
`node_modules/.bin` calls of packages that failed to install, no alternate
installers, no `curl | sh`. Relay the refusal and its `to allow:` command to
the operator verbatim, wait, then retry the original command unchanged.

## What is gated

<!-- BEGIN GENERATED: gated-surfaces -->
| Surface | Mechanism | Refusal source |
| --- | --- | --- |
| `npx, bunx, uvx` | Binaries are symlinked to `safe run` (install.sh owns the npx/bunx/uvx links in ~/.local/bin, ahead of mise shims; a mise shim named after a runner is routed to `safe run` by the mise wrapper; `safe doctor` and `safe status` report any runner that does not resolve to the gate on this host): packages run from a project node_modules/.bin (bare unversioned names, current or parent dir), an allowlist, a Podman sandbox, or not at all. A bare name for a gate-bound package-manager tool silently delegates to that tool's PATH wrapper; a missing or non-gate-bound target refuses. | `safe run: BLOCKED ...` + exit 100-104 |
| `npm, pnpm, pnpx, yarn, bun, pip, pip3, uv, cargo, go, composer, mise` | PATH wrappers in ~/.local/bin exec `safe gate <tool>`, which audits install, update, and exec-style subcommands with `safe audit` before delegating to the real tool. This applies in every shell, not just interactive zsh. | `safe: BLOCKED ...` + exit 100/102/104 |
| `safe install <pkg>` | Audited, confirmed install path (multi-manager). With no specs in a project directory it audits the project's dependencies instead. | `safe: BLOCKED ...` + exit 100/102/104 |
| `safe release follow` | Unattended follower for signed safe releases. It installs only an annotated, strict-semver descendant tag verified from pinned primary fingerprints in an isolated OpenPGP keyring, using an archive of the verified commit. | `safe: release follow refused ...` + non-zero; operator manual pull/install path |

**Audited subcommands.** Installs (install/add/ci/require and global variants), updates (update/up/upgrade, npm it), and exec-style fetch-and-run (npm exec|x, pnpm dlx, pnpx, yarn dlx, bun x, uv run --with|-w, uv tool run, go run <module>@<version>). npm aliases and command abbreviations that resolve to these gated routes are audited, including npm's camel-case normalization. Composer accepts only canonical install, update, require, reinstall, and create-project spellings plus the exact global proxy, case-insensitively as Symfony dispatches them; aliases and abbreviations targeting those gated commands refuse before delegation with both a canonical spelling and composer run-script escape hatch. An accepted gated Composer-global route scans its existing Unix global-home project and any effective first absolute --working-dir project; relative working directories refuse. A non-global install-class route (install, update, require, reinstall, or a package-less create-project) instead scans the project at its effective --working-dir/-d directory rather than the process cwd, and refuses if that directory exists but cannot be read; only a glued short-option working directory placed before the subcommand (composer -d<dir> install) stays fail-closed instead. Composer require requires at least one explicit package so interactive discovery cannot cross the audit boundary, and its value-taking options never count as packages. Composer reinstall re-fetches the locked tree and is audited as an install-class project scan. Composer create-project audits only its first positional package (the trailing directory and version positionals are never packages) plus any --require additions; a bare create-project inside an existing project scans it install-class, and with no package and no project it refuses so nothing is fetched unaudited. Safe preserves the original command token on every path that reaches delegation. An unrecognized space-form value flag before the accepted global nested command fails closed (escapable with --flag=value).

**Passthrough.** No registry fetch, no gate: non-install subcommands (npm run, npm --version, ...), npm exec/npx of a bare unversioned name already in node_modules/.bin of the current or a parent directory (a versioned or aliased spec is still audited), pnpm exec and composer exec (project/vendor binaries only), uv run without --with, and go run of local paths. npx --no-install/--no is honored strictly: the local binary runs or the refusal is exit 100, never a registry fetch.
<!-- END GENERATED: gated-surfaces -->

The wrappers are executables on PATH, so gating applies in every shell —
`bash -c`, Makefiles, CI, and agent harnesses included, not just an
interactive zsh.

## Refusal format

The refusal is the FINAL stderr line, always the same shape:

```text
safe: BLOCKED <tool> <action> — <reason>; to allow: <operator command>; details: safe explain
```

It may be preceded by the audit's own report and `safe audit:` hint lines
— relay the BLOCKED line (plus the hints) to the operator; the lines above
it are supporting evidence, not the refusal. `safe run` refusals use the
same `BLOCKED:` keyword with follow-up hint lines, including `agent
contract: safe explain`.

## Preflight

<!-- BEGIN GENERATED: preflight -->
Local approval is reusable: an exact host-allow grant or a prior source-bound gate confirmation permits later installs, including mise install followed by mise use, without another terminal approval (gate exit 22, ALLOWED_VIA_LOCAL_APPROVAL). Standing install.auto_allow_tolerate policy also proceeds without a duplicate prompt. Every package is still audited. Another version, ecosystem or effective source does not inherit gate consent; malware, blocklist and supply-chain BLOCKs remain enforced. Prior local consent also covers advisory-only BLOCKs on that exact identity. Direct host confirmations also retain consent for each single resolved source-bound artifact; command-wide rate-limit permission itself expires at command exit and never carries an unaudited neighbour. Clean GO installs proceed unattended as INSTALL_UNATTENDED_GREEN; reused approval remains non-green and logs INSTALL_UNATTENDED_LOCAL_APPROVAL. Followed grants (16), followed install allowances (21) and private-registry authorization (18) retain their distinct decisions. Without prior authorization, a fresh-release Socket consent ask (13) or pending score (14) needs an operator terminal (102 unattended); adverse WARNs need an override (100 unattended), infrastructure-only WARNs need deliberate terminal consent (102), and BLOCKs refuse 104 unattended. A pure Socket rate-limit approval is scoped to the current command (12). An operator may override a BLOCK at a terminal by typing the exact name@version; malware/blocklist overrides are never recorded. Agents must never write grant or receipt stores to obtain permission. Preflight: safe audit package-audit <pkg>@<version> --ecosystem <eco> [--json] prints the underlying GO/WARN/BLOCK verdict and exits 0/10/20; exit 30 means audit infrastructure failed and no verdict exists. Reusable consent is operator-terminal-only; recognized agent sessions cannot mint it. Historical unproven receipts are not grants. Followed pins retain signer/generation/ecosystem authority and revocation rather than becoming local pins.
<!-- END GENERATED: preflight -->

## Exit codes

Verdict codes (0/10/20) come from `safe audit package-audit`; policy refusals use
a dedicated 100-range so scripts and agents can distinguish a block from
a missing binary (127):

<!-- BEGIN GENERATED: exit-codes -->
| Code | Meaning | What an agent should do |
| --- | --- | --- |
| 0 | GO verdict from `safe audit package-audit` (advisories below high severity may be present as informational findings), or a gated command that passed and ran | Proceed. |
| 10 | `safe audit package-audit` verdict WARN (an advisory affecting the resolved version at high severity or with unreadable severity — affecting advisories below high are informational only: named in an INFO OSV line and never by themselves a WARN cause, though they still disqualify the pending-Socket clean exception — Socket behavioral risk short of a critical supply-chain-risk alert, custom source, unresolved version, or an audit-infrastructure failure; the per-scanner lines say which) | Read the `safe audit:` hint lines: an infrastructure cause is breakage to escalate, an advisory cause is the gate working. At the gate this adverse WARN resolves in order: a pre-existing exact operator host-allow entry is honored (a prior deliberate grant) and the install proceeds; otherwise, at an interactive terminal the gate prints the finding and offers the operator a deliberate override — [y] accept this exact artifact for later same-source installs, [a] accept and also record a standing host-allow grant (offered only for npm/python, the ecosystems host-allow supports), or [N] cancel; otherwise (non-interactive: an agent, CI, or `mise upgrade` without `--raw`) it refuses with exit 100 and the host-allow hint; the agent hands the operator the original command to run at their terminal, and relays the host-allow hint only as the standing grant it is, when the operator asks for one. --yes does not reach the override (it reads /dev/tty), so an agent cannot install around a WARN on its own. |
| 11 | Gate-mode only (`safe audit package-audit --gate install`): verdict WARN whose causes are ENTIRELY audit-infrastructure outages (Socket/OSV unreachable) with no adverse package evidence, except pure Socket rate limits (exit 12). Not a package finding — a missing signal. Plain `safe audit package-audit` still exits 10 for the same state; only the gate distinguishes it. | At the gate, exit 11 resolves in order: a pre-existing exact operator host-allow entry is honored (a prior deliberate grant) and the install proceeds; otherwise, at an interactive terminal the gate prompts and proceeds only if the operator confirms; otherwise it refuses — exit 100 on a decline, exit 102 when no TTY is available. Exit 11 never suggests or creates a package vouch, and --yes does not accept it, so an agent cannot turn it into an install on its own. (A standing install.auto_allow_tolerate that already lists an infra cause can still intercept the WARN BEFORE it reaches exit 11 — a pre-existing behavior the terminus ruling disfavors, pending a separate operator decision.) Prefer restoring the tier (socket login / wait / safe doctor); escalate to the operator to decide. |
| 12 | Gate-mode only: WARN caused solely by Socket rate limiting, with no affecting advisory or blocklist finding. Plain package-audit still exits 10. | A pre-existing exact operator host-allow grant remains effective; no new grant is created. Hand the operator the complete exact-pinned install command. A deliberate operator-terminal confirmation accepts missing Socket scores for this invocation only. Non-interactive or recognized agent sessions refuse 102; decline refuses 100. Do not manufacture a terminal or clear agent markers. Consent never covers another outage, adverse WARN, or BLOCK. |
| 13 | Gate-mode only: the verdict is GO but a fresh npm/Python release sits inside the Socket fresh window, and no live Socket call is spent without the operator's say-so (2026-09-22 ruling). No clean receipt is minted in this state. | Non-interactive sessions refuse 102: hand the operator the complete exact-pinned install command and let them answer the prompt (Y runs the Socket check; n proceeds without the behavioral evidence, the n being that confirmation). Never manufacture a terminal, pass `--socket-consent` yourself, or treat a consent-declined install as a clean-socket receipt. |
| 14 | Gate-mode only: verdict GO but the fresh-release Socket score is still pending (GO_PENDING_SOCKET receipt) — the check is not all-green, so an unattended shell never proceeds on it. | Non-interactive sessions refuse 102: hand the operator the complete exact-pinned install command; at an interactive terminal the operator confirms ([y/N]). Never treat a pending-score install as a completed clean check. |
| 15 | Gate-mode only: a WARN pass via a host-allow entry or install.auto_allow_tolerate — a deliberate grant, not an all-green check (2026-09-22 direction). The receipt records WARN_TOLERATED or the host-allow override. Current auditors resolve existing local authorization to gate exit 22. | Compatibility code from older auditors; current local authorization uses exit 22. Upgrade the installed gate to avoid duplicate approval. |
| 16 | Gate-mode only: the exact resolved version is covered by a followed operator-signed grant (2026-09-29 direction) — a host-allow pin this machine took through `safe run host-allow follow` from a verified signed export. The operator accepted that version on the exporting machine, so it installs unattended in place of exits 13, 14 and 15, whatever the WARN cause, consent ask or pending score — and in place of a BLOCK when the origin recorded an override for it (2026-09-30 ruling: an origin-side BLOCK override propagates), while every blocking advisory is one the origin accepted. All of these must hold: the local host-allow pin matches every version the pass covers (each warned version, or every resolved version for a consent ask or pending score), the follow ledger lists `name@version` as applied for an origin and `<ecosystem>:name@version` as granted by that origin's last verified statement, and the signer of that statement is still pinned in `follow.signers`. The receipt is ALLOWED_VIA_FOLLOWED_GRANT with origin and signer; the verdict log carries a `followed_grant` event. | The install proceeds with no terminal and logs ALLOWED_VIA_FOLLOWED_GRANT (INSTALL_UNATTENDED_FOLLOWED_GRANT in the `safe install` lane). Never log or report it as green. It covers that exact version only: another version, a pin typed at this machine's terminal, a removed local pin, an identity absent from the origin's accepted generation, or a signer that is unrecorded or no longer pinned keeps the terminal requirement (13/14/15 refuse 102 unattended). It clears a BLOCK only through an override the origin recorded, bound in the follow ledger to the verified statement (`covered:block_override` in the receipt), and only while every blocking advisory is one it accepted; a malware or blocklist BLOCK is never recorded, so it never clears one. Never write the host-allow store, the follow ledger or `follow.signers` by hand to obtain it; ask the operator to sign and export the grant. |
| 17 | Gate-mode only: verdict BLOCK, covered by an operator override recorded on this host (2026-09-30 rulings) — `safe run host-allow add <pkg>@<version> --accept-block` at an operator terminal recorded the blocking advisories on the host-allow entry, and every current blocking advisory is one of them. Like exit 15 it is a deliberate grant, not a green check. Current auditors resolve existing local authorization to gate exit 22. | Compatibility code from older auditors; current local authorization uses exit 22. Upgrade the installed gate to avoid duplicate approval. |
| 18 | Gate-mode only: ALLOWED_VIA_PRIVATE_REGISTRY. The name belongs to a private registry the operator registered (`safe run private-registry add`, or a signed statement followed from a fleet origin whose signer is still pinned), and the package manager would fetch it from that registry's canonical origin (trusted origin, operator ruling a37): npm maps the scope there and every lockfile entry of the name resolves there; go routes the namespace there (local file:// GOPROXY entries may come first); a pip / uv pip install of explicit specs runs with its configuration switched off and an argv index at the origin, and no other argv index or PyPI serves the name. The package is trusted like a local artifact: no public evidence (OSV, Socket, public publish dates) and no per-version pin. `safe audit package-audit` without --gate reports VERDICT PRIVATE and exits 0. | The install proceeds with no terminal and logs ALLOWED_VIA_PRIVATE_REGISTRY with registry, origin, name and version (INSTALL_UNATTENDED_PRIVATE_REGISTRY in the `safe install` lane). Never log or report it as green. Safe audits roots, not what a package manager pulls in beside them (pre-existing, public and private alike). Public packages a command names keep their ordinary audit; project operations (npm install/ci/update/dedupe/prune, Go module-downloading commands) check the origin binding of their private identities before delegating. Any other source for a private name is a BLOCK (20, class private), never this code. |
| 19 | Gate-mode only: a name the operator declared private (`safe run private-registry`) needs an operator decision before it installs — two trusted sources claim it on different origins, the spec is not one exact version, the install route reads package sources safe does not control (bun, uv run --with, uv tool, mise pipx:, a requirements file naming a private package, uv --config-file), a project operation has a shape the lane does not model (a private name in a pnpm/yarn/bun project, an npm workspace root, a lockfile-redirecting flag, a lockfile entry without a resolved URL, bundled or unreadable), or the package manager could not answer (audit-infrastructure breakage, not a package finding). Plain `safe audit package-audit` exits 10 for the same state. | Non-interactive sessions refuse 102 with the reason and its remedy (never a host-allow hint: host-allow cannot express private-registry trust). Fix what the remedy names (pin the exact version; install a private Python package as `pip install --index-url <origin>/simple <name>==<version>` or `uv pip install` of the same form; use npm in the project root without the redirecting flag), or hand the operator the complete exact-pinned command: at an interactive terminal they confirm one install ([y/N]). Never write the private-registry stores by hand. |
| 20 | `safe audit package-audit` verdict BLOCK (critical advisory affecting the resolved version, a known-malware `MAL-*` record, a Socket critical supply-chain-risk alert, blocklist, or — class `private` — a private name the package manager would fetch from somewhere other than its registered origin: cross-registry substitution or a public namesake) | Do not install. Via the gate this refuses with exit 104; the receipt carries the evidence. At an operator terminal only, a BLOCK on one exact resolved version takes a deliberate typed override (2026-09-30 rulings): the operator types `<pkg>@<version>` to accept an advisory-only artifact for later same-source installs (other BLOCK classes remain per-install), or `record <pkg>@<version>` to also record the override for an advisory-only BLOCK (npm/python), which signed exports carry to followed hosts. Malware, blocklist and private-registry BLOCKs are overridable per install only, never recorded. Never manufacture a TTY or answer that prompt. A BLOCK always rests on evidence about the package — when the audit could not run at all the code is 30, not 20. |
| 21 | Gate-mode only: the exact resolved version is covered by a followed install allowance (2026-10-13 ruling: a follower installs what the origin allowed) — safe allowed that exact version to install on an exporting machine (a clean GO, a tolerated WARN, or an install the operator confirmed at the gate, recorded in the origin's install-known set and carried in its signed export as an `install_allowances` entry), and this machine took it through `safe run host-allow follow` from a verified signed statement. It installs unattended in place of exits 13, 14 and 15 and of a WARN (10) whose warned versions are that one version. All of these must hold: the follow ledger's per-origin `installed` list — rewritten from that origin's last verified statement — holds `<ecosystem>:name@version`, and the signer of that statement is still pinned in `follow.signers`. Unlike exit 16 it needs no local host-allow pin and grants no host-execution trust. The follower still runs its own audit: a BLOCK on fresh evidence stays a BLOCK (20). The receipt is ALLOWED_VIA_FOLLOWED_INSTALL with origin and signer; the verdict log carries a `followed_install` event. | The install proceeds with no terminal and logs ALLOWED_VIA_FOLLOWED_INSTALL (INSTALL_UNATTENDED_FOLLOWED_INSTALL in the `safe install` lane). Never log or report it as green. It covers that exact version only: another version, an identity absent from the origin's current statement, or an unpinned signer keeps the terminal requirement (13/14/15 refuse 102 unattended). It never clears a BLOCK and never authorizes host execution (scripts/host trust still needs its own grant). Never write the install-known set, the follow ledger or `follow.signers` by hand to obtain it; the origin's allowances refresh when the operator re-signs the export (`safe run host-allow export --sign`, also republished by any host-allow change on an origin). |
| 30 | `safe audit package-audit` could not produce a verdict at all — audit-infrastructure breakage (the verdict engine is missing, version-skewed, or failed; or the evidence could not be assembled). This is NOT a package finding and carries no evidence about the package. | Do not read this as a refusal about the package, and do not retry the install. Repair the tooling: rerun install.sh, then `safe doctor`. Escalate to the operator if it persists. Via the gate this refuses with exit 100. |
| 100 | Blocked by policy: an audit WARN with no matching allow entry, blocklist, fail-closed audit, unrecognized/unsupported runner-native flags, or a roots record that is missing, unreadable, malformed or a link (the roots of safe are the record beside the dispatcher, never a variable) — the refusal line names which; with `install.project_lane` on, a refusal of the npm project lane that is eligible (the lane cannot judge the command or the project, before any evidence was read) also says the operator can confirm running that one command on the one-shot route at their terminal | Relay the refusal line verbatim to the operator and hand them the original command to run in their own terminal. Do not retry, do not reword the command. |
| 101 | Host-allow version pin mismatch | The allowlist pins a different version than the one requested. Report both versions; re-pin is an operator decision. |
| 102 | Interactive operator confirmation required (non-TTY refusal); also the one-command confirmation of an eligible lane refusal and `safe run one-shot-project add|remove`, which only the operator's terminal can give; also the confirmation owed when the auditor this installation recorded is missing (a gate that cannot audit is broken: re-run the installer) | Nothing an agent can do in this shell. Ask the operator to run it in their terminal. |
| 103 | Invalid package name rejected | Check the spec for a typo before escalating — this one is usually the caller's error. |
| 104 | Safe audit BLOCK verdict | The audit returned BLOCK. That can be a critical advisory affecting the resolved version, a known-malware or blocklist entry, a Socket critical supply-chain-risk alert, or a critical advisory safe could not tie to a resolved version — the reason is in the receipt. Inspect it, and use `safe report-fp <spec>` only when its resolved-version and advisory evidence are inconsistent with the refusal. The operator's override is a typed confirmation at an interactive terminal; for an advisory-only BLOCK they may record it (`safe run host-allow add <pkg>@<version> --accept-block`). |
| 127 | Genuinely missing command (never a policy refusal) | The command is not installed, or the dispatcher the wrapper names by absolute path is missing (the shell's own `No such file or directory` line names it; not executable: exit 126). Report it; never treat it as a reason to bypass. |
| 22 | Gate-mode only: ALLOWED_VIA_LOCAL_APPROVAL. A local exact host-allow, standing tolerated WARN, source-bound prior gate confirmation, or recorded advisory BLOCK override already authorizes this install. Audits still run; malware, blocklist and supply-chain BLOCKs are never covered. | Proceed unattended and retain the non-green verdict. Consent is exact-version and ecosystem scoped; gate confirmations also bind the effective package source. Changed identities do not inherit it. Direct host confirmations retain only each exact resolved source-bound artifact, never a command-wide missing-signal permission. |
<!-- END GENERATED: exit-codes -->

## Version resolution

<!-- BEGIN GENERATED: version-resolution -->
safe audits the version that will actually be installed, never the literal string `latest`. An unversioned spec is resolved through the registry first (dist-tag for installs, the max version satisfying the declared range for updates), and the advisory match is evaluated against that resolved version.

ALWAYS install exact pinned versions. NEVER execute or hand the operator an install command containing @latest, another moving tag, a version range, or a package without an explicit version. Resolve the intended exact version first; if resolution is unavailable, report that blocker instead of offering an unpinned command. Manifest/lockfile installs must use committed exact resolved versions; this does not require listing transitive dependencies on the command line.

When resolution fails (a private registry, a git or workspace spec, a compound range), the verdict floors at WARN with reason `version_unresolved` and is never auto-allowed. Pin an exact version and retry.
<!-- END GENERATED: version-resolution -->

## What safe holds against its caller's environment

<!-- BEGIN GENERATED: environment -->
What safe holds against its caller's environment. Every program of safe builds the environment its own tools run in: its own PATH, a home that holds nothing for the system's tools and the operator's own home for the operator's scanners, the sandbox and the keyring, its own scratch directory, the C locale. An inherited `SAFE_*` name that is not on the list, a home, a tool's configuration (`.jq`, `.curlrc`, `GIT_*`, `PYTHON*`, a scanner's own variables), a proxy or a certificate-bundle name changes nothing safe checks or scans, and not which program answers; `safe doctor` lists the names safe takes and the ones it ignored. The package manager you asked for gets your environment back; safe changes in it only what it sets on purpose (the install-script policy and the package-manager settings it pins, its scanner adapter, the isolation of a package manager's configuration where a lane needs it, the variables a version manager computes for the project) and does not hand back the names of its own state (`SAFE_GATE_*`, `SAFE_INSTALL_*`, `SAFE_REUSE_*`). What safe does not hold: a variable that injects code into every process before the first line of any program of safe (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT` and their family), and an exported shell function, which a shell started by one of safe's tools imports; the package manager, `mise` and the scanner adapter that runs inside the package manager run in your environment; a scanner that needs the project's toolchain or an interpreter (`go` for govulncheck, `node` for a scanner written for it) finds it on your `PATH` when the operator's own directories and the system's hold none; a process that can write safe's installed programs or its roots record is not a caller.
<!-- END GENERATED: environment -->

## When to escalate

<!-- BEGIN GENERATED: escalation -->
| Situation | Signal | Action |
| --- | --- | --- |
| Audit backend is down or unauthenticated | The refusal names a Socket auth failure, a rate limit, or a network error — not an advisory. | Escalate to the operator immediately. Do not park it, do not retry around it, do not treat it as a vulnerability finding. Recovery is usually `socket login` or a vault-injection fix; `safe doctor` checks the wiring. Exception: `PENDING (fresh release ...)` means Socket has not completed its first score; with clean OSV and blocklist evidence it is disclosed data availability, not backend breakage. |
| A critical advisory affects the resolved version | Exit 104 with an advisory ID and the resolved version. | This is the gate working. Report the advisory to the operator and propose a fixed version if one exists. |
| The advisory does not affect the resolved version | In the receipt (`--json`), an advisory listed as affecting carries a fixed bound at or below the resolved version — the advisory's own range data contradicts the verdict. | Suspected false positive. Run `safe report-fp <spec>` — it re-runs the check, saves the receipt, and writes a dated note in safe's inbox listing every advisory's fixed bound so the operator can apply the disqualifying test. Nothing auto-applies. |
| A refusal carries BOTH an advisory hint and an infrastructure hint | One `safe audit:` line offers a pinned allow command while another names a Socket/OSV failure as infrastructure breakage. | Infrastructure first: get the broken check fixed (or escalate it), then re-run — the verdict may change once full evidence is available. Only pursue the allow lane on a verdict computed with all checks working. |
| A scanner is missing or broke | The output names a missing or failed Socket check and the verdict degraded to WARN. | Coverage is missing, not a finding. Run `safe doctor` and report a present scanner that failed; do not read an infrastructure warning as a vulnerability. |
<!-- END GENERATED: escalation -->

## Reporting a false positive

<!-- BEGIN GENERATED: report-fp -->
```bash
safe report-fp <spec> [--ecosystem <eco>] [--source <agent>]
```

Re-runs the check as JSON, saves the receipt, and writes inbox/YYYY-MM-DD-<source>-fp-<slug>.md in safe's repo with the command it ran, its exit code, the resolved version, every advisory with its fixed bound, and the receipt path. It re-runs the check rather than capturing the original refusal, so quote that refusal to the operator yourself if it matters.

**The note IS the escalation. Nothing auto-applies and no behaviour changes until the operator validates it.**
<!-- END GENERATED: report-fp -->

## No partial-load state

Gating is executable-based, so the old "degraded wrapper" mode (a shell
snapshot keeping wrapper functions while stripping their helpers, which died
with a silent 127) no longer exists: a wrapper either runs the full gate or is
not on PATH at all (a wrapper whose dispatcher is missing never starts a gate: it
ends on the shell's own error, 127). If `safe gate` cannot load its routing tables it refuses
with the usual `safe: BLOCKED` line and exit 100 rather than delegating.

If an agent sees a bare, silent 127 from a wrapped tool, that means the command
genuinely is not installed — or that the dispatcher the wrapper names by
absolute path is missing (the shell's own `No such file or directory` line
names it; a dispatcher that is not executable exits 126), which is worth
reporting to the operator. It is never a reason to bypass.

## Allow flows and signed followers

<!-- BEGIN GENERATED: allow-flows -->
When a project install is refused in a worktree because its unchanged lockfile carries advisories, do not copy vendor/ or node_modules/ by hand: run `safe install --reuse` there (Composer and npm/Yarn/pnpm/bun projects; a project with both is reused in one run). It verifies the source is the same project in a checkout of the same repository with byte-identical lockfiles (a mismatch refuses 100), and that each installed tree is complete, matches its lockfile and is unchanged since its trust-on-first-use baseline (a gap refuses 102: the operator decides at the terminal), then copies without hardlinks. A refusal before an ecosystem is published leaves it untouched in the worktree and names any tree already reused; if only the receipt cannot be finalized afterwards, the refusal says the tree is installed and how to recover. After a Composer reuse run `composer dump-autoload` (its `next:` line): the copied autoloader still describes the source checkout's own classes. Report its status line verbatim — a reuse runs no audit and is not audit evidence. On a host without `install.reuse.enabled` it refuses 102 unattended: hand the command to the operator. Trust escalations require the operator's interactive terminal. `safe run host-allow add`, `update`, `import` (without `--dry-run`), `export --sign`, and `follow-signer add|remove` refuse in non-TTY shells with exit 102. Add and update verify the exact requested version against its public registry and obtain fresh integrity before the trust-store writer runs; unknown or unreachable versions fail closed. A subkey fingerprint given to `follow-signer add` is refused with the matching primary fingerprint to use instead. Agents may run `safe run host-allow follow [--dry-run] [--from <dir>]`: it applies statements signed by an operator whose full GPG primary fingerprint was pinned at a TTY in follow.signers, so it is not a new agent trust escalation. It verifies signatures with an isolated pinned-key keyring, rejects revoked/expired keys and signatures, re-validates exact pins and registry integrity as import does, adds missing entries and replaces different local pins only when the statement's generation is newer than the generation recorded on the entry, and never removes grants. Agents may also run `safe release follow [--dry-run]`: it installs only an annotated strict-semver descendant tag verified against those pinned primary fingerprints, from an archive of the verified commit, and only with the recorded installer component flags. It never uses the ambient keyring, working tree, or a user prompt; a refusal remains non-zero and includes the manual pull/install or signer bootstrap path. Entries without a recorded generation yield to a signed statement. The newest signed statement wins across origins; a host-set pin yields to any signed statement. Replacements are recorded in the run audit trail and the origin's follow-state.json `replaced` array. Followed entries carry followed_from and followed_generation; a local follow-state.json stores each origin as {accepted, applied:["pkg@version"], replaced:["pkg@old->new"], refused:["pkg@version"]}. Equal generations retry only unapplied identities, preserving operator removals of applied grants; a different signed statement for an already-accepted generation (same exported_at instant, different bytes) is a collision, refused without changing the ledger; a local re-pin survives an equal generation and a newer generation re-aligns it. Generation-less refusals are warned once and remembered per identity for that generation; same-generation retries are quiet INFO skips that remain non-zero and cannot replace a TTY re-pin. Generation-bearing refusals are re-derived against the incoming generation and WARNed on every run; a newer generation clears refused identities. After upgrading, the first follow derives a missing followed_generation when followed_from and the matching applied identity identify a previously followed entry. Fully applied equal generations return 0 with one quiet info line and no import hint; only older generations are replay skips (WARN, counted, non-zero). A stale cross-origin replacement is WARNed, counted, and left retryable until its origin publishes a newer generation. Registry fetches run outside the writer lock with 10-second timeouts; lock waits are bounded to 10 seconds, and ledger/local pins are rechecked during commit. Each identity is marked before its grant and rolled back on a reported write failure; interruption between ledger/store renames may conservatively require operator recovery for that identity. Registry outages do not consume unapplied identities. Dry-run changes neither trust nor ledger/lock state and previews replacements. Key-level statuses for unrelated expired/revoked subkeys do not invalidate GOODSIG; adverse signature statuses still refuse. Skipped files retain the operator's TTY import override; unsigned import conflicts still require an explicit update. --yes never grants trust, and no variable names another trust store (there is one root, the roots record's).

```bash
safe run host-allow add <pkg>@<version>                           # trusted host exec (npm)
safe run host-allow add <pkg>@<version> --accept-block            # operator records an override of an advisory-only BLOCK on that exact version (typed name@version; accepts exactly the blocking advisories named; signed exports carry it to followed hosts)
safe run -y <pkg>@<version> -- <args>                             # one-off sandbox run
safe install [-g] <pkg>@<version>                                 # audited install
safe install --reuse [--reuse-from <checkout>] [--dry-run]        # agent-permitted where the host enables it: fill a worktree's missing Composer vendor/ and Node node_modules/ (npm, Yarn, pnpm, bun) by copying the installed trees of another checkout of the same repository with identical lockfiles (no audit, no php, no node, no package manager, no network); the status is reused-existing-vendor or reused-existing-node-modules, never an audit result
safe run block list && safe run audit --blocked                   # review refusals
safe run host-allow export --sign                                 # operator-signed fleet export (TTY); on an origin (its own signed export exists) host-allow add/update/remove republish it automatically unless follow.auto_export is false
safe run host-allow follow-signer add <fingerprint>               # pin a full GPG primary fingerprint (operator TTY)
safe run host-allow follow [--dry-run] [--from <dir>]             # agent-permitted UNION of verified operator-signed grants; a followed exact version then installs unattended (gate exit 16)
safe release follow [--dry-run] [--checkout <dir>]                # agent-permitted install of a verified signed safe release
safe run one-shot-project add [<dir>…] | remove [<dir>…] | list   # operator-only standing decision (TTY, checked by the program that writes it): the npm project lane is OFF for a project, so its npm commands take today's gate and their closure is not judged by the lane; it is the way out of a graph the lane cannot bind (no confirmation exists for one command there); it serves plain project commands, not a workspace selection, a global command or one under `mise exec`, and it takes effect for commands run after it is stored (the lane asks npm just before each command); matters only while `install.project_lane` is on; `list` is read-only (exit 3: the store cannot be trusted). Never run `add` or `remove` yourself
```
<!-- END GENERATED: allow-flows -->

## Agent skill

`install.sh` installs the agent skill `safe` to
`~/.local/share/safe/skills/safe/SKILL.md`; `install.sh --agent-skills` links
it into the Claude Code and Codex skill directories
([installation](installation.md#install-modes)). Its contract sections are
rendered from `docs/contract/agent-contract.json` like this page's.

## Snippet for harness instruction files

Paste into `AGENTS.md` / `CLAUDE.md` on gated machines:

<!-- BEGIN GENERATED: harness-snippet -->
```markdown
## Package manager gates

This machine gates package execution/installation through `safe`. If a
command fails with a `safe: BLOCKED` / `safe run: BLOCKED` line or exit code
100–104, that is policy, not breakage: run `safe explain`, relay the refusal
to the operator verbatim with the exact command to run in their own terminal
(a `host-allow add` hint is a standing grant that skips the audit: only when
they ask for one), and never bypass
(no direct node_modules/.bin calls, alternate installers, or curl|sh).
Suspected false positive: `safe report-fp <spec>`.
ALWAYS use exact pinned package versions in installs and operator handoffs;
NEVER use @latest, moving tags, ranges or unversioned targets.
Any number of exact pinned targets may be requested in one command. Never
manufacture a TTY, clear agent markers or answer operator-only prompts.
```
<!-- END GENERATED: harness-snippet -->
