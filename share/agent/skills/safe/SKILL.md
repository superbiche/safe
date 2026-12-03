---
name: safe
description: "Safe package-install gate: BLOCKED refusals and exit codes, operator handoff, exact pinned installs, worktree dependency reuse (vendor/, node_modules/), false positives and audits; npm/pnpm/yarn/bun/pip/uv/cargo/go/composer/mise and ungated Gradle/Maven."
---

# safe

`safe explain --json` is the installed contract: gated surfaces, every exit
code, consent, reusable approvals and the operator's fleet flows. The
generated sections below are rendered from it.

<!-- BEGIN GENERATED: skill-rules -->
A refusal is policy, not breakage. Do not work around it: no direct node_modules/.bin calls of packages that failed to install, no alternate installers, no curl|sh. Relay the refusal line to the operator verbatim and hand them the exact original command to run in their own terminal, where safe audits it in full and offers the override; wait, then retry the original command unchanged. Setting a variable to change what safe checks is working around it too: safe takes from its caller's environment only the names `safe doctor` lists.

- Treat any BLOCKED line as policy, not breakage; do not retry blind.
- Relay the refusal line verbatim. To lift it, hand the operator the exact original command (pinned, with its working directory and the non-secret environment it needs) to run in their interactive terminal: safe re-runs the full audit there and offers the override. A printed `safe run host-allow add` line is a standing trusted-host grant that tolerates the finding without that audit (on a signing origin it also reaches followed hosts): present it only when the operator asks for a standing grant, and say what it grants. Trust escalations only work in the operator's terminal — never attempt them yourself. When `install.project_lane` is on, a refusal of the npm project lane that the operator may confirm says so in its line: at their own terminal the operator can confirm running that one command on the one-shot route (today's gate, which does not judge the closure). Relay the refusal and hand the operator the original command. A confirmation completed at the operator's terminal has already run the command: there is nothing to retry and nothing was granted. A refusal whose line names no confirmation has none for one command: if it is a graph the lane cannot bind, its way out is the operator's standing decision for the project (below); any other such refusal has none, and its way out is to remove the cause. The operator may put a whole project on that route as a standing decision, which serves the project's later plain npm commands (not a workspace selection, a global command or one under `mise exec`) and is a different thing from the one-command confirmation: relay the refusal line verbatim, and relay its command (`safe run one-shot-project add`, see `safe explain`) when the operator asks for a standing decision, and say what it does. An agent session, a project file, the environment or a command-line option cannot obtain that route. With install.project_lane on, an npm project command in a workspace is run from the workspace root, a member being selected with `-w <member>` or `--workspaces`; from a workspace member directory the lane refuses naming the root and `-w <member>`, while a standalone project (declaring no `workspaces` of its own) kept under a workspace root outside its `workspaces` patterns is served as its own project.
- After the operator allows (a reusable approval or a grant), retry the original command unchanged. A one-command confirmation of the one-shot route is not one: the operator's run completed the command, so do not retry it.
- Exit 127 from a wrapped tool means a genuinely missing command, or a wrapper whose dispatcher file (the absolute path inside the wrapper) is missing — the shell's own `No such file or directory` line names it; a dispatcher that is not executable exits 126. Never a policy block — the gate always refuses legibly with exit 100. Report a silent 127 or 126, don't bypass.
- ALWAYS install exact pinned versions. NEVER execute or hand the operator an install command containing @latest, another moving tag, a version range, or a package without an explicit version. Resolve the intended exact version first; if resolution is unavailable, report that blocker instead of offering an unpinned command. Manifest/lockfile installs must use committed exact resolved versions; this does not require listing transitive dependencies on the command line.
- If the advisories do not affect the resolved version, run `safe report-fp <spec>` instead of arguing with the gate.
- Preflight with `safe audit package-audit <pkg>@<version> --ecosystem <eco>` before proposing an install; its exit codes are verdicts (0/10/20), not refusals. Exit 30 means the audit could not run at all — repair the tooling, never read it as a verdict about the package.
- Agents may request any number of exact pinned packages in one unattended install. Each target keeps its normal audit and refusal paths. Never allocate a PTY, remove agent markers, or answer an operator prompt to obtain an override.
<!-- END GENERATED: skill-rules -->

## Gate refusals

<!-- BEGIN GENERATED: refusal-codes -->
| Code | Meaning | What to do |
| --- | --- | --- |
| 100 | Blocked by policy: an audit WARN with no matching allow entry, blocklist, fail-closed audit, unrecognized/unsupported runner-native flags, or a roots record that is missing, unreadable, malformed or a link (the roots of safe are the record beside the dispatcher, never a variable) — the refusal line names which; with `install.project_lane` on, a refusal of the npm project lane that is eligible (the lane cannot judge the command or the project, before any evidence was read) also says the operator can confirm running that one command on the one-shot route at their terminal | Relay the refusal line verbatim to the operator and hand them the original command to run in their own terminal. Do not retry, do not reword the command. |
| 101 | Host-allow version pin mismatch | The allowlist pins a different version than the one requested. Report both versions; re-pin is an operator decision. |
| 102 | Interactive operator confirmation required (non-TTY refusal); also the one-command confirmation of an eligible lane refusal and `safe run one-shot-project add|remove`, which only the operator's terminal can give; also the confirmation owed when the auditor this installation recorded is missing (a gate that cannot audit is broken: re-run the installer); also an npm option that widens the operator's script policy on a command that rebuilds or reinstalls a dependency, and the npm commands that write a script approval | Nothing an agent can do in this shell. Ask the operator to run it in their terminal. |
| 103 | Invalid package name rejected | Check the spec for a typo before escalating — this one is usually the caller's error. |
| 104 | Safe audit BLOCK verdict | The audit returned BLOCK. That can be a critical advisory affecting the resolved version, a known-malware or blocklist entry, a Socket critical supply-chain-risk alert, or a critical advisory safe could not tie to a resolved version — the reason is in the receipt. Inspect it, and use `safe report-fp <spec>` only when its resolved-version and advisory evidence are inconsistent with the refusal. The operator's override is a typed confirmation at an interactive terminal; for an advisory-only BLOCK they may record it (`safe run host-allow add <pkg>@<version> --accept-block`). |
| 127 | Genuinely missing command (never a policy refusal) | The command is not installed, or the dispatcher the wrapper names by absolute path is missing (the shell's own `No such file or directory` line names it; not executable: exit 126). Report it; never treat it as a reason to bypass. |

The refusal is the final stderr line: `safe: BLOCKED <tool> <action> — <reason>; to allow: <operator command>; details: safe explain`
<!-- END GENERATED: refusal-codes -->

`safe audit package-audit` has its own verdict codes (0 GO, 10 WARN, 20 BLOCK,
30 no verdict); `safe doctor` diagnoses scanners. An advisory hint and an
infrastructure hint together mean the audit is incomplete.

## Commands an agent runs

<!-- BEGIN GENERATED: skill-allow-flows -->
```bash
safe run -y <pkg>@<version> -- <args>
  # one-off sandbox run
safe install [-g] <pkg>@<version>
  # audited install
safe install --reuse [--reuse-from <checkout>] [--dry-run]
  # agent-permitted where the host enables it: fill a worktree's missing Composer vendor/ and Node node_modules/ (npm, Yarn, pnpm, bun) by copying the installed trees of another checkout of the same repository with identical lockfiles (no audit, no php, no node, no package manager, no network); the status is reused-existing-vendor or reused-existing-node-modules, never an audit result
safe run block list && safe run audit --blocked
  # review refusals
```
<!-- END GENERATED: skill-allow-flows -->

After a Composer reuse run `composer dump-autoload` (its `next:` line). In a
worktree whose lockfiles are unchanged, prefer `safe install --reuse` to a
package-manager install. A project install gate weighs only the critical
findings of the ecosystem it installs.

## JVM dependencies and remote hosts

Gradle and Maven have no command gate: preflight a coordinate with
`safe audit package-audit <group:artifact>@<version> --ecosystem Maven --json`.
safe gates only the machine it is installed on; an install over SSH must go
through that host's own safe.
