# Contributing

This project is early-stage. Open an issue before opening a pull request, so the
scope and trust implications can be discussed first.

For code or documentation changes:

1. Fork the repository.
2. Create a branch from `main`.
3. Make the smallest focused change that solves the issue.
4. Run `safe audit repo-audit .` on your own changes.
5. Run any targeted tests or smoke checks relevant to the files changed.
6. Open a pull request.

This project is not exempt from its own zero-trust model. Clone it, inspect it,
scan it, and only then install or run it.

There is no CLA.

## Docs drift

Free-prose docs are bound to the code they describe with
[Fiberplane Drift](https://github.com/fiberplane/drift). Bindings live in
`drift.lock`; a fail-open pre-commit hook in `.githooks/` runs `drift check` and
blocks a commit whose bound code changed without the doc being reviewed. (This
is separate from `tests/contract/drift.sh`, which guards the structured
agent-contract pipeline.)

The hook is fail-open and bypassable, so the enforceable twin is a hard gate:
`tests/contract/docs_drift.sh` (registered in `tests/run-all.sh`) runs
`drift check` and goes red when a bound doc is stale or a discovered markdown
link is broken. Under `SAFE_TEST_STRICT=1` (which `tests/run-all.sh` exports) a
missing `drift` binary fails that suite rather than skipping it — an unrun gate
must read red. That is what stops a code change from silently shipping stale
docs even when the local hook is absent or bypassed.

Enable the hook once per clone:

```bash
git config core.hooksPath .githooks
```

The hook is fail-open: with `drift` not installed it does nothing. When a bound
target changes, update the doc prose, then refresh provenance with
`drift link <doc> <target>` (or `drift link <doc> --doc-is-still-accurate` if the
prose already covers the change). Bypass once, if you must, with
`git commit --no-verify`.

## Running the full test suite

Run `bash tests/run-all.sh` to execute each suite in its own scratch directory.
A run that is killed leaves that directory behind, as `safe-test-env.*` in the
temporary directory. The next run removes it, unless a process still uses it.
The install suite runs its cases sequentially by default. To split that suite
across six isolated processes, use the following command.

```bash
SAFE_TEST_INSTALL_SHARDS=6 SAFE_TEST_JOBS=12 bash tests/run-all.sh
```

Each partition counts toward the job limit. The runner checks that the
partitions cover every registered install case exactly once. To reproduce a
single partition, use `bash tests/install/run.sh --shard 2/6`. The assignment
follows registration order, so reproduce it on the same revision.
