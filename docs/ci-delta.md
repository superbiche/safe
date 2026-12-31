# `safe-core ci-delta` — Offline CI Lockfile Delta Observer

`safe-core ci-delta` is a stdlib-only, offline, read-only, deterministic observer for CI and Renovate shadow reporting. It compares exact lockfile bytes (`--base` vs `--head`), binds an optional trusted CI evidence document to those exact hashes, evaluation timestamp, package identities, and a single shared advisory snapshot, and emits a versioned JSON report on stdout.

## What the report tells you

- **Read-only and offline:** makes no network requests, starts no package manager or scanner, and writes no state or cache files.
- **No gate or policy authority:** the report is strictly descriptive. It does not approve, block, waive, or modify any `safe` gate, policy, or CI merge decision.
- **Fail-closed measurement:** missing or incomplete evidence, unbound evidence, non-comparable snapshots, unsupported lockfile formats or layouts, and unsafe source URLs always read `status: "unmeasured"` (and never `finding: "clear"`) with explicit `reasons`.
- **Never falls back to an empty baseline:** a missing, failed, or inapplicable base (`--base-status`), or an empty base file, reads `status: "unmeasured"` with `introduced: []`.
- **No secret exposure:** unsafe source URLs (non-HTTPS, userinfo, query strings, fragments, control/non-ASCII bytes, or credential-shaped segments) are never echoed into stdout or stderr; stderr diagnostics pass through `internal/laneredact`.

The status covers the changed occurrences. The adapter must supply trusted evidence and establish snapshot provenance and freshness. The command checks snapshot identifiers and timestamps, but does not authenticate the producer or enforce a maximum age. A `fixed` claim applies to the package and occurrence described. It cannot establish that an advisory disappeared from a different package with missing readings.

## CLI Contract

```text
safe-core ci-delta \
  --base <lockfile> \
  --head <lockfile> \
  --evaluated-at <YYYY-MM-DDTHH:MM:SSZ> \
  [--format auto|npm|composer] \
  [--evidence <evidence.json>] \
  [--registry-host <host>]... \
  [--base-status compared|missing|failed|inapplicable]
```

### Flags

| Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `--base <path>` | When `--base-status=compared` | — | Path to the baseline lockfile. Read once into memory; SHA-256 and parsing operate on the exact same bytes. |
| `--head <path>` | When `--base-status=compared` | — | Path to the candidate lockfile. Read once into memory; SHA-256 and parsing operate on the exact same bytes. |
| `--evaluated-at <UTC>` | Always | — | Deterministic UTC evaluation instant in exact `YYYY-MM-DDTHH:MM:SSZ` format. Never inferred from the system clock. |
| `--format <mode>` | No | `auto` | Lockfile format selector: `auto`, `npm`, or `composer`. |
| `--evidence <path>` | No | — | Optional path to a trusted CI evidence JSON document (`schema_version: 1`). |
| `--registry-host <host>` | No (repeatable) | `registry.npmjs.org` | Additional trusted npm registry host(s) allowed for npm alias resolution. |
| `--base-status <status>` | No | `compared` | Base comparison status owned by the CI adapter: `compared`, `missing`, `failed`, or `inapplicable`. |

Duplicate single-value flags, unknown flags, empty flag values, positional arguments, or non-canonical `--evaluated-at` timestamps are rejected.

### Exit Codes

- `0`: Deterministic `schema_version: 1` JSON report written to stdout (whether `status` is `"observed"` or `"unmeasured"`, and whether `finding` is `"clear"`, `"adverse"`, or `"unmeasured"`).
- `2`: CLI usage error (invalid or missing flags, malformed `--evaluated-at`). Nothing written to stdout.
- `3`: I/O error reading an input file, or malformed/schema-invalid `--evidence` JSON (fail-closed so a producer serialization bug never masquerades as a normal report). Redacted error on stderr; nothing written to stdout.

## Supported and Unsupported Lockfiles

Both lockfiles are checked with `internal/strictjson` (`RejectConflictMarkers`, `ExactDocument`, `RejectVariants`): duplicate keys, merge-conflict markers, case/Unicode-folded field variants, trailing documents, and null identity fields are rejected as `status: "unmeasured"`.

| Lockfile | Format Output | Support Notes |
| --- | --- | --- |
| npm `package-lock.json` v2 | `npm-v2` | Parsed via `internal/lockdiff` (`.packages` map). Compatible with PMT `shadow.mjs` for flat public layouts. |
| npm `package-lock.json` v3 | `npm-v3` | Parsed via `internal/lockdiff` (`.packages` map). Supports scoped packages, nested `node_modules`, and registry aliases. |
| npm v2 ↔ v3 | `npm-mixed` | Comparable via `.packages`; `base_format` and `head_format` record each side's version. |
| Composer `composer.lock` | `composer` | Requires both `packages` and `packages-dev` arrays. Normalizes `vendor/package` case-insensitively, refuses duplicates across sections, tracks `packages-dev` ↔ `packages` promotions, and ignores untrusted `composer.lock` `"time"` fields. |
| npm `package-lock.json` v1 | `npm-v1` | Explicitly unsupported (`unsupported_lockfile_version`) → `status: "unmeasured"`. |
| Yarn Classic / Berry, unknown, empty, cross-ecosystem | `unsupported` | Explicitly unsupported (`unmeasured` with reason). |

Unsupported lockfile entries (npm `link: true`, `inBundle: true`, `hasShrinkwrap: true`, workspace local target changes, remote self-declared aliases without `--registry-host`, non-HTTPS / `git+` / `file:` sources, missing integrity, Composer `metapackage`, Composer `path` repositories) are explicitly marked with reasons and read `status: "unmeasured"`.

Both inventories are checked before the diff. Even an unchanged or removed unsupported entry makes the report unmeasured. Changes to `inBundle` or `hasShrinkwrap` alone produce a row. Composer needs a 40-digit hexadecimal `dist.shasum` for archive integrity. A Git reference is a comparison key only. Without the checksum the report says `missing_integrity`. No archive bytes are downloaded or verified.

The [Relais observer](sas-relais.md) can measure staged Composer ZIP files against a signed Sas observation. Use `safe audit relais plan --archives` for a deployment or `safe audit relais compare --archives` for a limited local comparison. Both keep the original lockfiles intact. The standalone `ci-delta` command never imports these archives.

## Trusted CI Evidence Contract (`schema_version: 1`)

The CI adapter assembles the evidence file from its trusted audit run (never from the candidate checkout) and passes it via `--evidence`. All fields are strictly validated (`RejectRepeatedMembers`, `ExactDocument`, `DisallowUnknownFields`, exact key presence, domain checks, and credential-text rejection). Pre-computed `"fixed"` or `"introduced_advisories"` claims are forbidden by the schema.

```json
{
  "schema_version": 1,
  "ecosystem": "npm",
  "base_sha256": "<64 lowercase hex>",
  "head_sha256": "<64 lowercase hex>",
  "evaluated_at": "2026-01-08T12:00:00Z",
  "producer": {
    "name": "synthetic-ci-adapter",
    "run_id": "run-001"
  },
  "advisory_snapshot": {
    "base_id": "osv-grype-2026-01-08T12:00:00Z",
    "head_id": "osv-grype-2026-01-08T12:00:00Z",
    "captured_at": "2026-01-08T12:00:00Z"
  },
  "identities": [
    {
      "ecosystem": "npm",
      "name": "demo-parent",
      "version": "1.0.1",
      "published_at": "2026-01-06T12:00:00Z",
      "signals": {
        "osv": {
          "status": "complete",
          "reason": "",
          "advisories": []
        },
        "grype": {
          "status": "complete",
          "reason": "",
          "advisories": []
        },
        "socket": {
          "status": "complete",
          "reason": "",
          "finding": "clear",
          "reasons": []
        },
        "blocklist": {
          "status": "complete",
          "reason": "",
          "matched": false,
          "reasons": []
        }
      }
    }
  ]
}
```

### Binding Rules

1. **Exact hashes and clock:** `base_sha256`, `head_sha256`, `evaluated_at`, and `ecosystem` must match the compared lockfiles and `--evaluated-at`.
2. **Snapshot capture time:** `advisory_snapshot.captured_at` must be `<= evaluated_at`.
3. **Identity binding:** every entry in `identities` must match an identity present in `base` or `head` (foreign identities mark evidence `"unbound"`). Duplicate `(ecosystem, name, version)` entries are rejected.
4. **Shared advisory snapshot:** `advisory_snapshot.base_id` must equal `advisory_snapshot.head_id` for comparable advisory deltas. A mismatch marks `advisory_snapshot.comparable: false`, emits `advisory_snapshot_mismatch`, blocks all `fixed` claims, and sets `status: "unmeasured"`.
5. **Signal coverage enum**. The four required signals are `osv`, `socket`, `grype` and `blocklist`. Composer batches may include `packagist` in `signals` on every identity. When present it follows the same contract as `osv` and contributes to coverage. Each signal uses one of four states.
   - `"complete"` (`reason` must be `""`)
   - `"missing"` (`reason` required)
   - `"unsupported"` (`reason` required)
   - `"skipped"` (`reason` required)
   Any required non-`"complete"` signal leaves the comparison `status: "unmeasured"` (never `"clear"`), while preserving the exact state and reason.
6. **Advisory hits**. Each item in `osv.advisories`, `grype.advisories` or `packagist.advisories` requires `id`, `aliases` (array of strings), `severity` (`critical`, `high`, `moderate`, `low`, `unknown`), and `malware` (`true` mandatory for any `MAL-*` id or alias).
7. **Publication time:** `published_at` is nullable (`YYYY-MM-DDTHH:MM:SSZ` or `null`). For introduced occurrences, `null` or a timestamp after `evaluated_at` yields `age_seconds: null` and `status: "unmeasured"`.

## Advisory Delta Semantics

- **Never taken on faith:** `fixed` and `introduced_advisories` are always computed by `ci-delta` from comparable per-identity baseline and candidate readings.
- **Alias equivalence:** advisories across baseline, candidate, and other `head` occurrences are grouped via Union-Find over case-normalized `{id} ∪ aliases` (handling direct aliases, transitive chains, case variants, and cross-OSV/Grype duplicates). A renamed advisory is neither fixed nor introduced — it stays in `remaining_advisories` with `finding: "adverse"`.
- **No transitive neighbor credit:** an occurrence may claim a fix only for advisories affecting its own same-name predecessor at that path when the version changed. A move between Composer sections earns no fix credit. Bumping a sibling or adding a new package never inherits another package's fix.
- **Complete comparable readings required**. Claiming a fix requires `advisory_snapshot.base_id == head_id` and `complete` coverage for all included advisory sources on the predecessor, the candidate and every other occurrence of the same package name in `head`.
- **Other affected occurrences:** an advisory is not credited as `fixed` if any other occurrence of the package (including nested `node_modules` copies or npm aliases) or any other scanned occurrence in `head` still carries that advisory equivalence class, or if another occurrence of the package in `head` lacks complete coverage.
- **Same-version source/integrity changes:** changing `resolved`/`dist`/`source` or `integrity`/`shasum`/`reference` while keeping the same version emits an introduced row with `fixed: []` and `finding: "adverse"`.

## Output JSON Contract (`schema_version: 1`)

Top-level fields:
- `schema_version`: `1`
- `mode`: `"observer"`
- `status`: `"observed"` (all inputs supported, evidence bound and comparable, all required signals complete for the delta) or `"unmeasured"` (any gap, missing/unbound evidence, snapshot mismatch, unsupported input, or unsafe source)
- `finding`: `"clear"`, `"adverse"`, or `"unmeasured"` (never `"clear"` when `status` is `"unmeasured"`)
- `reasons`: sorted deduplicated machine-readable reason codes (`[]` when observed and clear)
- `base_status`: `"compared"`, `"missing"`, `"failed"`, or `"inapplicable"`
- `ecosystem`: `"npm"`, `"composer"`, or `""`
- `format`, `base_format`, `head_format`: lockfile formats
- `base_sha256`, `head_sha256`: SHA-256 hex of exact input bytes
- `evaluated_at`: UTC evaluation timestamp
- `evidence`: `{ status, reasons, producer?, advisory_snapshot? }`
- `introduced`: sorted by `path`; each row carries `name`, `alias?`, `path`, `section?`, `dev`, `optional?`, `previous` (string or `null`), `previous_name?`, `previous_path?`, `version`, `change_reason`, `source` (safe HTTPS URL or `""`), `source_status`, `integrity`, `published_at` (string or `null`), `age_seconds` (int64 or `null`), `fixed`, `introduced_advisories`, `remaining_advisories`, `candidate_advisories`, `finding` (`"clear"`, `"adverse"`, or `"unmeasured"`), `finding_reasons`, `coverage`, and `coverage_reasons`.
- `removed`: sorted by `path`; occurrences present in `base` and absent in `head`.

For flat public npm v2 lockfiles with complete clear evidence, `schema_version`, `format` (`"npm-v2"`), `base_sha256`, `head_sha256`, `evaluated_at`, and each `introduced` row satisfy the PMT `shadow.mjs` consumer contract directly.

## Synthetic Examples

Synthetic fixtures live under `internal/cidelta/testdata/`:

- npm v2 (PMT contract):
  - `internal/cidelta/testdata/npm-v2-pmt/before.json`
  - `internal/cidelta/testdata/npm-v2-pmt/after.json`
  - `internal/cidelta/testdata/npm-v2-pmt/evidence.json`
- npm v3 (scoped, nested, alias):
  - `internal/cidelta/testdata/npm-v3/before.json`
  - `internal/cidelta/testdata/npm-v3/after.json`
  - `internal/cidelta/testdata/npm-v3/evidence.json`
- Composer (`packages` + `packages-dev`):
  - `internal/cidelta/testdata/composer/before.lock`
  - `internal/cidelta/testdata/composer/after.lock`
  - `internal/cidelta/testdata/composer/evidence-complete.json`
  - `internal/cidelta/testdata/composer/evidence-socket-unsupported.json`

Example invocation:

```bash
safe-core ci-delta \
  --base internal/cidelta/testdata/npm-v2-pmt/before.json \
  --head internal/cidelta/testdata/npm-v2-pmt/after.json \
  --evaluated-at 2026-01-08T12:00:00Z \
  --evidence internal/cidelta/testdata/npm-v2-pmt/evidence.json
```
