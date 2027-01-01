# Sas and Relais

Sas checks public release archives at a collection origin. Relais uses that
evidence to propose maintenance for a particular installation. Both work in
**observation mode**. A signer attests to what was measured. It cannot grant
an install, change a host pin, permit scripts, merge a patch or deploy it.

The commands leave the existing gate in control. Check capability support
before integrating with an older host.

```bash
safe audit capabilities --json | jq -e '.capabilities | .sas and .relais'
```

## Collect once at the origin

Use an operator-managed public list. Keep it separate from project checkouts,
client inventories and registry credentials. The origin only needs the public
coordinates. All names in a batch must pass the private namespace check before
any lookup. A malformed private policy stops collection.

The [Linux x64 watch](examples/sas/codex-linux-amd64.json) checks the
newest stable Codex CLI and its platform package before age filtering.
Save a reviewed list as `public.json`. This example adds an exact
release alongside the moving watch.

```json
{
  "schema_version": 1,
  "platform": "linux/amd64",
  "ecosystem": "npm",
  "public": [
    {"name": "@openai/codex", "priority": true},
    {
      "name": "@openai/codex",
      "npm_optional_of": "@openai/codex",
      "npm_install_as": "@openai/codex-linux-x64"
    },
    {"name": "is-number", "version": "7.0.0"}
  ]
}
```

```bash
safe audit sas collect --watch public.json > observation.json
```

### Tools with a separate npm executable

Check `.capabilities["sas.npm-optionals"]` on every participant before
using this watch format. Older strict readers reject the additional
fields. Keep their feeds separate during a rollout.

The Codex launcher at `0.180.0` illustrates the distinction. The registry
manifest names `@openai/codex-linux-x64` in `optionalDependencies` with
the value `npm:@openai/codex@0.180.0-linux-x64`. Its registry name is
`@openai/codex`, the same as the launcher. Its version, digest and
publication time are independent.

* Put the real public registry name in `name`. Use `npm_install_as` for
  the exact manifest key when it differs. Both names must pass the
  public registry policy before collection. Local blocks on either name
  apply to the observed release.
* `npm_optional_of` identifies a parent request in this list. Use its name
  for a moving watch, or its full exact reference (for example
  `@openai/codex@0.180.0`) for a pinned watch. Omit the child's `version`.
  Sas reads the requested key from the same registry version manifest
  used to verify the parent archive. It accepts an exact version or an
  exact npm alias for the approved name. The launcher cannot be its own
  companion. No other dependency is discovered and no package code runs.
* Sas checks the registry manifest's `os` and `cpu` constraints on each
  member against the watch platform before fetching its archive. It never
  infers the target from an alias or the collector. A conflicting or
  unreadable constraint gives `npm_platform_unverified`. So does a Linux
  `libc` restriction because the watch does not establish the target C
  library. Use a matching target or keep the gap and check the package on
  the target through the local gate.
* If the launcher is unavailable, the child reports `npm_parent_unavailable`.
  A missing key, a range, a tag or an alias for any other name gives
  `npm_optional_not_exact`. When the pin is known but its archive is late,
  `npm_optional_version` retains the exact request. Repeat collection
  when the archive becomes available.

Read `candidates[].npm_group` on the launcher in `sas verify`. It counts
the launcher and the companion requests, distinguishes findings from
missing checks and gives `normal_age_at` for the last release to age in.
That time is absent until all requested archives are observed. Group
coverage describes only those public archives. It says nothing about
runtime compatibility or the rest of the dependency graph.

When `relais select` considers a launcher, it uses the group for age,
coverage and blocking checks even if an exact request resolves to the same
release. If the moving lookup failed, an exact request for that name needs
the same companion checks. A failed exact lookup affects only that version.
If the moving watch resolves to a different release, the pinned launcher
needs its own `npm_optional_of` entry for each companion. For example, use
`@openai/codex@0.180.0` as its parent reference. Without `npm_group`,
only the launcher was checked.
An independent lookup for the same key and registry name on the candidate
can supply the check. Without the archive, the group and candidate omit
`normal_age_at`. Relais excludes the launcher's same-name platform pins
from its possible replacements. A lock draft lists plain versions. Relais
recovers optional aliases and the watched install keys from the local lock
so the old platform versions also stay out of this list, even if absent
on this machine. Only a measured installation can establish prior exposure.

Preselection compares an advisory by package name and advisory identity
across the installed occurrences of a watched companion. It needs a
measured location, matching source and integrity, and readings from the
same signed batch. A lock entry alone cannot establish that an advisory
was already there. If that distinction matters and the evidence is missing,
the comparison reports `companion_baseline_unverified`. If a scanner missed
an installed copy, `evidence_coverage_gap` records that its advisories cannot
be compared reliably. Malware, blocks and
coverage gaps remain visible. If an advisory still applies to the actual
payload version, the launcher's version number cannot clear it.
The actual lock, installed copies and script plan still decide the scope of
`relais plan`. Priority gives no authority to install anything.

### Hand a priority tool to the operator

On the target host, replace the example paths with the [local mirror
and trusted inputs](#read-a-local-mirror). This records the mirror
position and prints the exact versions, group result and missing checks.
A successful command can report a blocked release.

```bash
(
  set -o pipefail
  safe audit sas verify --feed /var/lib/sas/mirror \
    --watch /etc/sas/public.json --trust /etc/sas/public.pem |
    jq '{platform: .snapshot.platform, expires_at: .snapshot.expires_at,
         candidates: [.candidates[] | {name, version, npm_install_as,
           checks, local_block, has_findings, coverage_gaps, npm_group}]}'
)
```

1. For a tool with a separate executable, check the platform, both exact
   versions and the launcher's `npm_group`. The group is fully checked only
   when `checks` is `complete` and `observed` equals `requested`. Keep
   missing coverage visible. Use the existing local gate independently
   when the feed is missing or incomplete.
2. Compare the group's `normal_age_at` with the time the tool is needed.
   For an early decision, hand over the exact launcher on the route that
   manages the tool. For example, for the release above use
   `mise use -g npm:@openai/codex@0.180.0` on a machine managed by mise,
   or `npm install -g @openai/codex@0.180.0` on a machine managed by npm.
   The launcher names the payload. Installing the payload separately
   creates another global package.
3. Read the local findings. If the gate offers an override for the age
   warning, `y` accepts the exact install and `a` also requests standing
   host execution trust. A local `consent_required` Socket status means
   the check has not run. Accepting an age warning does not run it.
   Neither a signed result nor an install decision authorizes scripts.
4. [Check both installed manifests](#check-the-manifests-after-a-tool-install).
   The manager can enforce its own minimum age or skip an optional
   package even on success. An absent payload leaves the update incomplete.

### Check the manifests after a tool install

On a host with `sas.installed`, choose the actual `node_modules` directory
for this tool manager and prefix. For instance, for a global npm
installation under `/opt/tools` on Linux, when the signed watch includes
the release above, run the following command.

```bash
safe audit sas installed --tool @openai/codex@0.180.0 \
  --node-modules /opt/tools/lib/node_modules \
  --feed /var/lib/sas/mirror --watch /etc/sas/public.json \
  --trust /etc/sas/public.pem > installed.json
```

For mise, start from the install directory of the exact tool version.
In tests on Linux with mise 2026.12.15 the Aube backend used
`node_modules` directly inside that directory. The npm backend used
`lib/node_modules`. Check the actual layout on the target. An npm
minimum age can hide the newer optional package while leaving the
launcher available.

Use the [normal mirror rules](#read-a-local-mirror), or replace `--feed`
and `--watch` with `--bundle snapshot.dsse.json` for a single inspection.
Feed mode records the mirror position for rollback detection. A single
bundle leaves that history untouched.
If a moving watch has advanced, include an exact request and its companions
in the next collection. Expiry, platform, private registry policy and the
local blocklist apply as for `sas verify`.

Check an installation while it is at rest. The files are read one at a
time. If the launcher is missing, verify that the supplied directory is
the intended `node_modules` itself, including the manager's prefix.
The report takes the launcher name,
expected versions and companion keys from the verified group. It looks
for each key from the launcher's physical directory up to the supplied
root, following relative directory links within that root. The nearest
package wins. A wrong or unreadable copy cannot be hidden by a correct
one higher up. Absolute links and links leaving the root are unreadable.
There is no search of PATH or global fallback locations.

The report shows the local `host_policy` used for `normal_age_at`. For
each measured member, `local_block` says whether this host blocked the
release or a watched alias. Signed findings and missing coverage still
apply. If a moving and a pinned request converge, the same companion
can appear twice. `npm_optional_of` identifies each parent request.

Read `all_manifests_match` separately from `npm_group.checks`. A blocked
release can be installed and an archive with complete checks can be
absent. `members[].manifest` reports `matches`, `missing`, `different_release`
or `unreadable`. A companion of an unmatched launcher stays `unresolved`.
Without a measured archive the member says `no_archive`. As with other
observations, exit 0 means a report was written. For example, the
following filter checks both conditions in a saved report.

```bash
jq -e '.all_manifests_match and .npm_group.checks == "complete"' installed.json
```

`bytes: not_checked` is deliberate. A manifest is a local declaration.
This check cannot establish file integrity, executable availability,
runtime resolution or which tool a shell selects. It performs no network
requests, runs no package code and grants no permissions.

### Public list and archive requirements

Use a separate list for Composer. Pin the releases used by the baseline and
candidate, including indirect dependencies. A list covers one platform and
ecosystem and up to 1,024 requests. The platform identifies the target of this
observation. It does not claim that a platform-specific binary was tested.
Each run reads current registry metadata and streams the exact archive for
hashing. No extraction, package manager or lifecycle script is involved.
npm requires the public registry URL and SHA-512 integrity. Composer supports
Packagist distributions pinned to a GitHub zipball. An absent archive or a
digest mismatch is a gap. All archives carry a SHA-256 digest. If an exact
release is absent from a successful registry listing, `release_not_listed`
distinguishes a late publication from `registry_or_archive_unavailable` or
`archive_integrity_mismatch`. The signed envelope is limited to 8 MiB.
Keep an urgent list small so a routine batch cannot delay its results.

Use the exact published Composer tag, including a leading `v` or a short
version such as `2.0`. Do not pad it to `2.0.0`. A branch is not a release.
The Grype adapter only compares numeric Composer releases. A stability
suffix such as `-RC1` can be observed but leaves `grype_version_unsupported`
and an incomplete plan because the version ordering can differ.

The collector reserves up to nine minutes for archive lookups and the
rest of its fifteen-minute budget for the common scanner batch. A stalled
lookup leaves `release_lookup_timeout` on that request and on queued
requests that could not start. Completed lookups survive. Caller
cancellation interrupts the command without publishing a partial report.
An HTTP 429 or a 403 with no remaining API quota stops queued lookups.
Remaining requests report `registry_or_archive_rate_limited`. Retain the
partial results, retry after the provider's reset and keep the response
open. [GitHub's unauthenticated API quota](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
is shared by IP. The number of watch entries alone does not establish
how many requests will count against it.

The signal set covers OSV, Grype, Socket and the origin blocklist. Inspect
each status. A cache miss or unavailable scanner is a missing check. The
collector spends no Socket quota by default. A score from another host cannot supply a
clean result. This static observation makes no claim about runtime behavior,
publisher continuity, sandbox execution or deployment health.

For a fresh npm fix or priority tool, the origin can request scores in
the same run, before the next daily prefetch.

```bash
safe audit sas collect --watch public.json --socket prefetch > observation.json
```

Only exact, resolved public npm releases reach the Socket CLI. This option
shares the [ordinary prefetch budget and reserve](safe-audit.md) and
respects local configuration. It checks disclosed releases first. A local
score remains usable for at most 36 hours and never beyond the configured
cache lifetime. If Socket returned no score, another explicit collection
using `--socket prefetch` can ask again after 15 minutes or the configured
cache lifetime, whichever is shorter. The summary gives the deferred
count and next retry time. No retry runs on its own. The daily prefetch
still waits a full cache lifetime after an empty response. Both callers
share the daily budget. To leave room for a priority release, set
`install.socket.sas_reserve_units` on the scanner to a multiple of the
100-unit batch cost. A quota failure or outage leaves a gap. OSV, Grype and
blocklist checks continue. An expired malware signal still counts against
the release. A missing required reading cannot justify a verified early
proposal. Use the existing project lane for an authorized local decision.

For a preannounced fix add `announced_for` to the origin's public entry
and replace it when the date moves. Times use whole UTC seconds, for example
`2026-12-30T09:30:00Z`. On actual disclosure set `disclosed_at` and invoke
collection immediately, even for an early or unannounced disclosure. Retry
the same operation when a late artifact becomes public. The collector,
scanner and signer must use the same list with those exact times.
When updating a notice, edit only those times. Leave `priority`, the
requested packages and their order unchanged. A disclosed package
already goes ahead of priority tools. Changing a priority flag creates a
different feed and consumers on the previous list may see an older report.
Consumers can keep their [approved mirror list](#read-a-local-mirror).
A short list for the response keeps routine lookups from delaying it.
These commands run once per invocation. They install no background watcher.

### Include Composer advisories

For a Composer campaign, check support on the collector, signer and
consumer before publishing an extended observation. Older readers reject
unknown signals. The original observation format remains the default.

```bash
safe audit capabilities --json | jq -e '.capabilities["sas.packagist"]'
safe audit sas collect --watch composer-public.json --packagist advisories \
  --archives archives > observation.json
```

The watch must list approved public releases including the installed
versions and each candidate. Keep project locks, inventories and private
names local. The collector queries the
[Packagist advisory API](https://packagist.org/apidoc#list-security-advisories)
anonymously in groups of up to 16 public names. All versions of a name
use one response. Requests are bounded to 2 MiB of response data. This
source adds to OSV and Grype. For example, an advisory can appear on
Packagist before other databases list it. Check `signals.packagist` on
each observed release. Offline supplementation preserves this signal.

The reader compares stable numeric versions with explicit interval
bounds. It accepts one to four numeric components, an optional leading
`v`, and alpha, beta or release candidate bounds. Commas and spaces before
an operator express conjunction. A single or double vertical bar separates
alternatives. A missing list, an unsupported range, an ambiguous record
or a network failure leaves a gap. Valid findings from other records in
the list remain visible. Release age still comes from publication metadata.
Use the actual public disclosure for the immediate tier.

### Detect a change at the origin

`safe audit sas probe --watch public.json` checks the entire approved list,
then asks the public registries for headers only (one HEAD per distinct
registry name, never an install alias). Its unsigned `fingerprint` covers
the list, including notice and actual disclosure times, and the registry
validators. A change tells the producer to collect. It establishes no
version, freshness, verdict or permission. Keep a periodic full collection
even when the fingerprint is unchanged. Caches can delay a change.

Use a small list for priority detection. The sequential requests share a
30-second limit. If the batch runs out of time, `reason` is `batch_timeout`
and there is no fingerprint. HTTP 404 and 410 contribute an absence
marker and increment `not_listed` (omitted at zero). Other names can still
trigger collection, as can the absent name appearing later.

Read `status` even on exit 0. Only `observed` carries a fingerprint.
`unavailable` and `rate_limited` stop the batch without a partial result.
Respect `retry_after_seconds` when present (bounded to one day). A missing
validator cannot establish that the feed is current. Do not let a failed
probe postpone a disclosure or a due refresh indefinitely.

If the worker cannot deliver a usable batch, run
`safe audit sas unavailable --watch public.json` offline, then sign and
publish it through the same independent path. This records the current
failure with no archive or scanner readings. Keep any partial observations
the collector did return, including an absent executable. A failed
publisher cannot signal through its own mirror. Check the producer and
local freshness independently.

### Prepare a disposable Linux collector

On a trusted host with a static Linux build that supports `sas.pack`,
pack a reviewed public list before sending anything to the worker. Start
in a fresh private directory outside the project for each collection.
The capability advertises the command. Packing also requires access to
the running static executable through `/proc/self/exe` on Linux.
Packing runs offline. It cannot provision a cluster, publish an observation
or authorize an install.

```bash
umask 077
safe audit sas pack --watch public.json --out-dir transfer > worker.json
jq '{worker_platform,target_platform,requested,kev,kev_fetched_at}' worker.json
```

`worker_platform` is the operating system and architecture of the running
program. Choose a matching worker. `target_platform` is the consumer in
the watch and may differ. The archive contains only `bin/safe-audit`
(the running executable), a fresh `bin/safe-roots` for `/work`,
`watch.json` and, when available, the sorted public KEV identifiers and
their original fetch timestamp. A missing, invalid, changing, stale or
future-dated catalog can give `kev: omitted`. Check `kev_fetched_at` even
when included. The seven-day lifetime starts at the original fetch and
the worker checks it again. Refresh on the trusted host and repack, or
keep the coverage gap visible.

The worker receives no settings, blocklists, credentials or other stores.
The sender enforces private registry policy. Use only its packed watch.
A complete worker blocklist reading covers the empty worker list. Run
`sas supplement` on the trusted scanner with its own policy before signing.
Keep the independent checks on each consumer.

The archive contains executable code. Keep the receipt on the sender.
Transfer through an authenticated channel to an empty worker you control.
Check the sender's `archive_sha256` there **before** extraction. Never
take an archive or a receipt from a project or a public mirror.
The Kubernetes channel carries both the digest and the archive. The
comparison detects corruption and a wrong file. It relies on the integrity
of that channel and the worker.
Use a trusted namespace where nobody will replace the generated pod
between the UID check and deletion by name.

The [example pod](examples/sas/collector-pod.yaml) is for a short watch on
Linux amd64. It requires a reviewed image already present on the node
with a shell, tar, sha256sum and public HTTPS roots. The cluster must allow
registry, archive and OSV access. Use an existing trusted Kubernetes context
and authorized namespace without injected credentials or sidecars. Do not
grant a service account token. The example allows 216 seconds for startup
and collection, with a four-minute lifetime limit. Use a prepared host or
size the worker for the full collection budget for longer lists. Even one
stalled lookup can outlast this pod and leave no observation. Restrict
scheduling to matching nodes with the image already present.

Run the following as a standalone Bash script. For a small Composer watch
set `keep_zips=yes` to transfer each [staged archive](#composer-archives)
once before cleanup. Allow space for both the worker and the ZIPs on the
volume and time for transfer. Otherwise leave `keep_zips=no`.

```bash
# From the private directory, with a reviewed copy of collector-pod.yaml.
(
  set -euo pipefail
  umask 077
  keep_zips=no
  for path in collected.json collected.partial archives digests; do
    if [[ -e "$path" || -L "$path" ]]; then
      printf 'Use a fresh private directory for this collection\n' >&2
      exit 1
    fi
  done
  digest=$(jq -er '.archive_sha256 | select(test("^[a-f0-9]{64}$"))' worker.json)
  podctl() { kubectl --namespace="$namespace" "$@"; }
  same_pod() {
    local found
    [[ -n "$namespace" && -n "$uid" && "$pod" == pod/safe-sas-trial-?* &&
       "$created" == "$namespace/${pod#pod/}/$uid" ]] &&
      found=$(podctl get "$pod" -o jsonpath='{.metadata.uid}') &&
      [[ "$found" == "$uid" ]]
  }
  cleanup() {
    trap - EXIT
    if ! same_pod || ! podctl delete "$pod" --wait=true --timeout=45s >&2; then
      printf 'Check cleanup of %s in %s with UID %s before retrying\n' "$pod" "$namespace" "$uid" >&2
      return 1
    fi
  }
  if ! created=$(kubectl create -f collector-pod.yaml \
      -o 'jsonpath={.metadata.namespace}/{.metadata.name}/{.metadata.uid}'); then
    printf 'Check for pods labelled app.kubernetes.io/name=safe-sas-trial before retrying\n' >&2
    exit 1
  fi
  namespace=${created%%/*}
  identity=${created#*/}
  pod="pod/${identity%/*}"
  uid=${identity#*/}
  trap cleanup EXIT
  same_pod
  podctl wait --for=condition=Ready --timeout=40s "$pod" >&2
  same_pod
  worker=$(cat <<'COLLECTOR'
    set -eu
    umask 077
    cd /work
    test "$(id -u)" = 65534
    test ! -e /var/run/secrets/kubernetes.io
    test "${#1}" = 64
    case "$1" in *[!0-9a-f]*) exit 1 ;; esac
    mkdir input home tmp config data cache completions
    cat > input/worker.tar
    printf "%s  input/worker.tar\n" "$1" | sha256sum -c - >&2
    tar --no-same-owner -xf input/worker.tar
    if [ "$2" = yes ]; then set -- --archives /work/archives; else set --; fi
    exec /work/bin/safe-audit sas collect --watch /work/watch.json "$@"
COLLECTOR
  )
  podctl exec -i "$pod" -c collector -- /bin/sh -c "$worker" sh \
    "$digest" "$keep_zips" < "transfer/$digest.worker.tar" > collected.partial
  same_pod
  jq -e '(.results | type) == "array"' collected.partial >/dev/null
  if [[ "$keep_zips" == yes ]]; then
    mkdir archives
    jq -r '[.results[].artifact | select(. != null) | .sha256] | unique[]' collected.partial > digests
    mapfile -t hashes < digests
    for hash in "${hashes[@]}"; do
      [[ "$hash" =~ ^[0-9a-f]{64}$ ]]
      same_pod
      podctl exec "$pod" -c collector -- cat "/work/archives/$hash.zip" > "archives/$hash.partial"
      printf '%s  archives/%s.partial\n' "$hash" "$hash" | sha256sum -c - >&2
      mv "archives/$hash.partial" "archives/$hash.zip"
    done
  fi
  cleanup
  mv collected.partial collected.json
)
```

Only send the observation on successful completion and only to a trusted
scanner with the independent public list. Use only `collected.json` from
that run. The transfer digest check precedes verification against signed
evidence in `relais plan`. If the run failed, discard partial output and
use a new worker. If the creation response was lost or cleanup failed,
check the manifest's namespace (otherwise the current namespace) for the
label `app.kubernetes.io/name=safe-sas-trial` and the creation time.
Do not delete a pod on these hints alone. The lifetime limit stops the
container but can leave a pod object.
The collector opens no listening socket.
The [next step](#split-collection-and-scanning) keeps the scanner and
signing key separate.

### Split collection and scanning

A minimal cluster worker can run `sas collect` with the public list and
the system's trusted CA certificates. It reads the registry, archive and
OSV over HTTPS without `curl`. The registry and archive connections are
direct. OSV uses the operator's `install.network` proxy settings. When
safe passes an explicit certificate bundle from `install.network.ca_file`,
OSV trusts only roots in that bundle, including for the connection to
an HTTPS proxy. Include both sets of roots. A bundle passed to OSV that
cannot be read or contains no trusted certificates leaves a gap. As for
other commands, at startup safe warns and ignores a relative path, a
missing file or a non-regular file. In that case OSV uses system roots.
For registries and archives, the Go system certificate loader on Linux also
reads the system certificate directories. Give the worker no signing key,
deployment credentials or client files.

Supply a current copy of CISA's Known Exploited Vulnerabilities (KEV)
catalog **on the collector**. A trusted host can fetch it with
`safe audit ioc --update`. Transfer only `cisa-kev.json` and the original
`cisa-kev-fetched` time together under `audit/ioc/catalogs/` in the
worker's safe data directory. Collection never refreshes them. With no
usable catalog (including one fetched over seven days ago), the reader
uses the most severe available rating, cannot apply the catalog's high
severity floor, and leaves a missing severity unknown instead of looking
up an alias rating. For an active advisory that needs a severity, the
signed OSV result then records a gap and retains the finding with its
available rating. Malware and empty results do not depend on that catalog.
Supply current files and repeat collection to restore the missing check.

A worker without Grype or a Socket score reports those gaps.
Keep the large Grype database and any Socket credentials on a trusted scanner.
Check the scanner before handing it the observation.

```bash
safe audit capabilities --json | jq -e '.capabilities["sas.supplement"]'
```

Transfer the unsigned observation directly to the scanner through an
authenticated channel that protects its integrity. Use the same independently
approved public list there. **An unsigned file from the mirror or a project
is unsafe input.** The scanner checks scope and freshness and relies on the
collector for what it measured.

```bash
# On the collector
safe audit sas collect --watch public.json > collected.json

# After protected transfer to the scanner
safe audit sas supplement --watch public.json --input collected.json > observation.json
```

The second step works offline with a local Grype database and Socket cache.
If the whole Grype batch is missing and contains no findings, it checks
the resolved releases together. If that check fails, the gap names the
scanner's failure. A partial batch stays intact so a comparison
never mixes two databases. The scanner can add blocklist or Socket findings.
It preserves previous adverse signals. A Socket check skipped by the
collector stays skipped only when the scanner also disables it. A required
check without a result stays missing. For npm only, add `--socket prefetch`
on the scanner to request missing or skipped scores within its shared daily budget.
Use one scanner for that budget. Other hosts have separate counters.

Archive identities, OSV results, collection start and expiry stay fixed.
Only a change in evidence updates the evaluation time. Relais dates the
advisory batch from collection start. Repeat collection for an absent
archive, a collector blocklist gap, an OSV gap or an expired report.
Pass **only the final observation** through the same protected handoff.
Sign once per collection. Do not send parallel copies of the input to
independent scanners for publication. A later copy can omit findings
present in another copy.
Publish only the signed output. Consumers still need the trusted public key.

### Composer archives

Many Composer locks leave `dist.shasum` empty. A commit identifies a
revision. [GitHub can regenerate an archive with different compression](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives).
To compare exact bytes, explicitly stage the files at collection time.

```bash
safe audit sas collect --watch composer-public.json --archives ./archives > observation.json
```

Use a private directory outside the project. The collector creates it if
necessary. It stores each complete file as `<sha256>.zip`, never overwrites
an existing file and checks an existing copy before reuse. Without this
option the collector retains no archives. Keep the signer separate from
these files. Transfer the archives as untrusted binary data if needed.

On the consumer add `--archives ./archives` to `relais plan`. This checks
every referenced Composer archive in both locks against its signed SHA-256
and Composer checksum, including unchanged entries. The source URL and
revision still have to match. A conflicting lock checksum, missing file,
symlink or changed archive prevents a proposal. Without staged files, a
missing checksum stays `missing_integrity`. The observer never extracts the
archives or has a package manager install them. Check the installed files
separately after deployment.

## Sign and consume independently

Run the signer without network access or package execution. It accepts a
trusted watchlist and the observations of a trusted collector. Protect the
handoff between them. The signer checks the document and its scope, and
relies on the collector for the measurements. Possession of this key must
never imply authority to sign safe grants.

```bash
# Once, on the signer, in a private location outside the publication tree.
safe audit sas keygen --out /var/lib/sas/signing
safe audit sas sign --watch public.json --input observation.json \
  --key /var/lib/sas/signing/private.pem --out-dir /var/lib/sas/results
```

The command stores a complete envelope as `<bundle_sha256>.dsse.json`
without replacing any file. Its JSON receipt names the `file`, digest and
expiry. Send only the named file to the mirror. Keep the results directory
private and separate from the key directory. Omit `--out-dir` to emit the
envelope on stdout instead. Never redirect into an existing published file.

The receipt and verified report count watch requests. `requested` includes
every entry and `observed` counts entries whose archives were measured,
including two requests that converged on one release. `availability` is
`none`, `partial` or `all`. Report an outage or a late publication to
Relais even when nothing was measured. Keep earlier observations for
diagnosis. Never use a stale or pre-disclosure observation as a substitute.

Provision only `public.pem` on consumers through a trusted channel independent
of the snapshot. Never use a key supplied by a candidate checkout or fetched
alongside its signature. Publish only the signed JSON after signing succeeds.
A file drop or a read-only mirror is sufficient. Keep this feed separate from
the signed install decisions and host grants.

```bash
safe audit sas verify --bundle snapshot.dsse.json --trust /etc/sas/public.pem
```

The v1 envelope follows [DSSE v1](https://github.com/dsse-lf/dsse/blob/master/protocol.md).
It contains one [Ed25519](https://pkg.go.dev/crypto/ed25519) signature over
the typed payload. A host pins the key, checks the policy version, platform,
time bounds and private registry policy, then consults its own blocklist.
The snapshot expires six hours after collection started. Signing again
cannot extend it. `candidates` gives the exact versions and their normal
age dates before a resolver can discard a young fix. A priority flag changes
queue order only. Check the original readings under `snapshot.results`.
Read `has_findings` and `coverage_gaps` independently. The shortest
summary, `checks`, gives priority to blocks, then findings, then missing
or skipped coverage. A measured archive can still lack scanner results.

### Read a local mirror

The signer can publish multiple results to one directory with `--out-dir`.
Copy the completed `<bundle_sha256>.dsse.json` files unchanged to a
local mirror, using a staging name such as `.transfer-123` and atomic
rename for each transfer. A staging name must not end in `.dsse.json`.
Keep a separate mirror for each signing key and incompatible schema.
Provision the approved watchlist and public key independently of this
directory and the project.
The consumer reads local files only. It never needs the signing key.

```bash
evidence=(--feed /var/lib/sas/mirror --watch /etc/sas/public.json
          --trust /etc/sas/public.pem)
safe audit sas verify "${evidence[@]}"
safe audit relais select "${evidence[@]}" --project /srv/current \
  --baseline deployed.json --policy response.json
safe audit relais plan "${evidence[@]}" --project /srv/current \
  --baseline deployed.json --policy policy.json \
  --head /srv/candidate/package-lock.json
```

Each command authenticates every completed report, including history.
Selection matches the exact ordered public requests, platform, ecosystem,
priority flags and companion bindings. Keep the approved list on each
consumer when the publisher moves an announcement or discloses a fix.
The mirror follows changes to `announced_for` and `disclosed_at` on those
requests. Read the original signed times in `snapshot.results[].request`.
For example, a newer report that the fix is still unavailable supersedes
an earlier successful collection even if only the origin received the notice.

Signed collection start time decides which result wins. A later evaluation
breaks a tie. Conflicting snapshots at the newest pair of timestamps prevent
selection, including differences in the notices. File order and modification
times have no bearing on the result.

An announcement starts preparation only. If the consumer's watch includes
an actual disclosure, collection must start at or after the latest such
time in that list. Otherwise collect again (`recheck_after_disclosure`).
Relais still requires the affected deployment's own policy and checks its
actual disclosure time independently. A signed date alone cannot authorize
an exception or change a local response tier.

An outage or a late publication can be the latest result. A host never
falls back to an earlier success. Each complete read of a valid feed,
including `sas verify`, records the latest matching signed timestamps and
snapshot digest under `sas-feeds/` in safe's private data directory.
All directories used with the same signing key and approved requests
share that history across notice changes. Inspecting the signer's output this way
can put a lagging mirror behind. For a single file use `--bundle`.

If you ran an earlier development build that kept separate histories for
dated lists, keep each original local list through the upgrade. The first
comparison with an authenticated matching observation carries its position
forward, even if the mirror is behind. An empty, unreadable or conflicting
mirror cannot complete that comparison. Retry with the same list when it
recovers. The reader cannot infer a discarded list from its stored hash.
Use the updated reader on each consumer. Older builds can miss both new
notices and the shared history after a downgrade.

The host cannot use a report from the future (`sas_mirror_ahead_of_clock`)
or an expired one (`sas_mirror_expired`). If all other checks pass, the
reader remembers its position even when the host clock is behind disclosure.
Removing the file or changing the clock cannot restore an older success.
Check both clocks and retry with the same current report or a later one.

If the signer dated a report far ahead, correct its clock and collect
again. To resume before that timestamp, use a new dedicated Sas key,
publish fresh observations in a separate mirror and provision the new
public key independently. Never accept a key from the mirror or delete
history to make a stale report pass. The local gate stays available.

Relais reports `sas_mirror_rollback_or_conflict` for an older copy or
different content at the same timestamps. Retry after sync if another
reader already received a later report, or if you see
`sas_mirror_changed_retry`. Refresh from the signer on `sas_mirror_expired`
or `sas_mirror_no_match`. An unreadable history needs repair from a trusted
copy. A new signer or a change to the approved requests, their order,
priority, companion bindings, platform or ecosystem starts a new history.
On the first read the host cannot detect a newer result withheld by the
distributor. Expiry and rechecks after disclosure always apply.

Keep the active mirror within 512 directory entries and 128 MiB of signed
files. Archive history elsewhere. The reader rejects damaged publications
and symlinks, and can request a retry during rotation. Inspect a specific
envelope with `--bundle`. That mode verifies only the supplied file and
neither consults nor advances mirror history. Keep using `--feed` for
selection, planning and service verification when tracking a mirror.

## Use the local deployment

Keep the output of the inventory command with the trusted deployment
record, outside the project. It contains hashes and counts. Relais re-reads
the installed packages and files, even when the lockfile did not change.
An existing matching reuse baseline works without another inventory file.

```bash
safe audit relais inventory --project /srv/current --ecosystem npm > deployed.json
```

Use `composer` for a Composer deployment. The observer compares npm
`package-lock.json` v2/v3 or `composer.lock` against the matching installed
tree. See the [CI observer](ci-delta.md) for supported layouts. A missing
inventory, a changed tree or an unmatched occurrence prevents a verified
proposal. No client names, deployment policy, smoke result or local lockfile
go to the origin.

A dependency listed as optional in an npm lockfile can be absent on disk.
An installed required copy establishes exposure even if an optional copy
of the same release is absent elsewhere. If the target is entirely optional,
Relais requires measured manifests at all its locations. Service verification
requires every deployed copy of the proposed fix. An optional sibling of a
required fix can be omitted only if the sibling and its physical parent are
both absent from both measurements.
If npm left a hidden lockfile, its recorded origins and integrity values
must agree too. Composer
must record a `dist` installation with the same archive type, URL, reference
and checksum as the lock, with files in the standard directory. Generated
autoload files, empty directories and symbolic links alone do not count.
The installed inventory measures the files present. It does not prove that
the package manager extracted those files from a particular archive.

### Measure a production installation

[npm `--omit=dev`](https://docs.npmjs.com/cli/v11/commands/npm-ci/#omit)
and [Composer `--no-dev`](https://getcomposer.org/doc/03-cli.md#install-i)
can leave development packages in the lock and off the server. Declare this
when recording both the original and the tested deployment.

```bash
safe audit relais inventory --project /srv/current --ecosystem composer \
  --profile production > deployed.json
```

Use `--ecosystem npm` for npm. Keep the resulting file outside the project.
Pass it as `--baseline` to `select` and `plan`. Only that trusted inventory
selects the profile. A missing package cannot switch profiles. A reuse
receipt alone cannot establish a production installation. A production
observation requires Composer's explicit `dev: false` or npm's
[hidden lockfile](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/#hidden-lockfiles).
Relais rejects a leftover development package or a missing runtime dependency.

For an npm deployment built with both `--omit=dev` and
[`--legacy-peer-deps`](https://docs.npmjs.com/cli/v11/using-npm/config/#legacy-peer-deps),
record `--profile production-legacy-peers` on both inventories. Use the same
[peer mode for lock creation and deployment](https://docs.npmjs.com/cli/v11/commands/npm-ci/).
This mode ignores peer edges when checking the selected tree. A peer present
solely because of a standard-mode lock is outside this scope. Ordinary
runtime dependencies remain mandatory. Relais never infers this mode from
missing packages. To switch profiles, start with a new deployment record.

An omitted package that becomes required enters the comparison even at
the same version. Before rollout, Relais carries forward a measured absence
only at the same optional npm path with the same lock entry and no new
required edge. A changed optional entry counts as a possible installation
unless it was already absent underneath a parent that remains omitted.
An unreachable development entry or a runtime dependency marked as
development-only makes the plan incomplete.
With `--service` Relais measures the tree again. A previously absent package
actually installed by the update enters the comparison. An absent
development package cannot prove exposure or a fix.
Both full locks still need archive evidence, and origin, integrity,
blocklist and malware checks still cover omitted entries. Keep those
packages in the watch and in the staged Composer archives.

### Prepare a watchlist

To prepare a watchlist draft locally, read the current lock and optionally
the candidate lock. This step makes no network requests and emits no
project paths, dependency edges or root project name.

```bash
safe audit relais watch --project /srv/current --ecosystem npm \
  --head /srv/candidate/package-lock.json > draft.json
```

The draft is private inventory. Its `requests` array cannot be read as a
collector's `public` list. Review the exact public coordinates as a batch
before incorporating them into the origin's shared list. Neither a URL
in a lock nor a local draft proves that a registry package is public.

For scoped npm packages, supply `--known-public /etc/sas/npm-public.json`
with the operator's separately maintained npm watchlist for the same
platform. An exact name in that list lets the draft include another
version of that name. It never covers an entire scope. A Composer draft
requires the Packagist notification marker on every entry as well as a
supported distribution URL. The marker is only a local filter. Confirm
that a package may be disclosed independently of the project.

Protected names, ambiguous origin, conflicting archives or an oversized
set prevent the entire draft. Collect the union in a single run to get a comparable
advisory snapshot. Independent snapshots cannot be spliced together.
When a plan lacks a reading, `missing_observations` lists the exact
requests only if the entire local draft passes the same checks. For
scoped npm packages, the verified snapshot itself must already contain
a measured public release of that name.
Use the ordinary local gate for private or unsupported projects.

For Preventive Maintenance for Technology (PMT), use the project's actual
response policy and execution plan. The following example is synthetic.

```json
{
  "tier": "immediate",
  "cooldown_days": 7,
  "ecosystem": "npm",
  "name": "example-lib",
  "from": "1.0.0",
  "to": "1.1.0",
  "advisory": "DEMO-2026-001",
  "announced_for": "2026-12-31T12:00:00Z",
  "disclosed_at": "2026-12-30T09:30:00Z",
  "scripts": []
}
```

### Select before resolution

Run the selection step before filtering releases by age. Supply the actual
affected package and version, even when it is an indirect dependency.
Omit `to` to consider all watched versions of the same package. The
execution plan (`scripts`) can first be supplied after resolution.

```bash
safe audit relais select --project /srv/current --baseline deployed.json \
  --policy policy.json --bundle snapshot.dsse.json --trust /etc/sas/public.pem
```

Read `candidates[]`, including `normal_age_at`, `before_cooldown`,
`status` and `reasons`. Selection compares the exact resident identity
with a possible replacement. A young candidate may reach `needs_delta`
only for a named advisory affecting the installed version, after disclosure
or exposure and where policy permits. Other candidates can be `waiting`,
`preparing`, `blocked`, `unavailable` or `incomplete`. An empty list
has its explanation in the top-level `reasons`. A value of `true` for
`requires_archives` means the installed entry lacks a Composer checksum.

`target_not_installed` leaves the response open. Check the requested
version and the inventory. An unknown advisory or an incomplete reading
cannot establish that mitigation is unnecessary. A fully checked deployment
may exclude the affected development package. A script review for another
change remains separate from that exposure decision.

Pass the chosen exact version to a resolver in an isolated candidate
checkout. Keep the original deployment untouched. Carry the version in
`to` and require a new comparison of the actual graph. A watch for a
priority tool or a blocking incompatibility has no security exception.
Use `routine` for a compatibility update. Its review stays separate.

### Choose versions for a maintenance campaign

For Preventive Maintenance for Technology (PMT), run `campaign` where a
maintainer or bot chooses a version, **before filtering releases by age**.
It reads the installed project, a trusted Sas observation and the
campaign's candidates locally. It never contacts a registry, launches
Renovate, runs scripts or edits a checkout. The existing `select`,
`compare` and `plan` workflows remain available.

Start with a selection policy as above, or an array of up to 16 policies
for one project, ecosystem and effective cooldown. Name each installed
package once with its exact `from` and no `to`. Include indirect targets.
The following illustrative batch combines a security fix and a routine
change. Use real incident dates and identifiers from the campaign record.

```json
[
  {
    "ecosystem": "composer", "name": "example/client", "from": "2.3.0",
    "tier": "emergency", "cooldown_days": 7, "advisory": "DEMO-1",
    "exposure_at": "2026-12-30T09:30:00Z"
  },
  {
    "ecosystem": "composer", "name": "example/stream", "from": "1.5.0",
    "tier": "routine", "cooldown_days": 7
  }
]
```

By default all observed releases of the named targets are in scope.
To narrow a shared feed to this campaign, supply `--candidates versions.json`
with up to 1,024 distinct exact pairs. Keep the signed version spelling,
including any Composer `v` prefix. An empty array selects nothing.
This private input cannot authorize a registry lookup or add evidence.
An omitted target has no allowed upgrade in a supplied list.

```json
[
  {"name":"example/client","version":"2.3.1"},
  {"name":"example/client","version":"2.4.0"},
  {"name":"example/stream","version":"1.5.2"}
]
```

Use a private working directory outside the application. Start with an
independently trusted public key and a fresh observation covering the
installed and proposed releases.

```bash
safe audit capabilities --json | jq -e '.capabilities["relais.campaign"]'
inputs=(--project /srv/current --baseline deployed.json
        --archives /srv/sas/archives --candidates versions.json
        --bundle snapshot.dsse.json --trust /etc/sas/public.pem --pins update)
safe audit relais campaign "${inputs[@]}" --policy targets.json > selection.json
jq '.targets[] | {name, from, choice, unobserved_versions, reasons, coverage_gaps}' selection.json
jq -e '.resolution.requests' selection.json
```

For a mixed Composer project, replace `--baseline deployed.json` with
`--scope subset`. Use the [Packagist and staged archive procedure](#compare-public-distributions-in-a-mixed-composer-project).
For npm use `package-lock.json` v2 or v3 and omit `--archives`. Use
`--feed` with `--watch` instead of `--bundle` for a signed local mirror.
A successful command means the report was produced. Check `holds` and
every target independently.

* **Routine.** The newest compatible stable upgrade past the cooldown
  wins. The campaign defaults to seven days. The local policy can extend
  it. A scoped advisory selects the lowest compatible fix, preferring
  one that already satisfies the normal age requirement.
* **Emergency.** The 72-hour objective runs from `exposure_at`. A named
  fix may be proposed earlier if the local policy permits. Keep working
  on mitigation while the fix remains unverified, even past the deadline.
* **Immediate.** Use `announced_for` for preparation and `disclosed_at`
  for the actual disclosure. Refresh the evidence after disclosure.
  There is no additional 72-hour delay. A priority flag, an unrelated
  package or a missing signal cannot confer this treatment.

`choice.normal` and `choice.expedited` identify the normal or early
proposal, when available. `next` and `next_at` show the first upcoming
age boundary for a measured, compatible option. Recheck at that time.
The options retain screening reasons and constraint exclusions. A
release missing from the signed observation appears in
`unobserved_versions`. A target without a proposal stays open. It does
not prevent an independent target from receiving a proposal.

Relais checks root and locked parent constraints, Composer conflicts,
and required virtual packages against staged manifests. It recognizes
stable numeric releases, exact versions, wildcards, caret and tilde
ranges, comparison bounds, intersections and unions. It holds ambiguous
npm copies, affected overrides, unknown expressions, downgrades and
major changes (also minor changes below 1.0). By default exact root
pins stay fixed. `--pins update` may replace only a matching exact pin.
It cannot widen a range or alter a parent's requirement. An incompatible
fix needs a separate migration or an explicit proposal for review.
Platform requirements, plugins and the full dependency solution still
belong to the real resolver.

#### Hand the choice to the resolver

Only `resolution.requests` contains inputs to use now. Retain the report's
project and snapshot digests, signer and expiry. Each request includes
the exact `from`, `to`, source, integrity and archive digest. Resolve in
an isolated checkout of that same base. For a root pin, first apply
the proposed `edits` only if the expected old value still matches.
Keep changes in that checkout.

* **Composer** supplies the [partial update operand](https://getcomposer.org/doc/03-cli.md#update-u-upgrade),
  the package and exact version joined by a colon. An exact constraint
  must fit the root requirement after the proposed pin edits. When staged
  archives are required, only verified versions take part in the choice.
  Full deployment reports mark an excluded option with
  `unverified_staged_archives`. A subset report omits an unverifiable
  candidate and includes `unverified_staged_candidate` in `coverage_gaps`.
* **npm** supplies an `operand` only when changing an exact root pin.
  Keep the original dependency section and exact spelling in `edits`.
  [npm's default save behaviour](https://docs.npmjs.com/cli/v11/commands/npm-install/#save-exact)
  can introduce a range. For an existing range or an indirect dependency,
  pass `name` and `to` to the campaign's lock-only resolver. Keep
  `package.json` unchanged. If the resolver cannot target that version
  without adding a root or changing a range, leave the item open.

For direct pins the report also contains a [self-hosted Renovate lookup](https://docs.renovatebot.com/self-hosted-configuration/#dryrun).
This fragment is for one isolated global dry run on the original project.
It matches the root file, manager, package and old value and limits
[`allowedVersions`](https://docs.renovatebot.com/configuration-options/#packagerulesallowedversions)
to the proposed version. Keep the existing profile, registry controls and
any stricter restrictions. Do not persist the preview in a repository or
replace a runner's whole configuration with it. Renovate can contact
registries even during lookup. Use only its approved environment.

```bash
jq -e '.resolution.renovate_lookup' selection.json > lookup.json
```

The preview preserves the runner's age policy. A young fix can still be
absent or have `pendingChecks` in the lookup. A proposal grants no exception.
Inspect only the requested names and versions. Other packages can appear
in a normal lookup.

Resolve each early fix separately. In a combined lock, an unrelated
routine change still has to wait for the young release. To isolate one
early fix, take its exact pair from the proposal and use the resulting
file as `--candidates` for both a fresh selection and its recheck. Keep
the other policies in the batch so an unexpected change stays visible.

```bash
jq -e --arg target example/client '
  [.resolution.requests[] | select(.name == $target and .before_cooldown)
   | {name, version: .to}] | select(length == 1)
' selection.json > incident-versions.json
```

#### Recheck the result

Put the planned script package names in `scripts.json` as a JSON
array. Include repeated execution on resident packages. Use `[]` only
when no scripts will run. Record this one plan on all targets.

```bash
jq --slurpfile scripts scripts.json 'map(.scripts = $scripts[0])' targets.json > review.json
safe audit relais campaign "${inputs[@]}" --policy review.json \
  --candidate /srv/isolated-candidate > checked.json
jq '{holds, constraint_issues, targets: [.targets[] | {name, reasons, recheck}]}' checked.json
```

For a Renovate comparison, keep the original selection output outside
the repository. Take the candidate manifest and lock from the same
revision of the bot's change. Run the same command with the extra file.

```bash
safe audit relais campaign "${inputs[@]}" --policy review.json \
  --candidate /srv/isolated-candidate --renovate-selection selection.json > bot-check.json
jq '{holds, renovate, targets: [.targets[] | {name, baseline, reasons,
    status: .recheck.status, recheck_reasons: .recheck.reasons}]}' bot-check.json
```

`renovate.selection_sha256` identifies the bytes supplied. `reproduced` means
the fresh selection matches that report, including the signed snapshot,
the installed project and the proposed resolver inputs. It can also
mean both selections made **no** request. `changed` adds the batch hold
`renovate_selection_changed` and removes any credit for an early update.
Repeat selection and lookup. `unavailable` means a hold already prevented
the comparison. A malformed file or a recheck supplied as a selection
is a command error. The saved document cannot supply a policy or authorize
a request.

Run lookup and recheck within the same six-hour snapshot lifetime.
An expired snapshot makes the comparison unavailable. A refreshed one
changes the digest even if the selected versions stay the same. If the
comparison reads `changed`, check the snapshot digest, the target order,
the candidate list and the `--pins` setting before repeating selection
and lookup. Keep the full reports private. The local recheck can name
other packages, including the actual name behind a lockfile alias.

Each target has a route (`pin` for a manifest edit, `range` for a direct
dependency within its range, `transitive`, or `no_request`). Compare
`selected` with `locked` and `occurrences`. `selected_version` means only
that every copy has that version. A different source or integrity can
still prevent the update. `changed_without_request` calls out a bot change
outside the proposal. `other_changes` counts added, changed and removed
lock entries outside the targets without printing their names.
`script_packages` counts the supplied script plan. Keep the actual review
of those scripts, the rest of the lock, CI and service checks separate.
This command runs neither Renovate nor a package manager.

The recheck repeats selection from trusted inputs. It never accepts a
prior report as a grant. Supply both the manifest and lock in the candidate
directory. A different pin, an unexpected manifest change, a new incompatible
parent constraint or an unverified artifact keeps the result open. A named
target without a proposal must keep its original occurrences. If it moves,
`unselected_target_changed` appears in its reasons and the batch's `holds`.
The same hold applies when a new requirement or conflict makes that
target incompatible, even if a different constraint was already unknown.
This includes a newly required target missing from both locks.
Relais also checks changed occurrences outside the target list and new
restrictions on unchanged copies. It follows each npm parent to its
visible copy. A nested version need not satisfy the root's constraint
on a different copy. Composer requirements and conflicts apply to the
locked name. An existing gap on an unchanged copy does not stop another
fix. Three batch holds distinguish the outcomes.

* `unnamed_constraint_mismatch` means a supported requirement excludes
  the version, or a supported conflict includes it.
* `unnamed_constraint_unverified` means the relationship cannot be
  established, for example when a new range is unsupported.
* `unnamed_required_missing` means a required edge has newly lost its
  target. A removed requirement or an already missing, unchanged one
  does not count. An absent optional dependency or peer is not evidence
  of a missing required npm package. Composer platform requirements and
  names supplied by a provider or replacement are not missing entries.

These holds remove readiness and early age credit across the candidate.
Existing blocks stand. For each affected location, `constraint_issues`
gives a reason and a one-based `entry` in the sorted candidate lock.
For a missing package, `entry` names the parent (zero for the project)
and `section` identifies where to inspect its requirements. List those
positions locally using the same lock as the recheck. Keep this output
private, since it can include names outside the campaign.

```bash
jq -r '.packages | keys[] | select(. != "")' package-lock.json | nl -ba
jq -r '["packages", "packages-dev"][] as $s |
  .[$s][]? | "\($s)/\(.name | ascii_downcase)"' composer.lock | LC_ALL=C sort | nl -ba
```

Regenerate stale locks with the real resolver and repeat the recheck.
A resolver may accept a peer conflict or a range outside the supported
grammar. Changing the affected copy still requires fresh evidence for
early credit. If the hold persists, keep the ordinary guarded workflow.
The resolver remains responsible for the complete solution, including
virtual and platform requirements.
The report grants no exception and adds no install prompt. Inspect
`recheck.target`, `changes`, `script_reviews` and `coverage_gaps`. Each
security policy applies only to its own change. A mixed comparison always
retains `partial_graph_scope`. Keep the usual install gate, CI, review
and smoke checks. Only the service verification step can close a response.

### Compare public distributions in a mixed Composer project

Use `compare` when local dependencies, metapackages or incomplete public
coverage prevent a full deployment inventory. Keep both original locks,
including local packages. Run the comparison on a stable checkout with
its existing `vendor/` tree. Provide the separately pinned public key,
the [extended signed observation](#include-composer-advisories) and the
staged archives in a private directory. No Composer command runs.

```bash
safe audit capabilities --json | jq -e '.capabilities["relais.compare"]'
safe audit relais compare --project /srv/current --policy selection.json \
  --archives archives --bundle snapshot.dsse.json --trust /etc/sas/public.pem
safe audit relais compare --project /srv/current --policy proposal.json \
  --head candidate.lock --archives archives \
  --bundle snapshot.dsse.json --trust /etc/sas/public.pem
```

Before resolution, use a [selection policy](#select-before-resolution)
with the exact installed name and version. Leave `to` out to see all
observed replacements. For each candidate inspect `status`, `reasons`
and `normal_age_at`. Even a `needs_delta` result requires a real
candidate lock. For a live mirror use `--feed` with `--watch` in place of
`--bundle`. A snapshot taken before disclosure needs a fresh collection.

With `--head`, provide the real execution plan in `scripts`. A lock-only
resolution disabling scripts and plugins can use `[]`. Review a subsequent
build separately with the root package and any plugins or packages that
will execute, including resident ones. A routine batch may omit the
target. Check `changes[].release_age_due_at` for every changed dependency.
A young companion still has its own age requirement.

Read each result at its stated scope.

- `locked_occurrences` and `uncovered_occurrences` count entries in the
  installed and proposed locks, in that order. Before resolution both
  counts refer to the installed lock. Uncovered names stay subject to
  the local blocklist. The comparison never creates a public watch.
- `measured_packages` lists installed distributions with matching lock,
  Composer installation record, source, archive digests and regular file
  contents. The ZIP reader checks names and sizes, streams file contents
  without extracting them and rejects missing, additional or altered files.
  Symlinks and special files in the measured tree prevent a match.
  Limits include 32 MiB per archive, 128 MiB expanded and 10,000 ZIP entries.
  `unmeasured_packages` gives the name, locked version and reason for
  each watched installation that could not be verified. For example, a
  missing development dependency or a locally patched file leaves the
  other measured packages available. `unmeasured_source_installs` also
  lists source checkouts. Only verified copies receive an exposure label.
  An ambiguous shared inventory invalidates the whole measurement. A
  local block on a name in either readable lock stays visible even
  when the other lock, the observation or the archives are unavailable.
- `package_exposure` describes the measured target alone. `affected`
  records a matching advisory or alias. `not_affected` requires complete
  advisory readings and a known advisory on that package in the same
  signed observation. An unknown advisory stays `unverified`.
  `advisory_change` separates fixed, remaining and introduced identifiers
  for comparable version changes. A retained advisory on a different
  package never counts as a new finding for this update.
- `status` stays `incomplete` or `blocked`, `state` stays `open` and
  `authority` stays `none`. Inspect `coverage_gaps` even when the command
  succeeds. A match for one package cannot clear the project, verify the
  running service, change the cooldown or approve execution. A
  [trusted response record](#measure-time-to-protection) can supply an
  independent mitigation and measured prompt counts. Use the full
  [deployment checks](#confirm-the-result) to close a response.

### Check the proposed delta

```bash
safe audit relais plan --project /srv/current --baseline deployed.json \
  --policy policy.json --head /srv/candidate/package-lock.json \
  --bundle snapshot.dsse.json --trust /etc/sas/public.pem
```

| Tier | Start and objective |
| --- | --- |
| `routine` | Apply release age to each changed package. The default on a fresh safe installation is three days. A seven-day maintenance profile applies only where configured. |
| `emergency` | Set `exposure_at` when exposure is identified. Verify the fix or mitigation in service within 72 hours. Act earlier whenever possible. |
| `immediate` | Prepare at advance notice. Act at actual public disclosure. A changed schedule never starts the response by itself. Recollect after disclosure. If the fix is unavailable, unverified or held, mitigate immediately and keep the fix open. |

Omit `to` and `--head` when no fix exists. A plan with no trusted bundle can
still report the response clock and mitigation. Use `enforce: true` to keep
age filtering for fixes. Project settings can lengthen the host's age
requirement and cannot disable an explicit host enforcement rule.

An early proposal applies only to the same affected package at the same
location with the named advisory removed across the proposed deployment.
Each other young release entering the deployment keeps its own wait.
Existing unrelated advisories on unchanged
bytes do not create a decision. List every package whose scripts would run,
including repeated execution. Use `scripts: []` only for a plan that executes
none. Review the resulting list together. Malware and local or signed blocks
apply across the graph. A Socket check explicitly skipped by both policies
is identified as such. Missing required evidence stays incomplete.

## Confirm the result

A successful process exit means a report was written. Inspect `status`,
`reasons`, `exception.reasons`, `prepared`, `mitigation` and `state`.
Right after disclosure a database may still lack the advisory. A report of
`advisory_not_observed` keeps the response open. Collect again when the
record is available. If the proposed version is still affected, keep
mitigation in place and look for another fix. A named predecessor can
be unaffected while another package carries the same advisory under an
alias. In that case `verify_other_exposure` recommends mitigation pending
a check of the deployment. A ready proposal leaves
the response open. Missing or expired evidence never changes the ordinary
local install path. Invalid arguments or unusable inputs to the verification
command return a nonzero exit.

For an in-service check retain the original baseline. Re-run the plan with
`--service /srv/live --smoke smoke.json`. Supply a trusted smoke result from
the deployment system. It must contain `schema_version` 1, `outcome` set to
`passed`, a UTC `verified_at` and `inventory` containing the exact output of
`relais inventory` for the tested deployment. The observer remeasures the
service tree and checks it against both the smoke result and the proposed
lockfile. A version entered in a policy cannot close the response.

Test the running service. A long-lived process may still use the old
module after the files on disk have changed. If that check fails, keep
the incident open. A smoke result with `outcome: "failed"` produces
`unverified_smoke_result` even with the expected inventory. Repeat the
test against the updated process and measure its installation again.

### Verify an in-place deployment

When the deployment overwrites the original tree, use `--deployment in-place`
on both calls. Supply the original trusted `--baseline`, `--head` and an
exact target. Keep the candidate lock, inventory and first plan in the
deployment system, outside the project and any writable package cache.
An actor who can replace the deployment records can misrepresent a rollout.
The scope digest detects mismatched records and grants no trust.

```bash
comparison=(--deployment in-place --project /srv/app --policy policy.json
  --baseline deployed.json --head candidate.lock --bundle snapshot.dsse.json
  --trust /etc/sas/public.pem)
safe audit relais plan "${comparison[@]}" > before.json
# After separate authorization, deployment and a passing service smoke test
jq --slurpfile before before.json \
  '. + {predeployment: $before[0].predeployment}' smoke.json > verified.json
safe audit relais plan "${comparison[@]}" --service /srv/app --smoke verified.json
```

Before updating, check the plan. A `ready` or `needs_review` result
includes `predeployment` and `baseline_retained_at`. Complete any script
review separately. The deployment system must keep the original
`predeployment` object and include it unchanged in the smoke result.
Its schema version 3 binds the absent npm locations to this deployment.
An older record cannot establish which optional packages were installed.
A later smoke test alone cannot establish what ran before deployment.

The local `relais/` cache holds only the original lock, once per digest,
in `<base_sha256>.lock`. Keep this directory private. Remove a backup
after every deployment using that digest has been verified. A deployment
system that keeps a separate copy can pass `--baseline-lock original.lock`
on both calls to avoid the cache, or on the second call to recover after
eviction. Relais checks the bytes against the original inventory. If the
first call reports `baseline_not_retained`, the comparison remains visible.
Fix the private cache or supply the backup and repeat before deployment.

For verification, keep the same host name, resolved project path, original
inventory, signer, candidate, incident and planned scripts. A changed scope
returns `predeployment_scope_mismatch`. Check the original records and
deployment location. The longer release age and any explicit enforcement
from either call apply. The `prepared` field can show that a release would
have to wait while `effective` confirms that it is already in service.
Recollect expired observations. Relais rechecks both locks and remeasures
the service. A missing record, earlier smoke test or subsequent drift keeps
the response open. Without `--deployment in-place` keep the original tree
available. Relais saves no backup in that mode.

### Measure time to protection

The `measurements` object reports elapsed seconds from the actual response
start. Missing observations stay null. Only the emergency tier has a
`protection_objective` with a 72-hour deadline. Immediate response has no
grace period. To add earlier actions, supply `--events events.json` from
the trusted deployment system. Bind it to the same incident with
`schema_version` 1, `base_sha256`, `ecosystem`, `name`, `from`,
`advisory` and `started_at`. The last field must match `timing.started_at`.

Include `first_action_at` when known. A verified mitigation requires both
`mitigation_verified_at` and `mitigation_evidence_sha256` plus the matching
nonempty evidence file via `--mitigation <file>`. The deployment system
attests to the outcome. Relais checks the digest and chronology. Optional
`operator_prompts` and `repeated_decisions` record observed counts from
that system. `observer_prompts` counts only the observer's own prompts.

`first_protection_seconds` is the earlier of verified mitigation and a fix
verified in service. `final_fix_seconds` stays null until service verification
succeeds. Run `bash tests/audit/sas_relais.sh` for a complete offline example
with synthetic artifacts, an independent signing step and a deployment that
changes after its smoke test.
