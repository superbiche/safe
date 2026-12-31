#!/usr/bin/env bash
# Exercise both installed CLI entry points with a local synthetic observation.
# No registry reads, package managers, real stores or terminal interaction.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
exec </dev/null
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/sas-core" || exit 1
layout="$(safe_test_default_layout "$ROOT")"
front="$(safe_test_front "$layout")"
go_bin="$(real_tool go)"
platform="$("$go_bin" env GOOS)/$("$go_bin" env GOARCH)"
mkdir "$SAFE_TEST_ROOT/response"
cd "$SAFE_TEST_ROOT/response"

sas() { "$front/safe" audit sas "$@"; }
relais() { "$front/safe-audit" relais "$@"; }
reject() {
  if "$@" > rejected.json 2> reason; then echo "not ok - accepted invalid evidence" >&2; exit 1; fi
  [[ ! -s rejected.json && -s reason ]]
}

jq -n --arg platform "$platform" '{
  schema_version:1,ecosystem:"composer",platform:$platform,
  public:[{name:"fixture/lib",version:"1.0.0"},{name:"fixture/lib",version:"1.1.0",priority:true}]
}' > watch.json

# Archive evidence is measured outside the candidate lock. Both locks have
# an empty dist.shasum, as is common in Packagist distributions.
mkdir archives
for version in 1.0.0 1.1.0; do
  mkdir -p "$version/vendor/composer" "$version/vendor/fixture/lib"
  printf '%s\n' "$version" > "$version/vendor/fixture/lib/fixture.txt"
  printf '{}\n' > "$version/composer.json"
  touch "$version/vendor/autoload.php" "$version/vendor/composer/autoload_real.php"
  src="$version/vendor/fixture/lib/fixture.txt"
  sha="$(sha256sum "$src" | cut -d' ' -f1)"
  legacy="$(sha1sum "$src" | cut -d' ' -f1)"
  cp "$src" "archives/$sha.zip"
  jq -n --arg version "$version" --arg digest "$sha" --arg legacy "$legacy" '{
    ecosystem:"composer",name:"fixture/lib",version:$version,
    source:("https://api.github.com/repos/fixture/lib/zipball/"+$legacy),
    integrity:("shasum:"+$legacy),sha256:$digest,published_at:((now-900)|todateiso8601)
  }' > "$version/artifact.json"
  jq '{packages:[{name,version,"notification-url":"https://packagist.org/downloads/",dist:{type:"zip",url:.source,reference:(.source|split("/")|last),shasum:""}}],"packages-dev":[]}' \
    "$version/artifact.json" > "$version/composer.lock"
  jq '{packages:[.packages[] + {"install-path":"../fixture/lib"}],dev:true}' \
    "$version/composer.lock" > "$version/vendor/composer/installed.json"
  relais inventory --project "$version" --ecosystem composer > "$version.inventory"
done

jq --slurpfile before 1.0.0/artifact.json --slurpfile after 1.1.0/artifact.json '
  (now | floor) as $at |
  . + {policy_version:"public-archive-v1",started_at:($at|todateiso8601),
    evaluated_at:($at|todateiso8601),expires_at:(($at+21600)|todateiso8601),
    results:[.public[] | (.version=="1.0.0") as $old | {
      request:.,artifact:(if $old then $before[0] else $after[0] end),gap:"",
      signals:{
        osv:{status:"complete",reason:"",advisories:(if $old then [{id:"DEMO-1",aliases:["DEMO-ALIAS"],severity:"high",malware:false}] else [] end)},
        grype:{status:"complete",reason:"",advisories:[]},
        socket:{status:"skipped",reason:"disabled in this profile",finding:"none",reasons:[]},
        blocklist:{status:"complete",reason:"",matched:false,reasons:[]}
      }
    }]} | del(.public)' watch.json > observation.json
relais watch --project 1.0.0 --ecosystem composer --head 1.1.0/composer.lock > draft.json
jq -e --slurpfile original watch.json '.requests==($original[0].public|map({name,version})) and (has("public")|not)' draft.json >/dev/null
jq 'del(.packages[0]["notification-url"])' 1.1.0/composer.lock > ambiguous.lock
reject relais watch --project 1.0.0 --ecosystem composer --head ambiguous.lock
echo "ok - local watch draft from both locks contains only the two exact public releases"
sas keygen --out signing > key-info.json
reject sas sign --input observation.json --key signing/private.pem --watch draft.json
reject sas keygen --out signing
sas sign --input observation.json --key signing/private.pem --watch watch.json > snapshot.json
publish=(--key signing/private.pem --watch watch.json --out-dir results)
sas sign --input observation.json "${publish[@]}" > first.json
jq -e '.availability=="all" and .requested==2 and .observed==2' first.json >/dev/null
first_bundle="results/$(jq -r '.file' first.json)"
[[ $(sha256sum "$first_bundle" | cut -d' ' -f1) == "$(jq -r '.bundle_sha256' first.json)" ]]
jq '.results[] |= (.artifact=null | .signals=null | .gap="registry_or_archive_unavailable")' observation.json > outage.json
sas sign --input outage.json "${publish[@]}" > second.json
jq -e '.availability=="none" and .requested==2 and .observed==0' second.json >/dev/null
sas verify --bundle "results/$(jq -r '.file' second.json)" --trust signing/public.pem | jq -e '.availability=="none"' >/dev/null
sas verify --bundle "$first_bundle" --trust signing/public.pem | jq -e '.availability=="all"' >/dev/null
echo "ok - signed outage reports retain the preceding observation"
rm signing/private.pem
trust=(--bundle snapshot.json --trust signing/public.pem)
sas verify "${trust[@]}" > verified.json
jq -e '.mode=="observer" and (.candidates|length)==2 and
  .candidates[0].checks=="findings" and .candidates[0].has_findings and
  .candidates[0].coverage_gaps==["socket:skipped"] and
  .candidates[1].checks=="incomplete" and (.candidates[1].has_findings|not)' verified.json >/dev/null
jq '.signatures[0].sig="AAAA"' snapshot.json > changed.json
reject sas verify --bundle changed.json --trust signing/public.pem
echo "ok - separate offline signing and verification, changed signature rejected"

jq '{name:"fixture/lib",ecosystem,tier:"immediate",advisory:"DEMO-ALIAS",from:"1.0.0",
     cooldown_days:7,disclosed_at:((.started_at|fromdateiso8601)-60|todateiso8601)}' observation.json > response.json
base=(--project 1.0.0 --baseline 1.0.0.inventory)
relais select "${base[@]}" "${trust[@]}" --policy response.json > selected.json
jq -e '.authority=="none" and .requires_archives and .candidates[0].before_cooldown and .candidates[0].status=="needs_delta"' selected.json >/dev/null
jq --slurpfile choice selected.json '.+{to:$choice[0].candidates[0].version,scripts:[]}' response.json > policy.json
comparison=("${base[@]}" "${trust[@]}" --policy policy.json --head 1.1.0/composer.lock)
relais plan "${comparison[@]}" > gap.json
jq -e '.status=="incomplete" and (.reasons|index("missing_integrity")) and .mitigation.status=="recommended"' gap.json >/dev/null
relais plan "${comparison[@]}" --archives archives > plan.json
jq -e '.authority=="none" and .status=="ready" and .state=="open" and .observer_prompts==0 and .exception.status=="eligible" and .staged_occurrences==2' plan.json >/dev/null
echo "ok - early proposal after checking the actual staged archives, with no install authority"

cp -R 1.0.0 active
inplace=(--project active --baseline 1.0.0.inventory "${trust[@]}" --policy policy.json --head 1.1.0/composer.lock --archives archives --deployment in-place)
relais plan "${inplace[@]}" > before.json
jq -e '.status=="ready" and .baseline_retained_at!=null and .predeployment.measured_at==.baseline_retained_at and
    (.predeployment | has("lock") | not)' before.json >/dev/null
jq '{schema_version:1,outcome:"passed",verified_at:(now|todateiso8601),inventory:.}' 1.1.0.inventory > smoke.json
service=("${comparison[@]}" --archives archives --service 1.1.0 --smoke smoke.json)
relais plan "${service[@]}" > live.json
jq -e '.status=="effective" and .state=="closed" and .measurements.final_fix_seconds>=60' live.json >/dev/null
cp -R 1.1.0/. active/
relais plan "${inplace[@]}" --service active --smoke smoke.json > no-receipt.json
jq -e '.state=="open" and (.reasons|index("missing_predeployment_measurement"))' no-receipt.json >/dev/null
jq --slurpfile before before.json '.+{predeployment:$before[0].predeployment}' smoke.json > in-place-smoke.json
relais plan "${inplace[@]}" --service active --smoke in-place-smoke.json > after.json
jq -e --slurpfile before before.json '.status=="effective" and .state=="closed" and .baseline=="retained" and
    .baseline_retained_at==$before[0].baseline_retained_at and .base_sha256==$before[0].base_sha256' after.json >/dev/null
echo "ok - measured before deployment, verified on the same path after the update"
printf 'drift\n' >> 1.1.0/vendor/fixture/lib/fixture.txt
relais plan "${service[@]}" > drift.json
jq -e '.status=="incomplete" and .state=="open" and .measurements.final_fix_seconds==null and
    (.reasons|index("service_inventory_mismatch"))' drift.json >/dev/null
echo "ok - the service must still match the exact tested installation"
