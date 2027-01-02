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
  printf '{"require":{"fixture/lib":"^1.0"}}\n' > "$version/composer.json"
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
  jq '{packages:[.packages[] + {"install-path":"../fixture/lib","installation-source":"dist"}],dev:true}' \
    "$version/composer.lock" > "$version/vendor/composer/installed.json"
  relais inventory --project "$version" --ecosystem composer > "$version.inventory"
done

# Package extensions can declare distinct case-sensitive aliases. Exercise
# both files through the CLI and retain the original bytes in the inventory.
cp -R 1.0.0 aliases
for file in composer.lock vendor/composer/installed.json; do
  jq '.packages[0].extra.laravel.aliases = {PDF:"Fixture", Pdf:"Fixture"}' "1.0.0/$file" > "aliases/$file"
done
relais inventory --project aliases --ecosystem composer > aliases.inventory
jq -e --slurpfile before 1.0.0.inventory \
  '.packages==1 and .manifest_sha256!=$before[0].manifest_sha256 and .lock_sha256!=$before[0].lock_sha256' aliases.inventory >/dev/null
echo "ok - Composer package aliases retain distinct names and measured bytes"

jq --slurpfile before 1.0.0/artifact.json --slurpfile after 1.1.0/artifact.json '
  (now - 2 | floor) as $at |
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
reject sas probe --watch draft.json
reject sas unavailable --watch draft.json
reject sas probe --watch watch.json --socket prefetch
reject sas unavailable --watch watch.json --input observation.json
reject sas collect --watch watch.json --packagist unknown
reject sas collect --watch draft.json --packagist advisories
reject sas supplement --watch watch.json --input observation.json --packagist advisories
sas unavailable --watch watch.json > interrupted.json 2> interrupted.log
grep -q 'measured 0 of 2' interrupted.log
jq -e 'all(.results[]; .artifact==null and .signals==null and .gap=="release_unavailable_or_unverified")' interrupted.json >/dev/null
sas sign --watch watch.json --input interrupted.json --key signing/private.pem > interrupted.signed
sas verify --bundle interrupted.signed --trust signing/public.pem | jq -e '.availability=="none" and .observed==0' >/dev/null
echo "ok - interrupted collection produces a signed gap offline and a local draft cannot trigger a probe"
(
  # shellcheck source=share/completions/safe.bash
  . "$ROOT/share/completions/safe.bash"
  COMP_WORDS=(safe audit sas pack --)
  COMP_CWORD=4
  _safe
  [[ ${COMPREPLY[*]} == "--watch --out-dir" ]]
)
if [[ $platform == linux/* ]]; then
  # Use a private destination. Only the running executable, generated
  # roots and approved list are needed in the absence of a local KEV cache.
  sas pack --watch watch.json --out-dir transfer > packed.json
  jq -e --arg platform "$platform" '
    .worker_platform==$platform and .target_platform==$platform and
    .requested==2 and .kev=="omitted" and (has("kev_fetched_at")|not) and
    .file==(.archive_sha256+".worker.tar")' packed.json >/dev/null
  worker="transfer/$(jq -r '.file' packed.json)"
  [[ $(sha256sum "$worker" | cut -d' ' -f1) == "$(jq -r '.archive_sha256' packed.json)" ]]
  [[ $(tar -tf "$worker") == $'bin/safe-audit\nbin/safe-roots\nwatch.json' ]]
  tar -xOf "$worker" bin/safe-audit | cmp - "$SAFE_TEST_CORE"
  tar -xOf "$worker" watch.json | jq -e --slurpfile approved watch.json '.==$approved[0]' >/dev/null
  sas pack --watch watch.json --out-dir transfer | cmp - packed.json
  reject sas pack --watch watch.json --out-dir transfer --key signing/private.pem
  reject sas pack --watch draft.json --out-dir transfer
  reject sas pack --watch watch.json --out-dir transfer --socket prefetch
  echo "ok - reproducible offline collector archive contains only approved public inputs and the running program"
fi
# Exercise the distributed watch shape with synthetic names and archives.
jq -e --arg platform "$platform" '
  select(.platform=="linux/amd64" and .public[0].name=="@openai/codex" and
    .public[0].priority and .public[1].name==.public[0].name and
    .public[1].npm_optional_of==.public[0].name and
    .public[1].npm_install_as=="@openai/codex-linux-x64") |
  .platform=$platform | .public[].name="launcher" |
  .public[1].npm_optional_of="launcher" | .public[1].npm_install_as="launcher-linux-x64"
' "$ROOT/docs/examples/sas/codex-linux-amd64.json" > tool-watch.json
jq --slurpfile watch tool-watch.json '
  def artifact($ver; $digit; $age): {
    ecosystem:"npm",name:"launcher",version:$ver,
    source:("https://registry.npmjs.org/launcher/-/launcher-"+$ver+".tgz"),
    integrity:("sha512-"+(($digit*64)|@base64)),sha256:($digit*64),published_at:((now-$age)|todateiso8601)
  };
  (.results[1].signals | .socket={status:"complete",reason:"",finding:"clear",reasons:[]}) as $signals |
  .ecosystem="npm" | .results=[
    {request:$watch[0].public[0],artifact:artifact("2.0.0";"a";300),gap:"",signals:$signals},
    {request:$watch[0].public[1],artifact:artifact("2.0.0-linux-x64";"b";120),gap:"",signals:$signals,
     npm_optional_version:"2.0.0-linux-x64"}
  ]' observation.json > tool.json
tool_sign=(--watch tool-watch.json --key signing/private.pem)
sas sign "${tool_sign[@]}" --input tool.json > tool.signed
sas sign "${tool_sign[@]}" --input tool.json --out-dir tool-results > tool-receipt.json
sas verify --feed tool-results --watch tool-watch.json --trust signing/public.pem | jq -e '
  .candidates[0].npm_group.checks=="complete" and .candidates[1].npm_install_as=="launcher-linux-x64"' >/dev/null
jq '.public[1].npm_install_as="other"' tool-watch.json > other-alias.json
reject sas verify --feed tool-results --watch other-alias.json --trust signing/public.pem
sas verify --bundle tool.signed --trust signing/public.pem | jq -e '
  .mode=="observer" and .availability=="all" and
  .candidates[1].npm_install_as=="launcher-linux-x64" and
  .candidates[0].npm_group.normal_age_at==.candidates[1].normal_age_at and
  .candidates[0].npm_group.normal_age_at>.candidates[0].normal_age_at and
  (.candidates[0].npm_group | .checks=="complete" and .coverage_complete and .observed==2)' >/dev/null
jq '.results[1].npm_optional_version="3.0.0"' tool.json > changed-pin.json
reject sas sign "${tool_sign[@]}" --input changed-pin.json
jq '.results[1]|=(.artifact=null|.signals=null|.gap="release_not_listed")' tool.json > late.json
sas sign "${tool_sign[@]}" --input late.json > late.signed
sas verify --bundle late.signed --trust signing/public.pem | jq -e '
  .availability=="partial" and .candidates[1].version=="2.0.0-linux-x64" and
  (.candidates[0].npm_group | .checks=="incomplete" and .observed==1 and (has("normal_age_at")|not))' >/dev/null
echo "ok - public npm aliases carry exact pins, missing packages and independent publication times"
mkdir -p tool/node_modules/launcher
printf '%s\n' '{"name":"launcher","version":"2.0.0"}' > tool/node_modules/launcher/package.json
local_tool=(--tool launcher@2.0.0 --node-modules tool/node_modules --trust signing/public.pem)
sas installed "${local_tool[@]}" --feed tool-results --watch tool-watch.json | jq -e '
  .mode=="observer" and .authority=="none" and .bytes=="not_checked" and
  .host_policy.cooldown_days==3 and [.members[].local_block]==[false,false] and
  .members[1].npm_optional_of=="launcher" and .npm_group.checks=="complete" and (.all_manifests_match|not) and
  [.members[].manifest]==["matches","missing"]' >/dev/null
mkdir -p tool/node_modules/launcher/node_modules/launcher-linux-x64
printf '%s\n' '{"name":"launcher","version":"2.0.0-linux-x64"}' > tool/node_modules/launcher/node_modules/launcher-linux-x64/package.json
sas installed "${local_tool[@]}" --bundle tool.signed | jq -e '
  .all_manifests_match and .members[1].install_as=="launcher-linux-x64" and
  .members[1].name=="launcher" and .members[1].manifest=="matches" and .bytes=="not_checked"' >/dev/null
sas installed "${local_tool[@]}" --bundle late.signed | jq -e '
  (.all_manifests_match|not) and .members[1].manifest=="no_archive" and
  (.members[1]|has("local_block")|not) and .npm_group.checks=="incomplete"' >/dev/null
reject sas installed "${local_tool[@]}" --feed tool-results --watch other-alias.json
reject sas installed "${local_tool[@]}" --bundle tool.signed --socket prefetch
echo "ok - offline manifest checks distinguish a missing payload from an unavailable archive"
sas supplement --watch watch.json --input observation.json > supplemented.json
jq -e --slurpfile first observation.json '. == $first[0]' supplemented.json >/dev/null
reject sas supplement --watch draft.json --input observation.json
jq '.public |= reverse' watch.json > other-watch.json
reject sas supplement --watch other-watch.json --input observation.json
reject sas supplement --watch watch.json --input observation.json --key signing/private.pem
reject sas supplement --watch watch.json --input observation.json --socket prefetch
jq '.unexpected=true' observation.json > malformed.json
reject sas supplement --watch watch.json --input malformed.json
echo "ok - offline supplement preserves complete evidence and rejects mismatched scope, key and quota requests"
reject sas sign --input observation.json --key signing/private.pem --watch draft.json
reject sas keygen --out signing
sas sign --input supplemented.json --key signing/private.pem --watch watch.json > snapshot.json
publish=(--key signing/private.pem --watch watch.json --out-dir results)
sas sign --input observation.json "${publish[@]}" > first.json
jq -e '.availability=="all" and .requested==2 and .observed==2' first.json >/dev/null
first_bundle="results/$(jq -r '.file' first.json)"
[[ $(sha256sum "$first_bundle" | cut -d' ' -f1) == "$(jq -r '.bundle_sha256' first.json)" ]]
# The origin gets a disclosure. A consumer keeps its original approved
# coordinates and still has to see the newer outage and its signed notice.
jq '(.started_at,.evaluated_at,.expires_at) |= (fromdateiso8601 + 1 | todateiso8601) |
  .results[1].request.disclosed_at=.started_at |
  .results[] |= (.artifact=null | .signals=null | .gap="registry_or_archive_unavailable")' observation.json > outage.json
jq --slurpfile o outage.json '.public[1].disclosed_at=$o[0].started_at' watch.json > notice.json
reject sas supplement --watch watch.json --input outage.json
reject sas sign --watch watch.json --key signing/private.pem --input outage.json
sas sign --input outage.json --watch notice.json --key signing/private.pem --out-dir results > second.json
jq -e '.availability=="none" and .requested==2 and .observed==0' second.json >/dev/null
sas verify --bundle "results/$(jq -r '.file' second.json)" --trust signing/public.pem | jq -e '.availability=="none"' >/dev/null
sas verify --bundle "$first_bundle" --trust signing/public.pem | jq -e '.availability=="all"' >/dev/null
echo "ok - signed outage reports retain the preceding observation"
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
campaign=("${base[@]}" "${trust[@]}" --archives archives)
printf '%s\n' '[{"name":"fixture/lib","version":"1.0.2"}]' > chosen-versions.json
relais campaign "${campaign[@]}" --policy response.json --candidates chosen-versions.json |
  jq -e '(has("resolution")|not) and .targets[0].unobserved_versions==["1.0.2"]' >/dev/null
relais campaign "${campaign[@]}" --policy response.json > choice.json
jq -e '.state=="open" and .authority=="none" and .observer_prompts==0 and
    .resolution.recheck_required and .resolution.requests[0].operand=="fixture/lib:1.1.0" and
    .targets[0].choice.expedited=="1.1.0" and .holds==[]' choice.json >/dev/null
reject relais campaign "${campaign[@]}" --policy response.json --candidate 1.1.0
jq '.+{scripts:[]}' response.json > resolved.json
relais campaign "${campaign[@]}" --policy resolved.json --candidate 1.1.0 |
  jq -e '.stage=="recheck" and .state=="open" and (has("resolution")|not) and
    .targets[0].recheck.target.status=="present" and .targets[0].recheck.status=="ready" and
    .targets[0].recheck.authority=="none"' >/dev/null
reject relais campaign "${campaign[@]}" --policy response.json --renovate-selection choice.json
relais campaign "${campaign[@]}" --policy resolved.json --candidate 1.1.0 --renovate-selection choice.json |
  jq -e --arg sha "$(sha256sum choice.json | cut -d' ' -f1)" '
    .renovate.selection=="reproduced" and .renovate.selection_sha256==$sha and
    .renovate.targets[0].result=="selected_version" and .renovate.script_packages==0 and
    .targets[0].recheck.status=="ready" and .authority=="none" and .observer_prompts==0' >/dev/null
jq '.resolution.requests[0].to="9.9.9"' choice.json > different.json
relais campaign "${campaign[@]}" --policy resolved.json --candidate 1.1.0 --renovate-selection different.json |
  jq -e '.renovate.selection=="changed" and (.holds|index("renovate_selection_changed"))!=null and
    .renovate.targets[0].selected=="1.1.0" and .targets[0].recheck.status=="incomplete"' >/dev/null
echo "ok - Renovate handoff compares an earlier selection without trusting it"
jq --slurpfile choice choice.json '.+{to:$choice[0].resolution.requests[0].to,scripts:[]}' response.json > policy.json
echo "ok - campaign selects before age filtering and rechecks the resolved project without a grant"
partial=(--project 1.0.0 --archives archives --policy policy.json)
reject relais compare "${partial[@]}" --service 1.1.0
reject relais compare "${partial[@]}" --baseline 1.0.0.inventory
reject relais compare "${partial[@]}" --mitigation watch.json
relais compare "${partial[@]}" "${trust[@]}" |
  jq -e '.state=="open" and .authority=="none" and .status=="incomplete" and
    .package_exposure=="unverified" and .measured_packages==[] and
    .unmeasured_packages==[] and .coverage_gaps==["packagist_observation_required"]' >/dev/null
echo "ok - partial comparison cannot use a legacy batch to rule out Composer exposure"
comparison=("${base[@]}" "${trust[@]}" --policy policy.json --head 1.1.0/composer.lock)
relais plan "${comparison[@]}" > gap.json
jq -e '.status=="incomplete" and (.reasons|index("missing_integrity")) and .mitigation.status=="recommended"' gap.json >/dev/null
relais plan "${comparison[@]}" --archives archives > plan.json
jq -e '.authority=="none" and .status=="ready" and .state=="open" and .observer_prompts==0 and .exception.status=="eligible" and .staged_occurrences==2' plan.json >/dev/null
echo "ok - early proposal after checking the actual staged archives, with no install authority"

# Only signed times rank a result. The host retains knowledge of an outage
# even if distribution later loses its file. A fresh publication recovers.
mirror=(--feed results --watch watch.json --trust signing/public.pem)
sas verify "${mirror[@]}" | jq -e '.availability=="none" and
  .snapshot.results[1].request.disclosed_at==.snapshot.started_at' >/dev/null
relais select "${base[@]}" "${mirror[@]}" --policy response.json |
  jq -e '.candidates==[] and (.reasons|index("missing_installed_release"))' >/dev/null
mv "results/$(jq -r '.file' second.json)" removed.dsse.json
reject sas verify "${mirror[@]}"
reject sas verify --feed results --watch notice.json --trust signing/public.pem
grep -Fq 'Sas mirror is older than its last local observation or conflicts with it' reason
relais plan "${base[@]}" "${mirror[@]}" --policy policy.json --head 1.1.0/composer.lock --archives archives |
  jq -e '.status=="incomplete" and .state=="open" and (.reasons|index("sas_mirror_rollback_or_conflict"))' >/dev/null
jq '(.started_at,.evaluated_at,.expires_at) |= (fromdateiso8601 + 2 | todateiso8601)' observation.json > fresh.json
sas sign --input fresh.json "${publish[@]}" > third.json
relais select "${base[@]}" "${mirror[@]}" --policy response.json |
  jq -e '.candidates[0].status=="needs_delta" and .authority=="none"' >/dev/null
relais plan "${base[@]}" "${mirror[@]}" --policy policy.json --head 1.1.0/composer.lock --archives archives |
  jq -e '.status=="ready" and .state=="open" and .observer_prompts==0' >/dev/null
echo "ok - a local mirror selects the latest report, rejects rollback and accepts fresh evidence"

# The dev-only package remains in both locks and in the signed observation.
# The service and the candidate are installed with Composer --no-dev.
printf 'development tool\n' > test.txt
sha="$(sha256sum test.txt | cut -d' ' -f1)"
legacy="$(sha1sum test.txt | cut -d' ' -f1)"
cp test.txt "archives/$sha.zip"
jq '.public += [{name:"fixture/tool",version:"2.0.0"}]' watch.json > production.watch
jq --arg sha "$sha" --arg legacy "$legacy" '
  .results += [(.results[1] | .request={name:"fixture/tool",version:"2.0.0"} |
    .artifact += (.request + {source:("https://api.github.com/repos/fixture/tool/zipball/"+$legacy),
                              sha256:$sha,integrity:("shasum:"+$legacy)}))]' observation.json > production.observation
sas sign --input production.observation --key signing/private.pem --watch production.watch > production.snapshot
rm signing/private.pem
for version in 1.0.0 1.1.0; do
  app="production-$version"
  cp -R "$version" "$app"
  jq --slurpfile obs production.observation '."packages-dev"=[
    ($obs[0].results[2].artifact | {name,version,"notification-url":"https://packagist.org/downloads/",
      extra:{laravel:{aliases:{PDF:"Fixture", Pdf:"Fixture"}}},
      dist:{type:"zip",url:.source,reference:(.source|split("/")|last),shasum:""}})]' "$version/composer.lock" > "$app/composer.lock"
  jq '.dev=false | ."dev-package-names"=[]' "$version/vendor/composer/installed.json" > "$app/vendor/composer/installed.json"
  reject relais inventory --project "$app" --ecosystem composer
  relais inventory --project "$app" --ecosystem composer --profile production > "$app.inventory"
  jq -e '.profile=="production" and .packages==1' "$app.inventory" >/dev/null
done
prod=(--project production-1.0.0 --baseline production-1.0.0.inventory --bundle production.snapshot --trust signing/public.pem)
relais select "${prod[@]}" --policy response.json > production.selection
jq -e '.candidates[0].status=="needs_delta"' production.selection >/dev/null
prod+=(--head production-1.1.0/composer.lock --archives archives --policy policy.json)
relais plan "${prod[@]}" > production.plan
jq -e '.status=="ready" and .staged_occurrences==3 and (.changes|length)==1' production.plan >/dev/null
jq '{schema_version:1,outcome:"passed",verified_at:(now|todateiso8601),inventory:.}' production-1.1.0.inventory > production.smoke
# A running process can still serve the old version after a file update.
jq '.outcome="failed"' production.smoke > failed.smoke
relais plan "${prod[@]}" --service production-1.1.0 --smoke failed.smoke > failed.live
jq -e '.status=="incomplete" and .state=="open" and (.reasons|index("unverified_smoke_result")) and
  (.measurements | has("final_fix_seconds") and .final_fix_seconds==null and
    has("first_protection_seconds") and .first_protection_seconds==null)' failed.live >/dev/null
relais plan "${prod[@]}" --service production-1.1.0 --smoke production.smoke > production.live
jq -e '.status=="effective" and .state=="closed" and .observer_prompts==0' production.live >/dev/null
jq '.packages[0]."installation-source"="source"' production-1.1.0/vendor/composer/installed.json > cloned.json
mv cloned.json production-1.1.0/vendor/composer/installed.json
relais plan "${prod[@]}" --service production-1.1.0 --smoke production.smoke > wrong-method.json
jq -e '.status=="incomplete" and .state=="open"' wrong-method.json >/dev/null
echo "ok - explicit Composer production inventory, full lock checks and verified service"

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
