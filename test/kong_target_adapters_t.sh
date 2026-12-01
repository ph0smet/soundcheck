#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 9 ]]; then
  echo 'Usage: kong_target_adapters_t.sh CLI CONTRACT SECURE UNSAFE SNI-CONTRACT SECURE-SNI UNSAFE-SNI ACL-CONTRACT ACL-CONFIG' >&2
  exit 2
fi
soundcheck_cli="$1"
soundcheck_contract="$2"
soundcheck_secure="$3"
soundcheck_unsafe="$4"
soundcheck_sni_contract="$5"
soundcheck_secure_sni="$6"
soundcheck_unsafe_sni="$7"
soundcheck_acl_contract="$8"
soundcheck_acl_config="$9"
soundcheck_temp="$(mktemp -d "${TMPDIR:-/tmp}/soundcheck-target-adapters.XXXXXX")"
trap 'rm -rf -- "$soundcheck_temp"' EXIT

expect_status() {
  local expected="$1" output="$2"; shift 2
  local actual=0
  "$@" > "$output" 2>"$soundcheck_temp/stderr" || actual=$?
  if [[ "$actual" -ne "$expected" ]]; then
    printf 'Expected exit %s, got %s from %s\n' "$expected" "$actual" "$*" >&2
    cat "$soundcheck_temp/stderr" "$output" >&2
    exit 1
  fi
}

soundcheck_profile='kong-oss-3.9.5-traditional_compatible-http-v13'
expect_status 0 "$soundcheck_temp/proved.json" "$soundcheck_cli" verify "$soundcheck_secure" \
  --contract "$soundcheck_contract" --format json --evidence-dir "$soundcheck_temp/evidence"
jq -e --arg profile "$soundcheck_profile" \
  '.result == "proved" and .assurance.profile == $profile and
   .frozen_spec.schema_version == 3 and
   (.frozen_spec.canonical | fromjson | .target.version) == "3.9.5"' \
  "$soundcheck_temp/proved.json" >/dev/null
jq -e --arg profile "$soundcheck_profile" '.assurance_profile.id == $profile' \
  "$soundcheck_temp/evidence/manifest.json" >/dev/null
jq -e --arg profile "$soundcheck_profile" \
  '.id == $profile and .version == 13 and
   .target == "Kong OSS 3.9.5 traditional_compatible HTTP routing"' \
  "$soundcheck_temp/evidence/assurance-profile.json" >/dev/null

expect_status 3 "$soundcheck_temp/violated.json" "$soundcheck_cli" verify "$soundcheck_unsafe" \
  --contract "$soundcheck_contract" --format json
jq -e --arg profile "$soundcheck_profile" \
  '.result == "violated" and .assurance.profile == $profile and
   (.counterexample.path | startswith("/admin"))' \
  "$soundcheck_temp/violated.json" >/dev/null
expect_status 2 "$soundcheck_temp/override.json" "$soundcheck_cli" verify "$soundcheck_secure" \
  --contract "$soundcheck_contract" --target-version 3.9.3 --format json
for flag in --target-version --router-flavor; do
  value=3.9.5
  [[ "$flag" == --router-flavor ]] && value=traditional_compatible
  expect_status 2 "$soundcheck_temp/unfrozen-verify.json" "$soundcheck_cli" verify \
    "$soundcheck_secure" --property no-anonymous-access --path-prefix /admin \
    "$flag" "$value" --format json
  grep -Fq -- "$flag is not supported without --contract" "$soundcheck_temp/stderr"
  expect_status 2 "$soundcheck_temp/unfrozen-compare.json" "$soundcheck_cli" compare \
    "$soundcheck_unsafe" "$soundcheck_secure" "$flag" "$value" --format json
  grep -Fq -- "$flag is not supported without --contract" "$soundcheck_temp/stderr"
done

expect_status 0 "$soundcheck_temp/profile.json" "$soundcheck_cli" profile kong \
  --contract "$soundcheck_contract" --format json
jq -e --arg profile "$soundcheck_profile" '.id == $profile' \
  "$soundcheck_temp/profile.json" >/dev/null
expect_status 2 "$soundcheck_temp/profile-override.json" "$soundcheck_cli" profile kong \
  --contract "$soundcheck_contract" --profile-version 11 --format json

expect_status 0 "$soundcheck_temp/repair.json" "$soundcheck_cli" compare \
  "$soundcheck_unsafe" "$soundcheck_secure" --contract "$soundcheck_contract" --format json
jq -e --arg profile "$soundcheck_profile" \
  '.result == "valid_repair" and .assurance_profile == $profile and
   .frozen_spec.target.router_flavor == "traditional_compatible"' \
  "$soundcheck_temp/repair.json" >/dev/null

jq -cn --rawfile config "$soundcheck_secure" \
  '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"verify",arguments:{config:$config}}}' |
  "$soundcheck_cli" mcp --contract "$soundcheck_contract" > "$soundcheck_temp/mcp.json"
jq -e --arg profile "$soundcheck_profile" \
  '.result.structuredContent.result == "proved" and
   .result.structuredContent.assurance.profile == $profile and
   (.result.structuredContent.frozen_spec.canonical | fromjson | .target.version) == "3.9.5"' \
  "$soundcheck_temp/mcp.json" >/dev/null
jq -cn --rawfile config "$soundcheck_secure" \
  '{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"verify",arguments:{config:$config,target_version:"3.9.3"}}}' |
  "$soundcheck_cli" mcp --contract "$soundcheck_contract" > "$soundcheck_temp/mcp-override.json"
jq -e '.result.isError == true' "$soundcheck_temp/mcp-override.json" >/dev/null

expect_status 0 "$soundcheck_temp/sni-proved.json" "$soundcheck_cli" verify \
  "$soundcheck_secure_sni" --contract "$soundcheck_sni_contract" --format json
jq -e --arg profile "$soundcheck_profile" \
  '.result == "proved" and .assurance.profile == $profile and
   (.frozen_spec.canonical | fromjson | .scope) ==
     {path_prefix:"/sni-edge-suffix",method:null,host:null,scheme:"https",sni:"a.example.com"}' \
  "$soundcheck_temp/sni-proved.json" >/dev/null
jq -cn --rawfile config "$soundcheck_secure_sni" \
  '{jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"verify",arguments:{config:$config}}}' |
  "$soundcheck_cli" mcp --contract "$soundcheck_sni_contract" > "$soundcheck_temp/sni-mcp.json"
jq -e '.result.structuredContent.result == "proved"' \
  "$soundcheck_temp/sni-mcp.json" >/dev/null

expect_status 3 "$soundcheck_temp/sni-repair.json" "$soundcheck_cli" compare \
  "$soundcheck_unsafe_sni" "$soundcheck_secure_sni" \
  --contract "$soundcheck_sni_contract" --format json
jq -e '.result == "out_of_scope_regression" and
       .witness.request.scheme == "https" and
       .witness.request.sni != "a.example.com"' \
  "$soundcheck_temp/sni-repair.json" >/dev/null

expect_status 0 "$soundcheck_temp/acl-proved.json" "$soundcheck_cli" verify \
  "$soundcheck_acl_config" --contract "$soundcheck_acl_contract" --format json
jq -e '.result == "proved" and .frozen_spec.schema_version == 3 and
       .assurance.profile ==
         "kong-oss-3.9.5-traditional_compatible-consumer-acl-v13"' \
  "$soundcheck_temp/acl-proved.json" >/dev/null
expect_status 0 "$soundcheck_temp/acl-profile.json" "$soundcheck_cli" profile kong \
  --contract "$soundcheck_acl_contract" --format json
jq -e '.id == "kong-oss-3.9.5-traditional_compatible-consumer-acl-v13"' \
  "$soundcheck_temp/acl-profile.json" >/dev/null

echo 'Kong schema-3 target CLI, MCP, comparison, profile, and evidence adapters passed'
