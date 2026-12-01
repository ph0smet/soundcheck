#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 5 ]]; then
  echo 'Usage: kong_consumer_acl_adapters_t.sh CLI CONTRACT VALID INVERTED MISSING' >&2
  exit 2
fi
soundcheck_cli="$1"
soundcheck_contract="$2"
soundcheck_valid="$3"
soundcheck_inverted="$4"
soundcheck_missing="$5"
soundcheck_temp="$(mktemp -d "${TMPDIR:-/tmp}/soundcheck-acl-adapters.XXXXXX")"
trap 'rm -rf -- "$soundcheck_temp"' EXIT

expect_status() {
  local expected="$1" output="$2"; shift 2
  local actual=0
  "$@" > "$output" || actual=$?
  if [[ "$actual" -ne "$expected" ]]; then
    printf 'Expected exit %s, got %s from %s\n' "$expected" "$actual" "$*" >&2
    cat "$output" >&2
    exit 1
  fi
}

expect_status 0 "$soundcheck_temp/valid.json" "$soundcheck_cli" verify "$soundcheck_valid" \
  --contract "$soundcheck_contract" --format json --evidence-dir "$soundcheck_temp/evidence"
jq -e '.result == "proved" and .assurance.profile == "kong-consumer-acl-http-v12" and
       .frozen_spec.schema_version == 2 and .property == "consumer-acl-access"' \
  "$soundcheck_temp/valid.json" >/dev/null
jq -e '.assurance_profile.id == "kong-consumer-acl-http-v12"' \
  "$soundcheck_temp/evidence/manifest.json" >/dev/null
jq -e '.id == "kong-consumer-acl-http-v12" and .version == 12' \
  "$soundcheck_temp/evidence/assurance-profile.json" >/dev/null

expect_status 3 "$soundcheck_temp/inverted.json" "$soundcheck_cli" verify "$soundcheck_inverted" \
  --contract "$soundcheck_contract" --format json
jq -e '.result == "violated" and .clause.name == "unlisted-consumer-access-denied" and
       .counterexample.principal == "consumer:bob" and
       .counterexample.identity_groups == ["guests"]' \
  "$soundcheck_temp/inverted.json" >/dev/null
expect_status 4 "$soundcheck_temp/missing.json" "$soundcheck_cli" verify "$soundcheck_missing" \
  --contract "$soundcheck_contract" --format json
jq -e '.result == "unknown" and .assurance.status == "unsupported"' \
  "$soundcheck_temp/missing.json" >/dev/null

expect_status 0 "$soundcheck_temp/repair.json" "$soundcheck_cli" compare \
  "$soundcheck_missing" "$soundcheck_valid" --contract "$soundcheck_contract" --format json
jq -e '.result == "valid_repair" and .assurance_profile == "kong-consumer-acl-http-v12"' \
  "$soundcheck_temp/repair.json" >/dev/null
expect_status 3 "$soundcheck_temp/failed-repair.json" "$soundcheck_cli" compare \
  "$soundcheck_valid" "$soundcheck_inverted" --contract "$soundcheck_contract" --format json
jq -e '.result == "contract_failed" and .contract_result.counterexample.principal == "consumer:bob"' \
  "$soundcheck_temp/failed-repair.json" >/dev/null

"$soundcheck_cli" profile kong --format json > "$soundcheck_temp/v11-profile.json"
"$soundcheck_cli" profile kong --profile-version 12 --format json > "$soundcheck_temp/v12-profile.json"
jq -e '.id == "kong-traditional-http-v11" and .version == 11' \
  "$soundcheck_temp/v11-profile.json" >/dev/null
jq -e '.id == "kong-consumer-acl-http-v12" and .version == 12' \
  "$soundcheck_temp/v12-profile.json" >/dev/null

jq -cn --rawfile config "$soundcheck_valid" \
  '{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"verify",arguments:{config:$config}}}' |
  "$soundcheck_cli" mcp --contract "$soundcheck_contract" > "$soundcheck_temp/mcp.json"
jq -e '.result.structuredContent.result == "proved" and
       .result.structuredContent.assurance.profile == "kong-consumer-acl-http-v12"' \
  "$soundcheck_temp/mcp.json" >/dev/null
jq -cn --rawfile config "$soundcheck_valid" \
  '{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"verify",arguments:{config:$config,path_prefix:"/public"}}}' |
  "$soundcheck_cli" mcp --contract "$soundcheck_contract" > "$soundcheck_temp/mcp-override.json"
jq -e '.result.isError == true' "$soundcheck_temp/mcp-override.json" >/dev/null

echo 'Kong Consumer/ACL CLI, MCP, repair, profile, and evidence adapters passed'
