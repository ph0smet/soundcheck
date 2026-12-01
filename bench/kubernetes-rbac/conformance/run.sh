#!/usr/bin/env bash
set -euo pipefail

soundcheck_script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
soundcheck_repo_root="$(cd "$soundcheck_script_dir/../../.." && pwd)"
soundcheck_go="${GO:-go}"
soundcheck_z3="${Z3:-z3}"
soundcheck_python="${PYTHON:-python3}"

if [[ $# -ne 0 ]]; then
  printf '%s\n' 'Usage: bash bench/kubernetes-rbac/conformance/run.sh' \
    'Optional executable overrides: GO, Z3, PYTHON.' \
    'Runs the pinned upstream comparison; missing tools fail, never skip.' >&2
  exit 2
fi

cd "$soundcheck_repo_root"
for soundcheck_command in "$soundcheck_go" "$soundcheck_z3" "$soundcheck_python" opam; do
  if ! command -v "$soundcheck_command" >/dev/null 2>&1; then
    printf 'Required conformance command is missing: %s\n' "$soundcheck_command" >&2
    exit 1
  fi
done
eval "$(opam env)"
if ! command -v dune >/dev/null 2>&1; then
  printf '%s\n' 'Required conformance command is missing: dune' >&2
  exit 1
fi
soundcheck_build_dir="$soundcheck_repo_root/_build/rbac-conformance"
mkdir -p "$soundcheck_build_dir"

# Use only the caller's Go toolchain. Module downloads are explicit work of this
# conformance command, never part of dune test or the shipped verifier runtime.
export GOTOOLCHAIN=local
export GOWORK=off
export CGO_ENABLED=0
"$soundcheck_go" version
"$soundcheck_z3" -version
"$soundcheck_go" -C "$soundcheck_script_dir/oracle" mod download
"$soundcheck_go" -C "$soundcheck_script_dir/oracle" mod verify
"$soundcheck_go" -C "$soundcheck_script_dir/oracle" test -mod=readonly -count=1 ./...
"$soundcheck_go" -C "$soundcheck_script_dir/oracle" build -mod=readonly -trimpath \
  -o "$soundcheck_build_dir/reference-oracle" .
"$soundcheck_go" -C "$soundcheck_script_dir/oracle" list -mod=readonly -m -json all \
  > "$soundcheck_build_dir/modules.jsonl"
"$soundcheck_go" -C "$soundcheck_script_dir/oracle" mod download -json k8s.io/kubernetes@v1.34.0 \
  > "$soundcheck_build_dir/kubernetes-module.json"
"$soundcheck_go" version -m "$soundcheck_build_dir/reference-oracle" \
  > "$soundcheck_build_dir/reference-build.txt"

"$soundcheck_python" "$soundcheck_script_dir/test_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_preparation_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_read_access_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_write_access_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_nonresource_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_aggregation_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_resources_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_collection_writes_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_subresources_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_apply_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_coverage_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_bootstrap_packs_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_controller_apis_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_policy_changes_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_policy_sequences_runner.py"
"$soundcheck_python" "$soundcheck_script_dir/test_policy_retirement_runner.py"
dune build bench/kubernetes-rbac/model_oracle.exe bench/kubernetes-rbac/policy_change_oracle.exe cli/main.exe

# Separate frozen operations check native write/bind/escalate/full-policy
# prerequisites. The deterministic adapter never substitutes for nested SMT.
"$soundcheck_python" "$soundcheck_script_dir/run_policy_changes.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/policy_change_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --z3 "$soundcheck_z3" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --output "$soundcheck_build_dir/policy-changes/results.json"

# Schema-2 ordinary deletes and the schema-3 same-name binding replacement use
# the generic storage delete path; selected access clauses are independently
# replayed at S0 and every derived state.
"$soundcheck_python" "$soundcheck_script_dir/run_policy_retirement.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --z3 "$soundcheck_z3" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --output "$soundcheck_build_dir/policy-retirement/results.json"

# Frozen operation order advances native fixture state after every accepted
# write. Final access and every original-baseline preservation prefix are
# checked separately; the sequence caller never supplies intermediate objects.
"$soundcheck_python" "$soundcheck_script_dir/run_policy_sequences.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --z3 "$soundcheck_z3" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --output "$soundcheck_build_dir/policy-sequences/results.json"

# Explicit bootstrap assumptions retain native policy and every contributor;
# selection and receipts do not establish installed state or completeness.
"$soundcheck_python" "$soundcheck_script_dir/run_bootstrap_packs.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --output "$soundcheck_build_dir/bootstrap-packs/results.json"

# V10 adds a fixed set of cluster controller APIs. Exercise native REST routes,
# review caller/body boundaries, request decisions and frozen preservation.
"$soundcheck_python" "$soundcheck_script_dir/run_controller_apis.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/controller-apis/results.json"

# V9 expands the reviewed static request catalogue, canonical nonresource URLs,
# frozen custom-resource scopes and conditional PUT prerequisites. Keep its
# input inventory and counters separate from every historical suite.
"$soundcheck_python" "$soundcheck_script_dir/run_coverage.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/coverage/results.json"

# Exercise compound authorization first, with actual native PATCH/store branch
# selection. All legacy suites below retain their separate counts and domains.
"$soundcheck_python" "$soundcheck_script_dir/run_apply.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/apply/results.json"

"$soundcheck_python" "$soundcheck_script_dir/run.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/results.json"

# Keep preparation evidence separate: the original matrix and witness counts
# retain their meaning, while this suite binds original and prepared bytes.
"$soundcheck_python" "$soundcheck_script_dir/run_preparation.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/preparation/results.json"

# Broader preparation must agree with decoding the original manifests through
# Kubernetes, not merely with re-reading Soundcheck's normalized output.
"$soundcheck_python" "$soundcheck_script_dir/run_manifests.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/manifests/results.json"

# Explicit multi-source assembly is checked against the native source union,
# including regenerated bootstrap policy and independently frozen identities.
"$soundcheck_python" "$soundcheck_script_dir/run_inventory.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/inventory/results.json"

# Contract v2 and the raw URL-to-attribute boundary have their own fixture
# inventory and counters; legacy named-get/preparation results stay unchanged.
"$soundcheck_python" "$soundcheck_script_dir/run_read_access.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/read-access/results.json"

# V3 extends only the named write request domain; it must not broaden old
# contract semantics or change the independent counters above.
"$soundcheck_python" "$soundcheck_script_dir/run_write_access.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/write-access/results.json"

# V4 changes contract expressiveness, retaining the v3 authorization domain.
"$soundcheck_python" "$soundcheck_script_dir/run_scopes.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/scopes/results.json"

# URL rules coexist with resource rules without expanding the request domain.
# Native URL controls distinguish resource preservation from full-policy equality.
"$soundcheck_python" "$soundcheck_script_dir/run_nonresource.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/nonresource/results.json"

# Aggregate snapshots must already agree with fixed selector dependencies.
# An independent sentinel-seeded native controller experiment exercises the
# target's actual label matching/copying before request and repair checks.
"$soundcheck_python" "$soundcheck_script_dir/run_aggregation.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/aggregation/results.json"

# V5 explicitly expands the frozen request catalogue. Check group/resource pairs,
# Node scope, raw URL attributes and preservation across all eight resources.
"$soundcheck_python" "$soundcheck_script_dir/run_resources.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/resources/results.json"

# V6 adds only empty-name create/deletecollection over the same catalogue.
# Compare request-body/selector boundaries and preservation against native RBAC.
"$soundcheck_python" "$soundcheck_script_dir/run_collection_writes.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/collection-writes/results.json"

# V7 adds only the listed named subresource operations. Check parent names,
# exact group/subresource matching, per-operation domains and full preservation.
"$soundcheck_python" "$soundcheck_script_dir/run_subresources.py" \
  --reference "$soundcheck_build_dir/reference-oracle" \
  --model "$soundcheck_repo_root/_build/default/bench/kubernetes-rbac/model_oracle.exe" \
  --soundcheck "$soundcheck_repo_root/_build/default/cli/main.exe" \
  --module-metadata "$soundcheck_build_dir/kubernetes-module.json" \
  --z3 "$soundcheck_z3" \
  --output "$soundcheck_build_dir/subresources/results.json"
