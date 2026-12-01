# Rendered Helm and Kustomize RBAC review workflow

K8S-1 uses the existing static Kubernetes v1.34 RBAC model, schema-4 frozen
access contract and preparation/inventory interfaces. This is a synthetic,
offline review workflow. It adds no authorization semantics, frozen contract
fields, report schema or runtime renderer to Soundcheck.

## Reviewed scope

- A self-contained Helm v3.17.3 chart, with no dependencies, produces a broad
  baseline and a scoped candidate for release `rbac-review` in namespace
  `platform` with Kubernetes capability version v1.34.0. A Kustomize v5.6.0
  overlay produces the scoped repair and negative controls from retained Helm
  baseline bytes. Exact source, renderer and output hashes are recorded beside
  the examples; a changed pin requires review.
- `rbac prepare --input-format yaml --rbac-only --namespace platform` selects
  every chart/overlay RBAC object and records excluded workload objects. An
  explicit inventory plan combines each prepared output with a separately
  supplied, byte-pinned `ops` Role and RoleBinding. That supplemental source is
  never inferred from a chart. The assembled snapshot and both receipts are
  retained for baseline and valid candidate.
- Reuse the already reviewed synthetic
  `bench/kubernetes-rbac/workflows/authoring/contract.json` unchanged. It
  freezes two exact identities/group lists, required named ConfigMap `get` in
  `team-a` and `team-b`, forbidden other names/namespaces, and the two narrow
  change scopes. The chart and overlay cannot alter this contract. Preservation
  covers the whole selected six-verb ConfigMaps/Secrets domain for both frozen
  identities outside those scopes.
- The follow-up trusted CI example will render candidate source with pinned tools, assemble
  the complete explicit inventory, and calls the existing approved-base repair
  gate on one fixed snapshot path. The reviewed workflow and verifier source,
  tool archives, context, supplemental policy selection, contract path and
  snapshot path are protected; candidate chart/overlay bytes are review input.
  The gate's baseline and contract come from the PR base commit. Since those
  blobs must pre-exist, activation requires a later protected-base
  change after the baseline is merged. Required checks, fresh-base reruns and
  separate contract approval remain repository controls, not properties of the
  template.

## Acceptance

Retained bytes and receipts reproduce on the pinned renderers. The baseline
violates a forbidden grant; scoped Helm and Kustomize candidates prove the
contract and repair preservation. A lost `team-b` binding violates required
access. A leftover ClusterRoleBinding violates forbidden access even though
namespaced bindings are repaired. A binding with a missing role reference
rejects during preparation. An unsupported future RBAC API version also rejects
at preparation without publishing output. Removing the supplemental operator binding can
pass the access contract but fails repair preservation. The runner checks exact
exit statuses and expected clause/stage names without pinning solver-selected
witness values. The full regression suite and a clean-worktree check pass for
each commit; renderer and source observations are independent of Soundcheck's
lowering.

This example asserts an explicitly supplied complete desired RBAC inventory;
it cannot prove live-cluster completeness, chart installation, arbitrary
workload behavior or the presence of actual identity attributes. Omitted live
bindings can grant access even when a rendered chart does not mention them.
