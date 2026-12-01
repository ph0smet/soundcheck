# Same-name RBAC binding replacement: approved K8S-3 slice

K8S-3 scope record, 2026-12-01. Sourav's roadmap asks for one
evidence-driven privilege/transition increment, not every candidate at once.
Sourav approved this bounded schema-3 replacement on 2026-12-01 after review
of the independent Kubernetes `roleRef` constraint and the concrete proposal.
The [prior retirement scope](2026-11-rbac-retirement-migrations.md) excluded
same-name re-creation; this record is the accepted extension, not a change to
schemas 1–2 or access contracts 1–10. K8S-1's rendered workflow is a separate
delivery; the independent need is immutable binding `roleRef` in Kubernetes
v1.34.0.

## Target basis and chosen operation

Kubernetes v1.34.0 [RoleBinding and ClusterRoleBinding update validation](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/rbac/validation/validation.go)
rejects a changed `roleRef`; the [RoleBinding](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/registry/rbac/rolebinding/strategy.go)
and [ClusterRoleBinding](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/registry/rbac/clusterrolebinding/strategy.go)
registry strategies invoke that validation. A same-name binding with a new
`roleRef` must therefore be deleted and created as a new object. Existing
Soundcheck schema 2 rejects all repeated targets and cannot derive a final
object for a deletion target present in the final inventory.

## Approved schema-3 boundary

- Allow at most one **adjacent** `delete-existing` then `create` pair for the
  exact same RoleBinding or ClusterRoleBinding name/namespace, with a changed
  `roleRef`. All other step targets remain distinct and all existing 1–16 step,
  actor, complete inventory and strict metadata limits remain. A direct
  `update-existing` changing `roleRef`, nonadjacent reuse, multiple pairs,
  Role/ClusterRole reuse and no-op same-name recreation fail closed.
- Derive S0 from the reviewed baseline, S1 by complete visible removal of the
  old binding, and S2 by inserting exactly the final candidate binding. No
  candidate-controlled intermediate object is introduced. Authorize the
  deletion from S0 with its named `delete` grant. Authorize the creation from
  S1 with `create` plus bind or full native policy coverage, as current
  `Policy_change.authorize` requires. Recompute the actor's permissions after
  deletion; the old binding cannot authorize its own replacement.
- Keep schema-2 selected-clause invariants at S0 and every resulting state.
  Require schema 3 to name at least one existing `must_allow` clause as an
  invariant for this replacement, so any claim about retained required access
  covers the gap state explicitly. Other final requirements remain final-only
  unless separately selected. Preserve the original modeled Allow/NoOpinion
  decisions outside frozen change scope after every step, as before.
- Keep access contracts 1–10 and sequence schemas 1–2, identities and outcomes
  unchanged. Add sequence contract/report/evidence schema 3 and a `-v3`
  assurance profile; CLI/MCP/Action continue to take the frozen plan from the
  trusted source and candidate snapshot only. No atomic rollout, UID
  continuity, admission, concurrency, controller, patch/apply or live cluster
  guarantee is inferred.

## Independently justified acceptance

Freeze a native v1.34.0 reference fixture before comparing Soundcheck. The
reference should apply the deletion and creation against independently
constructed state snapshots, run the production RBAC authorizer for each
prerequisite at its preceding state, and use Kubernetes generic-store deletion
behavior as source/runtime evidence of complete removal. Replay selected
access and out-of-scope witnesses against the pinned native authorizer.

Required controls: a valid replacement with a separate backup grant retaining
the chosen required ConfigMap read; removing the backup fails the invariant at
S1; missing named delete fails step 1; missing create/bind or self-revoked actor
authority fails step 2; unresolved replacement role is unknown; direct
`roleRef` update and nonadjacent/multiple repeated targets reject. Check the
exact report/evidence provenance, old schema-1/2 repeat rejection, adapters,
full regressions, native conformance and every clean-commit gate.

## Native reference toolchain

The local reference toolchain is the official
[Go 1.27.3 macOS ARM64 archive](https://go.dev/dl/go1.27.3.darwin-arm64.tar.gz),
SHA-256 `dd3908cf20959d798c1e06ebe5b72213f0505ce01373b40ce3110975a6cd99c2`
as published on [go.dev/dl](https://go.dev/dl/). Its extracted `go version`
is `go1.27.3 darwin/arm64`; the archive is staged under `/private/tmp`, not
installed into the system or committed. The reference oracle remains pinned
to Kubernetes v1.34.0 and its existing Go module checksums. Record native
module provenance and exact fixture hashes in the acceptance evidence.

## Acceptance evidence

The independently declared fixture decisions, state checks and rejection
controls live in `bench/kubernetes-rbac/conformance/run_policy_retirement.py`.
`bench/kubernetes-rbac/policy-retirement/inputs.json` freezes the exact bytes
and SHA-256 of all 340 prepared artifacts before native or Soundcheck execution;
the inventory file itself has SHA-256
`9c627195018ce33a98bf9270ecef5001840c9115142f5149a0ad1ea071c1f038`.
The pinned upstream source inventory has SHA-256
`14a437634ff2c54a0756a34ebc557ecab82bd53c481e60b169374da1d9149660`.
The existing `go.mod` and `go.sum` SHA-256 values are respectively
`03de9a7f6820e80becdbb28622e849239f4ef79c93486ded81789a2121149277`
and `57c837ec523cfebd5e4b6a40494cdd957df2bfa6b33badfefd4ea7e2fed00669`.
The reference module is `k8s.io/kubernetes@v1.34.0`, sum
`h1:NvUrwPAVB4W3mSOpJ/RtNGHWWYyUP/xPaX5rUSpzA0w=`, GoMod sum
`h1:iu+FhII+Oc/1gGWLJcer6wpyih441aNFHl7Pvm8yPto=`. The pinned source
inventory includes RBAC binding strategies, roleRef validation, RBAC
authorization and generic store deletion.

After freezing that corpus and before any production comparison, Go module
verification, the Go oracle unit tests, and the native-only campaign passed. The
native-only receipt reports 56 cases, 38 rejected boundaries, 97 planned
steps, 81 native state checks and no failures; seven cases and nine rejection
controls exercise schema 3. The native fixture performs an actual generic
store DELETE request and a subsequent CREATE guard against its own fully
materialized gap state. It remains conditional fixture persistence rather than
a live API-server rollout.

The subsequent native-to-Soundcheck production comparison passed against the
same frozen corpus: 56 native and 56 model cases, 38 native and 38 model
boundary controls, 97 native steps, 81 native state checks, nine witness
replays and 18 native witness checks, with zero failures. The receipt records
unchanged input and executable bytes and verified native linkage. All seven
schema-3 cases, including the binding gap failure, matched their independent
native and frozen expectations. The complete RBAC conformance campaign and
clean committed regression gates are separate acceptance checks.

## Owner decision

**Approved by Sourav on 2026-12-01:** one schema-3 adjacent
`delete-existing` → `create` pair for the same RoleBinding or
ClusterRoleBinding with changed `roleRef`, and at least one named existing
`must_allow` clause enforced at S0, the gap S1 and every later state.
Other repeated targets, multiple actors, impersonation and policy patch/apply
remain outside this approval.
