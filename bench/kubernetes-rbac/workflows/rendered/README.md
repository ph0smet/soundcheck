# Review rendered Helm and Kustomize RBAC

This is a synthetic, offline Helm → Kustomize → Soundcheck review workflow for
the existing Kubernetes v1.34 static RBAC model. Rendering never happens inside
Soundcheck. The examples are complete **desired RBAC snapshots by assumption**;
they are not observed cluster inventories or deployable installation tests.

## Freeze intent and input context

The already reviewed [schema-4 contract](../authoring/contract.json) is reused
byte-for-byte. Its raw SHA-256 is
`680bc1b5da797c50b196c8e32c96598eb3d8c255b436065465e92bcd1f50ade2`;
its normalized identity is
`afb1b0805f445c27bf152342b432afad00443df4845f1f7dc99370817ebdfb5d`.
It asserts the following independently supplied request intent:

| Identity | Exact assumed groups | Reviewed need |
| --- | --- | --- |
| `system:serviceaccount:platform:config-reader` | `system:authenticated`, `system:serviceaccounts`, `system:serviceaccounts:platform` | `get` the `settings` ConfigMap in `team-a` and `team-b`; no other ConfigMap `get` grant |
| `operator` | `operators`, `system:authenticated` | Preserve existing modeled decisions, including `get ops/configmaps/status` |

Only removal of the workload's ConfigMap `get` grant for other names in the two
reviewed namespaces or any name in other namespaces is in `change_scope`. The
comparison preserves every other decision for both identities over the selected
six-verb ConfigMaps/Secrets profile. The exact groups and complete inventory are
trusted assumptions, not facts derived from the chart or Soundcheck.

The [pins](pins.json) record every chart file, Kustomize file, supplemental source,
rendered output, normalized snapshot, receipt and inventory plan by exact
SHA-256. Helm **v3.17.3** renders release `rbac-review` in namespace `platform`
with Kubernetes capability v1.34.0 and RBAC API v1; the chart has no
dependencies. The Kustomize path uses **kubectl v1.33.1**, embedding Kustomize
**v5.6.0**. The manifest also records the official macOS/Linux Helm archive
hashes and the Linux kubectl hash. Those bytes identify this bounded example;
the source labels and hashes do not authenticate an actual cluster. The upstream
Helm [template](https://docs.helm.sh/docs/v3/helm/helm_template/) and Kubernetes
[Kustomize](https://v1-33.docs.kubernetes.io/docs/tasks/manage-kubernetes-objects/kustomization/)
commands justify the renderer invocation.

## Reproduce the review

From the repository root, after building Soundcheck with `eval $(opam env)` and
`dune build cli/main.exe`, run the offline acceptance driver with the pinned
renderers on `PATH` (or pass their executable paths):

```sh
python3 bench/kubernetes-rbac/workflows/rendered/run.py \
  --helm /path/to/helm-v3.17.3 \
  --kubectl /path/to/kubectl-v1.33.1
```

The driver checks tool versions and all pins, regenerates each Helm/Kustomize
output and compares exact bytes, runs `rbac check-contract`, `prepare`,
`inventory`, `inspect`, `coverage`, `verify` and `compare`, and checks the
expected stage and clause for every negative control. It uses temporary output
paths and never overwrites the retained artifacts. A control missing a role
reference must fail at **prepare** with exit `2`, without publishing a snapshot
or receipt. It does not quietly drop an unsupported document.

The two [Helm renderings](chart/) are retained as
[baseline](kustomize/base/helm-baseline.yaml) and [scoped candidate](rendered/helm-scoped.yaml).
The [valid Kustomize overlay](kustomize/valid/) starts from the exact baseline
Helm bytes, narrows the ClusterRole and replaces the ClusterRoleBinding with
two RoleBindings. Separate overlays retain the cluster binding, lose one needed
RoleBinding, introduce an unresolved role reference or add an unsupported RBAC
API version. Both renderers emit a
ServiceAccount and ConfigMap; `prepare --rbac-only` accounts for their exclusion
without claiming to check those objects' workload behavior.

The retained [prepared snapshots](prepared/) and [schema-2 preparation
receipts](receipts/) bind original rendered bytes and the two excluded objects.
Three explicit [inventory plans](inventory/) combine each primary prepared
snapshot with the byte-pinned [outside-chart `ops` policy](supplemental.yaml).
The retained schema-1 inventory receipts account for both sources and every
RBAC object. `rbac inspect` reviews both frozen identities and their matching
bindings; `rbac coverage` lists the selected request domain. Neither tool
infers requirements, authenticates identities or establishes completeness.

| Candidate / control | Expected result against the same frozen contract and Helm baseline |
| --- | --- |
| Helm baseline | `verify`: violated, `other-names-forbidden` (cluster-wide broad get) |
| Helm scoped candidate | `verify` and `compare`: proved |
| Kustomize valid overlay | `verify` and `compare`: proved |
| Kustomize leftover cluster binding | `compare`: violated, `other-namespaces-forbidden` |
| Kustomize lost `team-b` binding | `compare`: violated, `settings-required` |
| Kustomize missing role reference | `prepare`: invalid input, exit `2` |
| Kustomize unsupported RBAC v2 object | `prepare`: unsupported input, exit `2`; no output or receipt |
| [Outside-chart operator binding removed](supplemental-operator-loss.yaml) | `verify`: proved; `compare`: violated, `preservation-outside-change-scope` |
| [Outside-chart group leak](supplemental-group-leak.yaml) | `verify`: violated, `other-names-forbidden` |

The three primary assembled inventories are structurally equal, object for
object, to the separately authored `authoring/unsafe.json` and
`authoring/repaired.json` fixtures. This catches a rendering/source-selection
drift and reuses their reviewed semantics; it is not a new native Kubernetes
authorizer run. The repository's pinned native conformance job remains a
separate required check.

## Trusted CI adoption

[The opt-in workflow template](trusted-ci.example.yml) keeps the rendering
commands in a protected required workflow, checks out a reviewed Soundcheck
commit by full SHA, verifies downloaded Helm/kubectl checksums, pins chart
dependencies and Kustomize resource selection to the approved base, then
assembles a candidate snapshot from fresh rendered bytes. The supplemental
policy is extracted from the PR base commit, not the candidate. The trusted
approved-base helper reads the same commit's frozen contract and **baseline at
the fixed snapshot path**, then performs `rbac compare`. It retains rendered
bytes, source hashes, preparation/inventory receipts and review output.

The template is deliberately not an active workflow in this first PR: its fixed
baseline snapshot path is introduced here, so the PR base commit does not yet
contain that blob. Repair mode must fail in that state; it cannot fall back to
verification. After this example is merged, review and install the template as
a separate protected-base change, pin its action and verifier sources, require
its check, require fresh-base reruns and separate approvals for contract,
workflow and supplemental-policy edits. The template itself cannot install
repository protections or establish those review decisions. Candidate chart
and fixed local patch bytes remain review inputs; output receipts prove their
hashes, not their trustworthiness. The template has been YAML-parsed and its
shell blocks syntax-checked locally; hosted activation and browser/UI checks
remain pending. It uses `ocaml/setup-ocaml`'s workspace-local switch, matching
the repository Action's existing build pattern.

Applying a candidate manifest does not delete a live ClusterRoleBinding that
it omits. The leftover-binding control shows the modeled consequence if that
grant survives. A chart cannot discover policies outside its source tree; the
outside-chart policy here is an explicit synthetic completeness assumption.
Real use needs an authorized complete inventory and independently reviewed
identity attributes, plus deployment reconciliation. No claim is made about
all chart values, live authentication, arbitrary workload security or successful
cluster installation.
