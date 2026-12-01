# Static Kubernetes NetworkPolicy first scope

K8S-2 source/reference investigation and scope, 2026-12-01. Sourav approved
the bounded static connector, complete topology and policy-snapshot assumption,
and typed flow IR/witness/contract extension after independent runtime probes.
This record does not claim a live-cluster guarantee.

## Independent reference and feasibility example

- Pin the Kubernetes API and semantics to v1.34.0, matching Soundcheck's RBAC
  reference. The [v1.34 NetworkPolicy documentation](https://v1-34.docs.kubernetes.io/docs/concepts/services-networking/network-policies/),
  [API types](https://github.com/kubernetes/kubernetes/blob/v1.34.0/staging/src/k8s.io/api/networking/v1/types.go)
  and [defaulting code](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/v1/defaults.go)
  establish additive policy selection, peer selector scope, `policyTypes`
  defaulting, protocol defaulting and per-direction composition. A new direct
  Pod-to-Pod flow is policy-permitted only when source egress and destination
  ingress both permit it. A direction with no selecting policy is unrestricted.
  The [v1.34 Namespace-name selector rule](https://v1-34.docs.kubernetes.io/docs/concepts/services-networking/network-policies/#targeting-a-namespace-by-its-name)
  states that the control plane sets immutable
  `kubernetes.io/metadata.name=<Namespace name>` on every Namespace. The
  connector derives this label even if the reviewed label map omits it and
  rejects a conflicting explicit value; an additive ingress mutation using
  that key must expose the forbidden cross-namespace flow.
- Runtime oracle: kind v0.30.0, macOS arm64 binary SHA-256
  `ceaf40df1d1551c481fb50e3deb5c3deecad5fd599df5469626b70ddf52a1518`,
  with `kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a`.
  Both pins come from the [kind v0.30.0 release](https://github.com/kubernetes-sigs/kind/releases/tag/v0.30.0).
  kind's default network added [NetworkPolicy enforcement in v0.24.0](https://github.com/kubernetes-sigs/kind/releases/tag/v0.24.0),
  avoiding a second CNI dependency. Its [v0.30.0 kindnetd source](https://github.com/kubernetes-sigs/kind/blob/v0.30.0/images/kindnetd/cmd/kindnetd/main.go)
  sets `FailOpen: true` for a controller initialization error. Before using
  packet observations as an oracle, inspect controller health/logs and prove
  that a default-deny control blocks traffic.
- Feasibility fixture: namespaces `app` and `other`; Pods `app/frontend`,
  `app/batch`, `app/db`, `other/frontend`. An ingress policy selects `app/db`
  and allows only same-namespace `role=frontend` on TCP 5432. An egress policy
  selects `app/frontend` and allows only `role=db` on TCP 5432. Freeze the
  required flow `app/frontend -> app/db:TCP/5432` and forbidden flows
  `app/batch -> app/db:TCP/5432`, `other/frontend -> app/db:TCP/5432`, and
  `app/frontend -> app/db:TCP/443`. These expectations were source-derived
  before the cluster ran. The two-worker direct-IP packet oracle produced all
  four expected intended-policy outcomes after no-policy and default-deny
  controls. Ingress widening exposed `app/batch`; egress removal lost the
  required flow. Exact bytes, commands, output and kindnet logs are in
  `bench/kubernetes-network-policy/conformance/evidence/packet-probe.md`.
- A separate reply-based UDP/5432 and UDP/443 probe used the same topology,
  a pinned Python socket listener and matching UDP policies. No-policy and
  default-deny controls, intended positive and negative flows, ingress widening
  and egress removal matched the source-derived expectations. The first BusyBox
  UDP listener attempt failed repeated-client positive controls and was
  discarded as inconclusive. The corrected run is retained in
  `bench/kubernetes-network-policy/conformance/evidence/udp-packet-probe.md`.

## Approved first verification boundary

1. A trusted versioned traffic contract freezes exact Pod and Namespace names
   and labels, a complete static topology, protocol/port request classes and
   paired required/forbidden new-flow clauses. Candidate NetworkPolicy bytes
   cannot change topology or requirements. The policy snapshot must contain
   the complete set of relevant `networking.k8s.io/v1` NetworkPolicies;
   completeness is an explicit externally reviewed assumption, never inferred
   from a manifest bundle.
2. Accept `matchLabels` Pod and Namespace selectors (including empty
   selectors), their combined meaning, numeric exact destination ports, TCP
   and UDP, explicit or defaulted `policyTypes`, and additive ingress/egress
   policies. Empty/missing peer and port lists mean no restriction for that
   rule. Make unsupported fields and invalid selector/port shapes fail closed.
3. Interpret `Allow` as *permitted by these NetworkPolicies for a new direct
   Pod-IP connection*, not successful delivery or listener availability.
   Evaluate source egress and destination ingress together; neither alone is
   a final traffic decision. Keep the static finite topology explicit so a
   future Pod or label change requires a new reviewed contract/snapshot.
4. Reject `ipBlock`, named/ranged ports, SCTP, `matchExpressions`, Services,
   external/NAT paths, host-network Pods, node/self traffic, custom policy
   APIs, dynamic topology and existing-connection/convergence claims in this
   initial slice. CNI choice/health, address translation and enforcement
   timing remain external target assumptions, reported with the profile.
5. Add a genuine typed destination-port request dimension in
   shared IR, with a versioned traffic witness/report extension, instead of
   smuggling ports into a Kong path, RBAC resource or opaque string. Preserve
   existing connector behavior and schema meanings. The new connector owns
   parsing, selector lowering, lifting and NetworkPolicy contracts; core owns
   only reusable decision/encoding/witness mechanics.

## Acceptance before a compatibility claim

- The pinned two-worker kind TCP and UDP direct Pod-IP probes passed positive,
  default-deny and policy mutation controls. Exact fixture and source bytes,
  logs, versions and packet observations are retained under
  `bench/kubernetes-network-policy/conformance/`. A failed UDP listener setup
  was explicitly discarded before the corrected probe.
- Test parser boundaries, selector/default semantics, both directions,
  inhabitance, inconsistent/required/forbidden clauses, SAT witness validation
  and CLI/evidence adapters. Each commit passes a clean-worktree regression
  check; hosted checks and independent runtime evidence pass before merge.
- The source and packet investigations establish a concrete feasible slice
  for the pinned kindnet runtime. No general Kubernetes network, CNI or
  live-cluster certification is claimed.

## Owner decision and implementation identity

Sourav approved the initial static Pod-IP model, complete reviewed
topology/policy assumption and versioned typed IR/witness/contract extension
on 2026-12-01. The contract freezes its assumptions and endpoint/label
inventory independently of candidate policies. `PolicyTypes: []` follows the
v1.34.0 defaulting rule for an omitted list: Ingress always, Egress when the
egress rule list is nonempty. The
[pinned defaulting code](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/v1/defaults.go)
checks `len(spec.policyTypes) == 0`; the
[pinned validation code](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/validation/validation.go)
does not reject an empty list. This is a source-backed modeling decision.
