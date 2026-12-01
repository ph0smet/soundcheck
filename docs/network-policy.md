# Static Kubernetes NetworkPolicy verification

Soundcheck verifies frozen required and forbidden **new direct Pod-IP flows**
against a reviewed, complete static `networking.k8s.io/v1` NetworkPolicy
snapshot for Kubernetes v1.34.0. A proved verdict means those traffic clauses
hold in this model and its declared assumptions. Allow means the policies
permit the connection; it does not prove packet delivery or a listening
application.

The [scope record](plans/2026-12-networkpolicy-feasibility.md) contains the
accepted model and pinned target sources. The independent two-worker kindnet
[TCP](../bench/kubernetes-network-policy/conformance/evidence/packet-probe.md)
and [UDP](../bench/kubernetes-network-policy/conformance/evidence/udp-packet-probe.md)
packet probes include no-policy and default-deny controls, intended flows and
separate ingress/egress mutations. They establish evidence for that pinned
kindnet runtime, not every CNI or deployment.

## Frozen input and CLI

A trusted reviewer authors a strict JSON contract outside the candidate
change. It fixes Kubernetes version `1.34.0`, all modeled Namespace and Pod
names/labels, complete-topology and complete-policy assumptions, direct Pod-IP
new-connection scope, and the assertion that modeled Pods use Pod networking.
It also fixes ordered `must_allow`/`must_deny` exact flow clauses. The candidate
supplies only a strict JSON snapshot of the complete set of relevant
NetworkPolicies. The
candidate cannot change topology, labels, traffic clauses or assumptions.
The complete-set declarations are trusted external facts; Soundcheck cannot
infer them from a chart, manifest bundle or candidate-supplied flag.

The pinned [TCP contract](../bench/kubernetes-network-policy/conformance/fixture/contract-tcp.json)
and [snapshot](../bench/kubernetes-network-policy/conformance/fixture/snapshot-tcp.json)
show the exact schema. Run:

```sh
soundcheck network-policy verify bench/kubernetes-network-policy/conformance/fixture/snapshot-tcp.json \
  --contract bench/kubernetes-network-policy/conformance/fixture/contract-tcp.json \
  --format json
soundcheck profile kubernetes-network-policy --format json
```

The first command returns JSON report schema 11 and exit 0 only for `proved`.
A validated violating flow exits 3; unsupported or inconclusive input exits 4;
vacuous and inconsistent intent exit 5 and 6. `--evidence-dir NEW_DIRECTORY`
adds a schema-4 bundle with contract/profile bytes, candidate SHA-256, report,
solver provenance and every planned query and checked SAT flow. The directory
must not exist. Existing Kong/RBAC reports retain schema 10 and their bytes.

For an in-loop assistant, start
`soundcheck mcp --connector kubernetes-network-policy --contract CONTRACT.json`.
The MCP server loads the contract once and exposes only `verify({"config":"..."})`.
The tool accepts a candidate snapshot string, with no mutable traffic scope.
A trusted CI workflow can invoke the same CLI with a protected, reviewed
contract and treat every nonzero status as a failed gate. The existing
first-party GitHub Action is not wired to this connector.

Snapshot schema 1 has `kind: "kubernetes-network-policy-snapshot"` and a
`policies` array of normalized Kubernetes NetworkPolicy objects. Each object
requires `apiVersion: "networking.k8s.io/v1"`, `kind: "NetworkPolicy"`, explicit
`metadata.name` and `metadata.namespace`, and `spec.podSelector`. Strict JSON
rejects duplicate or unknown fields. Normalize exported API objects outside
Soundcheck: raw `kubectl get -o json` includes metadata and status fields that
this first profile does not accept. Review the normalized complete policy set
and retain its provenance separately. Rendering or export is not verification.

## Decision semantics

A policy selects Pods in its own namespace via `spec.podSelector.matchLabels`;
`{}` selects all of them. An ingress or egress direction becomes isolated if
at least one selecting policy declares that direction. Otherwise that
direction is unrestricted. Rules in all selecting policies are additive: any
matching rule permits the direction. A new direct Pod-to-Pod flow is permitted
only when **source egress and destination ingress both permit it**.

A peer with only `podSelector` is scoped to the policy namespace. A peer with
only `namespaceSelector` selects Pods in matching namespaces. Both selectors
in one peer mean their intersection. `matchLabels: {}` matches every applicable
Pod or Namespace. Kubernetes v1.34 automatically sets the immutable
`kubernetes.io/metadata.name` label on each Namespace; Soundcheck derives its
value from the frozen Namespace name when matching a `namespaceSelector` and
rejects a contradictory explicit value in the contract. An absent or empty
peer list in a rule means all peers;
absent or empty `ports` means both modeled protocols on all valid destination
ports. An individual port entry defaults its omitted protocol to TCP, and an
omitted numeric port in that entry means every destination port for that
protocol. Omitted or empty `policyTypes` defaults to Ingress plus Egress if
`egress` has one or more rules, per the [pinned Kubernetes v1.34.0 defaulting
code](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/v1/defaults.go).
An explicit policy type list is used as written.

The request domain is the finite set of distinct frozen Pod pairs, TCP/UDP and
numeric destination ports 1–65535. Exact Pod clauses must name members of the
frozen topology. Clause classes are checked for inhabitance and conflict
before policy checks. The frozen identity sorts Namespace/Pod sets and label
maps while retaining clause order. Resource bounds are 32 Namespaces, 64 Pods,
128 policies, 64 rules per direction, 64 peers or ports per rule and 256 clauses;
unsupported or oversized input returns unknown rather than a proof.

## Boundaries

This first profile rejects `ipBlock`, `matchExpressions`, named or ranged
ports, SCTP, empty peer objects, custom policy APIs and additional policy
fields. It excludes Services, address translation, external endpoints,
host-network Pods, node and self traffic, dynamic topology, existing
connections and convergence timing. The selected CNI's implementation,
health and enforcement of Kubernetes v1.34 NetworkPolicy are external
assumptions. A topology, label, policy-set or CNI change needs renewed review;
proofs are not a live-cluster certification.
