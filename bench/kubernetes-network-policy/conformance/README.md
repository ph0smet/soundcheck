# Independent NetworkPolicy enforcement probes

This directory retains two executed kind v0.30.0 / Kubernetes v1.34.0
NetworkPolicy packet probes from 2026-12-01. The two-worker cluster used direct
Pod IPs, explicit listeners on ports 5432 and 443, and default-deny controls
that confirmed kindnet enforcement was active. Source-derived outcomes were
fixed before probing. The [TCP](evidence/packet-probe.md) and
[UDP](evidence/udp-packet-probe.md) records give image/tool digests, exact
commands, Pod IPs, success/timeout output, mutation results and kindnet logs.
No kubeconfig or private cluster credential is retained.

`fixture/*.yaml` are the exact applied Kubernetes objects. The normalized
strict `fixture/snapshot-*.json` files contain the equivalent supported
NetworkPolicy fields for Soundcheck; `contract-{tcp,udp}.json` independently
freezes the static Namespace/Pod inventory and required/forbidden flows. The
JSON snapshots are explicit complete-policy examples, not an automatic export
of a live cluster. For an isolated local verifier check, run:

```sh
soundcheck network-policy verify \
  bench/kubernetes-network-policy/conformance/fixture/snapshot-tcp.json \
  --contract bench/kubernetes-network-policy/conformance/fixture/contract-tcp.json
soundcheck network-policy verify \
  bench/kubernetes-network-policy/conformance/fixture/snapshot-udp.json \
  --contract bench/kubernetes-network-policy/conformance/fixture/contract-udp.json
```

Both prove. `snapshot-*-ingress-widen.json` violates the frozen batch denial;
`snapshot-*-egress-remove.json` violates the frozen frontend allowance. The
kindnet packet results corroborate these exact examples. The source and
runtime evidence applies only to this static direct Pod-IP boundary.
