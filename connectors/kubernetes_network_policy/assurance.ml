open Soundcheck_core

let profile_id = "kubernetes-network-policy-v1.34.0-static-pod-ip-v1"

let profile_human =
  "Kubernetes v1.34.0 networking.k8s.io/v1 NetworkPolicy. Complete frozen static Namespace/Pod/label topology and complete policy snapshot are trusted. New direct Pod-IP flows only. MatchLabels selectors, the immutable Namespace name label, same-namespace Pod peers, namespace peers and their intersection, additive ingress and egress, TCP/UDP and numeric destination ports 1..65535 are modeled. IP blocks, matchExpressions, named/ranged ports, SCTP, Services/NAT, host-network and node/self traffic, dynamic topology, existing connections and convergence are unsupported. CNI enforcement and health remain external assumptions."

let profile_json () =
  let q = Input.json_string in
  Printf.sprintf
    "{\"id\":%s,\"kubernetes_version\":\"1.34.0\",\"api\":\"networking.k8s.io/v1\",\"scope\":%s,\"external_assumptions\":[%s,%s,%s,%s]}"
    (q profile_id) (q profile_human)
    (q "complete reviewed Namespace/Pod labels and all relevant NetworkPolicies")
    (q "direct Pod-IP path without Service address translation or host networking")
    (q "CNI implements and has converged on Kubernetes v1.34 NetworkPolicy behavior")
    (q "new connection; delivery and listener availability are not proved")

let assessment ?reason () : Report.assurance =
  match reason with
  | None -> {profile=profile_id;status=Within_profile;findings=[]}
  | Some detail ->
    {profile=profile_id;status=Unsupported;
     findings=[{code="unsupported-network-policy-input";service=None;route=None;detail}]}
