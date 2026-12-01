open Soundcheck_core
module K = Soundcheck_kubernetes_network_policy

let fail message = failwith ("network policy connector: " ^ message)
let expect condition message = if not condition then fail message
let ok = function Ok value -> value | Error reason -> fail reason
let read path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
      really_input_string channel (in_channel_length channel))
let path root name = Filename.concat root name
let replace_once source needle replacement =
  let rec find i =
    if i + String.length needle > String.length source then fail ("missing " ^ needle)
    else if String.sub source i (String.length needle) = needle then i
    else find (i + 1) in
  let i = find 0 in
  String.sub source 0 i ^ replacement
  ^ String.sub source (i + String.length needle)
      (String.length source - i - String.length needle)
let spec root protocol =
  K.Contract_spec.of_string (read (path root ("contract-" ^ protocol ^ ".json"))) |> ok
let run root spec name = K.Verify.run spec (read (path root name))
let clause report = Option.map (fun (clause : Report.clause) -> clause.name) report.Report.clause
let expect_proved report label =
  match report.Report.result with Report.Proved -> () | _ -> fail (label ^ " should prove")
let expect_violated report expected_clause label =
  match report.Report.result with
  | Report.Violated witness ->
    expect (clause report = Some expected_clause) (label ^ " wrong clause");
    expect (Option.is_some witness.network_flow) (label ^ " untyped witness")
  | _ -> fail (label ^ " should violate")

let invalid_policy spec_body =
  Printf.sprintf
    {|{"schema_version":1,"kind":"kubernetes-network-policy-snapshot","policies":[{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"bad","namespace":"app"},"spec":%s}]}|}
    spec_body

let () =
  if Array.length Sys.argv <> 2 then fail "expected fixture directory";
  let root = Sys.argv.(1) in
  let tcp = spec root "tcp" and udp = spec root "udp" in
  expect_proved (run root tcp "snapshot-tcp.json") "pinned TCP flow matrix";
  expect_proved (run root udp "snapshot-udp.json") "pinned UDP flow matrix";
  let _, trace = K.Verify.run_with_trace tcp (read (path root "snapshot-tcp.json")) in
  (match trace with
   | None -> fail "supported snapshot must have an obligation trace"
   | Some entries ->
     let inhabited = List.filter (fun (entry : Contract_verify.trace_entry) ->
         entry.obligation.phase = Contract_verify.Inhabitance) entries in
     expect (List.length inhabited = List.length tcp.clauses)
       "each frozen exact flow must have an inhabitance obligation";
     List.iter (fun (entry : Contract_verify.trace_entry) ->
         match entry.execution with
         | Contract_verify.Executed (Solve.Violated {network_flow=Some _;_}) -> ()
         | _ -> fail "each exact flow class must have a validated typed inhabitant")
       inhabited);
  expect_proved (run root tcp "snapshot-tcp-additive.json")
    "an additional selecting default-deny policy cannot revoke an additive allowance";
  expect_proved (run root tcp "snapshot-tcp-default-types.json")
    "empty policyTypes must use pinned API defaulting";
  expect_violated (run root tcp "snapshot-tcp-ingress-widen.json")
    "forbid-batch-db" "TCP ingress widening";
  expect_violated (run root udp "snapshot-udp-ingress-widen.json")
    "forbid-batch-db" "UDP ingress widening";
  expect_violated (run root tcp "snapshot-tcp-egress-remove.json")
    "required-frontend-db" "TCP egress removal";
  expect_violated (run root udp "snapshot-udp-egress-remove.json")
    "required-frontend-db" "UDP egress removal";
  expect_violated (run root tcp "snapshot-tcp-default-deny.json")
    "required-frontend-db" "enforced default deny";
  expect_violated (run root tcp "snapshot-open.json")
    "forbid-batch-db" "no selecting policy means unrestricted direction";
  expect_violated (run root tcp "snapshot-tcp-namespace-peer.json")
    "forbid-other-frontend-db" "combined Namespace/Pod peer selection";
  let namespace_name_policy =
    {|"policies": [{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"namespace-name-ingress","namespace":"app"},"spec":{"podSelector":{"matchLabels":{"role":"db"}},"policyTypes":["Ingress"],"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"other"}},"podSelector":{"matchLabels":{"role":"frontend"}}}],"ports":[{"protocol":"TCP","port":5432}]}]}},|} in
  let namespace_name_snapshot = replace_once
      (read (path root "snapshot-tcp.json")) {|"policies": [|}
      namespace_name_policy in
  expect_violated (K.Verify.run tcp namespace_name_snapshot)
    "forbid-other-frontend-db"
    "immutable Namespace name label adds a real cross-namespace peer";
  expect_violated (run root tcp "snapshot-tcp-all-ports.json")
    "forbid-frontend-db-443" "empty port lists mean unrestricted ports";
  let inconsistent = K.Contract_spec.of_string
      (read (path root "contract-tcp-inconsistent.json")) |> ok in
  (match (run root inconsistent "snapshot-tcp.json").result with
   | Report.Inconsistent _ -> () | _ -> fail "overlapping intent should be inconsistent");
  (match K.Contract_spec.of_string
      (read (path root "contract-tcp-unknown-pod.json")) with
   | Error _ -> () | Ok _ -> fail "unknown endpoint in complete topology must reject");
  let reordered = K.Contract_spec.of_string
      (read (path root "contract-tcp-reordered.json")) |> ok in
  expect (K.Contract_spec.frozen_spec reordered = K.Contract_spec.frozen_spec tcp)
    "Namespace and Pod set ordering must not change frozen identity";
  let rejected label body =
    match K.Snapshot.of_string (invalid_policy body) with
    | Error _ -> () | Ok _ -> fail (label ^ " should reject") in
  rejected "SCTP" {|{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"ports":[{"protocol":"SCTP","port":5432}]}]}|};
  rejected "named port" {|{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"ports":[{"protocol":"TCP","port":"db"}]}]}|};
  rejected "ranged port" {|{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"ports":[{"protocol":"TCP","port":5432,"endPort":5433}]}]}|};
  rejected "out-of-range port" {|{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"ports":[{"protocol":"TCP","port":65536}]}]}|};
  rejected "matchExpressions" {|{"podSelector":{"matchExpressions":[]},"policyTypes":["Ingress"]}|};
  rejected "ipBlock" {|{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"from":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}|};
  rejected "empty peer" {|{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"from":[{}]}]}|};
  let defaulted = K.Snapshot.of_string (invalid_policy
      {|{"podSelector":{},"policyTypes":[],"egress":[{"ports":[{"port":5432}]}]}|})
      |> ok |> List.hd in
  expect (defaulted.ingress_active && defaulted.egress_active)
    "empty policyTypes defaults both directions when egress has a rule";
  let defaulted_port = List.hd (List.hd defaulted.egress).ports in
  expect (defaulted_port.protocol=Ir.Tcp && defaulted_port.destination_port=Some 5432)
    "omitted protocol defaults to TCP";
  let ingress_only = K.Snapshot.of_string (invalid_policy
      {|{"podSelector":{},"policyTypes":[],"egress":[]}|})
      |> ok |> List.hd in
  expect (ingress_only.ingress_active && not ingress_only.egress_active)
    "empty egress rule list does not default Egress policyType";
  (match K.Snapshot.of_string
      {|{"schema_version":1,"schema_version":1,"kind":"kubernetes-network-policy-snapshot","policies":[]}|} with
   | Error _ -> () | Ok _ -> fail "duplicate JSON keys must reject");
  let untrusted_pod_network = replace_once (read (path root "contract-tcp.json"))
      "\"pods_use_pod_network\": true" "\"pods_use_pod_network\": false" in
  (match K.Contract_spec.of_string untrusted_pod_network with
   | Error _ -> () | Ok _ -> fail "host-network boundary assumption must be reviewed true");
  let contradictory_namespace_name = replace_once
      (read (path root "contract-tcp.json"))
      {|"project": "soundcheck"|}
      {|"project": "soundcheck", "kubernetes.io/metadata.name": "other"|} in
  (match K.Contract_spec.of_string contradictory_namespace_name with
   | Error _ -> ()
   | Ok _ -> fail "contradictory immutable Namespace name label must reject");
  let unsupported = K.Verify.run tcp (invalid_policy
      {|{"podSelector":{"matchExpressions":[]},"policyTypes":["Ingress"]}|}) in
  (match unsupported.result,unsupported.assurance with
   | Report.Unknown _,Some {status=Report.Unsupported;_} -> ()
   | _ -> fail "unsupported candidate must fail closed");
  let unknown_policy_namespace = replace_once
      (read (path root "snapshot-tcp.json"))
      {|"name": "db-ingress",
        "namespace": "app"|}
      {|"name": "db-ingress",
        "namespace": "ghost"|} in
  (match (K.Verify.run tcp unknown_policy_namespace).result with
   | Report.Unknown _ -> ()
   | _ -> fail "policy outside complete frozen Namespace inventory must reject");
  print_endline "Pinned TCP/UDP flow matrix, defaults, selectors and parser boundaries passed"
