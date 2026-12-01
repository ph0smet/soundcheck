open Soundcheck_core

let description =
  "Frozen allowed and forbidden new direct Pod-IP flows under the complete static Kubernetes v1.34.0 NetworkPolicy model."

let report ?unsupported ?clause spec result : Report.t =
  {result;property_name=Contract_spec.kind;property_description=description;
   assurance=Some (Assurance.assessment ?reason:unsupported ());
   clause;frozen_spec=Some (Contract_spec.frozen_spec spec)}

let invalid_contract reason : Report.t =
  {result=Report.Unknown ("invalid NetworkPolicy contract: " ^ reason);
   property_name=Contract_spec.kind;property_description=description;
   assurance=Some (Assurance.assessment ~reason ());
   clause=None;frozen_spec=None}

let report_clause clause : Report.clause =
  {name=Contract.name clause;description=Contract.description clause;
   kind=(match clause with
       | Contract.Must_deny _ -> Report.Must_deny
       | Contract.Must_allow _ -> Report.Must_allow)}

let flow_text (flow : Ir.network_flow) =
  let protocol = match flow.protocol with Ir.Tcp -> "TCP" | Ir.Udp -> "UDP" in
  Printf.sprintf "%s/%s -> %s/%s %s/%d"
    flow.source_pod.namespace flow.source_pod.pod
    flow.destination_pod.namespace flow.destination_pod.pod
    protocol flow.destination_port

let counterexample clause (model : Solve.model) =
  match model.network_flow with
  | None -> Error "validated solver witness lacks typed NetworkPolicy flow"
  | Some flow ->
    let disposition = match clause with
      | Contract.Must_deny _ -> "permitted by the modeled NetworkPolicies despite must_deny"
      | Contract.Must_allow _ -> "not permitted by the modeled NetworkPolicies despite must_allow" in
    Ok ({principal="";action="";path="";route=None;service=None;
         shadowed_route=None;shadowed_service=None;host="";scheme="";sni="";
         source_ip=0l;headers=[];object_request=None;network_flow=Some flow;
         identity_groups=None;granting_rules=[];
         note=flow_text flow ^ " is " ^ disposition} : Report.counterexample)

let report_of_result spec = function
  | Contract_verify.Proved -> report spec Report.Proved
  | Vacuous clause -> report ~clause:(report_clause clause) spec Report.Vacuous
  | Inconsistent (left, right) ->
    report ~clause:(report_clause right) spec
      (Report.Inconsistent (Printf.sprintf
          "clauses %S and %S require opposite permissions for one direct Pod-IP flow"
          (Contract.name left) (Contract.name right)))
  | Unknown reason -> report spec (Report.Unknown reason)
  | Violated (clause, model) ->
    (match counterexample clause model with
     | Error reason -> report spec (Report.Unknown reason)
     | Ok witness -> report ~clause:(report_clause clause) spec (Report.Violated witness))

let run_with_trace ?z3 spec source =
  match Snapshot.of_string source with
  | Error reason -> report ~unsupported:reason spec (Report.Unknown reason), None
  | Ok snapshot ->
    (match Lower.policy spec snapshot with
     | Error reason -> report ~unsupported:reason spec (Report.Unknown reason), None
     | Ok policy ->
       let result, trace = Contract_verify.run_with_trace ?z3 policy
           (Contract_spec.to_contract spec) in
       report_of_result spec result, Some trace)

let run ?z3 spec source = fst (run_with_trace ?z3 spec source)
