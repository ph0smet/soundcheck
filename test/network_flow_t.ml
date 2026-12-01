open Soundcheck_core

let fail message = failwith ("network flow: " ^ message)
let expect condition message = if not condition then fail message

let contains source needle =
  let rec find i =
    i + String.length needle <= String.length source
    && (String.sub source i (String.length needle) = needle || find (i + 1)) in
  find 0

let replace_once source needle replacement =
  let length = String.length source and width = String.length needle in
  let rec find i =
    if i + width > length then fail ("missing replacement target " ^ needle)
    else if String.sub source i width = needle then i else find (i + 1) in
  let i = find 0 in
  String.sub source 0 i ^ replacement
  ^ String.sub source (i + width) (length - i - width)

let source_pod : Ir.network_endpoint = {namespace="app";pod="frontend"}
let destination_pod : Ir.network_endpoint = {namespace="app";pod="db"}
let flow : Ir.network_flow =
  {source_pod;destination_pod;protocol=Tcp;destination_port=5432}

let concrete : Ir.request =
  {principal=Anonymous;action="";resource="";context=[];source=0l;
   host="";scheme="";sni="";object_request=None;network_flow=Some flow}

let domain = Ir.And [Ir.Has_network_flow;Ir.Flow_source_is source_pod;
  Ir.Flow_destination_is destination_pod;
  Ir.Or [Ir.Flow_protocol_is Tcp;Ir.Flow_protocol_is Udp];
  Ir.Flow_destination_port_between (1,65535)]
let clause_condition = Ir.And [Ir.Flow_source_is source_pod;
  Ir.Flow_destination_is destination_pod;Ir.Flow_protocol_is Tcp;
  Ir.Flow_destination_port_is 5432]
let rule : Ir.rule =
  {id="app/frontend -> app/db";match_=clause_condition;match_complete=true;
   guard=True;guard_complete=true;priority={comparable=true;key=[0]};
   decision=Allow;rate_limited=false;targets_admin=false}
let policy : Ir.policy = {request_domain=domain;rules=[rule];default=Deny}
let contract : Contract.t =
  {name="network-test";description="typed flow evidence";
   clauses=[Contract.must_deny ~name:"forbidden" ~description:"direct flow" clause_condition]}

let witness_of_trace trace =
  List.find_map (fun (entry : Contract_verify.trace_entry) ->
      match entry.obligation.phase,entry.execution with
      | Clause,Executed (Solve.Violated model) -> Some model
      | _ -> None) trace
  |> Option.get

let report model : Report.t =
  let witness : Report.counterexample =
    {principal="";action="";path="";route=None;service=None;
     shadowed_route=None;shadowed_service=None;host="";scheme="";sni="";
     source_ip=0l;headers=[];object_request=None;network_flow=model.Solve.network_flow;
     identity_groups=None;granting_rules=[];note="direct flow is permitted"} in
  {result=Violated witness;property_name="network-test";
   property_description="typed flow evidence";
   assurance=Some {profile="test-network-v1";status=Within_profile;findings=[]};
   clause=Some {name="forbidden";description="direct flow";kind=Must_deny};
   frozen_spec=Some {schema_version=1;kind="network-test";canonical="{}"}}

let () =
  expect (Ir.matches clause_condition concrete) "concrete flow must match";
  expect (not (Ir.matches clause_condition {concrete with network_flow=None}))
    "flow predicates must be presence guarded";
  expect (not (Ir.matches (Ir.Flow_destination_port_is 443) concrete))
    "typed destination port must be exact";
  let query = Smt_encode.condition_query ~domain ~name:"flow" ~description:"typed"
      clause_condition in
  (match Solve.check query with
   | Solve.Violated model ->
     expect (model.network_flow=Some flow) "SMT typed flow must decode exactly";
     expect (Witness.condition ~domain clause_condition
         (Witness.request_of_model model)) "decoded flow must validate"
   | _ -> fail "expected a SAT typed flow query");
  let partial = replace_once query " flow_destination_port))" "))" in
  (match Solve.check partial with
   | Solve.Unknown _ -> ()
   | _ -> fail "partial flow observation must become Unknown");
  let result,trace = Contract_verify.run_with_trace policy contract in
  (match result with Contract_verify.Violated _ -> () | _ -> fail "expected violation");
  let model = witness_of_trace trace in
  let report = report model in
  let network_json = Report.to_network_json report in
  expect (String.starts_with ~prefix:"{\"result\":\"violated\",\"schema_version\":11" network_json)
    "network report must use schema 11";
  expect (contains network_json "\"destination_port\":5432")
    "network report must contain typed destination port";
  expect (not (contains network_json "\"principal\""))
    "network report must not carry HTTP principal labels";
  let legacy : Report.t = {report with result=Proved;property_name="legacy";
    assurance=None;clause=None;frozen_spec=None} in
  expect (Report.to_json legacy =
    "{\"result\":\"proved\",\"schema_version\":10,\"property\":\"legacy\",\"assurance\":null,\"frozen_spec\":null,\"clause\":null,\"counterexample\":null}")
    "legacy report bytes must remain unchanged";
  let profile : Evidence.profile = {id="test-network-v1";json="{}"} in
  let provenance : Evidence.provenance =
    {executable_sha256=String.make 64 '0';ocaml_version="test";
     z3_version=Ok "Z3 version test"} in
  let bundle = match Evidence.create_network ~config:"{}" ~profile ~provenance
      ~report ~trace:(Some trace) with
    | Ok bundle -> bundle | Error reason -> fail reason in
  let file name = List.assoc name (Evidence.files bundle) in
  expect (contains (file "manifest.json") "\"schema_version\":4")
    "network evidence schema 4";
  expect (contains (file "report.json") "\"schema_version\":11")
    "network evidence report schema 11";
  expect (contains (file "manifest.json") "\"network_flow\":")
    "network evidence must bind typed SAT flow";
  let wrong_flow = {flow with destination_port=443} in
  let wrong_report = match report.result with
    | Violated witness -> {report with result=Violated {witness with network_flow=Some wrong_flow}}
    | _ -> assert false in
  (match Evidence.create_network ~config:"{}" ~profile ~provenance
      ~report:wrong_report ~trace:(Some trace) with
   | Error _ -> () | Ok _ -> fail "evidence must reject report/decisive SAT flow mismatch");
  let invalid_trace = List.map (fun (entry : Contract_verify.trace_entry) ->
      match entry.execution with
      | Executed (Solve.Violated model) ->
        {entry with execution=Executed (Solve.Violated {model with network_flow=None})}
      | _ -> entry) trace in
  (match Evidence.create_network ~config:"{}" ~profile ~provenance
      ~report ~trace:(Some invalid_trace) with
   | Error _ -> () | Ok _ -> fail "evidence must reject missing typed SAT flow");
  print_endline "Typed network flow, SMT witness, schema 11 and evidence schema 4 passed"
