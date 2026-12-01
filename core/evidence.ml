type provenance = {
  executable_sha256 : string;
  ocaml_version     : string;
  z3_version        : (string, string) result;
}

type profile = {
  id   : string;
  json : string;
}

type t = (string * string) list

let schema_version = 2

let collect_provenance ?z3 () =
  let executable =
    if Sys.file_exists Sys.executable_name then Some Sys.executable_name
    else
      Sys.getenv_opt "PATH" |> Option.value ~default:""
      |> String.split_on_char ':'
      |> List.map (fun directory -> Filename.concat directory Sys.executable_name)
      |> List.find_opt Sys.file_exists
  in
  match executable with
  | None -> Error ("cannot locate verifier executable " ^ Sys.executable_name)
  | Some path ->
    match Sha256.file path with
    | Error reason -> Error reason
    | Ok executable_sha256 ->
      Ok { executable_sha256;
           ocaml_version = Sys.ocaml_version;
           z3_version = Solve.version ?z3 () }

let json_string value =
  let buffer = Buffer.create (String.length value + 2) in
  Buffer.add_char buffer '"';
  String.iter
    (function
      | '"' -> Buffer.add_string buffer "\\\""
      | '\\' -> Buffer.add_string buffer "\\\\"
      | '\n' -> Buffer.add_string buffer "\\n"
      | '\r' -> Buffer.add_string buffer "\\r"
      | '\t' -> Buffer.add_string buffer "\\t"
      | character when Char.code character < 0x20 ->
        Buffer.add_string buffer (Printf.sprintf "\\u%04x" (Char.code character))
      | character -> Buffer.add_char buffer character)
    value;
  Buffer.add_char buffer '"';
  Buffer.contents buffer

let json_option = function None -> "null" | Some value -> json_string value

let artifact_json (path, contents) =
  Printf.sprintf "{\"path\":%s,\"sha256\":%s}"
    (json_string path) (json_string (Sha256.string contents))

let model_json (model : Solve.model) =
  let headers =
    model.headers |> List.sort_uniq compare
    |> List.map (fun (name, value) ->
           Printf.sprintf "{\"name\":%s,\"value\":%s}"
             (json_string name) (json_string value))
    |> String.concat ","
  in
  let object_request = match model.object_request with
    | None -> "null"
    | Some request ->
      Printf.sprintf "{\"namespace\":%s,\"resource_kind\":%s,\"name\":%s}"
        (json_string request.namespace) (json_string request.resource_kind) (json_string request.name)
  in
  Printf.sprintf
    "{\"principal\":%s,\"method\":%s,\"path\":%s,\"source_ip\":%s,\"host\":%s,\"scheme\":%s,\"sni\":%s,\"headers\":[%s],\"principal_name\":%s,\"object_request\":%s}"
    (json_string (if model.is_anon then "anonymous" else "authenticated"))
    (json_string model.method_) (json_string model.path)
    (json_string (Cidr.string_of_ip model.src_ip)) (json_string model.host)
    (json_string model.scheme) (json_string model.sni) headers
    (json_option model.principal_name) object_request

let phase_name = function
  | Contract_verify.Inhabitance -> "inhabitance"
  | Contract_verify.Consistency -> "consistency"
  | Contract_verify.Clause -> "clause"

let query_file (entry : Contract_verify.trace_entry) =
  ("queries/" ^ entry.obligation.id ^ ".smt2", entry.obligation.smtlib)

let obligation_json_with model_json (entry : Contract_verify.trace_entry) =
  let execution, result, model, reason =
    match entry.execution with
    | Contract_verify.Not_executed -> ("not_executed", None, "null", None)
    | Contract_verify.Executed Solve.Proved ->
      ("executed", Some "unsat", "null", None)
    | Contract_verify.Executed (Solve.Violated model) ->
      ("executed", Some "sat", model_json model, None)
    | Contract_verify.Executed (Solve.Unknown reason) ->
      ("executed", Some "unknown", "null", Some reason)
  in
  let clauses =
    entry.obligation.clauses |> List.map json_string |> String.concat ","
  in
  Printf.sprintf
    "{\"id\":%s,\"phase\":%s,\"clauses\":[%s],\"query\":%s,\"execution\":%s,\"solver_result\":%s,\"model\":%s,\"reason\":%s}"
    (json_string entry.obligation.id) (json_string (phase_name entry.obligation.phase))
    clauses (artifact_json (query_file entry)) (json_string execution)
    (json_option result) model (json_option reason)

let obligation_json = obligation_json_with model_json

let outcome_name = function
  | Report.Proved -> "proved"
  | Report.Vacuous -> "vacuous"
  | Report.Inconsistent _ -> "inconsistent"
  | Report.Violated _ -> "violated"
  | Report.Unknown _ -> "unknown"

let safe_id id =
  id <> ""
  && String.for_all
       (function 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '-' | '_' -> true
        | _ -> false)
       id

let create_with ~bundle_schema_version ~report_schema_version ~report_json
    ~obligation_json ~config ~(profile : profile) ~(provenance : provenance)
    ~(report : Report.t) ~trace =
  let plan =
    match trace, report.result, report.assurance with
    | Some entries, _, _ -> Ok ("complete", None, entries)
    | None, Report.Unknown reason,
      Some { status = Report.Unsupported; _ } ->
      Ok ("unavailable", Some reason, [])
    | None, _, _ -> Error "evidence requires a complete contract obligation trace"
  in
  match report.frozen_spec, report.assurance, plan with
  | None, _, _ -> Error "evidence requires a frozen contract"
  | _, None, _ -> Error "evidence requires an assurance profile"
  | _, Some assurance, _ when assurance.profile <> profile.id ->
    Error "evidence profile does not match the verification report"
  | _, _, Error reason -> Error reason
  | Some frozen, Some _, Ok (plan_status, plan_reason, entries) ->
    let ids =
      List.map (fun (entry : Contract_verify.trace_entry) -> entry.obligation.id)
        entries
    in
    if not (List.for_all safe_id ids) then
      Error "evidence obligation identities must be filesystem-safe"
    else if List.length (List.sort_uniq compare ids) <> List.length ids then
      Error "evidence obligation identities must be unique"
    else
      let contract = ("contract.json", frozen.canonical ^ "\n") in
      let profile_file = ("assurance-profile.json", profile.json ^ "\n") in
      let report_file = ("report.json", report_json report ^ "\n") in
      let z3_version, version_error =
        match provenance.z3_version with
        | Ok version -> (Some version, None)
        | Error reason -> (None, Some reason)
      in
      let obligations = entries |> List.map obligation_json |> String.concat "," in
      let manifest =
        Printf.sprintf
          "{\"schema_version\":%d,\"config\":{\"sha256\":%s,\"size_bytes\":%d},\"contract\":%s,\"assurance_profile\":{\"id\":%s,\"artifact\":%s},\"soundcheck\":{\"executable_sha256\":%s,\"ocaml_version\":%s,\"report_schema_version\":%d},\"solver\":{\"name\":\"z3\",\"version\":%s,\"version_error\":%s},\"obligation_plan\":{\"status\":%s,\"reason\":%s},\"obligations\":[%s],\"report\":%s,\"result\":%s}\n"
          bundle_schema_version (json_string (Sha256.string config)) (String.length config)
          (artifact_json contract) (json_string profile.id) (artifact_json profile_file)
          (json_string provenance.executable_sha256) (json_string provenance.ocaml_version)
          report_schema_version (json_option z3_version) (json_option version_error)
          (json_string plan_status) (json_option plan_reason) obligations
          (artifact_json report_file) (json_string (outcome_name report.result))
      in
      Ok
        ([ contract; profile_file; report_file ] @ List.map query_file entries
         @ [ ("manifest.json", manifest) ])

let create ~config ~profile ~provenance ~report ~trace =
  create_with ~bundle_schema_version:schema_version
    ~report_schema_version:Report.schema_version
    ~report_json:Report.to_json ~obligation_json
    ~config ~profile ~provenance ~report ~trace

type preservation_trace = {
  id : string;
  smtlib : string;
  execution : Contract_verify.execution;
}

type comparison_trace = {
  candidate : Contract_verify.trace_entry list;
  preservation : preservation_trace;
}

let comparison_schema_version = 3

let preservation_file (entry : preservation_trace) =
  ("queries/" ^ entry.id ^ ".smt2", entry.smtlib)

let preservation_json (entry : preservation_trace) =
  let execution, result, model, reason =
    match entry.execution with
    | Contract_verify.Not_executed -> ("not_executed", None, "null", None)
    | Contract_verify.Executed Solve.Proved ->
      ("executed", Some "unsat", "null", None)
    | Contract_verify.Executed (Solve.Violated model) ->
      ("executed", Some "sat", model_json model, None)
    | Contract_verify.Executed (Solve.Unknown reason) ->
      ("executed", Some "unknown", "null", Some reason)
  in
  Printf.sprintf
    "{\"id\":%s,\"phase\":\"preservation\",\"clauses\":[],\"query\":%s,\"execution\":%s,\"solver_result\":%s,\"model\":%s,\"reason\":%s}"
    (json_string entry.id) (artifact_json (preservation_file entry))
    (json_string execution) (json_option result) model (json_option reason)

(* Check the execution protocol recorded by Contract_verify without attempting
   to interpret its formulas or attest to a connector's semantic completeness. *)
let candidate_trace_outcome entries =
  let open Contract_verify in
  let phase_rank = function Inhabitance -> 0 | Consistency -> 1 | Clause -> 2 in
  let rec scan previous decisive = function
    | [] -> Ok (Option.value ~default:"proved" decisive)
    | (entry : trace_entry) :: rest ->
      let rank = phase_rank entry.obligation.phase in
      if rank < previous then Error "candidate obligation phases are out of order"
      else
        match decisive, entry.execution with
        | None, Not_executed -> Error "candidate trace stops without a decisive result"
        | Some _, Executed _ -> Error "candidate trace executes after a decisive result"
        | Some _, Not_executed -> scan rank decisive rest
        | None, Executed answer ->
          let next = match entry.obligation.phase, answer with
            | _, Solve.Unknown _ -> Some "unknown"
            | Inhabitance, Solve.Proved -> Some "vacuous"
            | Consistency, Solve.Violated _ -> Some "inconsistent"
            | Clause, Solve.Violated _ -> Some "violated"
            | Inhabitance, Solve.Violated _
            | (Consistency | Clause), Solve.Proved -> None
          in
          scan rank next rest
  in
  match entries with
  | [] -> Error "comparison evidence requires a nonempty candidate obligation plan"
  | _ -> scan 0 None entries

let verification_stages (report : Report.t) entries =
  let ( let* ) = Result.bind in
  let* candidate_outcome = candidate_trace_outcome entries in
  if candidate_outcome <> outcome_name report.result then
    Error "candidate report disagrees with its recorded execution"
  else if (match report.result with
      | Report.Unknown reported ->
        List.find_map (fun (entry : Contract_verify.trace_entry) -> match entry.execution with
            | Contract_verify.Executed (Solve.Unknown reason) -> Some reason
            | _ -> None) entries <> Some reported
      | _ -> false) then
    Error "candidate unknown reason disagrees with its recorded execution"
  else Ok ()

let comparison_stages (report : Report.t) (candidate_report : Report.t)
    (trace : comparison_trace) =
  let open Contract_verify in
  let ( let* ) = Result.bind in
  let* () = verification_stages candidate_report trace.candidate in
    match candidate_report.result, trace.preservation.execution, report.result with
    | Report.Proved, Executed Solve.Proved, Report.Proved
    | Report.Proved, Executed (Solve.Violated _), Report.Violated _ -> Ok ()
    | Report.Proved, Executed (Solve.Unknown recorded), Report.Unknown reported
      when recorded = reported -> Ok ()
    | Report.Proved, _, _ ->
      Error "comparison report disagrees with preservation execution"
    | _, Not_executed, _ when report.result = candidate_report.result -> Ok ()
    | _, Not_executed, _ ->
      Error "comparison must retain the unsuccessful candidate result"
    | _, Executed _, _ ->
      Error "preservation cannot execute after an unsuccessful candidate"

let create_comparison ~before ~after ~(profile : profile) ~(provenance : provenance)
    ~(report : Report.t) ~candidate_report ~trace =
  let ( let* ) = Result.bind in
  let* frozen = match report.frozen_spec with
    | Some frozen -> Ok frozen
    | None -> Error "comparison evidence requires a frozen contract"
  in
  let* assurance = match report.assurance with
    | None -> Error "comparison evidence requires an assurance profile"
    | Some assurance when assurance.profile = profile.id -> Ok assurance
    | Some _ -> Error "evidence profile does not match the comparison report"
  in
  let* plan_status, plan_reason, candidate_file, queries, obligations =
    match trace, candidate_report with
    | None, None ->
      (match report.result, assurance.status with
       | Report.Unknown reason, Report.Unsupported ->
         Ok ("unavailable", Some reason, None, [], [])
       | _ -> Error "missing comparison plan requires an unsupported unknown report")
    | Some trace, Some candidate_report ->
      if assurance.status = Report.Unsupported then
        Error "unsupported comparison cannot have a complete obligation plan"
      else if candidate_report.Report.frozen_spec <> Some frozen then
        Error "candidate and comparison reports use different frozen contracts"
      else
        let* () = match candidate_report.assurance with
          | Some candidate_assurance when candidate_assurance.profile = profile.id
                                         && candidate_assurance.status <> Report.Unsupported -> Ok ()
          | _ -> Error "candidate report has a missing, different or unsupported profile"
        in
        let* () = comparison_stages report candidate_report trace in
        let ids = trace.preservation.id
          :: List.map (fun (entry : Contract_verify.trace_entry) -> entry.obligation.id) trace.candidate in
        if not (List.for_all safe_id ids) then
          Error "evidence obligation identities must be filesystem-safe"
        else if List.length (List.sort_uniq String.compare ids) <> List.length ids then
          Error "evidence obligation identities must be unique across comparison stages"
        else
          Ok ("complete", None,
              Some ("candidate-report.json", Report.to_json candidate_report ^ "\n"),
              List.map query_file trace.candidate @ [preservation_file trace.preservation],
              List.map obligation_json trace.candidate @ [preservation_json trace.preservation])
    | _ -> Error "comparison trace and candidate report must be supplied together"
  in
  let contract = ("contract.json", frozen.canonical ^ "\n") in
  let profile_file = ("assurance-profile.json", profile.json ^ "\n") in
  let report_file = ("report.json", Report.to_json report ^ "\n") in
  let z3_version, version_error = match provenance.z3_version with
    | Ok version -> Some version, None
    | Error reason -> None, Some reason
  in
  let input_json source =
    Printf.sprintf "{\"sha256\":%s,\"size_bytes\":%d}"
      (json_string (Sha256.string source)) (String.length source)
  in
  let manifest = Printf.sprintf
    "{\"schema_version\":%d,\"operation\":\"repair_comparison\",\"inputs\":{\"before\":%s,\"after\":%s},\"contract\":%s,\"assurance_profile\":{\"id\":%s,\"artifact\":%s},\"soundcheck\":{\"executable_sha256\":%s,\"ocaml_version\":%s,\"report_schema_version\":%d},\"solver\":{\"name\":\"z3\",\"version\":%s,\"version_error\":%s},\"obligation_plan\":{\"status\":%s,\"reason\":%s},\"obligations\":[%s],\"candidate_report\":%s,\"report\":%s,\"result\":%s}\n"
    comparison_schema_version (input_json before) (input_json after)
    (artifact_json contract) (json_string profile.id) (artifact_json profile_file)
    (json_string provenance.executable_sha256) (json_string provenance.ocaml_version)
    Report.schema_version (json_option z3_version) (json_option version_error)
    (json_string plan_status) (json_option plan_reason) (String.concat "," obligations)
    (Option.fold ~none:"null" ~some:artifact_json candidate_file)
    (artifact_json report_file) (json_string (outcome_name report.result))
  in
  Ok ([contract; profile_file] @ Option.to_list candidate_file @ [report_file]
      @ queries @ ["manifest.json", manifest])

let files bundle = bundle

let write ~directory bundle =
  try
    Unix.mkdir directory 0o700;
    Unix.mkdir (Filename.concat directory "queries") 0o700;
    List.iter
      (fun (relative, contents) ->
        let target = Filename.concat directory relative in
        let manifest = relative = "manifest.json" in
        let path = if manifest then target ^ ".tmp" else target in
        let channel =
          open_out_gen [ Open_wronly; Open_creat; Open_excl; Open_binary ] 0o600 path
        in
        Fun.protect ~finally:(fun () -> close_out_noerr channel) (fun () ->
            output_string channel contents;
            close_out channel);
        if manifest then begin
          (* Publish only a fully written manifest, without replacing a path
             even if it appeared after we created the private directory. *)
          Unix.link path target;
          Unix.unlink path
        end)
      bundle;
    Ok ()
  with
  | Sys_error reason -> Error reason
  | Unix.Unix_error (Unix.EEXIST, _, _) ->
    Error (Printf.sprintf "evidence destination already exists: %s" directory)
  | Unix.Unix_error (error, operation, argument) ->
    Error
      (Printf.sprintf "%s(%s): %s" operation argument (Unix.error_message error))

let network_schema_version = 4

let network_flow_json (flow : Ir.network_flow) =
  let endpoint_json (endpoint : Ir.network_endpoint) =
    Printf.sprintf "{\"namespace\":%s,\"pod\":%s}"
      (json_string endpoint.namespace) (json_string endpoint.pod) in
  let protocol = match flow.protocol with Ir.Tcp -> "TCP" | Ir.Udp -> "UDP" in
  Printf.sprintf
    "{\"source_pod\":%s,\"destination_pod\":%s,\"protocol\":%s,\"destination_port\":%d}"
    (endpoint_json flow.source_pod) (endpoint_json flow.destination_pod)
    (json_string protocol) flow.destination_port

let network_model_json (model : Solve.model) =
  let legacy = model_json model in
  let flow = match model.network_flow with
    | Some flow -> network_flow_json flow
    | None -> "null" in
  String.sub legacy 0 (String.length legacy - 1)
  ^ ",\"network_flow\":" ^ flow ^ "}"

let create_network ~config ~profile ~provenance ~(report : Report.t) ~trace =
  let ( let* ) = Result.bind in
  let* () = match trace with
    | None -> Ok ()
    | Some entries -> verification_stages report entries in
  let* () = match trace with
    | None -> Ok ()
    | Some entries ->
      if List.exists (fun (entry : Contract_verify.trace_entry) ->
          match entry.execution with
          | Contract_verify.Executed (Solve.Violated model) -> model.network_flow = None
          | _ -> false) entries then
        Error "network evidence has an executed SAT model without a typed flow"
      else Ok () in
  let* () = match report.result, trace with
    | Report.Violated witness, Some entries ->
      (match List.find_opt (fun (entry : Contract_verify.trace_entry) ->
           entry.obligation.phase = Contract_verify.Clause
           && (match entry.execution with
               | Contract_verify.Executed (Solve.Violated _) -> true
               | _ -> false)) entries with
       | None -> Error "network evidence has no decisive clause SAT"
       | Some entry ->
         (match entry.execution, witness.network_flow, report.clause with
          | Contract_verify.Executed (Solve.Violated model), Some flow, Some clause
            when model.network_flow = Some flow
              && List.mem clause.name entry.obligation.clauses -> Ok ()
          | _ -> Error "network report flow or clause disagrees with decisive SAT model"))
    | Report.Violated _, None -> Error "network violation evidence needs a trace"
    | _ -> Ok () in
  create_with ~bundle_schema_version:network_schema_version
    ~report_schema_version:Report.network_schema_version
    ~report_json:Report.to_network_json
    ~obligation_json:(obligation_json_with network_model_json)
    ~config ~profile ~provenance ~report ~trace
