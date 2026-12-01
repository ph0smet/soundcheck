open Soundcheck_core
module K = Soundcheck_kubernetes_network_policy

let usage () =
  prerr_endline
    "usage: soundcheck network-policy verify SNAPSHOT.json --contract CONTRACT.json [--format human|json] [--evidence-dir NEW_DIRECTORY]";
  exit 2

let read path =
  try
    let channel = open_in_bin path in
    Ok (Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
        really_input_string channel (in_channel_length channel)))
  with Sys_error reason -> Error reason

let exit_code : Report.outcome -> int = function
  | Proved -> 0 | Violated _ -> 3 | Unknown _ -> 4
  | Vacuous -> 5 | Inconsistent _ -> 6

let verify snapshot_path options =
  let rec parse contract format evidence = function
    | [] -> (contract,format,evidence)
    | "--contract" :: value :: rest when contract=None && value<>""
        && not (String.starts_with ~prefix:"--" value) ->
      parse (Some value) format evidence rest
    | "--format" :: "human" :: rest when format=None ->
      parse contract (Some `Human) evidence rest
    | "--format" :: "json" :: rest when format=None ->
      parse contract (Some `Json) evidence rest
    | "--evidence-dir" :: value :: rest when evidence=None && value<>""
        && not (String.starts_with ~prefix:"--" value) ->
      parse contract format (Some value) rest
    | _ -> usage () in
  let contract_path,format,evidence_dir = parse None None None options in
  let contract_path = match contract_path with Some path -> path | None -> usage () in
  let format = Option.value ~default:`Human format in
  let contract_source = match read contract_path with
    | Ok source -> source
    | Error reason -> Printf.eprintf "contract read error: %s\n" reason; exit 1 in
  let contract = match K.Contract_spec.of_string contract_source with
    | Ok contract -> contract
    | Error reason -> Printf.eprintf "contract error: %s\n" reason; exit 2 in
  let snapshot = match read snapshot_path with
    | Ok source -> source
    | Error reason -> Printf.eprintf "snapshot read error: %s\n" reason; exit 1 in
  let report,trace = K.Verify.run_with_trace contract snapshot in
  (match evidence_dir with
   | None -> ()
   | Some directory ->
     let profile : Evidence.profile =
       {id=K.Assurance.profile_id;json=K.Assurance.profile_json ()} in
     let result =
       let ( let* ) = Result.bind in
       let* provenance = Evidence.collect_provenance () in
       let* bundle = Evidence.create_network ~config:snapshot ~profile ~provenance
           ~report ~trace in
       Evidence.write ~directory bundle in
     (match result with
      | Ok () -> ()
      | Error reason -> Printf.eprintf "evidence error: %s\n" reason; exit 1));
  print_endline (match format with
      | `Human -> Report.to_human report
      | `Json -> Report.to_network_json report);
  exit (exit_code report.result)

let run = function
  | "verify" :: snapshot_path :: options when snapshot_path<>""
      && not (String.starts_with ~prefix:"--" snapshot_path) ->
    verify snapshot_path options
  | _ -> usage ()
