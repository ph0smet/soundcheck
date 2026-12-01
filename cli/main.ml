(* Soundcheck CLI (v0): verify a Kong declarative config against a security
   property. Exit codes: 0 proved, 1 input/output or verification error, 2 usage,
   3 violated, 4 unknown,
   5 vacuous, 6 inconsistent contract. *)

open Soundcheck_core
open Soundcheck_kong

let usage () =
  prerr_endline
    "usage: soundcheck verify <config.yaml> --contract CONTRACT.yaml\n\
    \                                       [--evidence-dir NEW_DIRECTORY]\n\
    \   or: soundcheck verify <config.yaml> [--property P] [--path-prefix PREFIX]\n\
    \                                       [--method METHOD] [--host HOST]\n\
    \                                       [--format human|json|github] [--emit-smt PATH]\n\
    \  --property     no-anonymous-access (default) | rate-limit-on-public\n\
    \                 | no-shadowed-routes | admin-api-not-reachable\n\
    \                 | authenticated-access | network-restricted-access\n\
    \  --path-prefix  prefix for no-anonymous-access (default /admin)\n\
    \  --trusted-cidr trusted IPv4 block; required for network-restricted-access\n\
    \                 (admin-api-not-reachable default 127.0.0.1/32)\n\
    \  --method       optional exact method for paired contracts (default all)\n\
    \  --host         optional exact host for paired contracts (default all)\n\
    \  --contract     frozen, human-confirmed contract artifact; excludes property/scope flags\n\
    \                 also supports protected-prefix-with-public-exceptions\n\
    \  --format       human (default) | json\n\
    \  --emit-smt     write a single-property SMT-LIB2 query to PATH (not contracts)\n\
    \  --evidence-dir write a complete audit bundle to a new directory; requires --contract\n\
     \n\
     usage: soundcheck compare <before.yaml> <after.yaml>\n\
    \                           [--contract CONTRACT.yaml]\n\
    \                           [--mode decision|route-service|service-target|upstream-uri]\n\
    \                           [--format human|json] [--emit-smt PATH]\n\
    \  Without --contract, compare every modeled Allow/Deny decision.\n\
    \  With --contract, verify the replacement and preserve decisions outside\n\
    \  the frozen contract scope.\n\
     \n\
     usage: soundcheck rbac prepare EXPORT.json [--receipt NEW_FILE]\n\
     usage: soundcheck rbac inventory PLAN.json [--receipt NEW_FILE]\n\
     usage: soundcheck rbac bootstrap --kubernetes-version 1.34.0 --pack NAME [--pack NAME...] [--receipt NEW_FILE]\n\
     usage: soundcheck rbac inspect SNAPSHOT.json --contract CONTRACT.json\n\
     usage: soundcheck rbac coverage SNAPSHOT.json --contract CONTRACT.json\n\
     usage: soundcheck rbac catalogue CRDS --input-format json|yaml [--crd-only] [--receipt NEW_FILE]\n\
    \  Prepare supported static JSON exports; this is not verification or a completeness check.\n\
     usage: soundcheck rbac verify SNAPSHOT.json --contract CONTRACT.json [--format human|json|github] [--evidence-dir NEW_DIRECTORY]\n\
     usage: soundcheck rbac compare BEFORE.json AFTER.json --contract CONTRACT.json [--format human|json|github] [--evidence-dir NEW_DIRECTORY]\n\
     usage: soundcheck rbac change BEFORE.json AFTER.json --contract CHANGE.json [--format human|json|github] [--evidence-dir NEW_DIRECTORY]\n\
     usage: soundcheck rbac sequence BEFORE.json AFTER.json --contract SEQUENCE.json [--format human|json|github] [--evidence-dir NEW_DIRECTORY]\n\
    \  Verify versioned static RBAC access requirements, or verify a repair and preserve other decisions.\n\
     usage: soundcheck network-policy verify SNAPSHOT.json --contract CONTRACT.json [--format human|json] [--evidence-dir NEW_DIRECTORY]\n\
     usage: soundcheck profile kong|kubernetes-network-policy|kubernetes-rbac|kubernetes-rbac-policy-change[-v2]|kubernetes-rbac-policy-sequence[-v2|-v3] [--format human|json]\n\
    \  Kong accepts --profile-version 11|12 (default 11), or --contract FILE to inspect its frozen target profile.\n\
    \  RBAC also accepts --contract-version 1|2|3|4|5|6|7|8|9|10 (default 1).\n\
    \  Print the versioned connector assurance profile and exit.\n\
     \n\
     usage: soundcheck mcp [--connector kong] [--contract CONTRACT.yaml]\n\
     usage: soundcheck mcp --connector kubernetes-rbac --contract CONTRACT.json [--baseline SNAPSHOT.json]\n\
     usage: soundcheck mcp --connector kubernetes-network-policy --contract CONTRACT.json\n\
    \  With --contract, the MCP verify tool accepts config only and keeps the\n\
    \  human-confirmed specification immutable for the server lifetime.";
  exit 2

type format = Human | Json
type verify_format = Standard of format | Github

let parse_format rest =
  let rec find = function
    | "--format" :: "human" :: _ -> Human
    | "--format" :: "json" :: _ -> Json
    | "--format" :: other :: _ ->
      Printf.eprintf "unknown --format %S (expected human|json)\n" other;
      exit 2
    | _ :: tl -> find tl
    | [] -> Human
  in
  find rest

let parse_verify_format rest =
  let rec find = function
    | "--format" :: "human" :: _ -> Standard Human
    | "--format" :: "json" :: _ -> Standard Json
    | "--format" :: "github" :: _ -> Github
    | "--format" :: other :: _ ->
      Printf.eprintf
        "unknown --format %S (expected human|json|github)\n" other;
      exit 2
    | _ :: tail -> find tail
    | [] -> Standard Human
  in
  find rest

let parse_path_prefix rest =
  let rec find = function
    | "--path-prefix" :: v :: _ -> v
    | _ :: tl -> find tl
    | [] -> "/admin"
  in
  find rest

let parse_optional flag rest =
  let rec find = function
    | name :: value :: _ when name = flag -> Some value
    | _ :: tl -> find tl
    | [] -> None
  in
  find rest

let has_flag flag = List.exists (fun value -> value = flag)

let reject_unfrozen_target_flags rest =
  match
    [ "--target-version"; "--router-flavor" ]
    |> List.find_opt (fun flag -> has_flag flag rest)
  with
  | None -> ()
  | Some flag ->
    Printf.eprintf
      "%s is not supported without --contract; select the target in a schema-3 artifact\n"
      flag;
    exit 2

let parse_contract_path rest =
  let rec find = function
    | "--contract" :: path :: _ when not (String.starts_with ~prefix:"--" path) ->
      Some path
    | "--contract" :: _ ->
      prerr_endline "--contract requires a PATH";
      exit 2
    | _ :: tail -> find tail
    | [] -> None
  in
  find rest

let parse_trusted_cidr ?default rest =
  let raw =
    let rec find = function
      | "--trusted-cidr" :: v :: _ -> Some v
      | _ :: tl -> find tl
      | [] -> default
    in
    find rest
  in
  match raw with
  | None ->
    prerr_endline "--trusted-cidr is required for network-restricted-access";
    exit 2
  | Some raw ->
    (match Cidr.parse raw with
     | Ok c -> c
     | Error e ->
       Printf.eprintf "bad --trusted-cidr %S: %s\n" raw e;
       exit 2)

let parse_property rest : Verify.property =
  let rec find = function
    | "--property" :: "no-anonymous-access" :: _ ->
      Verify.No_anonymous_access (parse_path_prefix rest)
    | "--property" :: "rate-limit-on-public" :: _ -> Verify.Rate_limit_on_public
    | "--property" :: "no-shadowed-routes" :: _ -> Verify.No_shadowed_routes
    | "--property" :: "admin-api-not-reachable" :: _ ->
      Verify.Admin_api_not_reachable
        (parse_trusted_cidr ~default:"127.0.0.1/32" rest)
    | "--property" :: "authenticated-access" :: _ ->
      Verify.Authenticated_access
        { path_prefix = parse_path_prefix rest;
          method_ = parse_optional "--method" rest;
          host = parse_optional "--host" rest }
    | "--property" :: "network-restricted-access" :: _ ->
      Verify.Network_restricted_access
        { path_prefix = parse_path_prefix rest;
          method_ = parse_optional "--method" rest;
          host = parse_optional "--host" rest;
          trusted_cidr = parse_trusted_cidr rest }
    | "--property" :: other :: _ ->
      Printf.eprintf
        "unknown --property %S (expected \
         no-anonymous-access|rate-limit-on-public|no-shadowed-routes|\
         admin-api-not-reachable|authenticated-access|network-restricted-access)\n"
        other;
      exit 2
    | _ :: tl -> find tl
    | [] -> Verify.No_anonymous_access (parse_path_prefix rest)
  in
  find rest

let parse_emit_smt rest =
  let rec find = function
    | "--emit-smt" :: v :: _ -> Some v
    | [ "--emit-smt" ] ->
      prerr_endline "--emit-smt requires a PATH";
      exit 2
    | _ :: tl -> find tl
    | [] -> None
  in
  find rest

let parse_evidence_dir rest =
  let rec find found = function
    | "--evidence-dir" :: path :: tail
      when path <> "" && not (String.starts_with ~prefix:"--" path) ->
      if Option.is_some found then begin
        prerr_endline "--evidence-dir may only be specified once";
        exit 2
      end;
      find (Some path) tail
    | "--evidence-dir" :: _ ->
      prerr_endline "--evidence-dir requires a NEW_DIRECTORY";
      exit 2
    | _ :: tail -> find found tail
    | [] -> found
  in
  find None rest

let reject_evidence_dir rest =
  if has_flag "--evidence-dir" rest then begin
    prerr_endline "--evidence-dir is only supported by verify with --contract";
    exit 2
  end

let exit_code : Report.outcome -> int = function
  | Report.Proved -> 0
  | Report.Vacuous -> 5
  | Report.Inconsistent _ -> 6
  | Report.Violated _ -> 3
  | Report.Unknown _ -> 4

let print_verify_error format ~file ~title message =
  match format with
  | Github ->
    print_endline (Soundcheck_ci.Github_annotation.error ~file ~title message)
  | Standard _ -> Printf.eprintf "%s: %s\n" title message

let run_verify file rest =
  let format = parse_verify_format rest in
  let emit_smt = parse_emit_smt rest in
  let evidence_dir = parse_evidence_dir rest in
  if Option.is_some evidence_dir && not (has_flag "--contract" rest) then begin
    prerr_endline "--evidence-dir requires --contract";
    exit 2
  end;
  if Option.is_some evidence_dir && Option.is_some emit_smt then begin
    prerr_endline "--evidence-dir cannot be combined with --emit-smt";
    exit 2
  end;
  let contract_spec, property =
    match parse_contract_path rest with
    | None ->
      reject_unfrozen_target_flags rest;
      (None, parse_property rest)
    | Some path ->
      let conflicting =
        [ "--property"; "--path-prefix"; "--method"; "--host";
          "--trusted-cidr"; "--target-version"; "--router-flavor" ]
        |> List.find_opt (fun flag -> has_flag flag rest)
      in
      (match conflicting with
       | Some flag ->
         Printf.eprintf "%s cannot be combined with --contract\n" flag;
         exit 2
       | None ->
         match Contract_spec.read_file path with
         | Error error ->
           print_verify_error format ~file:path ~title:"contract error" error;
           exit 2
         | Ok spec -> (Some spec, Contract_spec.to_property spec))
  in
  (* Read the config here so a missing/unreadable file is a CLI-level error;
     the verification pipeline itself is the shared {!Verify.run}. *)
  match Parse.read_file file with
  | Error e ->
    (* File failures are CLI-level errors rather than verification outcomes. *)
    print_verify_error format ~file ~title:"parse error" e;
    exit 1
  | Ok config ->
    (match Verify.run_with_trace ?emit_smt
             ?target:(Option.bind contract_spec (fun spec -> spec.Contract_spec.target))
             ~property config with
     | Error e ->
       print_verify_error format ~file ~title:"verification error" e;
       exit 1
     | Ok (report, trace) ->
       let report =
         match contract_spec with
         | None -> report
         | Some spec -> Contract_spec.bind_report spec report
       in
       (match evidence_dir with
        | None -> ()
        | Some directory ->
          let bundle_result =
            match Evidence.collect_provenance () with
            | Error reason -> Error reason
            | Ok provenance ->
              let profile : Evidence.profile =
                let acl =
                  match contract_spec with
                  | Some { Contract_spec.kind = Contract_spec.Consumer_acl_access _; _ } -> true
                  | _ -> false
                in
                let target =
                  Option.bind contract_spec (fun spec -> spec.Contract_spec.target)
                in
                { id = (Assurance.selected_profile_for_target ?target ~acl ()).id;
                  json = Assurance.profile_json ?target ~acl () }
              in
              match Evidence.create ~config ~profile ~provenance ~report ~trace with
              | Error reason -> Error reason
              | Ok bundle -> Evidence.write ~directory bundle
          in
          match bundle_result with
          | Ok () -> ()
          | Error error ->
            print_verify_error format ~file ~title:"evidence error" error;
            exit 1);
       let rendered =
         match format with
         | Standard Human -> Report.to_human report
         | Standard Json -> Report.to_json report
         | Github -> Soundcheck_ci.Github_annotation.render ~file report
       in
       print_endline rendered;
       exit (exit_code report.result))

let run_mcp rest =
  let rec options connector contract baseline = function
    | [] -> Option.value ~default:"kong" connector,contract,baseline
    | "--connector" :: ("kong"|"kubernetes-rbac"|"kubernetes-network-policy" as value) :: tail when connector=None ->
      options (Some value) contract baseline tail
    | "--contract" :: value :: tail when contract=None && value<>"" && not (String.starts_with ~prefix:"--" value) ->
      options connector (Some value) baseline tail
    | "--baseline" :: value :: tail when baseline=None && value<>"" && not (String.starts_with ~prefix:"--" value) ->
      options connector contract (Some value) tail
    | _ -> usage () in
  let connector,contract_path,baseline_path = options None None None rest in
  match connector,contract_path,baseline_path with
  | "kong",None,None -> Soundcheck_mcp.Server.run ()
  | "kong",Some path,None ->
    (match Contract_spec.read_file path with
     | Error error ->
       Printf.eprintf "contract error: %s\n" error;
       exit 2
     | Ok contract -> Soundcheck_mcp.Server.run ~contract ())
  | "kubernetes-rbac",Some path,baseline_path ->
    let module K = Soundcheck_kubernetes_rbac in
    (try
      let source = Rbac.read path in
      let baseline = Option.map Rbac.read baseline_path in
      let server = if K.Sequence_spec.has_kind source then
        (match K.Sequence_spec.of_string source with
         | Ok contract -> (match baseline with
             | Some baseline -> Soundcheck_mcp.Rbac_server.create_sequence ~contract ~baseline
             | None -> Error "policy-sequence MCP requires an immutable --baseline")
         | Error reason -> Error reason)
        else if K.Change_spec.has_kind source then
        (match K.Change_spec.of_string source with
         | Ok contract -> (match baseline with
             | Some baseline -> Soundcheck_mcp.Rbac_server.create_change ~contract ~baseline
             | None -> Error "policy-change MCP requires an immutable --baseline")
         | Error reason -> Error reason)
        else (match K.Contract_spec.of_string source with
            | Error reason -> Error reason
            | Ok contract -> Soundcheck_mcp.Rbac_server.create ~contract ?baseline ()) in
        (match server with
         | Error reason -> prerr_endline reason;exit 2
         | Ok server -> Soundcheck_mcp.Rbac_server.run server)
    with Sys_error reason -> prerr_endline reason;exit 1)
  | "kubernetes-network-policy",Some path,None ->
    (match Network_policy.read path with
     | Error reason -> prerr_endline reason;exit 1
     | Ok source ->
       (match Soundcheck_kubernetes_network_policy.Contract_spec.of_string source with
        | Error reason -> prerr_endline ("contract error: " ^ reason);exit 2
        | Ok contract ->
          Soundcheck_mcp.Network_policy_server.create ~contract
          |> Soundcheck_mcp.Network_policy_server.run))
  | _ -> usage ()

let run_compare before_file after_file rest =
  reject_evidence_dir rest;
  let format = parse_format rest in
  let emit_smt = parse_emit_smt rest in
  let mode =
    let rec find = function
      | "--mode" :: "decision" :: _ -> Compare.Security_decision
      | "--mode" :: "route-service" :: _ -> Compare.Route_service
      | "--mode" :: "service-target" :: _ -> Compare.Service_target
      | "--mode" :: "upstream-uri" :: _ -> Compare.Upstream_uri
      | "--mode" :: value :: _ ->
        Printf.eprintf
          "unknown --mode %S (expected decision|route-service|service-target|upstream-uri)\n"
          value;
        exit 2
      | [ "--mode" ] ->
        prerr_endline
          "--mode requires decision, route-service, service-target, or upstream-uri";
        exit 2
      | _ :: tail -> find tail
      | [] -> Compare.Security_decision
    in
    find rest
  in
  let contract =
    match parse_contract_path rest with
    | None ->
      reject_unfrozen_target_flags rest;
      None
    | Some path ->
      let conflicting =
        [ "--property"; "--path-prefix"; "--method"; "--host";
          "--trusted-cidr"; "--target-version"; "--router-flavor" ]
        |> List.find_opt (fun flag -> has_flag flag rest)
      in
      (match conflicting with
       | Some flag ->
         Printf.eprintf "%s cannot be combined with --contract\n" flag;
         exit 2
       | None -> ());
      (match Contract_spec.read_file path with
       | Ok contract -> Some contract
       | Error error ->
         Printf.eprintf "contract error: %s\n" error;
         exit 2)
  in
  match Parse.read_file before_file, Parse.read_file after_file with
  | Error error, _ | _, Error error ->
    Printf.eprintf "parse error: %s\n" error;
    exit 1
  | Ok before_source, Ok after_source ->
    (match contract with
     | Some contract ->
       (match
          Compare.run_repair ?emit_smt ~mode ~contract before_source after_source
        with
        | Error error ->
          Printf.eprintf "comparison error: %s\n" error;
          exit 1
        | Ok report ->
          print_endline
            (match format with
             | Human -> Compare.repair_to_human report
             | Json -> Compare.repair_to_json report);
          exit
            (match report.result with
             | Compare.Valid_repair -> 0
             | Compare.Out_of_scope_regression _ -> 3
             | Compare.Repair_unknown _ -> 4
             | Compare.Contract_failed -> exit_code report.contract_report.result))
     | None ->
    (match Compare.run ?emit_smt ~mode before_source after_source with
     | Error error ->
       Printf.eprintf "comparison error: %s\n" error;
       exit 1
     | Ok report ->
       print_endline
         (match format with Human -> Compare.to_human report | Json -> Compare.to_json report);
       exit
         (match report.result with
          | Compare.Equivalent -> 0
          | Compare.Different _ -> 3
          | Compare.Unknown _ -> 4)))

let run_profile connector rest =
  let rec options format version contract_path = function
    | [] -> Option.value ~default:Human format, version, contract_path
    | "--format" :: ("human"|"json" as value) :: rest when format = None ->
      options (Some (if value = "human" then Human else Json)) version contract_path rest
    | "--format" :: other :: _ when format = None ->
      Printf.eprintf "unknown --format %S (expected human|json)\n" other; exit 2
    | ["--format"] when format = None ->
      prerr_endline "--format requires human or json"; exit 2
    | "--contract-version" :: ("1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9"|"10" as value) :: rest
        when connector = "kubernetes-rbac" && version = None ->
      options format (Some (int_of_string value)) contract_path rest
    | "--profile-version" :: ("11"|"12" as value) :: rest
        when connector = "kong" && version = None ->
      options format (Some (int_of_string value)) contract_path rest
    | "--contract" :: path :: rest
        when connector = "kong" && contract_path = None && path <> "" &&
             not (String.starts_with ~prefix:"--" path) ->
      options format version (Some path) rest
    | _ -> usage () in
  let format,requested_version,contract_path = options None None None rest in
  if Option.is_some contract_path && Option.is_some requested_version then begin
    prerr_endline "--contract cannot be combined with --profile-version";
    exit 2
  end;
  let version =
    Option.value ~default:(if connector = "kong" then 11 else 1) requested_version
  in
  if not (List.mem connector ["kong";"kubernetes-network-policy";"kubernetes-rbac";"kubernetes-rbac-policy-change";
      "kubernetes-rbac-policy-change-v2";"kubernetes-rbac-policy-sequence";"kubernetes-rbac-policy-sequence-v2";"kubernetes-rbac-policy-sequence-v3"]) then begin
    Printf.eprintf "unknown connector %S (expected kong|kubernetes-network-policy|kubernetes-rbac|kubernetes-rbac-policy-change[-v2]|kubernetes-rbac-policy-sequence[-v2|-v3])\n" connector;
    exit 2
  end;
  let selected_contract =
    match contract_path with
    | None -> None
    | Some path ->
      (match Contract_spec.read_file path with
       | Ok spec -> Some spec
       | Error reason ->
         Printf.eprintf "contract error: %s\n" reason;
         exit 2)
  in
  let rendered =
    match connector,format with
    | "kong",Human when Option.is_some selected_contract ->
      let spec = Option.get selected_contract in
      Assurance.profile_human ?target:spec.target
        ~acl:(match spec.kind with Contract_spec.Consumer_acl_access _ -> true | _ -> false) ()
    | "kong",Json when Option.is_some selected_contract ->
      let spec = Option.get selected_contract in
      Assurance.profile_json ?target:spec.target
        ~acl:(match spec.kind with Contract_spec.Consumer_acl_access _ -> true | _ -> false) ()
    | "kubernetes-rbac-policy-change",Human -> Soundcheck_kubernetes_rbac.Policy_change.profile_human_for_version 1
    | "kubernetes-rbac-policy-change",Json -> Soundcheck_kubernetes_rbac.Policy_change.profile_json
    | "kubernetes-rbac-policy-change-v2",Human -> Soundcheck_kubernetes_rbac.Policy_change.profile_human_for_version 2
    | "kubernetes-rbac-policy-change-v2",Json -> Soundcheck_kubernetes_rbac.Policy_change.profile_json_for_version 2
    | "kubernetes-rbac-policy-sequence-v2",Human -> Soundcheck_kubernetes_rbac.Policy_sequence.profile_human_for_version 2
    | "kubernetes-rbac-policy-sequence-v2",Json -> Soundcheck_kubernetes_rbac.Policy_sequence.profile_json_for_version 2
    | "kubernetes-rbac-policy-sequence-v3",Human -> Soundcheck_kubernetes_rbac.Policy_sequence.profile_human_for_version 3
    | "kubernetes-rbac-policy-sequence-v3",Json -> Soundcheck_kubernetes_rbac.Policy_sequence.profile_json_for_version 3
    | "kubernetes-rbac-policy-sequence",Human ->
      Soundcheck_kubernetes_rbac.Policy_sequence.profile_human
    | "kubernetes-rbac-policy-sequence",Json -> Soundcheck_kubernetes_rbac.Policy_sequence.profile_json
    | "kubernetes-rbac",Human -> Soundcheck_kubernetes_rbac.Assurance.profile_human ~version ()
    | "kubernetes-rbac",Json -> Soundcheck_kubernetes_rbac.Assurance.profile_json ~version ()
    | "kubernetes-network-policy",Human -> Soundcheck_kubernetes_network_policy.Assurance.profile_human
    | "kubernetes-network-policy",Json -> Soundcheck_kubernetes_network_policy.Assurance.profile_json ()
    | "kong",Human -> Assurance.profile_human ~acl:(version = 12) ()
    | "kong",Json -> Assurance.profile_json ~acl:(version = 12) ()
    | _ -> usage ()
  in
  print_endline rendered

let () =
  match Array.to_list Sys.argv with
  | _ :: "rbac" :: rest -> Rbac.run rest
  | _ :: "network-policy" :: rest -> Network_policy.run rest
  | _ :: "verify" :: file :: rest -> run_verify file rest
  | _ :: "compare" :: before_file :: after_file :: rest ->
    run_compare before_file after_file rest
  | _ :: "profile" :: connector :: rest -> run_profile connector rest
  | _ :: "mcp" :: rest -> run_mcp rest
  | _ -> usage ()
