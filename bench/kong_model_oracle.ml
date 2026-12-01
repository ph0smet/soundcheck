open Soundcheck_core
open Soundcheck_kong

let usage () =
  prerr_endline
    "usage: kong_model_oracle CONFIG PRINCIPAL SCHEME METHOD PATH HOST SNI SOURCE-IP [HEADER-NAME:VALUE ...]";
  exit 2

let parse_header value =
  match String.index_opt value ':' with
  | Some index ->
    let name = String.sub value 0 index |> String.lowercase_ascii in
    let contents =
      String.sub value (index + 1) (String.length value - index - 1)
      |> String.lowercase_ascii
    in
    (name, contents)
  | None ->
    prerr_endline (Printf.sprintf "invalid header %S (expected NAME:VALUE)" value);
    exit 2

let parse_source value =
  let octet part =
    part <> "" && String.length part <= 3
    && (String.length part = 1 || part.[0] <> '0')
    && String.for_all (fun c -> c >= '0' && c <= '9') part
    && int_of_string part <= 255
  in
  match String.split_on_char '.' value with
  | [ a; b; c; d ] when List.for_all octet [ a; b; c; d ] ->
    (match Cidr.parse value with Ok cidr -> cidr.base | Error _ -> assert false)
  | _ ->
    prerr_endline (Printf.sprintf "invalid probe source IP %S (expected canonical IPv4 address)" value);
    exit 2

let service_for_route (config : Ast.config) route =
  let services =
    List.filter_map
      (fun (service : Ast.service) ->
        if List.exists (fun (candidate : Ast.route) -> candidate.name = route) service.routes
        then Some service.name
        else None)
      config.services
    |> List.sort_uniq String.compare
  in
  match services with
  | [] -> "-"
  | [ service ] -> service
  | _ ->
    prerr_endline
      (Printf.sprintf "route name %S is not unique across services" route);
    exit 2

let read_file path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in channel)
    (fun () -> really_input_string channel (in_channel_length channel))

let selected_target () =
  match
    Sys.getenv_opt "SOUNDCHECK_KONG_ORACLE_TARGET_VERSION",
    Sys.getenv_opt "SOUNDCHECK_KONG_ORACLE_ROUTER_FLAVOR"
  with
  | None, None -> None
  | Some version, Some router_flavor ->
    (match Target.of_strings ~edition:"oss" ~version ~router_flavor with
     | Ok target -> Some target
     | Error reason -> prerr_endline reason; exit 2)
  | _ ->
    prerr_endline "both Kong oracle target version and router flavor are required";
    exit 2

let confirm_unsupported ?target source =
  (* Unsupported is a boundary check of the public verification pipeline, not
     agreement between a target decision and an invented model decision. In
     particular a solver timeout must never satisfy this expectation. *)
  match Verify.run ?target ~property:(Verify.No_anonymous_access "/") source with
  | Ok { Report.result = Report.Unknown _;
         assurance = Some { status = Report.Unsupported; _ }; _ } ->
    print_endline "unsupported\tunknown";
    exit 0
  | _ ->
    prerr_endline "fragment rejection did not produce Unknown with Unsupported assurance";
    exit 2

let () =
  if Array.length Sys.argv < 9 then usage ();
  let target = selected_target () in
  let source_ip = parse_source Sys.argv.(8) in
  (* The fixture, not the policy decision, assigns the abstract principal.
     In particular an invalid/missing key is anonymous even if Kong permits it
     through an explicit anonymous-consumer fallback. *)
  let principal =
    match Sys.argv.(2) with
    | "anonymous" -> Ir.Anonymous
    | "authenticated" -> Ir.Authenticated "conformance-user"
    | value when String.starts_with ~prefix:"consumer:" value ->
      Ir.Authenticated
        (String.sub value 9 (String.length value - 9))
    | value ->
      prerr_endline (Printf.sprintf "invalid probe principal %S" value);
      exit 2
  in
  let source = read_file Sys.argv.(1) in
  let config =
    match Parse.parse_string source with
    | Ok config -> config
    | Error error -> prerr_endline error; exit 2
  in
  (match Validate.check config with
   | Error error -> prerr_endline error; exit 2
   | Ok () -> ());
  let active_acl =
    List.exists
      (fun (plugin : Ast.plugin) ->
        plugin.name = "acl" && Plugin_support.active_http plugin)
      (Plugin_support.all config)
  in
  let acl_mode = String.starts_with ~prefix:"consumer:" Sys.argv.(2) || active_acl in
  (match Fragment.check ?target ~allow_acl:acl_mode config with
   | Error _ -> confirm_unsupported ?target source
   | Ok () -> ());
  (* A malformed active ACL fixture must not acquire an exact oracle decision
     merely because Consumer extraction produced an empty list. The missing-ACL
     mutation remains a generic Key Auth probe. *)
  (if active_acl then
     match Consumer_acl.check config with
     | Error reason -> prerr_endline reason; exit 2
     | Ok () -> ());
  let headers =
    List.init (Array.length Sys.argv - 9) (fun index ->
        parse_header Sys.argv.(index + 9))
  in
  let request : Ir.request =
    { object_request = None; principal;
      action = String.uppercase_ascii Sys.argv.(4);
      (* The harness sends a transport path, while the IR request domain is the
         path Kong presents to its router after URI normalization. The fixed
         target tuple remains an independent assertion in run.sh. *)
      resource = Path_normalization.normalize_literal Sys.argv.(5);
      context = headers;
      source = source_ip;
      host = String.lowercase_ascii Sys.argv.(6);
      scheme = String.lowercase_ascii Sys.argv.(3);
      sni = Sys.argv.(7); network_flow = None }
  in
  let policy = Lower.to_policy ?target config in
  let routes =
    policy.rules
    |> List.filter (Ir.selected policy request)
    |> List.map (fun (rule : Ir.rule) -> rule.id)
    |> List.sort_uniq String.compare
  in
  let no_route_possible =
    not
      (List.exists
         (fun (rule : Ir.rule) -> rule.match_complete && Ir.matches rule.match_ request)
         policy.rules)
  in
  (* Internal harness protocol, not the public report schema. Unknown ordering
     keeps every possible routing identity. The harness checks containment and
     must <= actual <= may, and reports conservative checks separately. *)
  Printf.printf "supported\t%s\t%s\n"
    (Ir.evaluate policy request |> Ir.string_of_decision |> String.lowercase_ascii)
    (if Ir.definitely_allows policy request then "allow" else "deny");
  (* A possible regex/header/host match may fail in the target. Unless at least
     one complete route definitely matches, "no selected route" is also a
     possible identity, independent of the may/must policy decisions above. *)
  if no_route_possible then print_endline "-\t-";
  List.iter
    (fun route -> Printf.printf "%s\t%s\n" route (service_for_route config route))
    routes
