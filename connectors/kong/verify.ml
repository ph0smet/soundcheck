(* Shared Kong verification pipeline: config text -> {!Soundcheck_core.Report.t}.

   Both adapters (CLI, MCP) drive this one function, so the
   parse -> lower -> encode -> solve -> lift sequence lives in exactly one place.
   Adapters own only their own I/O and exit/error conventions.

   This is Kong-specific glue (it names {!Parse}/{!Lower}/{!Lift}), so it lives in
   the connector, never in core — core stays connector-free. *)

open Soundcheck_core

(* Which invariant to verify. Adapters (CLI, MCP) validate the user-facing name
   into this variant, rejecting unknown names at their own boundary. *)
type property =
  | No_anonymous_access of string  (** path prefix that must require auth *)
  | Rate_limit_on_public
  | No_shadowed_routes
  | Admin_api_not_reachable of Cidr.t  (** trusted source block *)
  | Authenticated_access of {
      path_prefix : string;
      method_     : string option;
      host        : string option;
    }
      (** paired contract: anonymous denied and authenticated allowed *)
  | Network_restricted_access of {
      path_prefix  : string;
      method_      : string option;
      host         : string option;
      trusted_cidr : Cidr.t;
    }
      (** paired contract: untrusted sources denied and authenticated trusted
          sources allowed *)
  | Protected_prefix_with_public_exceptions of {
      path_prefix : string;
      method_ : string option;
      host : string option;
      public_path_prefixes : string list;
    }
      (** anonymous denied except on explicit public prefixes; authenticated
          access throughout and anonymous access on each exception preserved *)
  | Consumer_acl_access of {
      path_prefix : string;
      method_ : string option;
      host : string option;
      identities : Consumer_acl.identity list;
      allowed_consumers : string list;
    }
  | Transport_scope of {
      base : property;
      scheme : string option;
      sni : string option;
    }
      (** schema-v2 frozen complete identity mapping and named ACL access *)

(* Shared by the artifact reader and the typed API, so callers cannot bypass the
   strict exception boundary by constructing a property directly. *)
let validate_public_path_prefixes ~path_prefix prefixes =
  if prefixes = [] then Error "public_path_prefixes must be a nonempty list"
  else if List.length (List.sort_uniq String.compare prefixes) <> List.length prefixes
  then Error "public_path_prefixes must not contain duplicate prefixes"
  else
    match List.find_opt
      (fun prefix -> not (Path_normalization.is_normalized_literal prefix)) prefixes with
    | Some prefix ->
      Error (Printf.sprintf "public path prefix %S is not normalized" prefix)
    | None ->
      match List.find_opt
        (fun prefix -> prefix = path_prefix || not (String.starts_with ~prefix:path_prefix prefix))
        prefixes with
      | Some prefix ->
        Error (Printf.sprintf "public path prefix %S must be strictly inside %S" prefix path_prefix)
      | None -> Ok ()

let request_scope ~scheme ~sni ~path_prefix ~method_ ~host =
  Ir.And
    ([ Ir.Path_prefix path_prefix ]
     @ Option.to_list (Option.map (fun method_ -> Ir.Method_is method_) method_)
     @ Option.to_list
         (Option.map
            (fun host ->
              Ir.Host_matches (Regex.Lit (String.lowercase_ascii host)))
            host)
     @ Option.to_list (Option.map (fun scheme -> Ir.Scheme_is scheme) scheme)
     @ Option.to_list (Option.map (fun sni -> Ir.Sni_is sni) sni))

let scope_description ~scheme ~sni ~path_prefix ~method_ ~host =
  String.concat ", "
    ([ "path prefix " ^ path_prefix ]
     @ Option.to_list (Option.map (fun method_ -> "method " ^ method_) method_)
     @ Option.to_list (Option.map (fun host -> "host " ^ host) host)
     @ Option.to_list (Option.map (fun scheme -> "scheme " ^ scheme) scheme)
     @ Option.to_list (Option.map (fun sni -> "SNI " ^ sni) sni))

let authenticated_access_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host : Contract.t =
  let scope = request_scope ~scheme ~sni ~path_prefix ~method_ ~host in
  let scope_description = scope_description ~scheme ~sni ~path_prefix ~method_ ~host in
  { Contract.name = "authenticated-access";
    description =
      "Anonymous requests must be denied and authenticated requests allowed for "
      ^ scope_description;
    clauses =
      [ Contract.must_deny ~name:"anonymous-access-denied"
          ~description:("Anonymous requests are denied for " ^ scope_description)
          (Ir.And [ scope; Ir.Is_anonymous ]);
        Contract.must_allow ~name:"authenticated-access-allowed"
          ~description:
            ("Authenticated requests are allowed for " ^ scope_description)
          (Ir.And [ scope; Ir.Requires_auth ]) ] }

let network_restricted_access_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host
    ~trusted_cidr : Contract.t =
  let scope = request_scope ~scheme ~sni ~path_prefix ~method_ ~host in
  let scope_description = scope_description ~scheme ~sni ~path_prefix ~method_ ~host in
  let trusted = Cidr.to_string trusted_cidr in
  { Contract.name = "network-restricted-access";
    description =
      Printf.sprintf
        "Requests outside %s are denied and authenticated requests inside it are allowed for %s"
        trusted scope_description;
    clauses =
      [ Contract.must_deny ~name:"untrusted-network-access-denied"
          ~description:
            (Printf.sprintf "Requests outside %s are denied for %s" trusted
               scope_description)
          (Ir.And [ scope; Ir.Not (Ir.Source_in trusted_cidr) ]);
        Contract.must_allow ~name:"trusted-authenticated-access-allowed"
          ~description:
            (Printf.sprintf
               "Authenticated requests inside %s are allowed for %s" trusted
               scope_description)
          (Ir.And [ scope; Ir.Source_in trusted_cidr; Ir.Requires_auth ]) ] }

let protected_prefix_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host ~public_path_prefixes : Contract.t =
  let scope = request_scope ~scheme ~sni ~path_prefix ~method_ ~host in
  let description = scope_description ~scheme ~sni ~path_prefix ~method_ ~host in
  let prefixes = List.sort String.compare public_path_prefixes in
  let public = Ir.Or (List.map (fun prefix -> Ir.Path_prefix prefix) prefixes) in
  { Contract.name = "protected-prefix-with-public-exceptions";
    description = "Anonymous access is denied except on explicit public prefixes, while required access is preserved for " ^ description;
    clauses =
      [ Contract.must_deny ~name:"protected-anonymous-access-denied"
          ~description:("Anonymous requests outside public exceptions are denied for " ^ description)
          (Ir.And [ scope; Ir.Is_anonymous; Ir.Not public ]);
        Contract.must_allow ~name:"authenticated-access-allowed"
          ~description:("Authenticated requests are allowed throughout " ^ description)
          (Ir.And [ scope; Ir.Requires_auth ]) ]
      @ List.mapi
          (fun index prefix ->
            Contract.must_allow
              ~name:(Printf.sprintf "public-access-allowed-%d" (index + 1))
              ~description:(Printf.sprintf "Anonymous requests with path prefix %s are allowed within %s" prefix description)
              (Ir.And [ scope; Ir.Is_anonymous; Ir.Path_prefix prefix ]))
          prefixes }

let consumer_acl_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host ~allowed_consumers : Contract.t =
  let scope = request_scope ~scheme ~sni ~path_prefix ~method_ ~host in
  let description = scope_description ~scheme ~sni ~path_prefix ~method_ ~host in
  let allowed = Ir.Or (List.map (fun name -> Ir.Principal_is name) allowed_consumers) in
  { Contract.name = "consumer-acl-access";
    description =
      "Only the frozen named Consumers may reach " ^ description
      ^ "; credential validation and Consumer binding are externally enforced";
    clauses =
      [ Contract.must_deny ~name:"anonymous-access-denied"
          ~description:("Anonymous requests are denied for " ^ description)
          (Ir.And [ scope; Ir.Is_anonymous ]);
        Contract.must_deny ~name:"unlisted-consumer-access-denied"
          ~description:("Consumers outside the frozen allowed set are denied for " ^ description)
          (Ir.And [ scope; Ir.Requires_auth; Ir.Not allowed ]) ]
      @ List.map
          (fun name ->
            Contract.must_allow
              ~name:("consumer-" ^ name ^ "-access-allowed")
              ~description:(Printf.sprintf "Consumer %S is allowed for %s under externally enforced credential identity" name description)
              (Ir.And [ scope; Ir.Principal_is name ]))
          allowed_consumers }

(* Keep the existing typed connector helpers available with their original
   all-scheme/all-SNI scope; schema-3 transport is selected only by its frozen
   contract. *)
let authenticated_access_contract ~path_prefix ~method_ ~host =
  authenticated_access_contract_transport ~scheme:None ~sni:None
    ~path_prefix ~method_ ~host

let network_restricted_access_contract ~path_prefix ~method_ ~host ~trusted_cidr =
  network_restricted_access_contract_transport ~scheme:None ~sni:None
    ~path_prefix ~method_ ~host ~trusted_cidr

let protected_prefix_contract ~path_prefix ~method_ ~host ~public_path_prefixes =
  protected_prefix_contract_transport ~scheme:None ~sni:None
    ~path_prefix ~method_ ~host ~public_path_prefixes

let consumer_acl_contract ~path_prefix ~method_ ~host ~allowed_consumers =
  consumer_acl_contract_transport ~scheme:None ~sni:None
    ~path_prefix ~method_ ~host ~allowed_consumers

(* The core property template plus the connector lift that explains its
   counterexample in Kong's own vocabulary. The lift uses the same structural
   [reach_via] predicate and complete modeled winner/guard checks as the query.

   [None] for no-shadowed-routes: it is not a single query over requests and so
   has no {!Property.t}. Returning an option rather than raising keeps the
   distinction visible to the type checker instead of deferring it to runtime. *)
let resolve ?target (cfg : Ast.config) :
    property -> (Property.t * (Solve.model -> Report.counterexample)) option =
  function
  | No_anonymous_access path_prefix ->
    Some
      ( Property.no_anonymous_access ~path_prefix,
        fun m -> Lift.counterexample ?target cfg m )
  | Rate_limit_on_public ->
    Some
      ( Property.rate_limit_on_public,
        fun m ->
          Lift.counterexample ?target
            ~reach_via:Property.rate_limit_on_public.reach_via
            ~missing:
              "modeled general request-rate limiting does not cover this request."
            cfg m )
  | Admin_api_not_reachable trusted ->
    let property = Property.admin_api_not_reachable ~trusted in
    Some
      ( property,
        fun m ->
          Lift.counterexample ?target
            ~reach_via:property.reach_via
            ~show_source:true
            ~missing:
              "its modeled Admin API service target is reachable outside the requested trust boundary."
            cfg m )
  | Authenticated_access _ -> None
  | Network_restricted_access _ -> None
  | Protected_prefix_with_public_exceptions _ -> None
  | Consumer_acl_access _ -> None
  | Transport_scope _ -> None
  | No_shadowed_routes -> None

let report_clause (clause : Contract.clause) : Report.clause =
  { name = Contract.name clause;
    description = Contract.description clause;
    kind =
      (match clause with
       | Contract.Must_deny _ -> Report.Must_deny
       | Contract.Must_allow _ -> Report.Must_allow) }

let report_assurance ?target ?(acl = false) (assessment : Assurance.assessment) : Report.assurance =
  let status =
    match assessment.status with
    | Assurance.Within_profile -> Report.Within_profile
    | Assurance.Conservative -> Report.Conservative
    | Assurance.Unsupported -> Report.Unsupported
  in
  let findings =
    List.map
      (fun (finding : Assurance.finding) : Report.assurance_finding ->
        { code = finding.code;
          service = finding.service;
          route = finding.route;
          detail = finding.detail })
      assessment.findings
  in
  { profile = (Assurance.selected_profile_for_target ?target ~acl ()).id;
    status; findings }

let contract_outcome ?(show_source = false) ?(named_consumer = false) ~lift_denied cfg policy :
    Contract_verify.result -> Report.outcome * Report.clause option = function
  | Contract_verify.Proved -> (Report.Proved, None)
  | Contract_verify.Vacuous clause ->
    (Report.Vacuous, Some (report_clause clause))
  | Contract_verify.Inconsistent (safety, functionality) ->
    let reason =
      Printf.sprintf
        "clauses %S and %S overlap: the same request is required to be both denied and allowed"
        (Contract.name safety) (Contract.name functionality)
    in
    (Report.Inconsistent reason, Some (report_clause functionality))
  | Contract_verify.Violated (clause, model) ->
    let counterexample =
      match clause with
      | Contract.Must_deny _ -> lift_denied model
      | Contract.Must_allow _ ->
        Lift.functionality_counterexample ~show_source ~named_consumer cfg policy model
    in
    (Report.Violated counterexample, Some (report_clause clause))
  | Contract_verify.Unknown reason -> (Report.Unknown reason, None)

let run_contract_with_trace ?z3 ?(show_source = false) ?(named_consumer = false) ~lift_denied cfg policy contract =
  let result, trace = Contract_verify.run_with_trace ?z3 policy contract in
  (contract_outcome ~show_source ~named_consumer ~lift_denied cfg policy result, trace)

let run_contract ?z3 ?(show_source = false) ?(named_consumer = false) ~lift_denied cfg policy contract =
  fst (run_contract_with_trace ?z3 ~show_source ~named_consumer ~lift_denied cfg policy contract)

(* Verify a decK config (as text) against [property]. [Error] is a caller-level
   failure (malformed config or an unsupported output option), while [Ok report]
   is a verification outcome. [emit_smt] keeps a single-property SMT-LIB2 query
   at that path as an audit artifact; multi-query contracts reject it explicitly.

   [config] is positional and last so [emit_smt] stays erasable: callers that do
   not want the artifact (MCP, the corpus runner) need not mention it. *)
(* Shadowing asks one query PER CANDIDATE PAIR rather than one per config, so it
   cannot ride the {!Property.t} path. Pairs are checked in turn and the FIRST
   satisfiable one is reported: a single, fully explained finding beats a list,
   and the fix for one shadowed route often changes the rest. No candidate pairs
   (or none satisfiable) means proved.

   An [Unknown] from any pair aborts immediately rather than continuing: once one
   query is inconclusive we can no longer claim the remaining ones establish a
   proof. *)
let run_shadowing ?z3 ?emit_smt (cfg : Ast.config) (policy : Ir.policy) :
    Report.outcome =
  (* Display names currently double as IR route identities. Inspect entities
     before path/SNI expansion: one multi-path route is fine, two distinct
     routes with the same name (including unnamed routes) are ambiguous.
     Never let [candidates]' same-entity pruning turn that ambiguity into proof.
     Referenced top-level routes are already inserted into service.routes. *)
  let route_names =
    List.concat_map
      (fun (service : Ast.service) ->
        List.map (fun (route : Ast.route) -> route.name) service.routes)
      cfg.services
    @ List.filter_map
        (fun (top : Ast.top_level_route) ->
          if top.service = None && not top.unsupported_reference then
            Some top.route.name
          else None)
        cfg.top_level_routes
  in
  let rec go = function
    | [] -> Report.Proved
    | (pair : Shadowing.pair) :: rest -> (
      let smt = Smt_encode.shadowing_query policy pair in
      match Solve.check ?z3 ?emit_smt smt
            |> Witness.validate ~obligation:"route shadowing" (Witness.shadowing policy pair) with
      | Solve.Violated m ->
        Report.Violated (Lift.shadowing_counterexample cfg pair m)
      | Solve.Unknown s -> Report.Unknown s
      | Solve.Proved -> go rest)
  in
  if List.length route_names <> List.length (List.sort_uniq String.compare route_names)
  then
    Report.Unknown
      "shadowing requires distinct route names: multiple entities share a name or are unnamed"
  else go (Shadowing.candidates policy)

(* The trace is absent for legacy properties and configs rejected before
   lowering. In particular, unsupported configs never acquire invented queries
   just to populate an evidence bundle. *)
let run_with_trace ?z3 ?emit_smt ?target ~(property : property) (config : string) :
    (Report.t * Contract_verify.trace_entry list option, string) result =
  let scoped, property, scheme, sni =
    match property with
    | Transport_scope { base; scheme; sni } -> (true, base, scheme, sni)
    | other -> (false, other, None, None)
  in
  let transport_supported =
    not scoped
    || (Option.is_some target && scheme = Some "https"
        && (match sni with None -> true | Some value -> Target.valid_exact_sni value)
        && (match property with
            | Authenticated_access _ | Network_restricted_access _
            | Protected_prefix_with_public_exceptions _ | Consumer_acl_access _ -> true
            | _ -> false))
  in
  if not transport_supported then
    Error "transport scope requires a target and canonical HTTPS SNI scope on a paired contract"
  else
  let property_scope =
    match property with
    | No_anonymous_access path_prefix
    | Authenticated_access { path_prefix; _ }
    | Network_restricted_access { path_prefix; _ }
    | Protected_prefix_with_public_exceptions { path_prefix; _ } -> Some path_prefix
    | Consumer_acl_access { path_prefix; _ } -> Some path_prefix
    | Transport_scope _ -> None
    | Rate_limit_on_public | No_shadowed_routes | Admin_api_not_reachable _ -> None
  in
  match property_scope with
  | Some path_prefix
    when not (Path_normalization.is_normalized_literal path_prefix) ->
    Error
      (Printf.sprintf "property path_prefix %S is not normalized; use %S"
         path_prefix (Path_normalization.normalize_literal path_prefix))
  | _ ->
  let valid_exceptions = match property with
    | Protected_prefix_with_public_exceptions { path_prefix; public_path_prefixes; _ } ->
      validate_public_path_prefixes ~path_prefix public_path_prefixes
    | _ -> Ok ()
  in
  match valid_exceptions with
  | Error _ as error -> error
  | Ok () ->
  match Parse.parse_string config with
  | Error e -> Error e
  | Ok cfg ->
    (match Validate.check cfg with
     | Error _ as error -> error
     | Ok () ->
    let acl = match property with Consumer_acl_access _ -> true | _ -> false in
    let assurance =
      report_assurance ?target ~acl (Assurance.assess ?target ~acl cfg)
    in
    let contract, show_source, lift_denied =
      match property with
      | Authenticated_access { path_prefix; method_; host } ->
        ( Some (authenticated_access_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host),
          false,
          Lift.counterexample ?target cfg )
      | Network_restricted_access
          { path_prefix; method_; host; trusted_cidr } ->
        ( Some
            (network_restricted_access_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host
               ~trusted_cidr),
          true,
          Lift.counterexample ?target ~show_source:true
            ~missing:
              "the selected route does not enforce the frozen trusted-network boundary."
            cfg )
      | Protected_prefix_with_public_exceptions
          { path_prefix; method_; host; public_path_prefixes } ->
        ( Some (protected_prefix_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host ~public_path_prefixes),
          false,
          Lift.counterexample ?target cfg )
      | Consumer_acl_access
          { path_prefix; method_; host; allowed_consumers; _ } ->
        ( Some (consumer_acl_contract_transport ~scheme ~sni ~path_prefix ~method_ ~host ~allowed_consumers),
          false,
          Lift.counterexample ?target
            ~named_consumer:true
            ~missing:"the selected route does not enforce the frozen Consumer/ACL allow set; credential identity is an external assumption."
            cfg )
      | _ -> (None, false, Lift.counterexample ?target cfg)
    in
    if Option.is_some contract && Option.is_some emit_smt then
      Error "--emit-smt is not yet supported for multi-query contracts"
    else
      let name, description =
      match contract with
      | Some contract -> (contract.Contract.name, contract.description)
      | None ->
        (match resolve ?target cfg property with
         | Some (prop, _) -> (prop.name, prop.description)
         | None -> (Shadowing.name, Shadowing.description))
      in
      let acl_boundary = match property with
        | Consumer_acl_access { identities; _ } ->
          Consumer_acl.check ~frozen_identities:identities cfg
        | _ -> Ok ()
      in
      let assurance = match acl_boundary with
        | Ok () -> assurance
        | Error reason ->
          { assurance with
            status = Report.Unsupported;
            findings = assurance.findings @
              [ { Report.code = "consumer-acl-boundary";
                  service = None; route = None; detail = reason } ] }
      in
      let (outcome, clause), trace =
      (* Check the decidability boundary BEFORE encoding: a config outside the
         supported fragment must report [unknown], never a quiet pass. *)
      match Fragment.check ?target ~allow_acl:acl cfg with
      | Error reason -> ((Report.Unknown reason, None), None)
      | Ok () ->
        (match acl_boundary with
         | Error reason -> ((Report.Unknown reason, None), None)
         | Ok () ->
        let policy = Lower.to_policy ?target cfg in
        match contract with
        | Some contract ->
          let outcome, trace =
            run_contract_with_trace ?z3 ~show_source ~named_consumer:acl ~lift_denied cfg policy contract
          in
          (outcome, Some trace)
        | None ->
          let outcome =
            match resolve ?target cfg property with
            | None -> (run_shadowing ?z3 ?emit_smt cfg policy, None)
            | Some (prop, lift) ->
              let preflight =
                Smt_encode.condition_query ~domain:policy.request_domain
                  ~name:prop.name ~description:prop.description prop.forbidden_when
              in
              match Solve.check ?z3 ?emit_smt preflight
                    |> Witness.validate ~obligation:(prop.name ^ " inhabitance")
                         (Witness.condition ~domain:policy.request_domain prop.forbidden_when) with
              | Solve.Proved -> (Report.Vacuous, None)
              | Solve.Unknown s -> (Report.Unknown s, None)
              | Solve.Violated _ -> (
                let smt = Smt_encode.to_smtlib policy prop in
                match Solve.check ?z3 ?emit_smt smt
                      |> Witness.validate ~obligation:prop.name (Witness.property policy prop) with
                | Solve.Proved -> (Report.Proved, None)
                | Solve.Violated m -> (Report.Violated (lift m), None)
                | Solve.Unknown s -> (Report.Unknown s, None))
          in
          (outcome, None))
      in
      Ok ({ Report.result = outcome;
           property_name = name;
           property_description = description;
           assurance = Some assurance;
           clause;
           frozen_spec = None }, trace))

let run ?z3 ?emit_smt ?target ~property config =
  match run_with_trace ?z3 ?emit_smt ?target ~property config with
  | Ok (report, _) -> Ok report
  | Error reason -> Error reason
