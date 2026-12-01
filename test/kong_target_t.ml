open Soundcheck_core
open Soundcheck_kong

let check label condition = if not condition then failwith label

let parse_contract source =
  match Contract_spec.parse_string source with
  | Ok spec -> spec
  | Error reason -> failwith reason

let expect_contract_error label source =
  match Contract_spec.parse_string source with
  | Ok _ -> failwith (label ^ ": accepted")
  | Error _ -> ()

let target_contract version router_flavor =
  Printf.sprintf
    {|schema_version: 3
kind: authenticated-access
scope: {path_prefix: /sni-edge}
target: {edition: oss, version: '%s', router_flavor: %s}
|}
    version router_flavor

let config plugins =
  Printf.sprintf
    {|_format_version: "3.0"
services:
  - name: sni-upstream
    url: http://127.0.0.1:8001/status
    routes:
      - name: sni-suffix
        protocols: [https]
        paths: [/sni-edge-suffix]
        snis: ['*.example.com']
        plugins: %s
      - name: sni-prefix
        protocols: [https]
        paths: [/sni-edge-prefix]
        snis: ['api.*']
        plugins: %s
      - name: sni-partial-suffix
        protocols: [https]
        paths: [/sni-partial-suffix]
        snis: ['*foo.example.com']
      - name: sni-partial-prefix
        protocols: [https]
        paths: [/sni-partial-prefix]
        snis: ['api*']
|}
    plugins plugins

let parse_config source =
  match Parse.parse_string source with
  | Ok parsed -> parsed
  | Error reason -> failwith reason

let request ~path ~scheme ~sni : Ir.request =
  { principal = Anonymous; action = "GET"; resource = path; context = [];
    source = 0l; host = "unrelated.example"; scheme; sni;
    object_request = None; network_flow = None }

let result target property source =
  match Verify.run ~target ~property source with
  | Ok report -> report
  | Error reason -> failwith reason

let () =
  let versions = [ "3.9.3"; "3.9.5" ] in
  let flavors = [ "traditional"; "traditional_compatible" ] in
  let ids =
    List.concat_map
      (fun version ->
        List.map
          (fun router_flavor ->
            let spec = parse_contract (target_contract version router_flavor) in
            let target = Option.get spec.target in
            check "schema-3 target version" (spec.schema_version = 3);
            check "schema-3 canonical target"
              (String.ends_with
                 ~suffix:
                   (Printf.sprintf
                      {|,"target":{"edition":"oss","version":"%s","router_flavor":"%s"}}|}
                      version router_flavor)
                 (Contract_spec.canonical_json spec));
            (Assurance.selected_profile_for_target ~target ~acl:false ()).id)
          flavors)
      versions
  in
  check "every target/flavor has a distinct profile"
    (List.length (List.sort_uniq String.compare ids) = 4);
  let acl_target =
    parse_contract
      {|schema_version: 3
kind: consumer-acl-access
scope: {path_prefix: /inventory, method: GET}
target: {edition: oss, version: '3.9.5', router_flavor: traditional_compatible}
identities:
  complete: true
  consumers:
    - {username: alice, groups: [readers]}
    - {username: bob, groups: [guests]}
allowed_consumers: [alice]
assumptions: {credential_identity: externally-enforced}
|}
  in
  check "schema-3 ACL kind retains complete named identity contract"
    (acl_target.schema_version = 3
     && (match acl_target.kind with Contract_spec.Consumer_acl_access _ -> true | _ -> false)
     && (Assurance.selected_profile_for_target
           ~target:(Option.get acl_target.target) ~acl:true ()).id
        = "kong-oss-3.9.5-traditional_compatible-consumer-acl-v13");
  List.iter
    (fun source -> expect_contract_error "strict target" source)
    [ target_contract "3.9.4" "traditional";
      target_contract "3.9.3" "expressions";
      String.concat "\n"
        [ "schema_version: 3"; "kind: authenticated-access";
          "scope: {path_prefix: /sni-edge}";
          "target: {edition: enterprise, version: '3.9.3', router_flavor: traditional}" ];
      String.concat "\n"
        [ "schema_version: 3"; "kind: authenticated-access";
          "scope: {path_prefix: /sni-edge}";
          "target: {edition: oss, version: '3.9.3', router_flavor: traditional, extra: 1}" ];
      String.concat "\n"
        [ "schema_version: 3"; "kind: authenticated-access";
          "scope: {path_prefix: /sni-edge}" ];
      String.concat "\n"
        [ "schema_version: 1"; "kind: authenticated-access";
          "scope: {path_prefix: /sni-edge}";
          "target: {edition: oss, version: '3.9.3', router_flavor: traditional}" ] ];
  List.iter
    (fun scalar ->
      expect_contract_error "schema-3 version token must be exact"
        (Printf.sprintf
           "schema_version: %s\nkind: authenticated-access\nscope: {path_prefix: /sni-edge}\ntarget: {edition: oss, version: '3.9.3', router_flavor: traditional}\n"
           scalar))
    [ "3.0"; "3e0"; "03"; "0x3"; "3.0000000000000001" ];
  let legacy_float_version =
    parse_contract
      "schema_version: 1.0\nkind: authenticated-access\nscope: {path_prefix: /sni-edge}\n"
  in
  check "legacy numeric schema spelling stays accepted"
    (legacy_float_version.schema_version = 1 && legacy_float_version.target = None);

  let scoped_sni =
    parse_contract
      {|schema_version: 3
kind: authenticated-access
scope: {path_prefix: /sni-edge-suffix, scheme: https, sni: a.example.com}
target: {edition: oss, version: '3.9.5', router_flavor: traditional_compatible}
|}
  in
  check "frozen HTTPS SNI scope parses exactly"
    (scoped_sni.scheme = Some "https" && scoped_sni.sni = Some "a.example.com");
  check "frozen scope includes the exact SNI"
    (Ir.matches (Contract_spec.scope_condition scoped_sni)
       (request ~path:"/sni-edge-suffix" ~scheme:"https" ~sni:"a.example.com")
     && not
          (Ir.matches (Contract_spec.scope_condition scoped_sni)
             (request ~path:"/sni-edge-suffix" ~scheme:"https" ~sni:"b.example.com")));
  List.iter
    (fun scope ->
      expect_contract_error "strict HTTPS SNI scope"
        (Printf.sprintf
           "schema_version: 3\nkind: authenticated-access\nscope: {%s}\ntarget: {edition: oss, version: '3.9.5', router_flavor: traditional_compatible}\n"
           scope))
    [ "path_prefix: /sni-edge-suffix, sni: a.example.com";
      "path_prefix: /sni-edge-suffix, scheme: http, sni: a.example.com";
      "path_prefix: /sni-edge-suffix, scheme: https, sni: A.Example.Com";
      "path_prefix: /sni-edge-suffix, scheme: https, sni: 127.0.0.1";
      "path_prefix: /sni-edge-suffix, scheme: https, sni: '*.example.com'";
      "path_prefix: /sni-edge-suffix, scheme: https, sni: a.example.com." ];

  let compatible =
    (parse_contract (target_contract "3.9.3" "traditional_compatible")).target
    |> Option.get
  in
  let traditional =
    (parse_contract (target_contract "3.9.3" "traditional")).target
    |> Option.get
  in
  let source = config "[]" in
  let parsed = parse_config source in
  check "shared wildcard remains outside fragment"
    (Result.is_error (Fragment.check parsed));
  List.iter
    (fun sni ->
      let source =
        Printf.sprintf
          "services: [{name: api, routes: [{name: checked, protocols: [https], paths: [/checked], snis: ['%s']}]}]"
          sni
      in
      let parsed = parse_config source in
      check ("legacy valid exact SNI remains accepted: " ^ sni)
        (Result.is_ok (Fragment.check parsed)))
    [ "api.example.com"; "API.EXAMPLE.COM"; "api.example.com.";
      "foo_bar"; "-foo.example" ];
  let legacy_final_dot =
    parse_config
      "services: [{name: api, routes: [{name: final-dot, paths: [/final-dot], protocols: [https], snis: ['api.example.com.']}]}]"
    |> Lower.to_policy
  in
  check "legacy final-dot route matches no-dot request SNI"
    (Ir.evaluate legacy_final_dot
       (request ~path:"/final-dot" ~scheme:"https" ~sni:"api.example.com")
     = Ir.Allow);
  check "legacy final-dot route misses final-dot request SNI"
    (Ir.evaluate legacy_final_dot
       (request ~path:"/final-dot" ~scheme:"https" ~sni:"api.example.com.")
     = Ir.Deny);
  List.iter
    (fun sni ->
      let source =
        Printf.sprintf
          "services: [{name: api, routes: [{name: checked, protocols: [https], paths: [/checked], snis: ['%s']}]}]"
          sni
      in
      let parsed = parse_config source in
      check ("legacy invalid exact SNI fails closed: " ^ sni)
        (Result.is_error (Fragment.check parsed));
      match Verify.run ~property:(Verify.No_anonymous_access "/checked") source with
      | Ok { Report.result = Report.Unknown _;
             assurance = Some { status = Report.Unsupported; _ }; _ } -> ()
      | _ -> failwith ("legacy invalid exact SNI received a verdict: " ^ sni))
    [ "api.example.com:443"; "127.0.0.1"; "api..example.com";
      "foo-.example"; "foo@bar" ];
  check "traditional wildcard outside fragment"
    (Result.is_error (Fragment.check ~target:traditional parsed));
  check "compatible wildcard enters bounded fragment"
    (Result.is_ok (Fragment.check ~target:compatible parsed));
  let policy = Lower.to_policy ~target:compatible parsed in
  let allows path sni =
    Ir.evaluate policy (request ~path ~scheme:"https" ~sni) = Ir.Allow
  in
  List.iter
    (fun sni -> check ("suffix match " ^ sni) (allows "/sni-edge-suffix" sni))
    [ "a.example.com"; "a.b.example.com" ];
  List.iter
    (fun sni -> check ("suffix miss " ^ sni) (not (allows "/sni-edge-suffix" sni)))
    [ "A.Example.Com"; "a.example.com."; "example.com";
      "a.example.com.evil" ];
  List.iter
    (fun sni -> check ("prefix match " ^ sni) (allows "/sni-edge-prefix" sni))
    [ "api.example.net"; "api.example.net." ];
  List.iter
    (fun sni -> check ("prefix miss " ^ sni) (not (allows "/sni-edge-prefix" sni)))
    [ "API.EXAMPLE.NET"; "other.example.net" ];
  check "partial suffix wildcard matches zero characters"
    (allows "/sni-partial-suffix" "foo.example.com");
  check "partial prefix wildcard matches zero characters"
    (allows "/sni-partial-prefix" "api");
  check "HTTP SNI bypass retains the route match"
    (List.exists
       (fun (rule : Ir.rule) ->
         rule.id = "sni-suffix"
         && Ir.matches rule.match_
              (request ~path:"/sni-edge-suffix" ~scheme:"http" ~sni:""))
       policy.rules);
  check "HTTPS-only guard denies HTTP bypass"
    (Ir.evaluate policy
       (request ~path:"/sni-edge-suffix" ~scheme:"http" ~sni:"") = Ir.Deny);
  (match result compatible (Verify.No_anonymous_access "/sni-edge-suffix") source with
   | { Report.result = Report.Violated witness; assurance = Some assurance; _ } ->
     check "validated compatible wildcard witness"
       (witness.scheme = "https"
        && String.ends_with ~suffix:".example.com" witness.sni
        && assurance.profile =
             (Assurance.selected_profile_for_target
                ~target:compatible ~acl:false ()).id)
   | _ -> failwith "compatible wildcard violation was not validated");
  (match result compatible (Verify.No_anonymous_access "/sni-edge-suffix")
           (config "[{name: key-auth}]") with
   | { Report.result = Report.Proved; _ } -> ()
   | _ -> failwith "compatible wildcard auth guard did not prove safety");
  let scoped_target = Option.get scoped_sni.target in
  let scoped_base =
    Verify.Authenticated_access
      { path_prefix = "/sni-edge-suffix"; method_ = None; host = None }
  in
  let scoped_property =
    Verify.Transport_scope
      { base = scoped_base; scheme = Some "https"; sni = Some "a.example.com" }
  in
  check "typed transport scope cannot omit its target"
    (Result.is_error (Verify.run ~property:scoped_property source));
  check "typed transport scope cannot use HTTP"
    (Result.is_error
       (Verify.run ~target:scoped_target
          ~property:(Verify.Transport_scope
                       { base = scoped_base; scheme = Some "http"; sni = None })
          source));
  check "typed transport scope rejects noncanonical SNI"
    (Result.is_error
       (Verify.run ~target:scoped_target
          ~property:(Verify.Transport_scope
                       { base = scoped_base; scheme = Some "https";
                         sni = Some "A.Example.Com" })
          source));
  check "typed transport scope rejects unpaired templates"
    (Result.is_error
       (Verify.run ~target:scoped_target
          ~property:(Verify.Transport_scope
                       { base = Verify.No_shadowed_routes;
                         scheme = Some "https"; sni = None })
          source));
  (match result scoped_target (Contract_spec.to_property scoped_sni)
           (config "[{name: key-auth}]") with
   | { Report.result = Report.Proved; _ } -> ()
   | _ -> failwith "frozen HTTPS SNI functionality did not prove");
  (match result scoped_target
           (Verify.Authenticated_access
              { path_prefix = "/sni-edge-suffix"; method_ = None; host = None })
           (config "[{name: key-auth}]") with
   | { Report.result = Report.Violated _; _ } -> ()
   | _ -> failwith "all-SNI functionality was silently narrowed");
  (match result traditional (Verify.No_anonymous_access "/sni-edge-suffix") source with
   | { Report.result = Report.Unknown _;
       assurance = Some { status = Report.Unsupported; _ }; _ } -> ()
   | _ -> failwith "traditional target accepted wildcard SNI");
  List.iter
    (fun sni ->
      let malformed_source =
        Printf.sprintf
          "services: [{name: api, routes: [{name: bad, protocols: [https], paths: [/bad], snis: ['%s']}]}]"
          sni
      in
      let malformed = parse_config malformed_source in
      check ("compatible malformed wildcard fails closed: " ^ sni)
        (Result.is_error (Fragment.check ~target:compatible malformed));
      List.iter
        (fun version ->
          let target =
            (parse_contract
               (target_contract version "traditional_compatible")).target
            |> Option.get
          in
          match result target (Verify.No_anonymous_access "/bad") malformed_source with
          | { Report.result = Report.Unknown _;
              assurance = Some { status = Report.Unsupported; _ }; _ } -> ()
          | _ ->
            failwith ("malformed wildcard produced a target verdict: " ^ sni))
        versions)
    [ "a*b.example"; "*@foo"; "*.bad..example"; "API.*" ];
  List.iter
    (fun sni ->
      let invalid_source =
        Printf.sprintf
          "services: [{name: api, routes: [{name: bad, protocols: [https], paths: [/bad], snis: ['%s']}]}]"
          sni
      in
      List.iter
        (fun version ->
          List.iter
            (fun flavor ->
              let target =
                (parse_contract (target_contract version flavor)).target
                |> Option.get
              in
              match result target (Verify.No_anonymous_access "/bad") invalid_source with
              | { Report.result = Report.Unknown _;
                  assurance = Some { status = Report.Unsupported; _ }; _ } -> ()
              | _ ->
                failwith ("invalid exact SNI produced a target verdict: " ^ sni))
            flavors)
        versions)
    [ "api.example.com:443"; "127.0.0.1"; "api..example.com" ];
  check "valid partial leading edge remains modeled"
    (Fragment.supported_compatible_wildcard "*foo.example.com");
  check "valid partial trailing edge remains modeled"
    (Fragment.supported_compatible_wildcard "api*")
