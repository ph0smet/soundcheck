open Soundcheck_kong

let read path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in channel)
    (fun () -> really_input_string channel (in_channel_length channel))

let contract_path = "fixtures/consumer_acl/contract.yaml"
let config_path name = "../bench/kong/conformance/" ^ name ^ ".yaml"

let parse source =
  match Contract_spec.parse_string source with
  | Ok spec -> spec
  | Error reason -> failwith reason

let replace_once source before after =
  let pattern = Str.regexp_string before in
  try
    let index = Str.search_forward pattern source 0 in
    String.sub source 0 index ^ after
    ^ String.sub source (index + String.length before)
        (String.length source - index - String.length before)
  with Not_found -> failwith ("fixture lacks " ^ before)

let check label condition = if not condition then failwith label

let run property source =
  match Verify.run ~property source with
  | Ok report -> report
  | Error reason -> failwith reason

let expect_unsupported label report =
  check label
    (match report.Soundcheck_core.Report.result, report.assurance with
     | Soundcheck_core.Report.Unknown _,
       Some { Soundcheck_core.Report.status = Unsupported; _ } -> true
     | _ -> false)

let () =
  let spec = parse (read contract_path) in
  check "schema-2 kind"
    (spec.schema_version = 2
     && Contract_spec.kind_name spec.kind = "consumer-acl-access");
  let reordered =
    parse
      {|schema_version: 2
kind: consumer-acl-access
scope: {method: GET, path_prefix: /inventory}
identities:
  consumers:
    - {username: bob, groups: [guests]}
    - {username: alice, groups: [readers]}
  complete: true
assumptions: {credential_identity: externally-enforced}
allowed_consumers: [alice]
|}
  in
  check "canonical identity permutation"
    (Contract_spec.canonical_json spec = Contract_spec.canonical_json reordered);
  let property = Contract_spec.to_property spec in
  let baseline = read (config_path "acl") in
  let valid = run property baseline in
  check "source-fixed valid ACL proves under v12"
    (match valid.result, valid.assurance with
     | Soundcheck_core.Report.Proved,
       Some { Soundcheck_core.Report.profile = "kong-consumer-acl-http-v12";
              status = Within_profile; _ } -> true
     | _ -> false);
  let legacy = run (Verify.No_anonymous_access "/inventory") baseline in
  expect_unsupported "v11 must reject ACL" legacy;

  let inverted = run property (read (config_path "acl-inverted")) in
  check "ACL membership inversion must fail named safety"
    (match inverted.result, inverted.clause with
     | Soundcheck_core.Report.Violated witness,
       Some { name = "unlisted-consumer-access-denied"; _ } ->
       witness.principal = "consumer:bob"
       && witness.identity_groups = Some [ "guests" ]
       && String.contains witness.note 'C'
     | _ -> false);
  expect_unsupported "removing ACL must fail closed"
    (run property (read (config_path "acl-missing")));
  expect_unsupported "anonymous fallback must fail closed"
    (run property
       (replace_once baseline "run_on_preflight: true"
          "run_on_preflight: true\n              anonymous: alice"));
  expect_unsupported "preflight bypass must fail closed"
    (run property (replace_once baseline "run_on_preflight: true" "run_on_preflight: false"));
  expect_unsupported "query credentials leave the header-only flow"
    (run property (replace_once baseline "key_in_query: false" "key_in_query: true"));
  expect_unsupported "default query credential source is outside the slice"
    (run property (replace_once baseline "              key_in_query: false\n" ""));
  expect_unsupported "disabled header credentials leave the header-only flow"
    (run property
       (replace_once baseline "key_in_query: false"
          "key_in_header: false\n              key_in_query: false"));
  expect_unsupported "body credentials leave the header-only flow"
    (run property
       (replace_once baseline "key_in_query: false"
          "key_in_query: false\n              key_in_body: true"));
  expect_unsupported "duplicate Key Auth header names must fail closed"
    (run property
       (replace_once baseline "key_names: [api-key]"
          "key_names: [api-key, api-key]"));
  expect_unsupported "ACL deny mode must fail closed"
    (run property (replace_once baseline "allow: [readers]" "deny: [guests]"));
  expect_unsupported "alternate authenticated groups must fail closed"
    (run property
       (replace_once baseline "allow: [readers]"
          "allow: [readers]\n              always_use_authenticated_groups: true"));
  expect_unsupported "extra authentication plugin must fail closed"
    (run property
       (replace_once baseline "- name: acl\n"
          "- name: jwt\n            config: {}\n          - name: acl\n"));
  expect_unsupported "non-HTTP ACL plugin protocol must fail closed"
    (run property
       (replace_once baseline "- name: acl\n"
          "- name: acl\n            protocols: [grpc]\n"));
  expect_unsupported "duplicate ACL at equivalent route scope must fail closed"
    (run property
       (replace_once baseline "services:\n"
          "plugins:\n  - name: acl\n    route: acl-inventory\n    config: {allow: [guests]}\nservices:\n"));
  expect_unsupported "Consumer-group drift from frozen map must fail closed"
    (run property (replace_once baseline "group: readers" "group: writers"));
  expect_unsupported "missing Consumer credential must fail closed"
    (run property
       (replace_once baseline
          "    keyauth_credentials:\n      - key: soundcheck-acl-bob-key\n"
          ""));
  expect_unsupported "duplicate credential key must fail closed"
    (run property
       (replace_once baseline "soundcheck-acl-bob-key"
          "soundcheck-acl-alice-key"));
  let harmless =
    baseline
    |> fun source ->
       replace_once source "run_on_preflight: true"
         "run_on_preflight: true\n              hide_credentials: true\n              realm: soundcheck"
    |> fun source ->
       replace_once source "allow: [readers]"
         "allow: [readers]\n              hide_groups_header: true"
  in
  check "response/upstream-header-only options preserve the ACL decision"
    (match (run property harmless).result with Soundcheck_core.Report.Proved -> true | _ -> false);
  let expect_config_error label source =
    match Verify.run ~property source with
    | Error _ -> ()
    | Ok _ -> failwith (label ^ " was accepted")
  in
  expect_config_error "unknown ACL config field"
    (replace_once baseline "allow: [readers]"
       "allow: [readers]\n              unreviewed_access: true");
  expect_config_error "ACL allow and deny together"
    (replace_once baseline "allow: [readers]"
       "allow: [readers]\n              deny: []");
  expect_config_error "ACL without allow or deny"
    (replace_once baseline "allow: [readers]"
       "hide_groups_header: true");
  expect_config_error "unknown Key Auth config field"
    (replace_once baseline "run_on_preflight: true"
       "run_on_preflight: true\n              authenticated_groups: [readers]");

  let expect_contract_error label source =
    match Contract_spec.parse_string source with
    | Error _ -> ()
    | Ok _ -> failwith (label ^ " was accepted")
  in
  let frozen = read contract_path in
  expect_contract_error "unknown allowed Consumer"
    (replace_once frozen "allowed_consumers: [alice]" "allowed_consumers: [carol]");
  expect_contract_error "duplicate allowed Consumer"
    (replace_once frozen "allowed_consumers: [alice]" "allowed_consumers: [alice, alice]");
  expect_contract_error "incomplete frozen identities"
    (replace_once frozen "complete: true" "complete: false");
  expect_contract_error "unacknowledged credential identity"
    (replace_once frozen "externally-enforced" "verified-by-soundcheck");
  expect_contract_error "unknown schema-2 field"
    (frozen ^ "unreviewed: true\n");
  expect_contract_error "duplicate identity username"
    (replace_once frozen "username: bob" "username: alice");
  print_endline "Consumer/ACL frozen contract, boundaries and named witnesses passed"
