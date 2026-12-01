type source_ip_integrity = Externally_enforced
type credential_identity = Externally_enforced_credential
type identity = { username : string; groups : string list }

type kind =
  | Authenticated_access
  | Network_restricted_access of {
      trusted_cidr       : Soundcheck_core.Cidr.t;
      source_ip_integrity : source_ip_integrity;
    }
  | Protected_prefix_with_public_exceptions of { public_path_prefixes : string list }
  | Consumer_acl_access of {
      identities : identity list;
      allowed_consumers : string list;
      credential_identity : credential_identity;
    }

type t = {
  schema_version : int;
  kind           : kind;
  path_prefix    : string;
  method_        : string option;
  host           : string option;
  scheme         : string option;
  sni            : string option;
  target         : Target.t option;
}

let kind_name = function
  | Authenticated_access -> "authenticated-access"
  | Network_restricted_access _ -> "network-restricted-access"
  | Protected_prefix_with_public_exceptions _ -> "protected-prefix-with-public-exceptions"
  | Consumer_acl_access _ -> "consumer-acl-access"

let allowed_fields where allowed fields =
  match List.find_opt (fun (name, _) -> not (List.mem name allowed)) fields with
  | None -> Ok ()
  | Some (name, _) -> Error (Printf.sprintf "%s: unknown field %S" where name)

let required_string where name fields =
  match List.assoc_opt name fields with
  | Some (`String value) -> Ok value
  | Some _ -> Error (Printf.sprintf "%s.%s must be a string" where name)
  | None -> Error (Printf.sprintf "%s.%s is required" where name)

let optional_string where name fields =
  match List.assoc_opt name fields with
  | None | Some `Null -> Ok None
  | Some (`String value) -> Ok (Some value)
  | Some _ -> Error (Printf.sprintf "%s.%s must be a string" where name)

let schema_version fields =
  match List.assoc_opt "schema_version" fields with
  | Some (`Float version) when version = 1.0 -> Ok 1
  | Some (`Float version) ->
    Error
      (Printf.sprintf "unsupported contract schema_version %.15g (expected 1)"
         version)
  | Some _ -> Error "contract.schema_version must be the number 1"
  | None -> Error "contract.schema_version is required"

let parse_scope fields allowed =
  match List.assoc_opt "scope" fields with
  | None -> Error "contract.scope is required"
  | Some (`O scope) ->
    (match allowed_fields "contract.scope" allowed scope with
     | Error _ as error -> error
     | Ok () ->
       match required_string "contract.scope" "path_prefix" scope with
       | Error _ as error -> error
       | Ok path_prefix
         when not (Path_normalization.is_normalized_literal path_prefix) ->
         Error
           (Printf.sprintf
              "contract.scope.path_prefix %S is not normalized; use %S"
              path_prefix (Path_normalization.normalize_literal path_prefix))
       | Ok path_prefix ->
         match optional_string "contract.scope" "method" scope with
         | Error _ as error -> error
         | Ok method_ ->
           match optional_string "contract.scope" "host" scope with
           | Error _ as error -> error
           | Ok host ->
             Ok (scope, path_prefix, method_, Option.map String.lowercase_ascii host))
  | Some _ -> Error "contract.scope must be an object"

let parse_source_ip_assumption fields =
  match List.assoc_opt "assumptions" fields with
  | None -> Error "contract.assumptions is required for network-restricted-access"
  | Some (`O assumptions) ->
    (match allowed_fields "contract.assumptions" [ "source_ip_integrity" ] assumptions with
     | Error _ as error -> error
     | Ok () ->
       match required_string "contract.assumptions" "source_ip_integrity" assumptions with
       | Ok "externally-enforced" -> Ok Externally_enforced
       | Ok value ->
         Error
           (Printf.sprintf
              "contract.assumptions.source_ip_integrity must be %S, got %S"
              "externally-enforced" value)
       | Error _ as error -> error)
  | Some _ -> Error "contract.assumptions must be an object"

let parse_public_path_prefixes ~path_prefix scope =
  match List.assoc_opt "public_path_prefixes" scope with
  | None -> Error "contract.scope.public_path_prefixes is required"
  | Some (`A values) ->
    let rec strings = function
      | [] -> Ok []
      | `String value :: rest ->
        (match strings rest with Ok rest -> Ok (value :: rest) | Error _ as error -> error)
      | _ -> Error "contract.scope.public_path_prefixes must contain only strings"
    in
    (match strings values with
     | Error _ as error -> error
     | Ok prefixes ->
       match Verify.validate_public_path_prefixes ~path_prefix prefixes with
       | Error message -> Error ("contract.scope: " ^ message)
       | Ok () -> Ok (List.sort String.compare prefixes))
  | Some _ -> Error "contract.scope.public_path_prefixes must be a list"

let ( let* ) = Result.bind

let nonempty_name where = function
  | `String value when value <> "" && String.trim value = value -> Ok value
  | _ -> Error (where ^ " must be a nonempty, trimmed string")

let string_set ~nonempty where = function
  | `A values ->
    let rec names = function
      | [] -> Ok []
      | value :: rest ->
        let* name = nonempty_name where value in
        let* rest = names rest in
        Ok (name :: rest)
    in
    let* names = names values in
    if nonempty && names = [] then Error (where ^ " must be nonempty")
    else if List.length names <> List.length (List.sort_uniq String.compare names) then
      Error (where ^ " has duplicate names")
    else Ok (List.sort String.compare names)
  | _ -> Error (where ^ " must be an array of names")

let parse_identities fields =
  match List.assoc_opt "identities" fields with
  | Some (`O identities) ->
    let* () =
      allowed_fields "contract.identities" [ "complete"; "consumers" ] identities
    in
    let* () =
      match List.assoc_opt "complete" identities with
      | Some (`Bool true) -> Ok ()
      | _ -> Error "contract.identities.complete must be true"
    in
    (match List.assoc_opt "consumers" identities with
     | Some (`A (_ :: _ as values)) ->
       let rec parse = function
         | [] -> Ok []
         | value :: rest ->
           let* identity =
             match value with
             | `O fields ->
               let* () =
                 allowed_fields "contract.identities.consumers[]"
                   [ "username"; "groups" ] fields
               in
               let* username =
                 match List.assoc_opt "username" fields with
                 | Some value -> nonempty_name "contract.identities.consumers[].username" value
                 | None -> Error "contract.identities.consumers[].username is required"
               in
               let* groups =
                 match List.assoc_opt "groups" fields with
                 | Some value -> string_set ~nonempty:false "contract.identities.consumers[].groups" value
                 | None -> Error "contract.identities.consumers[].groups is required"
               in
               Ok { username; groups }
             | _ -> Error "contract.identities.consumers[] must be an object"
           in
           let* rest = parse rest in
           Ok (identity :: rest)
       in
       let* parsed = parse values in
       let sorted = List.sort (fun a b -> String.compare a.username b.username) parsed in
       if List.length sorted <>
          List.length (List.sort_uniq (fun a b -> String.compare a.username b.username) sorted)
       then Error "contract.identities.consumers has duplicate usernames"
       else Ok sorted
     | _ -> Error "contract.identities.consumers must be a nonempty array")
  | _ -> Error "contract.identities is required as an object"

let parse_acl_unique_value fields =
  let* () =
    allowed_fields "contract"
      [ "schema_version"; "kind"; "scope"; "identities";
        "allowed_consumers"; "assumptions" ] fields
  in
  let* kind = required_string "contract" "kind" fields in
  if kind <> "consumer-acl-access" then
    Error "unsupported contract schema_version 2 (expected 1 for this kind)"
  else
    let* (_, path_prefix, method_, host) =
      parse_scope fields [ "path_prefix"; "method"; "host" ]
    in
    let* identities = parse_identities fields in
    let* allowed_consumers =
      match List.assoc_opt "allowed_consumers" fields with
      | Some value -> string_set ~nonempty:true "contract.allowed_consumers" value
      | None -> Error "contract.allowed_consumers is required"
    in
    let* () =
      match List.find_opt
              (fun name ->
                not (List.exists (fun identity -> identity.username = name) identities))
              allowed_consumers with
      | Some name -> Error (Printf.sprintf "allowed Consumer %S is absent from the complete identity map" name)
      | None -> Ok ()
    in
    let* credential_identity =
      match List.assoc_opt "assumptions" fields with
      | Some (`O assumptions) ->
        let* () =
          allowed_fields "contract.assumptions" [ "credential_identity" ] assumptions
        in
        (match List.assoc_opt "credential_identity" assumptions with
         | Some (`String "externally-enforced") -> Ok Externally_enforced_credential
         | _ -> Error "contract.assumptions.credential_identity must be externally-enforced")
      | _ -> Error "contract.assumptions is required as an object"
    in
    Ok { schema_version = 2; path_prefix; method_; host;
         scheme = None; sni = None;
         target = None;
         kind = Consumer_acl_access { identities; allowed_consumers; credential_identity } }

let parse_unique_value = function
  | `O fields ->
    (match
       allowed_fields "contract"
         [ "schema_version"; "kind"; "scope"; "assumptions" ] fields
     with
     | Error _ as error -> error
     | Ok () ->
       match schema_version fields with
       | Error _ as error -> error
       | Ok schema_version ->
         match required_string "contract" "kind" fields with
         | Error _ as error -> error
         | Ok "authenticated-access" ->
           if List.mem_assoc "assumptions" fields then
             Error "contract.assumptions is not valid for authenticated-access"
           else
             (match parse_scope fields [ "path_prefix"; "method"; "host" ] with
              | Error _ as error -> error
              | Ok (_, path_prefix, method_, host) ->
                Ok
                  { schema_version;
                    kind = Authenticated_access;
                    path_prefix;
                    method_;
                    host;
                    scheme = None;
                    sni = None;
                    target = None })
         | Ok "protected-prefix-with-public-exceptions" ->
           if List.mem_assoc "assumptions" fields then
             Error "contract.assumptions is not valid for protected-prefix-with-public-exceptions"
           else
             (match parse_scope fields [ "path_prefix"; "method"; "host"; "public_path_prefixes" ] with
              | Error _ as error -> error
              | Ok (scope, path_prefix, method_, host) ->
                match parse_public_path_prefixes ~path_prefix scope with
                | Error _ as error -> error
                | Ok public_path_prefixes ->
                  Ok { schema_version;
                       kind = Protected_prefix_with_public_exceptions { public_path_prefixes };
                       path_prefix; method_; host;
                       scheme = None; sni = None; target = None })
         | Ok "network-restricted-access" ->
           (match
              parse_scope fields
                [ "path_prefix"; "method"; "host"; "trusted_cidr" ]
            with
            | Error _ as error -> error
            | Ok (scope, path_prefix, method_, host) ->
              match required_string "contract.scope" "trusted_cidr" scope with
              | Error _ as error -> error
              | Ok raw_cidr ->
                (match Soundcheck_core.Cidr.parse raw_cidr with
                 | Error error ->
                   Error
                     (Printf.sprintf "contract.scope.trusted_cidr: %s" error)
                 | Ok trusted_cidr ->
                   match parse_source_ip_assumption fields with
                   | Error _ as error -> error
                   | Ok source_ip_integrity ->
                     Ok
                       { schema_version;
                         kind =
                           Network_restricted_access
                             { trusted_cidr; source_ip_integrity };
                         path_prefix;
                         method_;
                         host;
                         scheme = None;
                         sni = None;
                         target = None }))
         | Ok kind -> Error (Printf.sprintf "unsupported contract kind %S" kind))
  | _ -> Error "contract artifact must be an object"

let parse_target fields =
  match List.assoc_opt "target" fields with
  | Some (`O target) ->
    let* () =
      allowed_fields "contract.target" [ "edition"; "version"; "router_flavor" ] target
    in
    let* edition = required_string "contract.target" "edition" target in
    let* version = required_string "contract.target" "version" target in
    let* router_flavor = required_string "contract.target" "router_flavor" target in
    Target.of_strings ~edition ~version ~router_flavor
  | Some _ -> Error "contract.target must be an object"
  | None -> Error "contract.target is required for schema_version 3"

let strict_scope_string name scope =
  match List.assoc_opt name scope with
  | None -> Ok None
  | Some (`String value) -> Ok (Some value)
  | Some _ -> Error ("contract.scope." ^ name ^ " must be a string")

let parse_schema3_transport fields =
  match List.assoc_opt "scope" fields with
  | Some (`O scope) ->
    let* scheme = strict_scope_string "scheme" scope in
    let* sni = strict_scope_string "sni" scope in
    let* () =
      match scheme with
      | None | Some "https" -> Ok ()
      | Some _ -> Error "contract.scope.scheme must be https when specified"
    in
    let* () =
      match sni with
      | None -> Ok ()
      | Some value when scheme = Some "https" && Target.valid_exact_sni value -> Ok ()
      | Some _ ->
        Error
          "contract.scope.sni requires scheme: https and an exact lowercase ASCII DNS name without a final dot"
    in
    let base_scope =
      List.filter (fun (name, _) -> name <> "scheme" && name <> "sni") scope
    in
    Ok (scheme, sni, `O base_scope)
  | _ -> Error "contract.scope must be an object"

let parse_schema3_unique_value fields =
  let* () =
    allowed_fields "contract"
      [ "schema_version"; "kind"; "scope"; "assumptions";
        "identities"; "allowed_consumers"; "target" ] fields
  in
  let* target = parse_target fields in
  let* scheme, sni, base_scope = parse_schema3_transport fields in
  let* kind = required_string "contract" "kind" fields in
  let base_version = if kind = "consumer-acl-access" then 2.0 else 1.0 in
  let base_fields =
    ("schema_version", `Float base_version)
    :: ("scope", base_scope)
    :: List.filter
         (fun (name, _) ->
           name <> "schema_version" && name <> "target" && name <> "scope")
         fields
  in
  let* base =
    if kind = "consumer-acl-access" then parse_acl_unique_value base_fields
    else parse_unique_value (`O base_fields)
  in
  Ok { base with schema_version = 3; scheme; sni; target = Some target }

let parse_value value =
  match Parse.check_unique_fields "contract" value with
  | Error _ as error -> error
  | Ok () ->
    (match value with
     | `O fields when List.assoc_opt "schema_version" fields = Some (`Float 2.0) ->
       parse_acl_unique_value fields
     | `O fields when List.assoc_opt "schema_version" fields = Some (`Float 3.0) ->
       parse_schema3_unique_value fields
     | _ -> parse_unique_value value)

(* The shared YAML converter represents numbers as floats. Inspect the raw
   schema-3 scalar as well, so a near-3 decimal cannot round into version 3. *)
let exact_schema3_version_scalar source =
  let schema_version_key (key : Yaml.yaml) =
    match key with
    | `Scalar { value = "schema_version"; _ } -> true
    | _ -> false
  in
  let plain_three (value : Yaml.yaml) =
    match value with
    | `Scalar { style = `Plain; value = "3"; _ } -> true
    | _ -> false
  in
  match Yaml.yaml_of_string source with
  | Ok (`O { m_members; _ }) ->
    List.exists
      (fun (key, value) -> schema_version_key key && plain_three value)
      m_members
  | Ok _ | Error _ -> false

let parse_string source =
  match Parse.yaml_value ~where:"contract" source with
  | Ok (`O fields)
    when List.assoc_opt "schema_version" fields = Some (`Float 3.0)
         && not (exact_schema3_version_scalar source) ->
    Error "contract.schema_version must be the plain integer 3"
  | Ok value -> parse_value value
  | Error _ as error -> error

let read_file path =
  try
    let channel = open_in_bin path in
    let length = in_channel_length channel in
    let source = really_input_string channel length in
    close_in channel;
    parse_string source
  with Sys_error message -> Error message

let to_property spec =
  let base = match spec.kind with
  | Authenticated_access ->
    Verify.Authenticated_access
      { path_prefix = spec.path_prefix; method_ = spec.method_; host = spec.host }
  | Network_restricted_access { trusted_cidr; _ } ->
    Verify.Network_restricted_access
      { path_prefix = spec.path_prefix;
        method_ = spec.method_;
        host = spec.host;
        trusted_cidr }
  | Protected_prefix_with_public_exceptions { public_path_prefixes } ->
    Verify.Protected_prefix_with_public_exceptions
      { path_prefix = spec.path_prefix;
        method_ = spec.method_;
        host = spec.host;
        public_path_prefixes }
  | Consumer_acl_access { identities; allowed_consumers; _ } ->
    Verify.Consumer_acl_access
      { path_prefix = spec.path_prefix;
        method_ = spec.method_;
        host = spec.host;
        identities = List.map (fun identity -> identity.username, identity.groups) identities;
        allowed_consumers }
  in
  if spec.scheme = None && spec.sni = None then base
  else Verify.Transport_scope { base; scheme = spec.scheme; sni = spec.sni }

let scope_condition spec =
  Soundcheck_core.Ir.And
    ([ Soundcheck_core.Ir.Path_prefix spec.path_prefix ]
     @ Option.to_list
         (Option.map (fun method_ -> Soundcheck_core.Ir.Method_is method_)
            spec.method_)
     @ Option.to_list
         (Option.map
            (fun host ->
              Soundcheck_core.Ir.Host_matches
                (Soundcheck_core.Regex.Lit (String.lowercase_ascii host)))
            spec.host)
     @ Option.to_list
         (Option.map (fun scheme -> Soundcheck_core.Ir.Scheme_is scheme) spec.scheme)
     @ Option.to_list
         (Option.map (fun sni -> Soundcheck_core.Ir.Sni_is sni) spec.sni))

let escape_json value =
  let buffer = Buffer.create (String.length value) in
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
  Buffer.contents buffer

let json_string value = "\"" ^ escape_json value ^ "\""
let json_option = function None -> "null" | Some value -> json_string value

let canonical_json spec =
  let scope_fields =
    Printf.sprintf "\"path_prefix\":%s,\"method\":%s,\"host\":%s"
      (json_string spec.path_prefix) (json_option spec.method_)
      (json_option spec.host)
    ^ Option.fold ~none:""
        ~some:(fun scheme -> ",\"scheme\":" ^ json_string scheme)
        spec.scheme
    ^ Option.fold ~none:""
        ~some:(fun sni -> ",\"sni\":" ^ json_string sni)
        spec.sni
  in
  let base = match spec.kind with
  | Authenticated_access ->
    Printf.sprintf
      "{\"schema_version\":%d,\"kind\":%s,\"scope\":{%s}}"
      spec.schema_version (json_string (kind_name spec.kind)) scope_fields
  | Network_restricted_access { trusted_cidr; source_ip_integrity = Externally_enforced } ->
    Printf.sprintf
      "{\"schema_version\":%d,\"kind\":%s,\"scope\":{%s,\"trusted_cidr\":%s},\"assumptions\":{\"source_ip_integrity\":\"externally-enforced\"}}"
      spec.schema_version (json_string (kind_name spec.kind)) scope_fields
      (json_string (Soundcheck_core.Cidr.to_string trusted_cidr))
  | Protected_prefix_with_public_exceptions { public_path_prefixes } ->
    Printf.sprintf
      "{\"schema_version\":%d,\"kind\":%s,\"scope\":{%s,\"public_path_prefixes\":[%s]}}"
      spec.schema_version (json_string (kind_name spec.kind)) scope_fields
      (public_path_prefixes |> List.sort String.compare |> List.map json_string |> String.concat ",")
  | Consumer_acl_access { identities; allowed_consumers; credential_identity = Externally_enforced_credential } ->
    let identities_json =
      identities
      |> List.map (fun identity ->
           Printf.sprintf "{\"username\":%s,\"groups\":[%s]}"
             (json_string identity.username)
             (identity.groups |> List.map json_string |> String.concat ","))
      |> String.concat ","
    in
    Printf.sprintf
      "{\"schema_version\":%d,\"kind\":\"consumer-acl-access\",\"scope\":{%s},\"identities\":{\"complete\":true,\"consumers\":[%s]},\"allowed_consumers\":[%s],\"assumptions\":{\"credential_identity\":\"externally-enforced\"}}"
      spec.schema_version scope_fields identities_json
      (allowed_consumers |> List.map json_string |> String.concat ",")
  in
  match spec.target with
  | None -> base
  | Some target ->
    String.sub base 0 (String.length base - 1)
    ^ ",\"target\":" ^ Target.canonical_json target ^ "}"

let report_identity spec : Soundcheck_core.Report.frozen_spec =
  { schema_version = spec.schema_version;
    kind = kind_name spec.kind;
    canonical = canonical_json spec }

let bind_report spec (report : Soundcheck_core.Report.t) =
  { report with frozen_spec = Some (report_identity spec) }
