(* Corpus regression runner. Verify every case under kong/cases/ and check the
   Report JSON against its committed expected.json golden. Exits nonzero on any
   mismatch, so `dune test` gates the whole corpus.

   Each case is a real-world-inspired Kong decK misconfig (or a correct baseline);
   the golden is the stable Report JSON contract the engine produces.

   WITNESS STRINGS ARE NOT COMPARED. A [sat] result is *some* satisfying
   assignment and the solver is free to return any of them: `str.prefixof "/login"
   path` is satisfied by "/login", "/loginA", "/loginZZZ" and so on, and different
   z3 versions genuinely pick differently. Pinning the one our machine happened to
   produce made the corpus fail on a solver upgrade rather than on a real
   regression. So the diff masks [path] and [action], and the witness is instead
   CHECKED against the model: it must be possibly allowed by an eligible rule
   and be in the property's forbidden class. This validates more than string
   equality, but is not independent target replay. Everything deterministic (result, property,
   route, service, shadowed_route, schema_version) is still compared exactly. *)

open Soundcheck_core
open Soundcheck_kong

let cases_dir = "kong/cases"

let read path =
  let ic = open_in_bin path in
  let n = in_channel_length ic in
  let s = really_input_string ic n in
  close_in ic;
  s

type validation =
  | Single of Property.t
  | Contract of Contract.t
  | Structural

let optional dir name =
  let path = Filename.concat dir name in
  if Sys.file_exists path then Some (String.trim (read path)) else None

(* A case may name the property to check in an optional "property" file; absent
   means the default no-anonymous-access (/admin). Contract cases may freeze an
   optional method and host in sidecar files, exactly as the CLI/MCP inputs do. *)
let property_of dir : Verify.property * validation =
  let f = Filename.concat dir "property" in
  let name =
    if Sys.file_exists f then String.trim (read f) else "no-anonymous-access"
  in
  match name with
  | "no-anonymous-access" ->
    ( Verify.No_anonymous_access "/admin",
      Single (Property.no_anonymous_access ~path_prefix:"/admin") )
  | "rate-limit-on-public" ->
    (Verify.Rate_limit_on_public, Single Property.rate_limit_on_public)
  | "no-shadowed-routes" -> (Verify.No_shadowed_routes, Structural)
  | "admin-api-not-reachable" ->
    (* Corpus cases use a fixed trusted block so the golden is stable. *)
    let trusted =
      match Cidr.parse "10.0.0.0/8" with Ok c -> c | Error e -> failwith e
    in
    ( Verify.Admin_api_not_reachable trusted,
      Single (Property.admin_api_not_reachable ~trusted) )
  | "authenticated-access" ->
    let path_prefix = Option.value ~default:"/admin" (optional dir "path-prefix") in
    let method_ = optional dir "method" in
    let host = optional dir "host" in
    ( Verify.Authenticated_access { path_prefix; method_; host },
      Contract
        (Verify.authenticated_access_contract ~path_prefix ~method_ ~host) )
  | "network-restricted-access" ->
    let path_prefix = Option.value ~default:"/internal" (optional dir "path-prefix") in
    let method_ = optional dir "method" in
    let host = optional dir "host" in
    let raw_cidr = Option.value ~default:"10.0.0.0/8" (optional dir "trusted-cidr") in
    let trusted_cidr =
      match Cidr.parse raw_cidr with Ok cidr -> cidr | Error error -> failwith error
    in
    ( Verify.Network_restricted_access
        { path_prefix; method_; host; trusted_cidr },
      Contract
        (Verify.network_restricted_access_contract ~path_prefix ~method_ ~host
           ~trusted_cidr) )
  | other -> failwith (Printf.sprintf "%s: unknown property %S" dir other)

(* Replace the string value of ["key"] with a placeholder. The JSON comes from our
   own emitter, so the shape is known: "key":"<escaped>". *)
let mask (key : string) (json : string) : string =
  let tag = Printf.sprintf "\"%s\":\"" key in
  let tl = String.length tag and n = String.length json in
  let buf = Buffer.create n in
  let rec go i =
    if i >= n then ()
    else if i + tl <= n && String.sub json i tl = tag then begin
      Buffer.add_string buf tag;
      Buffer.add_string buf "<witness>";
      (* skip to the closing quote, honouring backslash escapes *)
      let rec skip j =
        if j >= n then j
        else if json.[j] = '\\' then skip (j + 2)
        else if json.[j] = '"' then j
        else skip (j + 1)
      in
      let close = skip (i + tl) in
      Buffer.add_char buf '"';
      go (close + 1)
    end
    else begin
      Buffer.add_char buf json.[i];
      go (i + 1)
    end
  in
  go 0;
  Buffer.contents buf

let mask_witness json =
  json |> mask "path" |> mask "action" |> mask "source_ip" |> mask "host"
  |> mask "scheme" |> mask "sni"

let request_of (ce : Report.counterexample) : Ir.request =
  { object_request = None; principal =
      (if ce.principal = "anonymous" then Ir.Anonymous
       else Ir.Authenticated "user");
    action = ce.action;
    resource = ce.path;
    context = ce.headers;
    source = ce.source_ip;
    host = ce.host;
    scheme = ce.scheme;
    sni = ce.sni ; network_flow = None}

(* Cross-check the modeled witness using the concrete evaluator, including the
   property's structural route filter. This shares the IR/lowering and does not
   independently validate target semantics. *)
let validate config validation report_clause (ce : Report.counterexample) : string option =
  match Parse.parse_string config with
  | Error e -> Some ("config parse error: " ^ e)
  | Ok cfg -> (
    let policy = Lower.to_policy cfg in
    let req = request_of ce in
    let check_class request_class =
      if Ir.matches request_class req then None
      else Some (Printf.sprintf "witness %S is outside its request class" ce.path)
    in
    match validation with
    | Structural -> None
    | Single prop ->
      if not (Ir.possibly_allows ~reach_via:prop.Property.reach_via policy req) then
        Some
          (Printf.sprintf "witness %S is not possibly allowed via an eligible rule" ce.path)
      else check_class prop.Property.forbidden_when
    | Contract contract ->
      (match report_clause with
       | None -> Some "contract violation omitted clause metadata"
       | Some reported ->
         (match
            List.find_opt
              (fun clause -> Contract.name clause = reported.Report.name)
              contract.Contract.clauses
          with
          | None -> Some ("unknown contract clause " ^ reported.name)
          | Some clause ->
            match check_class (Contract.request_class clause) with
            | Some _ as error -> error
            | None ->
              match clause with
              | Contract.Must_deny safety ->
                if Ir.possibly_allows ~reach_via:safety.reach_via policy req then None
                else Some "must-deny witness is not possibly allowed via an eligible rule"
              | Contract.Must_allow _ ->
                if not (Ir.definitely_allows policy req) then None
                else Some "must-allow witness is actually definitely allowed")))

let () =
  let cases =
    Sys.readdir cases_dir |> Array.to_list
    |> List.filter (fun c -> Sys.is_directory (Filename.concat cases_dir c))
    |> List.sort compare
  in
  let failures = ref 0 in
  let fail case fmt = Printf.ksprintf (fun s ->
    incr failures;
    Printf.printf "[FAIL]  %s\n%s" case s) fmt
  in
  List.iter
    (fun case ->
      let dir = Filename.concat cases_dir case in
      let config = read (Filename.concat dir "config.yaml") in
      let expected = String.trim (read (Filename.concat dir "expected.json")) in
      let property, validation = property_of dir in
      match Verify.run ~property config with
      | Error e ->
        incr failures;
        Printf.printf "[ERROR] %-20s config parse error: %s\n" case e
      | Ok report -> (
        let got = Report.to_json report in
        if mask_witness got <> mask_witness expected then
          fail case "  expected: %s\n  got:      %s\n" expected got
        else
          (* Shape matches; now the witness itself must hold up. *)
          match report.Report.result with
          | Report.Violated ce -> (
            match validate config validation report.Report.clause ce with
            | Some why -> fail case "  %s\n" why
            | None -> Printf.printf "[ok]    %s\n" case)
          | _ -> Printf.printf "[ok]    %s\n" case))
    cases;
  if !failures > 0 then (
    Printf.printf "\n%d of %d case(s) failed\n" !failures (List.length cases);
    exit 1)
  else Printf.printf "\nall %d cases passed\n" (List.length cases)
