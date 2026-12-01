open Input
open Soundcheck_core

type namespace = { name : string; labels : (string * string) list }
type pod = { endpoint : Ir.network_endpoint; labels : (string * string) list }
type kind = Must_allow | Must_deny
type clause = {
  name : string;
  kind : kind;
  source_pod : Ir.network_endpoint;
  destination_pod : Ir.network_endpoint;
  protocol : Ir.network_protocol;
  destination_port : int;
}
type t = {
  namespaces : namespace list;
  pods : pod list;
  clauses : clause list;
  canonical : string;
}

let kind = "kubernetes-network-policy-contract"
let namespace_name_label = "kubernetes.io/metadata.name"

let endpoint path value =
  let fields = object_ path ["namespace"; "pod"] value in
  { Ir.namespace = string_field path "namespace" fields
      |> Input.namespace (path ^ ".namespace");
    pod = string_field path "pod" fields |> pod_name (path ^ ".pod") }

let namespace path value =
  let fields = object_ path ["name"; "labels"] value in
  let name = string_field path "name" fields |> Input.namespace (path ^ ".name") in
  let labels = labels (path ^ ".labels") (field path "labels" fields) in
  (match List.assoc_opt namespace_name_label labels with
   | None -> ()
   | Some value when value = name -> ()
   | Some _ -> reject (path ^ ".labels." ^ namespace_name_label)
       "immutable Kubernetes Namespace name label contradicts the Namespace name");
  {name;labels}

let pod path value =
  let fields = object_ path ["namespace"; "name"; "labels"] value in
  let endpoint : Ir.network_endpoint =
    {namespace = string_field path "namespace" fields
        |> Input.namespace (path ^ ".namespace");
     pod = string_field path "name" fields |> pod_name (path ^ ".name")} in
  {endpoint; labels = labels (path ^ ".labels") (field path "labels" fields)}

let protocol path = function
  | `String "TCP" -> Ir.Tcp
  | `String "UDP" -> Ir.Udp
  | _ -> reject path "only TCP and UDP are supported"

let clause path value =
  let fields = object_ path
      ["name"; "effect"; "source_pod"; "destination_pod"; "protocol"; "destination_port"]
      value in
  let name = string_field path "name" fields in
  if name = "" then reject (path ^ ".name") "must be nonempty";
  let kind = match string_field path "effect" fields with
    | "must_allow" -> Must_allow
    | "must_deny" -> Must_deny
    | _ -> reject (path ^ ".effect") "expected must_allow or must_deny" in
  let source_pod = endpoint (path ^ ".source_pod") (field path "source_pod" fields) in
  let destination_pod = endpoint (path ^ ".destination_pod")
      (field path "destination_pod" fields) in
  if source_pod = destination_pod then reject path "self traffic is outside this profile";
  {name;kind;source_pod;destination_pod;
   protocol = protocol (path ^ ".protocol") (field path "protocol" fields);
   destination_port = Input.port (path ^ ".destination_port")
       (field path "destination_port" fields)}

let unique path key values =
  let seen = Hashtbl.create (List.length values) in
  List.iter (fun item ->
      let identity = key item in
      if Hashtbl.mem seen identity then reject path "duplicate identity";
      Hashtbl.add seen identity ()) values

let normalize_unordered_topology = function
  | `O fields ->
    `O (List.map (fun (key, value) ->
        match key, value with
        | ("namespaces" | "pods"), `A entries ->
          key, `A (List.sort (fun a b ->
              String.compare (canonical_json a) (canonical_json b)) entries)
        | _ -> key, value) fields)
  | value -> value

let of_string source = protect (fun () ->
    let value = parse source in
    let fields = object_ "contract"
        ["schema_version"; "kind"; "kubernetes_version"; "assumptions";
         "namespaces"; "pods"; "clauses"] value in
    version "contract.schema_version" 1 (field "contract" "schema_version" fields);
    if string_field "contract" "kind" fields <> kind then
      reject "contract.kind" ("expected " ^ kind);
    if string_field "contract" "kubernetes_version" fields <> "1.34.0" then
      reject "contract.kubernetes_version" "expected 1.34.0";
    let assumptions = object_ "contract.assumptions"
        ["topology_complete"; "network_policies_complete"; "direct_pod_ip";
         "new_connections_only"; "pods_use_pod_network"]
        (field "contract" "assumptions" fields) in
    List.iter (fun key -> bool_true ("contract.assumptions." ^ key)
        (field "contract.assumptions" key assumptions))
      ["topology_complete"; "network_policies_complete"; "direct_pod_ip";
       "new_connections_only"; "pods_use_pod_network"];
    let namespaces = array_field "contract" "namespaces" fields
      |> List.mapi (fun index value ->
          namespace (Printf.sprintf "contract.namespaces[%d]" index) value) in
    let pods = array_field "contract" "pods" fields
      |> List.mapi (fun index value ->
          pod (Printf.sprintf "contract.pods[%d]" index) value) in
    let clauses = array_field "contract" "clauses" fields
      |> List.mapi (fun index value ->
          clause (Printf.sprintf "contract.clauses[%d]" index) value) in
    if namespaces = [] || pods = [] || clauses = [] then
      reject "contract" "namespaces, pods and clauses must be nonempty";
    if List.length namespaces > 32 || List.length pods > 64 || List.length clauses > 256 then
      reject "contract" "exceeds 32 namespaces, 64 Pods or 256 clauses";
    unique "contract.namespaces" (fun (namespace : namespace) -> namespace.name) namespaces;
    unique "contract.pods" (fun (pod : pod) -> pod.endpoint) pods;
    unique "contract.clauses" (fun (clause : clause) -> clause.name) clauses;
    List.iter (fun pod ->
        if not (List.exists (fun (namespace : namespace) -> namespace.name = pod.endpoint.namespace)
            namespaces) then reject "contract.pods" "Pod has an unknown namespace") pods;
    List.iter (fun (clause : clause) ->
        if not (List.exists (fun (pod : pod) -> pod.endpoint = clause.source_pod) pods) then
          reject "contract.clauses" ("unknown source Pod in clause " ^ clause.name);
        if not (List.exists (fun (pod : pod) -> pod.endpoint = clause.destination_pod) pods) then
          reject "contract.clauses" ("unknown destination Pod in clause " ^ clause.name))
      clauses;
    if not (List.exists (fun clause -> clause.kind = Must_allow) clauses
            && List.exists (fun clause -> clause.kind = Must_deny) clauses) then
      reject "contract.clauses" "requires at least one must_allow and one must_deny";
    {namespaces=List.sort (fun (a : namespace) (b : namespace) -> String.compare a.name b.name) namespaces;
     pods=List.sort (fun (a : pod) (b : pod) -> compare a.endpoint b.endpoint) pods;
     clauses;canonical=canonical_json (normalize_unordered_topology value)})

let frozen_spec spec : Report.frozen_spec =
  {schema_version=1;kind;canonical=spec.canonical}

let flow_condition clause =
  Ir.And [Ir.Flow_source_is clause.source_pod;
          Ir.Flow_destination_is clause.destination_pod;
          Ir.Flow_protocol_is clause.protocol;
          Ir.Flow_destination_port_is clause.destination_port]

let protocol_name = function Ir.Tcp -> "TCP" | Ir.Udp -> "UDP"
let describe_clause clause =
  Printf.sprintf "%s/%s -> %s/%s %s/%d"
    clause.source_pod.namespace clause.source_pod.pod
    clause.destination_pod.namespace clause.destination_pod.pod
    (protocol_name clause.protocol) clause.destination_port

let to_contract spec : Contract.t =
  let clauses = List.map (fun clause ->
      let description = describe_clause clause in
      let condition = flow_condition clause in
      match clause.kind with
      | Must_allow -> Contract.must_allow ~name:clause.name ~description condition
      | Must_deny -> Contract.must_deny ~name:clause.name ~description condition)
      spec.clauses in
  {name=kind;description="Frozen new direct Pod-IP NetworkPolicy permissions";clauses}
