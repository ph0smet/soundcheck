open Input
open Soundcheck_core

type selector = (string * string) list
type peer = { pod_selector : selector option; namespace_selector : selector option }
type port = { protocol : Ir.network_protocol; destination_port : int option }
type rule = { peers : peer list; ports : port list }
type policy = {
  namespace : string;
  name : string;
  pod_selector : selector;
  ingress_active : bool;
  egress_active : bool;
  ingress : rule list;
  egress : rule list;
}
type t = policy list

let selector path value =
  let fields = object_ path ["matchLabels"] value in
  match List.assoc_opt "matchLabels" fields with
  | None -> []
  | Some value -> labels (path ^ ".matchLabels") value

let peer path value =
  let fields = object_ path ["podSelector"; "namespaceSelector"] value in
  let pod_selector = Option.map (selector (path ^ ".podSelector"))
      (List.assoc_opt "podSelector" fields) in
  let namespace_selector = Option.map (selector (path ^ ".namespaceSelector"))
      (List.assoc_opt "namespaceSelector" fields) in
  if pod_selector = None && namespace_selector = None then
    reject path "empty peer object is outside this profile; use an empty peer list for all peers";
  {pod_selector; namespace_selector}

let port path value =
  let fields = object_ path ["protocol"; "port"] value in
  let protocol = match List.assoc_opt "protocol" fields with
    | None | Some (`String "TCP") -> Ir.Tcp
    | Some (`String "UDP") -> Ir.Udp
    | Some _ -> reject (path ^ ".protocol") "only TCP and UDP are supported" in
  let destination_port = Option.map (Input.port (path ^ ".port"))
      (List.assoc_opt "port" fields) in
  {protocol; destination_port}

let rule ~ingress path value =
  let peer_field = if ingress then "from" else "to" in
  let fields = object_ path [peer_field; "ports"] value in
  let peers = optional_array path peer_field fields
    |> List.mapi (fun index value ->
        peer (Printf.sprintf "%s.%s[%d]" path peer_field index) value) in
  let ports = optional_array path "ports" fields
    |> List.mapi (fun index value -> port (Printf.sprintf "%s.ports[%d]" path index) value) in
  if List.length peers > 64 || List.length ports > 64 then
    reject path "exceeds 64 peers or ports per rule";
  {peers; ports}

let policy_types path fields egress =
  let requested = optional_array path "policyTypes" fields
    |> List.mapi (fun index value ->
        match string (Printf.sprintf "%s.policyTypes[%d]" path index) value with
        | "Ingress" -> `Ingress
        | "Egress" -> `Egress
        | _ -> reject path "unsupported policyType") in
  if List.length (List.sort_uniq compare requested) <> List.length requested then
    reject path "duplicate policyType";
  if requested = [] then true, egress <> []
  else List.mem `Ingress requested, List.mem `Egress requested

let policy path value =
  let fields = object_ path ["apiVersion"; "kind"; "metadata"; "spec"] value in
  if string_field path "apiVersion" fields <> "networking.k8s.io/v1" then
    reject (path ^ ".apiVersion") "expected networking.k8s.io/v1";
  if string_field path "kind" fields <> "NetworkPolicy" then
    reject (path ^ ".kind") "expected NetworkPolicy";
  let metadata_path = path ^ ".metadata" in
  let metadata = object_ metadata_path ["name"; "namespace"]
      (field path "metadata" fields) in
  let name = string_field metadata_path "name" metadata
    |> policy_name (metadata_path ^ ".name") in
  let namespace = string_field metadata_path "namespace" metadata
    |> Input.namespace (metadata_path ^ ".namespace") in
  let spec_path = path ^ ".spec" in
  let spec = object_ spec_path ["podSelector"; "policyTypes"; "ingress"; "egress"]
      (field path "spec" fields) in
  let pod_selector = selector (spec_path ^ ".podSelector")
      (field spec_path "podSelector" spec) in
  let ingress = optional_array spec_path "ingress" spec
    |> List.mapi (fun index value -> rule ~ingress:true
        (Printf.sprintf "%s.ingress[%d]" spec_path index) value) in
  let egress = optional_array spec_path "egress" spec
    |> List.mapi (fun index value -> rule ~ingress:false
        (Printf.sprintf "%s.egress[%d]" spec_path index) value) in
  if List.length ingress > 64 || List.length egress > 64 then
    reject path "exceeds 64 ingress or egress rules";
  let ingress_active, egress_active = policy_types spec_path spec egress in
  {namespace;name;pod_selector;ingress_active;egress_active;ingress;egress}

let of_string source = protect (fun () ->
    let value = parse source in
    let fields = object_ "snapshot" ["schema_version"; "kind"; "policies"] value in
    version "snapshot.schema_version" 1 (field "snapshot" "schema_version" fields);
    if string_field "snapshot" "kind" fields <> "kubernetes-network-policy-snapshot" then
      reject "snapshot.kind" "expected kubernetes-network-policy-snapshot";
    let policies = array_field "snapshot" "policies" fields in
    if List.length policies > 128 then reject "snapshot.policies" "exceeds 128 policies";
    let policies = List.mapi (fun index value ->
        policy (Printf.sprintf "snapshot.policies[%d]" index) value) policies in
    let seen = Hashtbl.create (List.length policies) in
    List.iter (fun policy ->
        let key = policy.namespace,policy.name in
        if Hashtbl.mem seen key then reject "snapshot.policies" "duplicate NetworkPolicy name";
        Hashtbl.add seen key ()) policies;
    policies)
