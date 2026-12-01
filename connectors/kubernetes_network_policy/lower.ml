open Soundcheck_core
open Input

let selector_matches labels selector =
  List.for_all (fun (key, value) -> List.assoc_opt key labels = Some value) selector

let namespace_labels (contract : Contract_spec.t) name =
  match List.find_opt (fun (namespace : Contract_spec.namespace) -> namespace.name = name)
      contract.namespaces with
  | Some namespace ->
    if List.mem_assoc Contract_spec.namespace_name_label namespace.labels then
      namespace.labels
    else (Contract_spec.namespace_name_label, namespace.name) :: namespace.labels
  | None -> reject "snapshot" ("policy or Pod refers to unknown namespace " ^ name)

let peer_matches contract policy_namespace (peer : Snapshot.peer)
    (pod : Contract_spec.pod) =
  let namespace_matches = match peer.namespace_selector with
    | None -> pod.endpoint.namespace = policy_namespace
    | Some selector -> selector_matches
        (namespace_labels contract pod.endpoint.namespace) selector in
  let pod_matches = match peer.pod_selector with
    | None -> true
    | Some selector -> selector_matches pod.labels selector in
  namespace_matches && pod_matches

let ports_condition (ports : Snapshot.port list) =
  match ports with
  | [] -> Ir.True
  | ports -> Ir.Or (List.map (fun (port : Snapshot.port) ->
      let protocol = Ir.Flow_protocol_is port.protocol in
      match port.destination_port with
      | None -> protocol
      | Some destination_port -> Ir.And
          [protocol;Ir.Flow_destination_port_is destination_port]) ports)

let rule_condition contract policy_namespace other_pod (rule : Snapshot.rule) =
  let peers_match = rule.peers = []
    || List.exists (fun peer -> peer_matches contract policy_namespace peer other_pod)
        rule.peers in
  if peers_match then Some (ports_condition rule.ports) else None

let direction_condition contract policies ~egress selected_pod other_pod =
  let selected = List.filter (fun (policy : Snapshot.policy) ->
      policy.namespace = selected_pod.Contract_spec.endpoint.namespace
      && (if egress then policy.egress_active else policy.ingress_active)
      && selector_matches selected_pod.labels policy.pod_selector) policies in
  match selected with
  | [] -> Ir.True
  | selected ->
    let rule_conditions = List.concat_map (fun (policy : Snapshot.policy) ->
        let rules = if egress then policy.egress else policy.ingress in
        List.filter_map (rule_condition contract policy.namespace other_pod) rules)
        selected in
    Ir.Or rule_conditions

let pair_condition source destination =
  Ir.And [Ir.Flow_source_is source.Contract_spec.endpoint;
          Ir.Flow_destination_is destination.Contract_spec.endpoint]

let request_domain (contract : Contract_spec.t) =
  let pairs = List.concat_map (fun source ->
      List.filter_map (fun destination ->
          if source.Contract_spec.endpoint = destination.Contract_spec.endpoint then None
          else Some (pair_condition source destination)) contract.pods) contract.pods in
  Ir.And [Ir.Has_network_flow; Ir.Or pairs;
          Ir.Or [Ir.Flow_protocol_is Ir.Tcp;Ir.Flow_protocol_is Ir.Udp];
          Ir.Flow_destination_port_between (1, 65535)]

let policy contract policies = protect (fun () ->
    List.iter (fun (policy : Snapshot.policy) ->
        ignore (namespace_labels contract policy.namespace)) policies;
    let rules = List.concat_map (fun source ->
        List.filter_map (fun destination ->
            if source.Contract_spec.endpoint = destination.Contract_spec.endpoint then None
            else
              let egress = direction_condition contract policies ~egress:true source destination in
              let ingress = direction_condition contract policies ~egress:false destination source in
              if egress = Ir.Or [] || ingress = Ir.Or [] then None
              else
                let source_pod = source.Contract_spec.endpoint
                and destination_pod = destination.Contract_spec.endpoint in
                let id = Printf.sprintf "%s/%s -> %s/%s"
                    source_pod.namespace source_pod.pod
                    destination_pod.namespace destination_pod.pod in
                Some Ir.{id;
                  match_=Ir.And [pair_condition source destination;egress;ingress];
                  match_complete=true;guard=Ir.True;guard_complete=true;
                  priority={comparable=true;key=[0]};decision=Ir.Allow;
                  rate_limited=false;targets_admin=false}) contract.pods) contract.pods in
    Ir.{request_domain=request_domain contract;rules;default=Deny})
