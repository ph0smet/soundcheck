(* The bounded Key Auth -> Consumer -> ACL allow profile. This is a whole-input
   boundary: another route or plugin can win for a frozen request, so an
   unsupported ACL interaction cannot be discarded before proof. *)

type identity = string * string list

let identities (cfg : Ast.config) : identity list =
  List.map (fun (consumer : Ast.consumer) -> consumer.username, consumer.groups)
    cfg.consumers

let active_http_routes (cfg : Ast.config) =
  let http (route : Ast.route) =
    List.exists (fun protocol -> List.mem protocol [ "http"; "https" ]) route.protocols
  in
  List.concat_map
    (fun (service : Ast.service) ->
      if service.enabled then
        List.filter_map
          (fun (route : Ast.route) ->
            if http route then Some (service, route) else None)
          service.routes
      else [])
    cfg.services

let first_error checks =
  List.find_map (function Ok () -> None | Error reason -> Some reason) checks

let check_unique_plugins (cfg : Ast.config) =
  let in_scope where plugins =
    List.find_map
      (fun name ->
        let count =
          List.length
            (List.filter
               (fun (plugin : Ast.plugin) ->
                 Plugin_support.active_http plugin && plugin.name = name)
               plugins)
        in
        if count > 1 then
          Some (Printf.sprintf "%s has %d active %s plugins" where count name)
        else None)
      [ "key-auth"; "acl" ]
  in
  let root service route =
    List.filter_map
      (fun (scoped : Ast.scoped_plugin) ->
        if scoped.service = service && scoped.route = route then Some scoped.plugin
        else None)
      cfg.scoped_plugins
  in
  let scopes =
    ("global", cfg.global_plugins @ root None None)
    :: List.concat_map
         (fun (service : Ast.service) ->
           (Printf.sprintf "service %S" service.name,
            service.plugins @ root (Some service.name) None)
           :: List.concat_map
                (fun (route : Ast.route) ->
                  [ Printf.sprintf "route %S" route.name,
                    route.plugins @ root None (Some route.name);
                    Printf.sprintf "route/service pair %S/%S" route.name service.name,
                    root (Some service.name) (Some route.name) ])
                service.routes)
         cfg.services
  in
  List.find_map
    (fun (where, plugins) -> in_scope where plugins)
    scopes

let check_route cfg (service : Ast.service) (route : Ast.route) =
  let where = Printf.sprintf "route %S (service %S)" route.name service.name in
  let selected name = Lower.effective_plugin cfg name service route in
  let required name =
    match selected name with
    | Some plugin -> Ok plugin
    | None -> Error (Printf.sprintf "%s has no effective %s plugin" where name)
  in
  match required "key-auth", required "acl" with
  | Error reason, _ | _, Error reason -> Error reason
  | Ok key_auth, Ok acl ->
    let http_only (plugin : Ast.plugin) =
      plugin.protocols <> []
      && List.for_all (fun protocol -> List.mem protocol [ "http"; "https" ])
           plugin.protocols
    in
    if not (http_only key_auth && http_only acl) then
      Error (where ^ " requires HTTP/HTTPS-only Key Auth and ACL plugin protocols")
    else if key_auth.anonymous_fallback then
      Error (where ^ " has Key Auth anonymous fallback")
    else if not key_auth.run_on_preflight then
      Error (where ^ " bypasses Key Auth on preflight")
    else if not key_auth.key_in_header || key_auth.key_in_query || key_auth.key_in_body then
      Error (where ^ " requires header-only Key Auth credentials")
    else if key_auth.key_names = []
            || List.length key_auth.key_names <>
               List.length (List.sort_uniq String.compare key_auth.key_names)
            || List.exists
                 (fun name ->
                   name = "" || not (String.for_all
                     (function
                       | 'a'..'z' | 'A'..'Z' | '0'..'9' | '_' | '-' -> true
                       | _ -> false) name))
                 key_auth.key_names
    then Error (where ^ " requires unique nonempty Key Auth header names")
    else if acl.allow = [] || acl.deny <> [] then
      Error (where ^ " requires a nonempty ACL allow list and no deny list")
    else if acl.always_use_authenticated_groups then
      Error (where ^ " overrides Consumer groups with authenticated groups")
    else if
      List.length acl.allow <> List.length (List.sort_uniq String.compare acl.allow)
    then Error (where ^ " repeats an ACL allow group")
    else
      let other_auth =
        List.find_opt
          (fun name -> name <> "key-auth" && Option.is_some (selected name))
          Plugin_support.auth
      in
      (match other_auth with
       | Some name -> Error (Printf.sprintf "%s has additional authentication plugin %S" where name)
       | None -> Ok ())

let check ?frozen_identities (cfg : Ast.config) =
  let unsupported reason = Error ("unsupported fragment: Consumer/ACL " ^ reason) in
  match cfg.consumer_boundary with
  | Some reason -> unsupported reason
  | None when cfg.consumers = [] -> unsupported "requires a complete nonempty Consumer snapshot"
  | None ->
    let names = List.map (fun (service : Ast.service) -> service.name) cfg.services in
    let route_names =
      List.concat_map
        (fun (service : Ast.service) ->
          List.map (fun (route : Ast.route) -> route.name) service.routes)
        cfg.services
    in
    if List.length names <> List.length (List.sort_uniq String.compare names)
       || List.length route_names <>
          List.length (List.sort_uniq String.compare route_names)
    then unsupported "requires distinct service and route names"
    else
    (match
       List.find_opt
         (fun (consumer : Ast.consumer) -> consumer.keyauth_credential_count = 0)
         cfg.consumers
     with
     | Some consumer ->
       unsupported (Printf.sprintf "Consumer %S has no Key Auth credential" consumer.username)
     | None ->
       match frozen_identities with
       | Some expected when identities cfg <> expected ->
         unsupported "candidate Consumer/group map differs from the frozen complete identity map"
       | _ ->
         match check_unique_plugins cfg with
         | Some reason -> unsupported reason
         | None ->
           if List.exists
                (fun (top : Ast.top_level_route) ->
                  top.service = None
                  && List.exists
                       (fun protocol -> List.mem protocol [ "http"; "https" ])
                       top.route.protocols)
                cfg.top_level_routes
           then unsupported "does not support service-less HTTP routes"
           else
             let routes = active_http_routes cfg in
             if routes = [] then unsupported "requires an active HTTP route"
             else
               match first_error (List.map (fun (service, route) -> check_route cfg service route) routes) with
               | Some reason -> unsupported reason
               | None -> Ok () )
