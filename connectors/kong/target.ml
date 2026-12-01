type version = V3_9_3 | V3_9_5
type router_flavor = Traditional | Traditional_compatible

type t = {
  version : version;
  router_flavor : router_flavor;
}

let version_string = function V3_9_3 -> "3.9.3" | V3_9_5 -> "3.9.5"

let router_flavor_string = function
  | Traditional -> "traditional"
  | Traditional_compatible -> "traditional_compatible"

let of_strings ~edition ~version ~router_flavor =
  if edition <> "oss" then Error "contract.target.edition must be oss"
  else
    let version =
      match version with
      | "3.9.3" -> Ok V3_9_3
      | "3.9.5" -> Ok V3_9_5
      | _ -> Error "contract.target.version must be 3.9.3 or 3.9.5"
    in
    match version with
    | Error _ as error -> error
    | Ok version ->
      let router_flavor =
        match router_flavor with
        | "traditional" -> Ok Traditional
        | "traditional_compatible" -> Ok Traditional_compatible
        | _ ->
          Error
            "contract.target.router_flavor must be traditional or traditional_compatible"
      in
      Result.map (fun router_flavor -> { version; router_flavor }) router_flavor

let canonical_json target =
  Printf.sprintf
    "{\"edition\":\"oss\",\"version\":\"%s\",\"router_flavor\":\"%s\"}"
    (version_string target.version)
    (router_flavor_string target.router_flavor)

let valid_exact_sni value =
  let alphanumeric = function
    | 'a' .. 'z' | '0' .. '9' -> true
    | _ -> false
  in
  let valid_label label =
    let length = String.length label in
    length > 0 && length <= 63
    && alphanumeric label.[0]
    && alphanumeric label.[length - 1]
    && String.for_all
         (fun character -> alphanumeric character || character = '-') label
  in
  let labels = String.split_on_char '.' value in
  value <> "" && String.length value <= 253
  && List.for_all valid_label labels
  && not
       (List.for_all
          (fun label ->
            String.for_all (function '0' .. '9' -> true | _ -> false) label)
          labels)
