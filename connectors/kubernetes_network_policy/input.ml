exception Unsupported of string
let reject path message = raise (Unsupported (path ^ ": " ^ message))

let parse source =
  if String.length source > 16 * 1024 * 1024 then reject "input" "exceeds 16 MiB limit";
  try Strict_json.parse source with Strict_json.Error reason -> reject "input" reason

let protect f = try Ok (f ()) with Unsupported reason -> Error reason

let object_ path allowed = function
  | `O fields ->
    List.iter (fun (key, _) ->
        if not (List.mem key allowed) then reject path ("unsupported field " ^ key)) fields;
    fields
  | _ -> reject path "expected object"

let field path key fields =
  match List.assoc_opt key fields with
  | Some value -> value
  | None -> reject path ("missing field " ^ key)

let string path = function `String value -> value | _ -> reject path "expected string"
let string_field path key fields = string (path ^ "." ^ key) (field path key fields)
let array path = function `A values -> values | _ -> reject path "expected array"
let array_field path key fields = array (path ^ "." ^ key) (field path key fields)
let optional_array path key fields =
  match List.assoc_opt key fields with
  | None -> []
  | Some value -> array (path ^ "." ^ key) value

let version path expected = function
  | `Number value when value = string_of_int expected -> ()
  | _ -> reject path (Printf.sprintf "expected schema version %d" expected)

let bool_true path = function
  | `Bool true -> ()
  | _ -> reject path "must be the reviewed true assumption"

let alnum = function 'a' .. 'z' | '0' .. '9' -> true | _ -> false
let dns_label value =
  let len = String.length value in
  len > 0 && len <= 63 && alnum value.[0] && alnum value.[len - 1]
  && String.for_all (fun c -> alnum c || c = '-') value
let dns_subdomain value =
  String.length value <= 253 && value <> ""
  && List.for_all dns_label (String.split_on_char '.' value)
let namespace path value =
  if not (dns_label value) then reject path "expected a DNS1123 namespace label";
  value
let pod_name path value =
  if not (dns_subdomain value) then reject path "expected a DNS1123 Pod name";
  value
let policy_name path value =
  if not (dns_subdomain value) then reject path "expected a DNS1123 NetworkPolicy name";
  value

let label_part value =
  let len = String.length value in
  len > 0 && len <= 63
  && (let edge c = alnum (Char.lowercase_ascii c) in
      edge value.[0] && edge value.[len - 1])
  && String.for_all (fun c ->
      let c = Char.lowercase_ascii c in alnum c || c = '-' || c = '_' || c = '.') value
let label_key value =
  match String.split_on_char '/' value with
  | [part] -> label_part part
  | [prefix; part] -> dns_subdomain prefix && label_part part
  | _ -> false
let label_value value = value = "" || label_part value
let labels path = function
  | `O fields ->
    List.iter (fun (key, value) ->
        if not (label_key key) then reject path ("invalid label key " ^ key);
        let value = string (path ^ "." ^ key) value in
        if not (label_value value) then reject path ("invalid label value for " ^ key)) fields;
    List.map (fun (key, value) -> key, string (path ^ "." ^ key) value) fields
    |> List.sort compare
  | _ -> reject path "expected label map"

let port path = function
  | `Number value ->
    (match int_of_string_opt value with
     | Some port when port >= 1 && port <= 65535 && string_of_int port = value -> port
     | _ -> reject path "expected numeric destination port 1..65535")
  | _ -> reject path "expected numeric destination port 1..65535"

let json_string value =
  let buffer = Buffer.create (String.length value + 2) in
  Buffer.add_char buffer '"';
  String.iter (function
      | '"' -> Buffer.add_string buffer "\\\""
      | '\\' -> Buffer.add_string buffer "\\\\"
      | c when Char.code c < 0x20 ->
        Buffer.add_string buffer (Printf.sprintf "\\u%04x" (Char.code c))
      | c -> Buffer.add_char buffer c) value;
  Buffer.add_char buffer '"';
  Buffer.contents buffer

let rec canonical_json : Strict_json.value -> string = function
  | `Null -> "null"
  | `Bool true -> "true"
  | `Bool false -> "false"
  | `Number value -> value
  | `String value -> json_string value
  | `A values -> "[" ^ String.concat "," (List.map canonical_json values) ^ "]"
  | `O fields ->
    "{" ^ String.concat ","
      (List.map (fun (key, value) -> json_string key ^ ":" ^ canonical_json value)
         (List.sort (fun (a, _) (b, _) -> String.compare a b) fields)) ^ "}"
