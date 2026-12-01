module K = Soundcheck_kubernetes_network_policy
module M = Soundcheck_mcp.Network_policy_server
let fail message = failwith ("network-policy MCP: " ^ message)
let check condition message = if not condition then fail message
let read path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
      really_input_string channel (in_channel_length channel))
let assoc key = function `O fields -> List.assoc key fields | _ -> fail ("not object: " ^ key)
let array = function `A values -> values | _ -> fail "not array"
let response state text =
  match M.handle_line state text with
  | Some text -> K.Strict_json.parse text
  | None -> fail "expected response"
let call name arguments =
  Printf.sprintf
    {|{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":%s,"arguments":%s}}|}
    (K.Input.json_string name) arguments
let result_text value =
  let result = assoc "result" value in
  let content = assoc "content" result |> array in
  assoc "text" (List.hd content) |> function
  | `String text -> K.Strict_json.parse text
  | _ -> fail "tool result must be text"
let () =
  if Array.length Sys.argv <> 2 then fail "expected fixture directory";
  let root = Sys.argv.(1) in
  let contract = read (Filename.concat root "contract-tcp.json")
      |> K.Contract_spec.of_string |> function Ok value -> value | Error reason -> fail reason in
  let state = M.create ~contract in
  let init = response state
      {|{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}|} in
  check (assoc "id" init = `Number "1") "initialize response";
  check (M.handle_line state
      {|{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}|} = None)
    "initialized notification";
  let listed = response state
      {|{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}|} in
  let tools = assoc "tools" (assoc "result" listed) |> array in
  check (List.length tools=1 && assoc "name" (List.hd tools)=`String "verify")
    "one config-only verify tool";
  let schema = assoc "inputSchema" (List.hd tools) in
  check (assoc "additionalProperties" schema = `Bool false) "no mutable tool arguments";
  let candidate = read (Filename.concat root "snapshot-tcp-ingress-widen.json") in
  let arguments = {|{"config":|} ^ K.Input.json_string candidate ^ "}" in
  let verified = response state (call "verify" arguments) |> result_text in
  check (assoc "schema_version" verified = `Number "11") "typed report schema";
  check (assoc "result" verified = `String "violated") "counterexample verdict";
  check (assoc "destination_port" (assoc "counterexample" verified) = `Number "5432")
    "typed flow witness";
  let attempted_override =
    {|{"config":|} ^ K.Input.json_string candidate ^ {|,"contract":"weaker"}|} in
  let rejected = response state (call "verify" attempted_override) in
  check (assoc "code" (assoc "error" rejected) = `Number "-32602")
    "candidate cannot replace frozen contract";
  let invalid_config = response state (call "verify" {|{"config":"{}"}|})
      |> result_text in
  check (assoc "result" invalid_config = `String "unknown")
    "unsupported candidate must fail closed in tool result";
  let unknown_tool = response state (call "compare" arguments) in
  check (assoc "code" (assoc "error" unknown_tool) = `Number "-32602")
    "no unapproved compare tool";
  print_endline "NetworkPolicy MCP frozen config-only tool and typed witness passed"
