module K = Soundcheck_kubernetes_network_policy
let fail message = failwith ("network-policy CLI: " ^ message)
let check condition message = if not condition then fail message
let read path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
      really_input_string channel (in_channel_length channel))
let write path text =
  let channel = open_out_bin path in
  Fun.protect ~finally:(fun () -> close_out_noerr channel) (fun () ->
      output_string channel text)
let assoc key = function `O fields -> List.assoc key fields | _ -> fail ("not object: " ^ key)
let run binary args =
  let output = Filename.temp_file "network-cli-" ".out" in
  let error = Filename.temp_file "network-cli-" ".err" in
  Fun.protect ~finally:(fun () -> Sys.remove output;Sys.remove error) (fun () ->
    let stdout = Unix.openfile output [Unix.O_WRONLY;Unix.O_TRUNC] 0o600 in
    let stderr = Unix.openfile error [Unix.O_WRONLY;Unix.O_TRUNC] 0o600 in
    let pid = Unix.create_process binary (Array.of_list (binary::args)) Unix.stdin stdout stderr in
    Unix.close stdout;Unix.close stderr;
    let _,status = Unix.waitpid [] pid in
    let code = match status with Unix.WEXITED code -> code | _ -> fail "process did not exit" in
    code,read output,read error)
let rec remove path =
  if Sys.is_directory path then begin
    Array.iter (fun name -> remove (Filename.concat path name)) (Sys.readdir path);
    Unix.rmdir path
  end else Sys.remove path
let temporary_directory () =
  let path = Filename.temp_file "network-evidence-" "" in
  Sys.remove path; path
let fixture root name = Filename.concat root name
let () =
  if Array.length Sys.argv <> 3 then fail "expected binary and fixture directory";
  let binary = Sys.argv.(1) and root = Sys.argv.(2) in
  let contract = fixture root "contract-tcp.json" in
  let verify name = ["network-policy";"verify";fixture root name;
      "--contract";contract;"--format";"json"] in
  let code,output,error = run binary (verify "snapshot-tcp.json") in
  check (code=0 && error="") "proved TCP CLI exit";
  let proved = K.Strict_json.parse output in
  check (assoc "schema_version" proved = `Number "11") "network schema 11";
  check (assoc "result" proved = `String "proved") "proved result";
  check (assoc "counterexample" proved = `Null) "proved counterexample absent";
  let code,output,error = run binary (verify "snapshot-tcp-ingress-widen.json") in
  check (code=3 && error="") "widened ingress CLI exit";
  let violated = K.Strict_json.parse output in
  check (assoc "result" violated = `String "violated") "violation result";
  check (assoc "name" (assoc "clause" violated) = `String "forbid-batch-db")
    "forbidden clause identity";
  let flow = assoc "counterexample" violated in
  check (assoc "source_pod" flow = `O ["namespace",`String "app";"pod",`String "batch"])
    "typed source Pod witness";
  check (assoc "destination_port" flow = `Number "5432") "typed destination port";
  check (match flow with `O fields -> not (List.mem_assoc "principal" fields) | _ -> false)
    "no fake HTTP principal in network report";
  let code,output,_ = run binary (verify "snapshot-tcp-egress-remove.json") in
  check (code=3 && assoc "name" (assoc "clause" (K.Strict_json.parse output))
      = `String "required-frontend-db") "required-flow loss";
  let bad = Filename.temp_file "network-bad-" ".json" in
  Fun.protect ~finally:(fun () -> Sys.remove bad) (fun () ->
    write bad (read (fixture root "snapshot-tcp.json") ^ "{}");
    let code,output,_ = run binary ["network-policy";"verify";bad;
        "--contract";contract;"--format";"json"] in
    let report = K.Strict_json.parse output in
    check (code=4 && assoc "result" report = `String "unknown")
      "unsupported snapshot must exit unknown";
    check (assoc "status" (assoc "assurance" report) = `String "unsupported")
      "unsupported assurance");
  let code,_,error = run binary ["network-policy";"verify";
      fixture root "snapshot-tcp.json";"--contract";
      fixture root "contract-tcp-unknown-pod.json";"--format";"json"] in
  check (code=2 && String.length error>0) "invalid frozen topology contract";
  List.iter (fun args ->
      let code,_,_ = run binary args in
      check (code=2) "frozen scope cannot be replaced by CLI flags")
    [["network-policy";"verify";fixture root "snapshot-tcp.json"];
     verify "snapshot-tcp.json" @ ["--source-pod";"other/frontend"];
     verify "snapshot-tcp.json" @ ["--contract";contract]];
  let dir = temporary_directory () in
  Fun.protect ~finally:(fun () -> if Sys.file_exists dir then remove dir) (fun () ->
    let code,_,error = run binary (verify "snapshot-tcp-ingress-widen.json"
        @ ["--evidence-dir";dir]) in
    check (code=3 && error="") "violation evidence write";
    let manifest = K.Strict_json.parse (read (Filename.concat dir "manifest.json")) in
    check (assoc "schema_version" manifest = `Number "4") "evidence schema 4";
    check (assoc "report_schema_version" (assoc "soundcheck" manifest)
        = `Number "11") "evidence binds report schema 11";
    let report = K.Strict_json.parse (read (Filename.concat dir "report.json")) in
    check (assoc "destination_port" (assoc "counterexample" report) = `Number "5432")
      "evidence retains typed violating flow";
    let code,_,error = run binary (verify "snapshot-tcp.json"
        @ ["--evidence-dir";dir]) in
    check (code=1 && String.length error>0) "existing evidence dir cannot be overwritten");
  let code,output,_ = run binary ["profile";"kubernetes-network-policy";"--format";"json"] in
  check (code=0 && assoc "id" (K.Strict_json.parse output)
      = `String K.Assurance.profile_id) "assurance profile command";
  print_endline "NetworkPolicy CLI schema, frozen scope, exits and evidence passed"
