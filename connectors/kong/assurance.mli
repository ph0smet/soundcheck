(** Versioned description of the Kong semantics Soundcheck verifies, plus a
    config-specific assessment of where conservative or unsupported behavior
    was encountered. *)

type feature = {
  code        : string;
  description : string;
}

type profile = {
  id           : string;
  connector    : string;
  version      : int;
  target       : string;
  modeled      : feature list;
  conservative : feature list;
  unsupported  : feature list;
}

type status = Within_profile | Conservative | Unsupported

type finding = {
  code    : string;
  service : string option;
  route   : string option;
  detail  : string;
}

type assessment = {
  status   : status;
  findings : finding list;
}

val profile : profile
val acl_profile : profile
val selected_profile : acl:bool -> profile
(** Historical shared 3.9.3 profile selection for typed callers. *)

val selected_profile_for_target : ?target:Target.t -> acl:bool -> unit -> profile
(** Exact schema-3 target profile, or the shared profile when omitted. *)

val assess : ?target:Target.t -> ?acl:bool -> Ast.config -> assessment
val string_of_status : status -> string

val profile_json : ?target:Target.t -> ?acl:bool -> unit -> string
(** Stable machine-readable description of [profile]. *)

val profile_human : ?target:Target.t -> ?acl:bool -> unit -> string
(** Human-readable description of [profile]. *)
