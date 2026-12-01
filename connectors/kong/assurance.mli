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
val assess : ?acl:bool -> Ast.config -> assessment
val string_of_status : status -> string

val profile_json : ?acl:bool -> unit -> string
(** Stable machine-readable description of [profile]. *)

val profile_human : ?acl:bool -> unit -> string
(** Human-readable description of [profile]. *)
