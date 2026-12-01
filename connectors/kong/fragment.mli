(** Decidability boundary: reject Kong configs the encoder cannot model soundly.

    Regex support is the bounded common language accepted by
    {!Regex_boundary.parse}, not every regular expression. Unmodeled plugins,
    unresolved nested/consumer relationships, and non-string foreign keys also
    fail closed. Such a config reports [unknown] rather than being approximated. *)

type finding = {
  service : string;
  route   : string;
  path    : string;
  why     : string;  (** which construct put it out of scope *)
}

val is_regex_path : string -> bool
(** Whether an already migrated path has the explicit Kong 3.x ['~'] marker.
    {!Parse} performs the version-specific 1.1/2.1 migration first. *)

val pattern_of : string -> string
(** The path with Kong's leading ['~'] marker removed. *)

val findings : Ast.config -> finding list
(** Every path outside the supported fragment, in service-then-route order. *)

val supported_compatible_wildcard : string -> bool
(** The bounded one-edge wildcard syntax supported by the compatible profile. *)

val supported_target_sni : Target.t -> string -> bool
(** Conservative target-schema subset for every route SNI. *)

val valid_legacy_exact_sni : string -> bool
(** Pinned traditional-route exact-SNI load boundary for the shared v11 profile. *)

val check : ?target:Target.t -> ?allow_acl:bool -> Ast.config -> (unit, string) result
(** [Ok ()] if the whole config is inside the supported fragment, otherwise
    [Error reason] naming top-level routing, the first unsupported plugin scope,
    or every offending regex route. [allow_acl] is used only after the v2
    Consumer/ACL boundary has been checked. *)
