(** Exact pinned Kong OSS version and router selection for schema-3 contracts. *)

type version = V3_9_3 | V3_9_5
type router_flavor = Traditional | Traditional_compatible

type t = {
  version : version;
  router_flavor : router_flavor;
}

val version_string : version -> string
val router_flavor_string : router_flavor -> string
val of_strings : edition:string -> version:string -> router_flavor:string -> (t, string) result
val canonical_json : t -> string
val valid_exact_sni : string -> bool
(** Conservative canonical lowercase ASCII DNS name for frozen HTTPS SNI scope. *)
