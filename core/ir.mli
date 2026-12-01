(** Soundcheck decision IR.

    Every Shape-B policy target (Kong, K8s RBAC, ...) lowers into this shared
    decision model: a policy is a function from a symbolic {!request} to a
    {!decision} (Allow/Deny). Connectors translate their config into a
    {!policy}; the SMT encoder reasons over it; counterexamples are lifted back
    to the connector's own vocabulary.

    Extracted from the Kong use case, with typed named-principal and resource
    coordinates for connectors that do not operate on HTTP routing alone. *)

type principal =
  | Anonymous                 (** no authenticated identity *)
  | Authenticated_unknown     (** authenticated, but no exact name was observed *)
  | Authenticated of string   (** an identified consumer / subject *)

type action = string          (** e.g. HTTP method: "GET", "POST" *)

type resource = string        (** e.g. a request path: "/admin/config" *)

type context = (string * string) list
(** Request attributes. Repeated keys represent multi-valued attributes such as
    HTTP headers. *)

type object_request = {
  namespace : string;
  resource_kind : string;
  name : string;
}
(** Coordinates of a named resource, separate from HTTP paths and headers.
    Connectors define their valid namespace, kind, and name domain. *)

type object_field = Object_namespace | Object_kind | Object_name

type network_endpoint = { namespace : string; pod : string }
(** A Pod in the frozen static topology. Names identify a Pod only relative to
    its namespace; labels are connector-owned snapshot data. *)

type network_protocol = Tcp | Udp
type network_flow = {
  source_pod : network_endpoint;
  destination_pod : network_endpoint;
  protocol : network_protocol;
  destination_port : int;
}
(** A new direct Pod-IP connection, with the destination port as a typed
    symbolic request dimension. The NetworkPolicy connector constrains the
    endpoint inventory, protocol and valid port range in its domain. *)

type request = {
  principal : principal;
  action    : action;
  resource  : resource;
  context   : context;
  source    : int32;
      (** Connector-supplied IPv4 source address (Kong's derived client IP, whose
          integrity is a deployment assumption). A dedicated field rather than a
          [context] binding because it is a typed symbolic dimension the encoder
          reasons about, not an opaque attribute. *)
  host      : string;
      (** Request Host. Already lowercase: the server lowercases it before routing
          (nginx's [$host]), so a pattern is compared against a lowercase subject. *)
  scheme    : string;
      (** Normalized request scheme, currently ["http"] or ["https"] for Kong. *)
  sni       : string;
      (** TLS Server Name Indication, or the empty string when absent. *)
  object_request : object_request option;
      (** [None] for requests without named-object coordinates. *)
  network_flow : network_flow option;
      (** [None] for non-network requests. No Pod identity is encoded as an HTTP
          principal, path, Host, or RBAC object. *)
}

(** The effect of a policy decision. ([effect] itself is a reserved keyword in
    OCaml 5.x, hence [decision].) *)
type decision = Allow | Deny

(** A predicate over requests. The encoder supports exactly these forms. *)
type condition =
  | True
  | Path_prefix of string     (** [resource] starts with the given prefix *)
  | Path_exact  of string
  | Path_regex  of Regex.t
      (** [resource] belongs to the language, in full. A connector whose target
          matches a regex against a {e prefix} of the path expresses that by
          appending [Regex.Star Regex.Any] itself, keeping the anchoring
          convention in the connector where it belongs. Note [Path_prefix p] is
          the special case [Path_regex (Concat [Lit p; Star Any])] — proven
          equivalent, but kept separate because [str.prefixof] is the cheaper
          encoding for the common literal case. *)
  | Method_is   of string
  | Is_anonymous              (** [principal] = [Anonymous] *)
  | Requires_auth             (** named or unnamed authenticated principal *)
  | Principal_is of string
      (** Exact, case-sensitive authenticated identity. An unnamed principal
          never satisfies this condition, including for the empty string. *)
  | Has_object_request
  | Object_is of object_field * string
  | Object_equal of object_field * object_field
      (** Exact equality of two object-coordinate strings. Requires present
          coordinates, even when both fields are the same. *)
  | Object_matches of object_field * Regex.t
  | Object_length_at_most of object_field * int
      (** Object predicates require present coordinates. Matching is full-string
          and byte-oriented, as for {!Path_regex}; length is measured in bytes.
          A negative maximum cannot match. *)
  | Has_network_flow
  | Flow_source_is of network_endpoint
  | Flow_destination_is of network_endpoint
  | Flow_protocol_is of network_protocol
  | Flow_destination_port_is of int
  | Flow_destination_port_between of int * int
      (** Network flow predicates require present typed flow coordinates. Port
          bounds are inclusive; the connector's domain uses [1, 65535]. *)
  | Source_in   of Cidr.t     (** [source] falls inside the address block *)
  | Host_matches of Regex.t
      (** [host] belongs to the language, in full. The connector owns the
          translation and its completeness guarantee. *)
  | Scheme_is of string
  | Sni_is of string
  | Sni_prefix of string
  | Sni_suffix of string
  | Header_has of string * string
      (** The request contains this lowercase header-name/value pair. Repeated
          request headers are represented by repeated [context] bindings. *)
  | Not of condition
  | And of condition list
  | Or  of condition list

type priority = {
  comparable : bool;
      (** [false] marks a rule the connector cannot order against anything,
          because one of its match criteria is not modelled. Such a rule neither
          suppresses nor is suppressed. This is a soundness requirement, not
          caution: an unmodelled criterion makes [match_] an over-approximation,
          harmless where it appears positively but hiding violations where it
          appears negated in the suppression term. *)
  key        : int list;
      (** The target's own ordering, most significant first, higher wins. A list
          rather than named fields because targets rank on several levels and the
          number of them is the target's business. *)
}

val outranks : priority -> priority -> bool
(** Strictly outranks: both comparable, and lexicographically greater on [key].
    False for equal, incomparable, or differently-shaped keys, which is what makes
    an unknown order degrade to a union rather than a guess. *)

type rule = {
  id           : string;      (** connector-facing identifier (e.g. route name) *)
  match_       : condition;
      (** For route-based policies, ROUTING only: which requests this rule is a
          candidate to serve (path, method). Deliberately separate from {!guard},
          because a real gateway
          picks the serving route from routing criteria ALONE and only then
          applies policy. Folding policy in here would let a request that fails
          authentication "fall through" to a more permissive rule, which no
          gateway does: it routes first, then returns 401.

          For exact additive grant policies, put the complete grant predicate
          here, use [guard = True], complete matching/guards, equal priorities,
          only [Allow] rules, and a non-allowing default. Both possible and
          definite allowance then describe the exact union of grants. *)
  match_complete : bool;
      (** Whether [match_] exactly captures every routing criterion. An
          over-approximated match may find conservative safety violations, but
          cannot establish functionality. *)
  guard        : condition;
      (** POLICY applied once this rule serves the request (e.g. Requires_auth).
          An upper bound on allowance. Failing the guard denies the request;
          it does not re-route it. Never negate this upper bound as a definite
          denial test unless [guard_complete] is true. *)
  guard_complete : bool;
      (** Whether [guard] is exact. Otherwise definite allowance is false, while
          possible allowance still uses [guard]. *)
  priority     : priority;
      (** Which rule wins when several match. The encoder suppresses only rules
          that STRICTLY {!outranks} another, so anything the connector cannot
          order — equal or incomparable — stays simultaneously selectable and the
          encoding degrades to a sound union. Connectors must order two rules only
          where the target's own ordering is known, and leave them unordered
          otherwise: a wrong order is unsound in both directions, since ranking a
          rule too high hides violations behind it and too low hides violations
          through it. *)
  decision      : decision;    (** effect produced when it applies *)
  rate_limited  : bool;
      (** metadata (not a reachability guard): a rate-limiting / throttling plugin
          applies to this rule in the connector's effective scope. Consumed by
          structural properties like rate-limit-on-public; ignored by
          {!evaluate}. *)
  targets_admin : bool;
      (** metadata: this rule's route proxies to the target's administrative API.
          Consumed by admin-api-not-reachable; ignored by {!evaluate}.

          Two such booleans is the point at which a third should instead become a
          general label set on the rule — noted here so the next connector does
          not simply add a fourth. *)
}

type policy = {
  request_domain : condition;
      (** Connector-defined requests that can reach the target decision
          function. Every solver query is restricted to this domain. *)
  rules          : rule list;
  default        : decision;  (** decision when no rule applies *)
}

val matches : condition -> request -> bool
(** Concrete semantics of a condition against a concrete request. *)

val selected : policy -> request -> rule -> bool
(** Whether [rule] is a possible winner for [request]: its routing criteria match
    and no rule that {!outranks} it does. Rules whose order is unknown — equal or
    incomparable — are all selectable. Incomplete matches never suppress another
    possible winner, regardless of a caller's priority key. *)

val must_guard : rule -> condition
(** Lower bound on a rule's allowance: its exact guard, or false when incomplete. *)

val possibly_allows : ?reach_via:(rule -> bool) -> policy -> request -> bool
(** Upper bound on allowance through an eligible possible winner. A possible
    denying winner cannot veto another possible allowing winner. The default
    may apply only when no complete routing match is known. *)

val evaluate : policy -> request -> decision
(** Concrete upper-approximation: [Allow] exactly when {!possibly_allows}.
    Not a ground-truth target oracle for uncertain matches, guards, or ordering.
    Mirrors {!Smt_encode.allowed_formula}; guard rejection does not fall through
    to an allowing default. *)

val definitely_allows : policy -> request -> bool
(** Conservative functionality semantics. If routing has one known winner, that
    winner must be an [Allow] rule whose guard holds. If ties or incomparable
    priorities leave several possible winners, every possible winner must allow.
    With no matching route, the policy default decides. This is deliberately
    stricter than {!evaluate}: uncertainty may reject a functionality proof but
    can never manufacture one. Mirrors {!Smt_encode.definitely_allowed_formula}. *)

val string_of_decision : decision -> string
val string_of_principal : principal -> string
