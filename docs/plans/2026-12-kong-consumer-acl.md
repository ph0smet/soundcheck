# Kong Consumer/ACL authorization: bounded initial slice

KONG-2 design record, 2026-12-01. Sourav approved the bounded v2
Consumer/ACL contract, complete frozen identity mapping and distinct profile
after source review. KONG-1's fail-closed v11 correction is this slice's base.

## Evidence and target

- Target: Kong OSS 3.9.3, commit
  `a643428bc4d5397152164a63bcc0f8bc65fce69d`, both existing traditional
  router flavors. Its [Key Auth handler](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/plugins/key-auth/handler.lua)
  has priority 1250, sets a Consumer after a valid credential, and can set an
  anonymous fallback Consumer after a failed credential.
- The pinned [ACL handler](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/plugins/acl/handler.lua)
  has priority 950, obtains the current Consumer and checks whether any of its
  groups is in the configured allow list. With no Consumer it returns 401;
  a nonmember returns 403. Its [schema](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/plugins/acl/schema.lua)
  permits either `allow` or `deny` and defines the authenticated-groups option;
  the initial slice below selects only `allow`.
- The pinned [group lookup](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/plugins/acl/groups.lua)
  reads Consumer memberships from ACL records. Source inspection fixes the
  expected outcomes before any differential target run.
- The pinned [Key Auth schema](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/plugins/key-auth/schema.lua)
  has header, query, and body key sources. The first slice selects the header
  source with nonempty unique header names, `key_in_header: true`,
  `key_in_query: false`, and `key_in_body: false`. This makes the required valid
  credential path concrete under the external identity assumption. Key Auth's
  `key_in_query` default is true, so omission is outside this slice. The pinned
  [ACL schema](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/plugins/acl/schema.lua)
  defines exactly one of `allow` or `deny`. `hide_groups_header`, Key Auth
  `hide_credentials`, and `realm` change response/upstream headers, not the
  authorization decision; their types are checked and the slice permits them.

## Accepted supported fragment

1. Accept a complete DB-less declarative snapshot with named Consumers, a
   unique complete mapping from each Consumer to its ACL groups, and Key Auth
   credentials associated with those Consumers. Require at least one
   syntactically valid Key Auth credential for every required Consumer and
   reject duplicate credential keys. Treat credential validation, store
   availability and the binding of a valid credential to its Consumer as
   explicit external identity assumptions; no secret is embedded in a frozen
   artifact or evidence bundle.
2. On every active HTTP route in this initial profile, require exactly one effective enabled HTTP/HTTPS-only Key
   Auth configuration and one effective ACL `allow` configuration. Resolve
   their route/service/global scopes with existing precedence. Require
   `run_on_preflight: true`, the header-only source above, no anonymous fallback,
   and no other
   authentication plugin or source of `authenticated_groups`. Reject other
   ACL modes, Consumer-scoped plugins, duplicate/unresolved identities,
   incomplete group snapshots and unsupported plugin interactions for the
   whole verification input.
3. Reuse core's named-principal condition. Lower ACL membership to a guard on
   the authenticated Consumer name. The guard is definite only with a
   complete, trusted mapping and complete plugin selection. An unknown name
   has no group membership under that completeness assumption. Unmodeled
   cases retain `unknown` or conservative bounds; no ACL rule may disappear
   from a proof obligation.
4. Keep existing v1 Kong contract kinds and their canonical identities stable.
   Add a strict v2 `consumer-acl-access` frozen kind containing a complete
   Consumer/group map, exact scope, and allowed Consumer names. One proposed
   artifact shape is:

   ```yaml
   schema_version: 2
   kind: consumer-acl-access
   scope: {path_prefix: /inventory, method: GET}
   identities:
     complete: true
     consumers:
       - {username: alice, groups: [readers]}
       - {username: bob, groups: [guests]}
   allowed_consumers: [alice]
   assumptions: {credential_identity: externally-enforced}
   ```

   The clauses require definite allowance for each allowed Consumer and
   denial for anonymous and every other Consumer. Canonicalize Consumer,
   group and allowed-name sets; reject duplicates, unknown fields and names
   absent from the complete map. Compare the candidate's Consumer/group map
   against the frozen mapping before proving; any mismatch is an explicit
   non-proof. The CI Action must continue to load the contract from the
   protected base, and MCP must retain its config-only frozen interface.
5. Give this identity-aware slice the distinct
   `kong-consumer-acl-http-v12` assurance profile; preserve v11's
   meaning for inputs without the new slice. Do not change the report JSON
   schema merely to introduce this contract. Lift a named Consumer witness
   into existing counterexample fields, with group and credential limitations
   stated in the explanation.

## Independent acceptance example

A synthetic route `GET /inventory` has Key Auth and ACL `allow: [readers]`.
Trusted mapping: Alice belongs to `readers`; Bob belongs to `guests`.
Frozen allowed set: Alice. Before querying Soundcheck, the pinned handlers
imply: Alice's valid synthetic key reaches the upstream, Bob's valid key gets
403, and a missing/invalid key gets 401. Replacing the ACL allow list with
`guests`, removing ACL, or adding an anonymous fallback Consumer in `readers`
must prevent proof. A valid repair restores Alice while denying Bob and
anonymous requests. The real-Kong harness will probe both router flavors and
include a mutation control for ACL membership and one for plugin selection.

## Acceptance evidence and completion criteria

The pinned 3.9.3 target matrix fixes its tuples from the Key Auth/ACL handler
order and group lookup, then checks each tuple separately from Soundcheck's
model bound. `bash bench/kong/conformance/run.sh acl` passed **32 exact**
observations across traditional and traditional_compatible. Alice's valid key
reached upstream (200), Bob's valid key was rejected by ACL (403), and missing
or invalid keys were rejected by Key Auth (401). The inverted ACL fixture flips
Alice/Bob, while removing ACL lets Bob through. A separate scope fixture tests
global, service, and route Key Auth/ACL precedence; keys for shadowed plugin
configurations receive 401. These are finite synthetic observations, not
credential-store or deployment validation.

The version-2 contract regression proves the approved example; inverted
membership produces a named `consumer:bob` witness with frozen `guests` group;
removing ACL, using anonymous fallback/preflight bypass, changing frozen
groups, or selecting query/body keys returns a non-proof. CLI, MCP, repair,
profile, and evidence adapters have focused regression coverage. The complete
pinned matrix passed 269 exact, 60 conservative, and 77 unsupported-boundary
observations plus traditional wildcard-SNI target-load rejection. An active
ACL fixture with incomplete Consumer extraction is rejected by the model
oracle before any exact conformance classification.

- Freeze source-derived expectations, then run the pinned 3.9.3 runtime oracle;
  make any mismatch an explicit semantic finding. Add verifier/contract,
  boundary, adapter, report and evidence regressions. Run fast, clean-commit
  checks for every commit, full Kong conformance, hosted required checks, and
  review the tested diff before merge.
- No credential-store correctness, Key Auth key lifecycle, arbitrary Consumer
  plugins, provider groups, ACL deny mode or Kong Enterprise semantics are
  claimed.
- **Approval:** Sourav selected the bounded v2 contract/profile and complete
  Consumer/group assumption on 2026-12-01. Credential and runtime limitations
  above remain part of the supported boundary.
