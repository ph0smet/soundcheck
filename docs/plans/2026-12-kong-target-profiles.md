# Kong router precision and target versions

KONG-3 and KONG-4 scope, 2026-12-01. Sourav approved strict schema-3 frozen
target selection, containing an OSS version and router flavor, with distinct
assurance identities. Existing v1/v2 contracts and the shared 3.9.3 v11
profile retain their meanings for valid inputs. KONG-1 first fixes wildcard SNI
to fail closed under that shared profile; KONG-2 introduces its independent schema-2
Consumer/ACL contract. This work is stacked after both.

Sourav additionally approved exact HTTPS SNI scope for schema-3 contracts.
The new optional `scope.scheme` accepts only `https`; `scope.sni` requires that
scheme and a canonical lowercase ASCII DNS name without a wildcard or final
dot. It binds an exact TLS name in the frozen property and repair boundary.
When both fields are omitted, all schemes and SNI values remain in scope as
before. The contract does not carry a wildcard SNI pattern; that is a route
criterion in the candidate config.

## Pinned basis

- Kong OSS 3.9.3 source commit
  `a643428bc4d5397152164a63bcc0f8bc65fce69d` and existing pinned
  runtime image. The [route schema](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/db/schema/entities/routes.lua)
  selects exact `sni` validation for `traditional` and edge-wildcard host
  validation for `traditional_compatible`. The
  [compatible transform](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/router/transform.lua)
  maps leading `*` to a suffix expression, trailing `*` to a prefix expression,
  and bypasses the SNI expression outside HTTPS. KONG-1's pinned target
  observations fix positive/negative SNI requests and a traditional config
  rejection before this profile is implemented.
- Kong OSS 3.9.5 source tag
  `b8299857f4e3db3ab29cdcc7859b435909de43a1`, official image
  `kong:3.9.5@sha256:e9b87ddd0e6087792586e2cbba5ce91eadcbdd3d3673249aa4606f7207408c0d`.
  The official 3.9.3-to-3.9.5 source comparison lists no changed router,
  route-schema or authentication-plugin files; this is a hypothesis for
  compatibility, not runtime evidence. The entire semantic matrix must run
  against the pinned 3.9.5 image before any profile claims it.

## Contract and model boundary

1. Add a strict schema-3 frozen `target` object with exact `edition: oss`,
   `version: 3.9.3|3.9.5`, and
   `router_flavor: traditional|traditional_compatible`. Reject unknown fields,
   versions, flavors and editions. The schema-3 version token is the plain
   integer `3`; alternate numeric spellings fail closed before float rounding.
   Include the normalized target in the frozen
   identity and evidence profile. Candidate config cannot select or override
   it through CLI, MCP or CI. The approved schema-2 Consumer/ACL kind may opt
   into schema 3 with the same complete identity map and a distinct target ACL
   profile after the version matrix passes. Legacy schema-1/2 identities stay
   byte stable.
2. Expose separate assurance profile IDs for every validated target/flavor
   combination. Keep shared v11 available for legacy contracts. A schema-3
   contract selects its profile before parse/lower/solve; no silent fallback to
   a different router or Kong version. The CLI may offer explicit target
   exploration, but a frozen contract always controls target selection.
3. On compatible only, accept one leading or trailing edge `*` SNI in the
   target's validated route fragment. Before proof, validate every exact or
   wildcard route SNI against a conservative lowercase ASCII DNS-name subset
   of the pinned router schema. Malformed, IP, port-bearing, uppercase-route,
   and unprobed final-dot route values fail closed. Encode the pinned prefix/suffix semantics
   over the request SNI, including source- and runtime-justified normalization.
   Preserve HTTP bypass and HTTPS-only guard behavior. Traditional continues
   to reject the wildcard route fragment. Do not infer TLS certificate
   validity, arbitrary SNI/Host tie ordering, expression-router behavior or
   additional wildcard forms. Unresolved ordering stays conservative.
4. Preserve v11's result for valid legacy inputs. Sourav separately approved
   a narrow shared-v11 fail-closed correction on 2026-12-01 for malformed
   exact route SNIs that pinned Kong rejects at config load; legacy frozen
   identities and valid-input semantics stay stable. Exactness claims require
   target observations for case, final dot, prefix/suffix boundary, host
   independence and mixed route selection. If a request normalization detail
   remains unproved, retain a may/must bound rather than declaring exactness.
5. Use the target's exact router/flavor in witness lifting, assurance, profile
   exports, frozen CLI/MCP verification, evidence, and repair comparison. The
   Action continues to load the schema-3 artifact from the immutable PR-base
   blob. Candidate flags and MCP arguments cannot change the target or SNI
   scope. The public typed contract record has a private constructor, so callers
   can inspect a parsed artifact but cannot fabricate a schema-3 artifact with
   no target. Typed library transport scopes receive the same target, HTTPS and
   canonical-SNI validation as parsed artifacts. CLI target-selection flags
   without a frozen contract fail rather than silently using shared v11.

## Acceptance

- Extend the existing pinned harness with target-version selection that
  uses an exact image digest and records the official source revision. Run one
  host instance at a time and keep per-version exact/conservative/unsupported
  counts. Preserve
  the existing required `Kong conformance (3.9.3)` job name and add a separate
  hosted 3.9.5 job on its own runner. Run the full 3.9.3 regression and full
  3.9.5 matrix. Fix a target disagreement from primary evidence rather than
  changing authored expectations to pass.
- Add compatible wildcard-specific independent probes and feature mutants for
  false prefix/suffix matches, missing HTTPS bypass, normalization and wrong
  flavor acceptance. A legacy v11 wildcard remains `unknown`/`unsupported`.
- Test strict target artifact parsing/canonicalization, legacy identity
  stability, CLI/MCP/Action fixed selection, target report/evidence provenance,
  proof/violation/counterexample validation, clean-commit checks for every
  commit, hosted required checks, and final PR review/merge.

This scope adds no newer Kong versions, Enterprise behavior, expression-router
support, broad PCRE changes, effective Host-port model or deployment pilot
claim. Browser/UI checks remain owner-verifiable where applicable.

The v11 correction follows the pinned
[hostname normalizer](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/tools/ip.lua)
and [route `validate_sni`](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/db/schema/typedefs.lua)
called by both router schemas. The runtime parser in both
3.9.3 flavors rejects a port-bearing exact SNI, an IPv4 literal, and an empty
interior DNS label; it accepts uppercase names, one final dot, an underscore,
and a leading dash. The new shared check preserves those observed valid forms
while failing closed on invalid host syntax, IP-shaped values, and ports. The
schema-3 profile retains its narrower, separately approved DNS-name subset.
An owned 3.9.3 route probe with a valid final-dot configured SNI selected that
route for a no-dot request SNI and missed a final-dot request SNI in both
flavors, matching the existing v11 configured-name normalization.
The source and runtime checks establish a target-load boundary, not a claim
about full Kong schema validation or TLS certificate validity. As in the
existing v11 profile, target loading of other schema fields remains an
external prerequisite; CLI model fixtures can omit an upstream service target.

## Independent target and acceptance evidence

The full differential matrix passed against each exact image digest on
2026-12-01: 423 decision observations per version, comprising 292 exact,
61 conservative and 70 unsupported-boundary checks, plus the required
traditional wildcard-SNI config rejection. The focused SNI matrix passed
26 exact and one conservative observation per version. Compatible rows cover
full and partial edge wildcards, zero-length partial matches, case and final-dot
behavior, Host independence, HTTP bypass, disjoint same-path routes and one
intentionally unresolved overlapping pair. The overlap remains conservative
because neither source nor these probes establish a general route order.

The expected SNI outcomes were fixed from the pinned 3.9.3 router/schema
sources and direct target-only probes before Soundcheck comparison. An initial
curl run normalized several TLS names and exposed a transport error; a narrow
raw-TLS sender now preserves SNI bytes for six authored case/final-dot rows.
Both pinned versions select lowercase exact and wildcard names and miss the
observed uppercase/final-dot variants as recorded in the matrix. Valid
final-dot *configured* exact route SNIs normalize to match no-dot requests in
both 3.9.3 flavors. Pinned schema/parser probes additionally support the
shared-v11 malformed exact-SNI fail-closed correction. Feature-specific mock
mutants reject missing prefix/suffix matches, HTTP bypass errors, wrong target
selection and omission of the raw-SNI transport. The legacy v11 profile keeps
wildcard route SNI unsupported; its evidence inventory does not credit
schema-3 target rows as v11 model agreement.

The schema-3 Consumer/ACL kind and compatible wildcard routing are supported
by separate pinned ACL and SNI target matrices. No combined ACL-plus-wildcard
probe has been claimed; credential, certificate and TLS deployment behavior
remain outside these finite decision checks.

Local schema-3 parser, target identity, witness, CLI/MCP/Action, repair and
evidence tests passed. Final clean-commit gates and hosted PR checks are
required separately; this plan does not treat finite samples as a full target
semantics proof or an independently checked SMT certificate.
