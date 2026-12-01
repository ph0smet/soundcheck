# Kong router precision and target versions

KONG-3 and KONG-4 scope, 2026-12-01. Sourav approved strict schema-3 frozen
target selection, containing an OSS version and router flavor, with distinct
assurance identities. Existing v1/v2 contracts and the shared 3.9.3 v11
profile retain their meanings. KONG-1 first fixes wildcard SNI to fail closed
under that shared profile; KONG-2 introduces its independent schema-2
Consumer/ACL contract. This work is stacked after both.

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
   versions, flavors and editions. Include the normalized target in the frozen
   identity and evidence profile. Candidate config cannot select or override
   it through CLI, MCP or CI. Legacy schema-1/2 identities stay byte stable.
2. Expose separate assurance profile IDs for every validated target/flavor
   combination. Keep shared v11 available for legacy contracts. A schema-3
   contract selects its profile before parse/lower/solve; no silent fallback to
   a different router or Kong version. The CLI may offer explicit target
   exploration, but a frozen contract always controls target selection.
3. On compatible only, accept one leading or trailing edge `*` SNI in the
   target's validated route fragment. Encode the pinned prefix/suffix semantics
   over the request SNI, including source- and runtime-justified normalization.
   Preserve HTTP bypass and HTTPS-only guard behavior. Traditional continues
   to reject the wildcard route fragment. Do not infer TLS certificate
   validity, arbitrary SNI/Host tie ordering, expression-router behavior or
   additional wildcard forms. Unresolved ordering stays conservative.
4. Preserve v11's result for every legacy input. Exactness claims require
   target observations for case, final dot, prefix/suffix boundary, host
   independence and mixed route selection. If a request normalization detail
   remains unproved, retain a may/must bound rather than declaring exactness.

## Acceptance

- Extend the existing pinned harness with target-version selection that
  verifies the image digest and source identity, runs one host instance at a
  time, and keeps per-version exact/conservative/unsupported counts. Preserve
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

## 3.9.5 target results before schema-3 implementation

The 2026-12-01 initial run used the pre-KONG-1 harness with the pinned 3.9.5
image and passed all 346 existing observations: 216 exact, 60 conservative,
70 unsupported. After stacking on KONG-1, the expanded matrix passed 237
exact, 60 conservative and 77 unsupported observations plus the separately
expected traditional wildcard-SNI config rejection. KONG-2 Consumer/ACL
conformance, compatible wildcard proof profile and schema-3 selection still
require implementation and target runs before a supported 3.9.5 claim.

A separate owned-container TLS probe against both pinned images used the
KONG-1 compatible SNI fixture and explicit Python TLS `server_hostname` values.
Both versions selected the suffix route for `a.example.com` but missed
`A.Example.Com`, `a.example.com.` and the apex. Both selected the prefix route
for `api.example.net` and `api.example.net.` but missed `API.EXAMPLE.NET`.
These observations agree with the case-sensitive prefix/suffix operators in
the pinned transform. They are exploratory evidence until retained as authored
rows in the differential harness with mutation controls.
