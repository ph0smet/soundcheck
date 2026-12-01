# Kong 3.9.3 conformance depth (KONG-1)

The 2026-12-01 accepted Kong queue selects a finite evidence expansion for the
existing `kong-traditional-http-v11` profile. This record fixes the source-based
expectations and acceptance boundary before comparison with Soundcheck or the
live target. No frozen contract, public result schema or supported target version
changes in this milestone. The source/target investigation exposed a shared
profile defect: traditional Kong rejects wildcard route SNI at config load,
while Soundcheck v11 had labeled it conservatively supported.

Sourav approved correcting that v11 guarantee in this milestone: a wildcard
route SNI now makes shared verification `unknown` with `unsupported` assurance.
The v11 profile catalogue is corrected in place as a compatibility fix, with
the old conservative claim removed. Compatible-only wildcard precision belongs
to KONG-3 and is not inferred from these finite observations.

## Target rule and selected observations

Target: Kong OSS 3.9.3, source revision
`a643428bc4d5397152164a63bcc0f8bc65fce69d`, pinned image digest already
in the conformance harness; both `traditional` and `traditional_compatible`.

- [URI normalization](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/tools/uri.lua)
  decodes nonreserved percent triplets, retains and uppercases reserved escapes,
  removes dot segments, and merges slashes when requested.
  [Router utilities](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/router/utils.lua)
  strip the query and request slash merging. Both the
  [traditional entrypoint](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/router/traditional.lua)
  and [compatible entrypoint](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/router/atc.lua)
  call that utility before selecting a route.
- The [route schema](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/db/schema/entities/routes.lua)
  uses `typedefs.sni` for `traditional` and `typedefs.wildcard_host` for
  `traditional_compatible`. The pinned
  [typedef validators](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/db/schema/typedefs.lua)
  reject `*` in the former and permit one edge wildcard in the latter. The
  traditional router indexes accepted exact SNIs after removing a final dot.
  For HTTPS, selection tests exact membership. HTTP bypasses the SNI test and
  a selected HTTPS-only route then rejects HTTP with 426.
- The [compatible transform](https://github.com/Kong/kong/blob/a643428bc4d5397152164a63bcc0f8bc65fce69d/kong/router/transform.lua)
  maps a leading `*` to a suffix comparison and a trailing `*` to a prefix
  comparison; its SNI expression is bypassed for non-HTTPS requests. The
  fixture keeps wildcard SNI routes on separate paths to avoid making a claim
  about unresolved cross-route tie order.

The raw-path matrix uses a service with distinct `/norm/admin`, `/norm/a%2Fb`
and `/norm/a/b` routes. These source-derived request-to-router-path examples
are fixed before execution:

| Raw path | Router path | Intended observation |
| --- | --- | --- |
| `/norm/%61dmin` | `/norm/admin` | Decoded letter selects admin |
| `/norm/a/%2e%2e/admin` | `/norm/admin` | Decoded dots remove a segment |
| `/norm/a/../admin` | `/norm/admin` | Literal dots remove a segment |
| `/norm//admin` | `/norm/admin` | Repeated slash collapses |
| `/norm//a/%2e%2e//%61dmin` | `/norm/admin` | Percent, dot and slash combination |
| `/norm/a%2fb` | `/norm/a%2Fb` | Reserved slash remains encoded; hex canonicalizes |
| `/norm/a/b` | `/norm/a/b` | Literal slash selects a distinct route |
| `/norm/admin/../other` | `/norm/other` | Traversal does not retain admin prefix |
| `/norm/%252e%252e/admin` | `/norm/%252e%252e/admin` | Reserved percent prevents a second decode |

For SNI, the traditional router rejects a wildcard route config before
serving any request. The compatible router accepts it: `a.example.com` and
`a.b.example.com` match `*.example.com`, while the apex `example.com` and
lookalike `a.example.com.evil` do not. `api.example.net` matches `api.*`.
The selected route is independent of an unrelated Host header. Accepted
exact-SNI routes exercise HTTPS match/mismatch and HTTP bypass in both routers.
The traditional rejection is a config-validation observation, never a modeled
decision or a conservative wildcard match.

## Implementation and acceptance

- Add raw transport paths to the supported `paths` fixture and normalize the
  probe path before feeding the internal model oracle. Authored target tuples
  remain mandatory; the model's candidate/bound check is a second condition.
- Add a flavor-specific SNI fixture: accepted exact SNI in both flavors,
  compatible-only wildcard observations with public `unknown`/`unsupported`,
  and a separate traditional config-parse rejection check. Exact error content
  must distinguish the expected schema rejection from another startup failure.
- Reject wildcard route SNI in the shared v11 fragment, including top-level
  routes; preserve an explicit assurance finding and test the public fail-closed
  result. Do not infer a compatible-only proof from target observations.
- Add feature-specific regression mutations that fail on omitted percent,
  dot/slash normalization and on treating wildcard SNI as within the shared
  profile.
  Record the controls in the semantic evidence inventory. Retain remaining gaps
  and the original profile identity.
- Run focused regression and pinned real-Kong probes, then the full regression,
  full conformance and clean-commit gates. Resolve any mismatch from the pinned
  source and actual target evidence without altering an expected tuple merely
  to pass. The resulting PR contains independently checked commits.

These finite probes do not certify all raw paths, TLS certificate identity,
arbitrary wildcard/route precedence, all Kong versions or production deployment
settings. Unsupported and conservative outcomes remain visibly distinct.

## Acceptance evidence

Pending implementation and execution.
