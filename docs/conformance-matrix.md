# Conformance matrix

## Core RPKI validation, transport, and output

| Behaviour | Standard reference | Implementation | Evidence |
| --- | --- | --- | --- |
| TAL syntax and TA public-key binding | RFC 8630 §2 | `src/validation/from_tal.rs`, `src/model/ta.rs` | parser and synthetic integration tests |
| TA and issued CA profile/signature/resource checks | RFC 6487 §4 | `src/validation/`, `src/model/` | profile unit tests and synthetic integration tests |
| Manifest profile, file hashes, and freshness checks | RFC 9286 §§4, 6 | `src/model/manifest.rs`, `src/validation/manifest.rs` | manifest profile and validation unit tests |
| CRL profile and freshness checks | RFC 6487 §5 | `src/model/crl.rs`, `src/validation/` | CRL profile and validation tests |
| ROA profile and payload checks | RFC 9582 §§3–4 | `src/model/roa.rs`, `src/validation/` | ROA profile tests and synthetic CSV assertions |
| ASPA profile and provider-list checks | `draft-ietf-sidrops-aspa-profile-21` §§2–4 | `src/model/aspa.rs`, `src/validation/` | ASPA profile tests and synthetic VAP assertions |
| BGPsec router-certificate profile checks | RFC 8209 §3 | `src/model/router_cert.rs`, `src/validation/` | router-certificate profile tests |
| CMS signed-object profile, including the required `signing-time` attribute (RFC 9589 scope is §4 only, excluding §§2–3 rsync `mtime` normalization) | RFC 6488 §§2–3; RFC 9589 §4 | `src/model/signed_object.rs` | signed-object profile tests |
| RRDP notification, snapshot, delta/replace/withdraw and fallback | RFC 8182 §§3.4–3.5 | `src/repository/sync/rrdp.rs`, `src/repository/sync/repo.rs` | snapshot/delta state-restart unit tests and synthetic Docker tests |
| RRDP direct-reference and redirect origin checks | RFC 9674 §3.2 | `src/repository/fetch/http.rs`, `src/repository/sync/rrdp.rs` | cross-origin unit tests |
| Named TOML anchors with TAL/TA binding and aggregate output | RFC 8630 §2 for each TAL; aggregation is an implementation choice | `src/cli/mod.rs`, `src/cli/validate.rs`, `src/runtime/` | CLI parser checks and multi-TAL integration evidence |
| Bounded repository and object workers (default 8 each, shared across TALs) | operational support for the standard validation pipeline | `src/scheduler/`, `src/runtime/` | worker-pool unit tests |
| Resumable RRDP protocol state | RFC 8182 §3.4 | `src/repository/storage/`, `src/repository/sync/rrdp.rs` | atomic state index and restart delta test |
| CCR manifest, ROA, ASPA, trust-anchor and router-key states | `draft-ietf-sidrops-rpki-ccr-11` §§2–4 | `src/ccr/` | encode/decode tests and integration artifacts |
| TA constraints for ROA, ASPA and BGPsec router EE certificates, with overlapping rules in each allow or deny list warned on and normalized without blocking startup | `draft-ietf-sidrops-constraining-rpki-trust-anchors-01` §§3–4 | `src/ta_constraints.rs`, `src/validation/` | parser/normalization tests; constrained validation E2E |
| VRP CSV output | RFC 6810 data semantics | `src/cli/validate.rs`, `src/runtime/` | self-contained Docker E2E CSV/summary assertions |

## Recovery, rollover, and manifest history

| Behaviour | Standard reference | Implementation | Evidence |
| --- | --- | --- | --- |
| Retain still-valid per-CA results on failed-fetch, persist them across restarts, and traverse descendants using cached results only | [RFC 9286 §6.6](https://www.rfc-editor.org/rfc/rfc9286.html#section-6.6) | `src/validation/failed_fetch.rs`, `src/validation/tree_runner/`, `src/validation/tree_parallel/`, atomic history/result storage | `tests/failed_fetch_e2e.rs`, cache/expiry/context/storage tests; [behaviour and limits](failed-fetch.md) |
| CA-key manifest history across filename changes, monotonic thisUpdate, exact EE SIA location matching, rename warnings and coordinated commits | [RFC 9981 §§2–4](https://www.rfc-editor.org/rfc/rfc9981.html) | `src/validation/manifest/`, `src/repository/storage/store_manifest.rs`, `src/validation/tree_runner/` | `src/validation/manifest/history_tests.rs`, storage history fault tests, `tests/manifest_history_e2e.rs` |
| Evaluate distinct CA certificates sharing a manifest URI independently, with per-path cycle detection, an eight-variant resource limit per certificate and a 16-child limit per target URI within each parent manifest | RFC 6487 §7.2 path/resource context and implementation limits | `src/validation/tree_guard.rs`, `src/validation/tree_parallel/` | `tests/manifest_multipath_traversal_e2e.rs` |
| Detect changed hashes for overlapping delta serials within a session, warn and recover with a snapshot | [RFC 9697 §§3–5](https://www.rfc-editor.org/rfc/rfc9697.html) | `src/repository/sync/rrdp/`, `src/repository/storage/models_summary.rs` | `src/repository/sync/rrdp/tests_parts/desynchronization.rs`; `tests/security_recovery_e2e.rs` |
| Choose between valid fetched and cached TA certificates by later notBefore, earlier notAfter, then freshly fetched | [RFC 10097 §2](https://www.rfc-editor.org/rfc/rfc10097.html#section-2) | `src/cli/anchors.rs` | `src/cli/anchors_tiebreaker_tests.rs`; `tests/security_recovery_e2e.rs` |
| Signed TAK validation and persistent key/URI migration | [RFC 9691 §§2–4](https://www.rfc-editor.org/rfc/rfc9691.html) | `src/model/tak.rs`, `src/validation/tak.rs`, `src/cli/tak.rs` | original historical TA/MFT/CRL/TAK fixtures; signed rsync/HTTPS RRDP rollover, URI migration, 30-day restart and multi-anchor tests; [operations](trust-anchor-keys.md) |

The RRDP hash window is the last successfully processed notification's delta
references, retained across restarts. An old database without this window learns
it on its next successful sync. Failed recovery keeps the previous baseline.
No historical delta download is required for comparison.

RFC 10097 §2 selection applies to automatic refresh in `validate` and `daemon`.
Fixed `anchors[].ta` certificates are validated in place and bypass download and
selection. Default `allow-valid-cache` implements §2 fallback to a revalidated
certificate when refresh fails. `require-fresh` disables that fallback. Under
either policy, a successful fetch can still leave the cached certificate
preferred, with `refreshFailed=false` and no increment to `taCacheFallbackCount`
or change to an otherwise successful outcome. By default `strict.name = false`;
set `name = true` in `[strict]` to enable additional RFC 6487 distinguished-name
checks. Following a TAK migration or explicit change to TAL URIs, cache
selection is scoped to the current subject public key (SPKI) and normalized
URI set. See [anchor configuration](configuration.md#5-anchor-fields).

References identify the implemented profiles, not a certification of complete
RFC compliance. Draft revisions are intentionally explicit and are not claims
of compatibility with later revisions. The CLI uses HTTPS RRDP, requires local
TALs, supports fixed or automatically refreshed TA certificates, and does not provide RTR.
Accepted TAK migrations persist the active key and URIs in `tak-state-dir`.
Operators maintain their TAL files independently.
CCR tests establish encoding and payload consistency, not independent
revalidation of the entire trust chain by another relying party.

The worker pool and interval index are implementation mechanisms, not new wire
protocols; their tests must also prove deterministic output and unchanged
validation decisions. The matrix reflects the features implemented on the main branch.
Adding a new source file or protocol feature requires a new row with a document
revision, section, test, and reviewer decision.
