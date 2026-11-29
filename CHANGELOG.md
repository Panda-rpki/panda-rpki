# Changelog

## 0.2.0 — 2026-11-29

### Trust anchors and repository synchronization

- Add RFC 9691 Trust Anchor Key (TAK) rollover and same-key URI migration.
  Automatic trust anchors persist accepted keys and pending timers across
  restarts. Fixed trust anchors report when manual rollover is ready. The
  operator's TAL file stays intact.
- Add `tak-acceptance-secs` with a 30-day default (2,592,000 seconds).
  Shorter periods warn and are intended for controlled testing. Zero is rejected.
- Detect RFC 9697 RRDP session desynchronization by comparing persisted hashes
  for overlapping delta serials. Warn and recover from the current snapshot,
  including when the notification serial has stayed the same.
- Apply [RFC 10097 §2](https://www.rfc-editor.org/rfc/rfc10097.html#section-2)
  for automatic trust-anchor certificate selection. Prefer later `notBefore`,
  then earlier `notAfter`, then the freshly fetched certificate. Fixed
  certificate inputs bypass the comparison. The default `allow-valid-cache`
  permits use of a revalidated cache after a failed refresh. With
  `require-fresh`, use the cache only if a successful refresh leaves it preferred.
  Additional RFC 6487 distinguished-name checks are controlled by
  `[strict] name = true` and are off by default.

### Manifest validation and recovery

- Apply RFC 9981 manifest replay checks using durable CA-key history scoped to
  the TAL key. Apply the manifest number rule across reissuance and require
  `thisUpdate` to advance for replacement manifests, including after a rename.
  Match the manifest EE signed-object URI to the exact publication location.
- Evaluate distinct CA certificates that share a manifest URI in their own
  validation contexts. Detect cycles on each path and bound traversal to eight
  resource variants per certificate and 16 children per target URI within each
  parent manifest.
- Retain still-valid results when a manifest fetch fails under RFC 9286 section
  6.6. Persist results by validation context, reuse eligible cached descendants,
  and expire them at their validation deadline. A rejected manifest or reuse
  after a fetch failure leaves the run partial and preserves the prior `latest`
  result. With `require-complete = true`, a partial validation exits with code 3.

### Dependencies and release checks

- Update RustSec-affected dependencies in the lockfile and refresh the
  corresponding license notices.
- Restore the source attribution and license notices for the vendored OpenBSD
  trust-anchor locators and resource constraints. The notice check now
  verifies their pinned provenance and checksums.
- Add RustSec `cargo-audit` to release verification. The scan fails on
  vulnerabilities and unsound advisories and reports informational warnings.
- Add a standalone end-to-end test for TAK rollover using the wall clock.
  Public pull request CI runs the Rust and Docker checks.

### Standards and operations documentation

- Document the supported RPKI extensions in the README and conformance matrix,
  with separate references to published RFCs and specific Internet-Draft
  revisions. Update the configuration, deployment and diagnostic guides for
  trust-anchor rollover, manifest recovery and repository synchronization.

### Upgrade from v0.1.0

1. Stop the old validator and retain its configuration and state for rollback.
   The new manifest history format requires fresh protocol state. There is no
   database migration from v0.1.0.
2. In `validate` mode, point `rrdp-state-dir` to a new writable, persistent path
   and use `rrdp-sync-mode = "auto"` for the initial snapshot and subsequent delta
   updates. In `daemon` mode, choose a new writable `state-root`. The first
   successful validation populates manifest history and the failed-fetch cache.
3. Persist `tak-state-dir` across runs and cache rebuilds. By default it is the
   sibling of the protocol state directory with `.trust-anchors` appended.
   Set an explicit path for deployments that discard output directories or
   mount the protocol state directory itself. Keep anchor IDs stable and retain
   the 30-day acceptance period in production.
4. Verify a successful snapshot and validation before switching consumers to the
   new outputs. Keep the fresh v0.2.0 state for subsequent runs.

## 0.1.0 — 2026-09-29

- Vendor five OpenBSD TALs and constraints with pinned provenance; enable policies
  in both all5 Compose examples and add the TOML `ta-constraints-enabled` switch.
  Validation summaries identify applied policies.
- Breaking CLI change: mandatory TOML via `validate|daemon --config FILE`;
  remove business flags, `--` forwarding and logging environment overrides.
- Read-only configuration checking/printing and top-level version output.
- TAL-driven TA certificate refresh with validated cache fallback; TAL files
  remain operator-maintained.
- Explicit success/partial/failed results, strict completion exit code 3,
  atomic completion markers and success-only latest publication.
- Complete automatic-TA/text-log Compose TOML examples and stop/edit/reload guide.


- RPKI validation with multiple TAL/TA inputs and resource constraints.
- RRDP snapshot/delta synchronization and same-origin enforcement.
- Bounded transport and object worker pools.
- CSV, CCR, JSON summaries and level-controlled text/JSON logs.
- Foreground daemon with intervals, timeouts, restart and retention.
- Docker and Compose deployment, including all-five-anchor configuration.

The CLI accepts HTTPS RRDP. Operators supply TALs; matching TA certificates can be fixed or automatically refreshed.
No RTR server is included. See the standards matrix and CLI reference for scope.
