# Trust Anchor Keys (RFC 9691)

The root publication point may contain one manifest-listed `.tak` object. Panda
checks its CMS signature, EE certificate/CRL path directly to the trust anchor,
inherited resources, signed-object URI and current public key. An invalid TAK is
ignored with a `tak_ignored` diagnostic; it does not invalidate an otherwise valid
publication point. A TAK in a subordinate publication point cannot change a TAL.

With an automatically downloaded TA (`anchors[].ta` omitted), a valid successor
starts a 30-day acceptance period. Every subsequent validation must still verify
the successor's own root publication point. Its TAK current must match the initial
TAK successor, and its predecessor must match the initial TAK current, including
both SPKI and normalized URI sets. The local TAL may use different current URIs.
The successor's payload is kept private until acceptance.
Withdrawal, an invalid/missing root, a changed key/URI set, interrupted validation
or a clock rollback cancels or restarts the period. URI order and comments do not
restart it. A same-key URI migration uses the same checks and acceptance period.
Each anchor keeps its own timer. Configuration/mode and handled operational errors
preserve independent timers; a failed TA or successor validation cancels only its
own candidate. Corrupt state is loaded before any anchor is marked in progress.
Successor certificate selection uses the same validity-aware URI fallback as
ordinary anchors, including when the first URI returns an expired certificate.

With a fixed TA file, Panda follows RFC 9691 section 4.1: it reports `pending` and
then `ready_manual`, and keeps using the configured root. The operator must update
the TAL and TA file together to perform the transition.

The summary's `trustAnchorKeyTransitions` array reports each stable anchor ID,
mode, status, pending start, effective `acceptanceSeconds` and any ignored error.
`tak_transition` events record candidate checks. The default acceptance period is
`2592000` seconds (30 days per RFC 9691). For controlled rollover drills and
automated end-to-end testing, `tak-acceptance-secs` can be shortened (for example
to `120` seconds); values below `2592000` emit a `tak_short_acceptance_period`
warning and zero is rejected. Keep the 30-day default in production.
`validation-time` also controls this clock, so use the default current UTC time
for normal operation.

State persists separately from the RRDP database. By default it is a sibling of
`rrdp-state-dir`, with `.trust-anchors` appended. For daemon mode this resolves
beside the daemon's durable `state` directory, independently of retained runs.
If protocol state uses its default `<out>/.state`, the derived trust-anchor
directory is also inside `out`; deleting the entire output root would discard it.
Configure a durable path before first use when outputs are disposable.
An explicit shared path can be configured in either mode:

```toml
tak-state-dir = "data/trust-anchors"
```

Mount this path persistently and make it writable when using containers. Do not
place it under disposable output, publication or RRDP state directories. Preserve
it during cache cleanup, snapshot rebuilding, backups and moves between hosts.
If `rrdp-state-dir` is the mount root `/state`, its default sibling would be
`/state.trust-anchors`, outside that mount. A non-root container cannot create it
at the filesystem root. Set `tak-state-dir = "/trust-anchors"` and mount a separate
writable persistent directory there, or use a protocol subdirectory such as
`/state/repository` so its default sibling remains inside the persistent mount.
Panda holds an exclusive directory lock and atomically writes versioned JSON.
Corrupt state stops the attempt with an operator recovery diagnostic; it never
silently falls back to the original bootstrap key. Restore a trusted backup after
investigating corruption. Removing the state deliberately discards accepted keys
and pending timers, so it is not a routine repair step.

The operator TAL is never rewritten. An unchanged bootstrap TAL continues using
the accepted durable active key across restarts and RRDP cache deletion. An
explicit change to the bootstrap TAL's key or URI set resets that anchor's active
state and pending period to the new operator input. Keep anchor IDs stable when
renaming files. Successor probes use an independent DB checkpoint so they cannot
advance the active root's manifest rollback history.

An explicit bootstrap URI edit also switches to a URI-scoped TA certificate
cache. This prevents an old same-key bootstrap certificate from overriding the
operator's new location. Separate anchor IDs keep independent automatic/manual
state even when they initially point to the same root publication point.

Manifest rollback history remains scoped to the CA identity. Two anchor aliases
with the same public key share that history: an older manifest at one alias can
be rejected after a newer manifest is validated at the other. Independent TAK
timers do not bypass the existing rollback protection.

Historical APNIC testbed DER objects, source pins and SHA-256 values are in
`tests/fixtures/tak`. Two historical root paths are tested at their original
validation times. The separate `tests/support/test_tak.py` uses generated keys and
real signatures to test complete rollover and URI migration through the public
CLI; those generated objects are not historical RIR evidence.

`test_tak_security.py` additionally checks eleven signed profile/binding failures,
including empty IP/AS resource extensions. `test_tak_audit.py` covers URI bindings,
multi-anchor failures, certificate fallback and state-directory preflight.
Each signed profile failure must ignore the TAK, retain the current payload and
avoid successor fetches.

RRDP snapshot/delta counters in the final summary accumulate all production
passes in the attempt. Private successor probes are excluded; payload counts
describe only the final validated tree.

Constraints remain attached to the operator TAL path and stable anchor ID.
Automatic discovery of adjacent `.constraints` files and explicit overrides
apply to the current tree, isolated successor probes and the accepted active key.
Private TAL projections do not select a different adjacent policy.
