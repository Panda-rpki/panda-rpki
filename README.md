# panda-rpki

panda-rpki is an open-source RPKI Relying Party (RP) implementation written in Rust.
It retrieves and validates RPKI data and produces validated routing information for
routing systems and other applications.

Panda RPKI is under active development and testing. It may
contain bugs, incomplete features, or unexpected behavior. Feedback is welcome:
please open an issue or submit a pull request when you find a problem or have an
improvement to propose.

Panda RPKI synchronizes repositories over RRDP, validates signed objects, and exports
routing data as CSV and Canonical Cache Representation (CCR). Run a single cycle or
use the daemon for continuous operation.

Configuration is provided through TOML. See the [TOML configuration reference](docs/configuration.md)
for every field, default, constraint and complete example.

Panda RPKI is validated on Linux x86-64. Other platforms are not yet verified.
Review the [standards and limitations](docs/conformance-matrix.md) and [security
policy](SECURITY.md) before evaluating it for routing use.

## Quick start

Requirements: Linux and Docker. This repository includes a pinned AFRINIC TAL and
its constraints under `tals/`, so no TAL download or `input/` setup is needed for
this first run. A matching DER trust-anchor certificate may be supplied in the
TOML, or Panda can refresh it from the TAL's URI. From the project root:

```bash
docker build -f docker/Dockerfile -t panda-rpki:local .
mkdir -p state output
cat > validate.toml <<'TOML'
config-version = 1
mode = "validate"
out = "/output"
rrdp-state-dir = "/state/repository"
ccr-out = "/output/result.ccr"

[[anchors]]
id = "afrinic"
tal = "/input/afrinic.tal"
constraints = "/input/afrinic.constraints"
# ta = "/input/afrinic.cer" # uncomment for fixed TA mode
TOML
docker run --rm --read-only --tmpfs /tmp \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/tals:/input:ro" \
  -v "$PWD/state:/state" \
  -v "$PWD/output:/output" \
  -v "$PWD/validate.toml:/config/validate.toml:ro" \
  panda-rpki:local validate --config /config/validate.toml
```

The quick start refreshes the TA certificate automatically; TAL files themselves
remain operator-maintained. For complete single/all-five and daemon TOML files,
see [Compose examples](docker/examples/README.md). The two all-five examples
use the vendored [OpenBSD TALs and constraints](tals/README.md) with resource
constraints enabled. Edit the copied policy files or set top-level
`ta-constraints-enabled = false` to disable them.

Inspect `output/summary.json` and `output/vrps.csv`. Logs go to stderr.
Reuse `state/` to allow delta updates on subsequent runs. Preserve the protocol
state and its sibling directories `state/repository.ta-cache/` for automatic TA
refresh and `state/repository.trust-anchors/` for persistent RFC 9691 TAK state.
Upgrading to v0.2.0 requires fresh protocol state. See the
[upgrade steps](CHANGELOG.md#upgrade-from-v010).
For continuous operation see [Usage](docs/usage.md#continuous-operation).

## Features

- Multiple named anchors, fixed or automatically refreshed trust anchors, and
  optional per-anchor resource constraints.
- RRDP snapshot, delta, replace/withdraw and protocol fallback.
- RRDP session desynchronization detection (RFC 9697) and automatic TA
  certificate selection (RFC 10097 §2).
- HTTPS same-origin checks for RRDP references and redirects.
- Manifest filename changes and SIA location verification (RFC 9981), with
  durable CA-key history and replay protection (fresh state required).
- Retention of still-valid results across failed fetches and restarts
  (RFC 9286 §6.6).
- Signed TAK validation and persistent trust-anchor key and URI migration
  (RFC 9691).
- Independent bounded repository and object worker pools.
- CA, CRL, manifest, ROA, ASPA and BGPsec router-certificate processing.
- CSV, CCR, JSON summaries and configurable text or JSON logs from TOML.
- Daemon intervals, persistent state, run retention, timeouts and graceful stop.

The CLI accepts HTTPS RRDP. Operators supply explicit TALs; automatic TA refresh
follows each TAL's HTTPS or rsync URI. No RTR server is included. See the
[standards matrix](docs/conformance-matrix.md) for profiles and limitations.

## Supported RPKI Extensions & Standards

**RFCs**

- BGPsec router certificates are validated and verified router keys are exported in CCR. [RFC 8209](https://www.rfc-editor.org/rfc/rfc8209.html)
- Manifest syntax, freshness and file hashes are checked. Failed fetches can reuse still-valid results and cached subtrees across restarts until their earliest applicable expiry. [RFC 9286 §§4, 6 and 6.6](https://www.rfc-editor.org/rfc/rfc9286.html)
- CMS signed objects must carry a single valid `signing-time` attribute. Duplicate, missing or unsupported attributes, including `binary-signing-time`, are rejected. Support covers CMS attribute validation in §4. Rsync `mtime` normalization in §§2–3 is outside this scope. [RFC 9589 §4](https://www.rfc-editor.org/rfc/rfc9589.html#section-4)
- HTTPS RRDP notification references and each redirect hop must match the origin's scheme, host and effective port. [RFC 9674](https://www.rfc-editor.org/rfc/rfc9674.html)
- Signed root Trust Anchor Key (TAK) objects support a durable acceptance period of 30 days by default. Automatic anchors can migrate keys and URIs, while fixed anchors report readiness for manual transition. Operators retain control of their TAL files. [RFC 9691](https://www.rfc-editor.org/rfc/rfc9691.html)
- RRDP detects changed hashes for overlapping delta serials within a session, even when the notification serial is unchanged. It warns and recovers via the current snapshot. [RFC 9697](https://www.rfc-editor.org/rfc/rfc9697.html)
- Manifest replay protection uses persistent CA-key history scoped by TAL key, checks manifest-number progression for the same filename and `thisUpdate` progression across reissuance and renames. It warns on filename changes and requires an exact EE SIA `signedObject` URI match. [RFC 9981](https://www.rfc-editor.org/rfc/rfc9981.html)
- Automatic TA selection prefers later `notBefore`, then earlier `notAfter`, then the freshly fetched certificate. Default `allow-valid-cache` permits a revalidated cache on refresh failure. `require-fresh` disables that fallback while preserving healthy cache preference. Fixed `anchors[].ta` inputs bypass the comparison. Set `[strict] name = true` to enable additional RFC 6487 distinguished-name checks, which default to off. [RFC 10097 §2](https://www.rfc-editor.org/rfc/rfc10097.html#section-2)

**Internet-Drafts**

- ASPA object and EE resource validation with CSV and CCR validated ASPA payload (VAP) export. [`draft-ietf-sidrops-aspa-profile-21`](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-profile-21)
- DER-encoded CCR export for manifest, VRP, VAP, trust-anchor and router-key states. [`draft-ietf-sidrops-rpki-ccr-11`](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-rpki-ccr-11)
- Per-anchor allow/deny resource constraints for ROA, ASPA and BGPsec router EE certificates. Overlapping rules within the same list are normalized and produce a warning. [`draft-ietf-sidrops-constraining-rpki-trust-anchors-01`](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-constraining-rpki-trust-anchors-01)

See the [conformance matrix](docs/conformance-matrix.md) for core RPKI standards,
profile scope and test evidence.

## Documentation

- [Getting started](docs/getting-started.md): dependencies, inputs and first run.
- [Five-RIR trust anchors](docs/trust-anchors.md): official TAL/TA downloads and checks.
- [Usage](docs/usage.md): multiple anchors, delta, daemon and troubleshooting.
- [Command-line reference](docs/command-line-reference.md): options and defaults.
- [Docker and Compose](docs/docker.md): single-anchor, all-five and daemon deployments.
- [TOML configuration reference](docs/configuration.md)
- [Conformance matrix](docs/conformance-matrix.md)
- [Trust Anchor Keys (RFC 9691)](docs/trust-anchor-keys.md)
- [Manifest failed-fetch recovery](docs/failed-fetch.md)
- [Diagnostic logging](docs/logging.md)
- [Dependency maintenance](docs/dependencies.md)
- [Development and testing](docs/development.md).
- [Contributing](CONTRIBUTING.md) and [changelog](CHANGELOG.md).
- [Release checklist](docs/releasing.md).

## Build from source

Install Rust 1.92 or newer and the [native dependencies](docs/getting-started.md#build-from-source):

```bash
cargo build --locked --release
target/release/panda-rpki --help
```

## License

panda-rpki uses the [BSD-3-Clause license](LICENSE).
See [third-party notices](THIRD_PARTY_NOTICES.md) for attribution of dependencies and vendored data.
