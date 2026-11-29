#!/usr/bin/env python3
"""Real wall-clock RFC 9691 TAK rollover end-to-end verification and comparison.

Runs an independent, self-hosted HTTPS RRDP + rsync RPKI publication repository
with distinct old (Key A / repo-a) and new (Key B / repo-b) trust anchor roots,
using real cryptographic signatures, real UTC wall-clock time (no validation-time
override), and a configurable shortened `tak-acceptance-secs` (default 120s).

Verifies four complete rollover phases and compares validated outputs against
standalone single-root reference runs:
  1. Pre-rollover baseline (Key A / repo-a only).
  2. Coexistence acceptance period (Key A + Key B + repo-a + repo-b both published;
     no early leak of repo-b objects while server logs confirm private successor probe).
  3. Post-acceptance switch (real wall-clock boundary reached; unmodified bootstrap TAL
     switches to Key B / repo-b and matches standalone Key B reference outputs).
  4. Hard retirement of old key & directory (repo-a physically deleted, withdrawn from
     RRDP, and returning HTTP 404 / rsync error; new object added in repo-b; verified
     both incrementally and after full RRDP cache wipe with zero requests to repo-a).
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
import functools
import hashlib
import http.server
import ipaddress
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import generate_repository as g
from test_public_config import free_port

RSYNC_BASE = "rsync://127.0.0.1:873/custom/"
OID_TAK_ECONTENT = "1.2.840.113549.1.9.16.1.50"

ASN_A = 64496
ASN_A_PROVIDER = 64497
PREFIX_A_NET = ipaddress.ip_network("203.0.113.0/24")
PREFIX_A1 = ipaddress.ip_network("203.0.113.0/25")
PREFIX_A2 = ipaddress.ip_network("203.0.113.128/26")

ASN_B = 64500
ASN_B_PROVIDERS = [64501, 64502]
PREFIX_B_NET = ipaddress.ip_network("198.51.100.0/24")
PREFIX_B1 = ipaddress.ip_network("198.51.100.0/25")
PREFIX_B2 = ipaddress.ip_network("198.51.100.128/25")
PREFIX_B3 = ipaddress.ip_network("192.0.2.0/24")


def spki_der(key: rsa.RSAPrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def write_tal(path: Path, uris: list[str], key: rsa.RSAPrivateKey) -> str:
    body = "\n".join(uris) + f"\n\n{base64.b64encode(spki_der(key)).decode('ascii')}\n"
    path.write_text(body, encoding="utf-8")
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def roa_content_for(asn: int, prefix: ipaddress._BaseNetwork, max_length: int) -> bytes:
    length = (prefix.prefixlen + 7) // 8
    raw = prefix.network_address.packed[:length]
    address = g.seq(g.bit_string(raw, length * 8 - prefix.prefixlen), g.integer(max_length))
    family = g.seq(g.octet((1 if prefix.version == 4 else 2).to_bytes(2, "big")), g.seq(address))
    return g.seq(g.integer(asn), g.seq(family))


def takey_der(comment: str, uris: list[str], key: rsa.RSAPrivateKey) -> bytes:
    return g.seq(
        g.seq(g.tlv(0x0C, comment.encode("utf-8"))),
        g.seq(*(g.tlv(0x16, uri.encode("ascii")) for uri in uris)),
        spki_der(key),
    )


def canonical_csv(path: Path) -> dict:
    with path.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        header = next(reader)
        rows = Counter()
        for row in reader:
            if len(row) != len(header):
                raise AssertionError(f"malformed CSV row in {path}: {row!r}")
            rows[tuple(row)] += 1
    digest = hashlib.sha256()
    for row, count in sorted(rows.items()):
        digest.update(json.dumps([list(row), count], separators=(",", ":")).encode("utf-8"))
        digest.update(b"\n")
    return {
        "header": header,
        "rowCount": sum(rows.values()),
        "rows": sorted([list(r), c] for r, c in rows.items()),
        "sha256": digest.hexdigest(),
    }


def assert_outputs_equal(actual_dir: Path, reference_dir: Path, label: str) -> dict:
    actual_vrps = canonical_csv(actual_dir / "vrps.csv")
    ref_vrps = canonical_csv(reference_dir / "vrps.csv")
    assert actual_vrps == ref_vrps, (label, "vrps mismatch", actual_vrps, ref_vrps)

    actual_vaps = canonical_csv(actual_dir / "vaps.csv")
    ref_vaps = canonical_csv(reference_dir / "vaps.csv")
    assert actual_vaps == ref_vaps, (label, "vaps mismatch", actual_vaps, ref_vaps)

    actual_ccr = (actual_dir / "result.ccr").read_bytes()
    ref_ccr = (reference_dir / "result.ccr").read_bytes()
    assert len(actual_ccr) > 0 and actual_ccr[0] == 0x30, (label, "invalid actual result.ccr DER")
    assert len(ref_ccr) > 0 and ref_ccr[0] == 0x30, (label, "invalid reference result.ccr DER")

    return {
        "vrpsCount": actual_vrps["rowCount"],
        "vrpsSha256": actual_vrps["sha256"],
        "vapsCount": actual_vaps["rowCount"],
        "vapsSha256": actual_vaps["sha256"],
        "actualCcrBytes": len(actual_ccr),
        "referenceCcrBytes": len(ref_ccr),
        "matchedReference": True,
    }


def make_strict_rsync_wrapper(path: Path, repo_root: Path, log_path: Path, retired_file: Path) -> None:
    path.write_text(
        f'''#!/usr/bin/env python3
import json
import shutil
import sys
from pathlib import Path
from urllib.parse import urlparse

repo_root = Path({str(repo_root)!r})
log_path = Path({str(log_path)!r})
retired_file = Path({str(retired_file)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if len(args) < 2:
    sys.exit(2)
src_uri, dst_raw = args[-2], args[-1]
parsed = urlparse(src_uri)
rel = parsed.path.lstrip("/")
if rel.startswith("custom/"):
    rel = rel[len("custom/"):]

retired = set(json.loads(retired_file.read_text(encoding="utf-8"))) if retired_file.is_file() else set()
for prefix in retired:
    if rel == prefix or rel.startswith(prefix + "/"):
        sys.stderr.write(f"rsync retired directory rejected: {{rel}}\\n")
        sys.exit(23)

source = repo_root / rel
dst = Path(dst_raw)
if not source.exists():
    sys.stderr.write(f"rsync source missing: {{source}}\\n")
    sys.exit(23)
if source.is_dir():
    dst.mkdir(parents=True, exist_ok=True)
    for item in source.rglob("*"):
        target = dst / item.relative_to(source)
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
else:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, dst)
''',
        encoding="utf-8",
    )
    path.chmod(0o755)


def build_root_publication(
    out_dir: Path,
    work_dir: Path,
    *,
    repo_name: str,
    ta_key: rsa.RSAPrivateKey,
    ta_uris: list[str],
    ta_ip_nets: list[ipaddress._BaseNetwork],
    ta_asns: list[int],
    roas: list[tuple[str, int, ipaddress._BaseNetwork]],
    aspa: tuple[str, int, list[int]],
    mft_number: int,
    tak_successor: tuple[list[str], rsa.RSAPrivateKey] | None = None,
    tak_predecessor: tuple[list[str], rsa.RSAPrivateKey] | None = None,
) -> Path:
    repo = out_dir / repo_name
    repo.mkdir(parents=True, exist_ok=True)
    subject = x509.Name([g.common_name(f"Panda TAK E2E {repo_name}")])
    rsync_uri = f"{RSYNC_BASE}{repo_name}/"
    ta_cert = g.sign_cert(
        subject,
        subject,
        ta_key.public_key(),
        ta_key,
        1,
        True,
        ta_key,
        ip_ext=g.ip_resources(ta_ip_nets),
        as_ext=g.as_resources(ta_asns),
        ca_repository=rsync_uri,
        manifest_uri=f"{rsync_uri}root.mft",
        notify_uri=g.RRDP_URI,
        not_before=g.VALID_FROM,
        not_after=g.VALID_TO,
    )
    (repo / "ta.cer").write_bytes(ta_cert.public_bytes(Encoding.DER))
    (repo / "root.crl").write_bytes(g.make_crl(subject, ta_key, mft_number).public_bytes(Encoding.DER))

    def sign_object(
        filename: str,
        content: bytes,
        oid: str,
        *,
        ip_ext: bytes | None,
        as_ext: bytes | None,
    ) -> None:
        ee_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ee_cert = g.sign_cert(
            x509.Name([g.common_name(f"EE {repo_name} {filename}")]),
            subject,
            ee_key.public_key(),
            ta_key,
            x509.random_serial_number(),
            False,
            ee_key,
            ta_key,
            ip_ext=ip_ext,
            as_ext=as_ext,
            signed_object_uri=f"{rsync_uri}{filename}",
            crl_uri=f"{rsync_uri}root.crl",
            ca_issuer_uri=f"{rsync_uri}ta.cer",
            not_before=g.VALID_FROM,
            not_after=g.VALID_TO,
        )
        g.write_cms(content, oid, ee_cert, ee_key, repo / filename, work_dir)

    for roa_name, asn, prefix in roas:
        sign_object(
            roa_name,
            roa_content_for(asn, prefix, prefix.prefixlen),
            g.OID_ROA_ECONTENT,
            ip_ext=g.ip_resources([prefix]),
            as_ext=None,
        )

    aspa_name, customer_asn, providers = aspa
    sign_object(
        aspa_name,
        g.aspa_content(customer_asn, providers),
        g.OID_ASPA_ECONTENT,
        ip_ext=None,
        as_ext=g.as_resources([customer_asn]),
    )

    tak_body = takey_der(f"TAK {repo_name}", ta_uris, ta_key)
    if tak_predecessor is not None:
        pred_uris, pred_key = tak_predecessor
        tak_body += g.tlv(0xA0, takey_der("TAK predecessor", pred_uris, pred_key))
    if tak_successor is not None:
        succ_uris, succ_key = tak_successor
        tak_body += g.tlv(0xA1, takey_der("TAK successor", succ_uris, succ_key))
    sign_object(
        "root.tak",
        g.seq(tak_body),
        OID_TAK_ECONTENT,
        ip_ext=g.ip_inherit(),
        as_ext=g.as_resources(None),
    )

    members = [(p.name, p.read_bytes()) for p in sorted(repo.iterdir()) if not p.name.endswith(".cer")]
    sign_object(
        "root.mft",
        g.manifest_content(mft_number, members),
        g.OID_MANIFEST_ECONTENT,
        ip_ext=g.ip_inherit(),
        as_ext=g.as_resources(None),
    )
    return repo


def run(binary: str, acceptance_secs: int = 120, evidence_path: Path | None = None) -> dict:
    if acceptance_secs < 5:
        raise ValueError("acceptance_secs must be >= 5 for real wall-clock rollover verification")
    started_at = datetime.now(timezone.utc)
    g.STRICT_NAMES = True
    # Anchor synthetic certificate/CRL/manifest validity windows around real current UTC time.
    g.VALID_FROM = started_at - timedelta(days=35)
    g.VALID_TO = started_at + timedelta(days=90)

    with tempfile.TemporaryDirectory(prefix="panda-tak-real-e2e-") as tmp:
        base = Path(tmp)
        port = free_port()
        g.RRDP_HOST = "127.0.0.1"
        g.RRDP_PORT = port
        g.RRDP_URI = f"https://127.0.0.1:{port}/rrdp/notification.xml"
        g.make_https_certificates(base)

        http_root = base / "http-root"
        (http_root / "rrdp").mkdir(parents=True)
        (http_root / "ta").mkdir(parents=True)
        repo_root = base / "rsync-root"
        repo_root.mkdir(parents=True)
        retired_file = base / "retired.json"
        retired_prefixes: set[str] = set()
        retired_file.write_text("[]\n", encoding="utf-8")

        http_log: list[dict] = []
        http_lock = threading.Lock()

        class AuditHttpHandler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self) -> None:
                status_override = None
                for prefix in list(retired_prefixes):
                    if f"/{prefix}/" in self.path or self.path.endswith(f"/{prefix}"):
                        status_override = 404
                        break
                if status_override == 404:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b"retired trust anchor directory\n")
                    with http_lock:
                        http_log.append({"path": self.path, "status": 404, "at": time.time()})
                    return
                super().do_GET()

            def send_response(self, code: int, message: str | None = None) -> None:
                if code != 404 or not any(f"/{p}/" in self.path for p in retired_prefixes):
                    with http_lock:
                        http_log.append({"path": self.path, "status": code, "at": time.time()})
                super().send_response(code, message)

            def log_message(self, format: str, *args) -> None:
                return

        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", port),
            functools.partial(AuditHttpHandler, directory=str(http_root)),
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(base / "certs/rrdp-server.pem", base / "certs/rrdp-server.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        rsync_log = base / "rsync.jsonl"
        rsync_wrapper = base / "rsync.py"
        make_strict_rsync_wrapper(rsync_wrapper, repo_root, rsync_log, retired_file)

        try:
            key_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            uri_a_https = f"https://127.0.0.1:{port}/ta/repo-a/ta.cer"
            uri_a_rsync = f"{RSYNC_BASE}repo-a/ta.cer"
            uris_a = [uri_a_https, uri_a_rsync]
            uri_b_https = f"https://127.0.0.1:{port}/ta/repo-b/ta.cer"
            uri_b_rsync = f"{RSYNC_BASE}repo-b/ta.cer"
            uris_b = [uri_b_https, uri_b_rsync]

            bootstrap_tal = base / "bootstrap.tal"
            bootstrap_sha_before = write_tal(bootstrap_tal, uris_a, key_a)
            ref_a_tal = base / "ref-a.tal"
            write_tal(ref_a_tal, uris_a, key_a)
            ref_b_tal = base / "ref-b.tal"
            write_tal(ref_b_tal, uris_b, key_b)

            session_id = "22222222-3333-4444-8555-666666666666"
            rrdp_serial = 0
            previous_rrdp: dict[str, bytes] = {}

            def publish_state(
                tag: str,
                *,
                include_a: bool,
                include_b: bool,
                roas_a: list[tuple[str, int, ipaddress._BaseNetwork]] | None = None,
                roas_b: list[tuple[str, int, ipaddress._BaseNetwork]] | None = None,
                a_has_successor: bool = False,
                b_has_predecessor: bool = False,
                retire_a: bool = False,
            ) -> None:
                nonlocal rrdp_serial, previous_rrdp
                rrdp_serial += 1
                stage_dir = base / f"pub-{tag}-{rrdp_serial}"
                work_dir = base / f"work-{tag}-{rrdp_serial}"
                work_dir.mkdir(parents=True, exist_ok=True)

                # Refresh rsync-root & /ta/ directories atomically.
                for name in ("repo-a", "repo-b"):
                    shutil.rmtree(repo_root / name, ignore_errors=True)
                    shutil.rmtree(http_root / "ta" / name, ignore_errors=True)

                if retire_a:
                    retired_prefixes.add("repo-a")
                    retired_file.write_text(json.dumps(sorted(retired_prefixes)) + "\n", encoding="utf-8")

                published_files: list[tuple[str, Path]] = []
                if include_a:
                    repo_a = build_root_publication(
                        stage_dir,
                        work_dir,
                        repo_name="repo-a",
                        ta_key=key_a,
                        ta_uris=uris_a,
                        ta_ip_nets=[PREFIX_A_NET],
                        ta_asns=[ASN_A],
                        roas=roas_a or [("roa-a1.roa", ASN_A, PREFIX_A1)],
                        aspa=("aspa-a1.asa", ASN_A, [ASN_A_PROVIDER]),
                        mft_number=100 + rrdp_serial,
                        tak_successor=(uris_b, key_b) if a_has_successor else None,
                    )
                    shutil.copytree(repo_a, repo_root / "repo-a")
                    (http_root / "ta" / "repo-a").mkdir(parents=True, exist_ok=True)
                    shutil.copy2(repo_a / "ta.cer", http_root / "ta" / "repo-a" / "ta.cer")
                    published_files.extend(
                        (f"{RSYNC_BASE}repo-a/{p.name}", p)
                        for p in sorted(repo_a.iterdir())
                        if not p.name.endswith(".cer")
                    )

                if include_b:
                    repo_b = build_root_publication(
                        stage_dir,
                        work_dir,
                        repo_name="repo-b",
                        ta_key=key_b,
                        ta_uris=uris_b,
                        ta_ip_nets=[PREFIX_B_NET, PREFIX_B3],
                        ta_asns=[ASN_B],
                        roas=roas_b or [("roa-b1.roa", ASN_B, PREFIX_B1), ("roa-b2.roa", ASN_B, PREFIX_B2)],
                        aspa=("aspa-b1.asa", ASN_B, ASN_B_PROVIDERS),
                        mft_number=200 + rrdp_serial,
                        tak_predecessor=(uris_a, key_a) if b_has_predecessor else None,
                    )
                    shutil.copytree(repo_b, repo_root / "repo-b")
                    (http_root / "ta" / "repo-b").mkdir(parents=True, exist_ok=True)
                    shutil.copy2(repo_b / "ta.cer", http_root / "ta" / "repo-b" / "ta.cer")
                    published_files.extend(
                        (f"{RSYNC_BASE}repo-b/{p.name}", p)
                        for p in sorted(repo_b.iterdir())
                        if not p.name.endswith(".cer")
                    )

                current_map = {uri: path.read_bytes() for uri, path in published_files}
                snapshot_xml = (
                    f'<snapshot xmlns="http://www.ripe.net/rpki/rrdp" version="1" '
                    f'session_id="{session_id}" serial="{rrdp_serial}">\n'
                    + "".join(g.publish(uri, path) for uri, path in published_files)
                    + "</snapshot>\n"
                ).encode("utf-8")
                (http_root / "rrdp" / "snapshot.xml").write_bytes(snapshot_xml)

                delta_ref = ""
                if previous_rrdp:
                    delta_items: list[str] = []
                    for uri, old_bytes in sorted(previous_rrdp.items()):
                        if uri not in current_map:
                            old_hash = hashlib.sha256(old_bytes).hexdigest()
                            delta_items.append(f'  <withdraw uri="{uri}" hash="{old_hash}"/>\n')
                    for uri, path in published_files:
                        new_bytes = current_map[uri]
                        if uri not in previous_rrdp:
                            delta_items.append(g.publish(uri, path))
                        elif previous_rrdp[uri] != new_bytes:
                            old_hash = hashlib.sha256(previous_rrdp[uri]).hexdigest()
                            delta_items.append(
                                g.publish(uri, path).replace("<publish uri=", f'<publish hash="{old_hash}" uri=')
                            )
                    delta_xml = (
                        f'<delta xmlns="http://www.ripe.net/rpki/rrdp" version="1" '
                        f'session_id="{session_id}" serial="{rrdp_serial}">\n'
                        + "".join(delta_items)
                        + "</delta>\n"
                    ).encode("utf-8")
                    delta_name = f"delta-{rrdp_serial}.xml"
                    (http_root / "rrdp" / delta_name).write_bytes(delta_xml)
                    delta_ref = (
                        f'  <delta serial="{rrdp_serial}" '
                        f'uri="https://127.0.0.1:{port}/rrdp/{delta_name}" '
                        f'hash="{hashlib.sha256(delta_xml).hexdigest()}"/>\n'
                    )

                notif_xml = (
                    f'<notification xmlns="http://www.ripe.net/rpki/rrdp" version="1" '
                    f'session_id="{session_id}" serial="{rrdp_serial}">\n'
                    f'  <snapshot uri="https://127.0.0.1:{port}/rrdp/snapshot.xml" '
                    f'hash="{hashlib.sha256(snapshot_xml).hexdigest()}"/>\n'
                    f"{delta_ref}"
                    "</notification>\n"
                )
                (http_root / "rrdp" / "notification.xml").write_text(notif_xml, encoding="utf-8")
                previous_rrdp = current_map

            rp_rrdp_state = base / "rp-rrdp-state"
            rp_tak_state = base / "rp-tak-state"
            rp_mirror = base / "rp-mirror"

            def run_validate(
                label: str,
                *,
                tal_file: Path,
                rrdp_state: Path,
                tak_state: Path,
                mirror_dir: Path,
                acc_secs: int,
            ) -> tuple[Path, dict, list[dict], list[dict], list[list[str]]]:
                out_dir = base / f"out-{label}"
                cfg_path = base / f"cfg-{label}.toml"
                cfg_lines = [
                    "config-version = 1",
                    'mode = "validate"',
                    f"out = {json.dumps(str(out_dir))}",
                    f"rrdp-state-dir = {json.dumps(str(rrdp_state))}",
                    f"tak-state-dir = {json.dumps(str(tak_state))}",
                    f"tak-acceptance-secs = {acc_secs}",
                    f"ccr-out = {json.dumps(str(out_dir / 'result.ccr'))}",
                    'sync-preference = "rrdp-then-rsync"',
                    f"http-root-cert = [{json.dumps(str(base / 'certs/rrdp-ca.pem'))}]",
                    "http-timeout-secs = 5",
                    f"rsync-command = {json.dumps(str(rsync_wrapper))}",
                    f"rsync-mirror-root = {json.dumps(str(mirror_dir))}",
                    'rsync-scope = "publication-point"',
                    "parallel-max-repo-sync-workers-global = 2",
                    "parallel-phase2-object-workers = 2",
                    'log-level = "info"',
                    'log-format = "json"',
                    "require-complete = true",
                    "[strict]",
                    "name = true",
                    "cms-der = true",
                    "signed-attrs = true",
                    "[[anchors]]",
                    'id = "rollover-ta"',
                    f"tal = {json.dumps(str(tal_file))}",
                ]
                cfg_path.write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")
                http_before = len(http_log)
                rsync_before = len(rsync_log.read_text(encoding="utf-8").splitlines()) if rsync_log.is_file() else 0
                proc = subprocess.run([binary, "validate", "--config", str(cfg_path)], capture_output=True, text=True, timeout=120)
                assert proc.returncode == 0, f"{label} failed (rc={proc.returncode}):\n{proc.stderr[-6000:]}"
                summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
                log_events = [json.loads(line) for line in proc.stderr.splitlines() if line.startswith("{")]
                with http_lock:
                    http_slice = list(http_log[http_before:])
                rsync_all = rsync_log.read_text(encoding="utf-8").splitlines() if rsync_log.is_file() else []
                rsync_slice = [json.loads(line) for line in rsync_all[rsync_before:]]
                return out_dir, summary, log_events, http_slice, rsync_slice

            def run_reference(label: str, tal_file: Path) -> Path:
                out_dir, summary, _, _, _ = run_validate(
                    f"ref-{label}",
                    tal_file=tal_file,
                    rrdp_state=base / f"ref-state-{label}",
                    tak_state=base / f"ref-tak-{label}",
                    mirror_dir=base / f"ref-mirror-{label}",
                    acc_secs=2_592_000,
                )
                assert summary["resultStatus"] == "success", (label, summary)
                return out_dir

            phases: list[dict] = []

            # --- Phase 1: Pre-rollover baseline (Key A / repo-a only) ---
            publish_state("p1", include_a=True, include_b=False)
            ref_a_p1 = run_reference("a-p1", ref_a_tal)
            p1_out, p1_sum, p1_logs, p1_http, _ = run_validate(
                "p1-baseline",
                tal_file=bootstrap_tal,
                rrdp_state=rp_rrdp_state,
                tak_state=rp_tak_state,
                mirror_dir=rp_mirror,
                acc_secs=acceptance_secs,
            )
            p1_tak = p1_sum["trustAnchorKeyTransitions"][0]
            assert p1_tak["status"] == "no_successor", p1_tak
            assert p1_tak["acceptanceSeconds"] == acceptance_secs, p1_tak
            assert any(ev.get("event") == "tak_short_acceptance_period" for ev in p1_logs), "expected WARN tak_short_acceptance_period"
            p1_cmp = assert_outputs_equal(p1_out, ref_a_p1, "phase1-baseline")
            assert p1_cmp["vrpsCount"] == 1 and p1_cmp["vapsCount"] == 1
            assert any("/ta/repo-a/ta.cer" in r["path"] for r in p1_http)
            assert not any("repo-b" in r["path"] for r in p1_http)
            phases.append({"phase": "1_baseline", "status": p1_tak["status"], "comparison": p1_cmp})

            # --- Phase 2: Coexistence acceptance period (Key A + Key B + repo-a + repo-b coexist) ---
            publish_state(
                "p2",
                include_a=True,
                include_b=True,
                roas_a=[("roa-a1.roa", ASN_A, PREFIX_A1), ("roa-a2.roa", ASN_A, PREFIX_A2)],
                roas_b=[("roa-b1.roa", ASN_B, PREFIX_B1), ("roa-b2.roa", ASN_B, PREFIX_B2)],
                a_has_successor=True,
                b_has_predecessor=True,
            )
            ref_a_p2 = run_reference("a-p2", ref_a_tal)
            ref_b_p3 = run_reference("b-p3", ref_b_tal)

            p2a_out, p2a_sum, _, p2a_http, _ = run_validate(
                "p2a-coexist-start",
                tal_file=bootstrap_tal,
                rrdp_state=rp_rrdp_state,
                tak_state=rp_tak_state,
                mirror_dir=rp_mirror,
                acc_secs=acceptance_secs,
            )
            p2a_tak = p2a_sum["trustAnchorKeyTransitions"][0]
            assert p2a_tak["status"] == "pending", p2a_tak
            pending_since = int(p2a_tak["pendingSince"])
            p2a_cmp = assert_outputs_equal(p2a_out, ref_a_p2, "phase2a-coexist-start")
            assert p2a_cmp["vrpsCount"] == 2 and p2a_cmp["vapsCount"] == 1
            assert "198.51.100." not in (p2a_out / "vrps.csv").read_text(encoding="utf-8")
            assert any("/ta/repo-b/ta.cer" in r["path"] for r in p2a_http), "expected private successor probe to fetch repo-b TA"
            phases.append({"phase": "2a_coexist_start", "status": p2a_tak["status"], "pendingSince": pending_since, "comparison": p2a_cmp})

            # Real wall-clock wait to mid-period, confirm still pending and no early leak.
            mid_sleep = max(2.0, min(acceptance_secs * 0.45, acceptance_secs - 4.0))
            time.sleep(mid_sleep)
            p2b_out, p2b_sum, _, p2b_http, _ = run_validate(
                "p2b-coexist-mid",
                tal_file=bootstrap_tal,
                rrdp_state=rp_rrdp_state,
                tak_state=rp_tak_state,
                mirror_dir=rp_mirror,
                acc_secs=acceptance_secs,
            )
            p2b_tak = p2b_sum["trustAnchorKeyTransitions"][0]
            assert p2b_tak["status"] == "pending", p2b_tak
            assert int(p2b_tak["pendingSince"]) == pending_since, (pending_since, p2b_tak)
            p2b_cmp = assert_outputs_equal(p2b_out, ref_a_p2, "phase2b-coexist-mid")
            assert "198.51.100." not in (p2b_out / "vrps.csv").read_text(encoding="utf-8")
            assert any("/ta/repo-b/ta.cer" in r["path"] for r in p2b_http)
            phases.append({"phase": "2b_coexist_mid", "status": p2b_tak["status"], "comparison": p2b_cmp})

            # --- Phase 3: Real wall-clock acceptance boundary reached -> switch to Key B / repo-b ---
            wait_remaining = (pending_since + acceptance_secs + 2) - time.time()
            if wait_remaining > 0:
                time.sleep(wait_remaining)

            p3_out, p3_sum, _, p3_http, _ = run_validate(
                "p3-accepted",
                tal_file=bootstrap_tal,
                rrdp_state=rp_rrdp_state,
                tak_state=rp_tak_state,
                mirror_dir=rp_mirror,
                acc_secs=acceptance_secs,
            )
            p3_tak = p3_sum["trustAnchorKeyTransitions"][0]
            assert p3_tak["status"] == "accepted", p3_tak
            p3_cmp = assert_outputs_equal(p3_out, ref_b_p3, "phase3-accepted-vs-ref-b")
            p3_vrps_text = (p3_out / "vrps.csv").read_text(encoding="utf-8")
            assert "198.51.100.0/25" in p3_vrps_text and "198.51.100.128/25" in p3_vrps_text
            assert "203.0.113." not in p3_vrps_text
            assert any("/ta/repo-b/ta.cer" in r["path"] for r in p3_http)
            phases.append({"phase": "3_accepted_switched", "status": p3_tak["status"], "comparison": p3_cmp})

            # --- Phase 4: Hard retirement of old Key A & directory repo-a (deleted + 404 + RRDP withdraw) ---
            publish_state(
                "p4-retired",
                include_a=False,
                include_b=True,
                roas_b=[
                    ("roa-b1.roa", ASN_B, PREFIX_B1),
                    ("roa-b2.roa", ASN_B, PREFIX_B2),
                    ("roa-b3.roa", ASN_B, PREFIX_B3),
                ],
                a_has_successor=False,
                b_has_predecessor=False,
                retire_a=True,
            )
            ref_b_p4 = run_reference("b-p4", ref_b_tal)

            # 4a: Incremental run after repo-a is physically gone and returning HTTP 404 / rsync error.
            p4a_out, p4a_sum, _, p4a_http, p4a_rsync = run_validate(
                "p4a-old-retired-delta",
                tal_file=bootstrap_tal,
                rrdp_state=rp_rrdp_state,
                tak_state=rp_tak_state,
                mirror_dir=rp_mirror,
                acc_secs=acceptance_secs,
            )
            p4a_tak = p4a_sum["trustAnchorKeyTransitions"][0]
            assert p4a_sum["resultStatus"] == "success", p4a_sum
            assert p4a_tak["status"] == "no_successor", p4a_tak
            p4a_cmp = assert_outputs_equal(p4a_out, ref_b_p4, "phase4a-retired-vs-ref-b")
            assert p4a_cmp["vrpsCount"] == 3 and p4a_cmp["vapsCount"] == 1
            assert "192.0.2.0/24" in (p4a_out / "vrps.csv").read_text(encoding="utf-8")
            assert not any("repo-a" in r["path"] for r in p4a_http), ("unexpected HTTP request to retired repo-a", p4a_http)
            assert not any(r["status"] == 404 for r in p4a_http), ("unexpected 404 after retirement", p4a_http)
            assert not any("repo-a" in " ".join(cmd) for cmd in p4a_rsync), ("unexpected rsync request to retired repo-a", p4a_rsync)
            assert any("/rrdp/delta-" in r["path"] for r in p4a_http), ("expected RRDP delta fetch", p4a_http)
            phases.append({
                "phase": "4a_old_retired_incremental",
                "status": p4a_tak["status"],
                "comparison": p4a_cmp,
                "repoAHttpRequests": 0,
                "repoARsyncRequests": 0,
                "http404Count": 0,
            })

            # 4b: Wipe RRDP cache & rsync mirror, keep ONLY tak-state-dir + unmodified bootstrap TAL.
            shutil.rmtree(rp_rrdp_state, ignore_errors=True)
            shutil.rmtree(rp_mirror, ignore_errors=True)
            p4b_out, p4b_sum, _, p4b_http, p4b_rsync = run_validate(
                "p4b-old-retired-cold-rebuild",
                tal_file=bootstrap_tal,
                rrdp_state=rp_rrdp_state,
                tak_state=rp_tak_state,
                mirror_dir=rp_mirror,
                acc_secs=acceptance_secs,
            )
            p4b_tak = p4b_sum["trustAnchorKeyTransitions"][0]
            assert p4b_sum["resultStatus"] == "success", p4b_sum
            assert p4b_tak["status"] == "no_successor", p4b_tak
            p4b_cmp = assert_outputs_equal(p4b_out, ref_b_p4, "phase4b-cold-rebuild-vs-ref-b")
            assert any("/ta/repo-b/ta.cer" in r["path"] for r in p4b_http), ("expected cold rebuild to fetch repo-b TA", p4b_http)
            assert not any("repo-a" in r["path"] for r in p4b_http), ("unexpected HTTP request to retired repo-a", p4b_http)
            assert not any(r["status"] == 404 for r in p4b_http), ("unexpected 404 on cold rebuild", p4b_http)
            assert not any("repo-a" in " ".join(cmd) for cmd in p4b_rsync), ("unexpected rsync request to retired repo-a", p4b_rsync)
            bootstrap_sha_after = hashlib.sha256(bootstrap_tal.read_bytes()).hexdigest()
            assert bootstrap_sha_after == bootstrap_sha_before, "bootstrap TAL must never be modified"
            phases.append({
                "phase": "4b_old_retired_cold_rebuild",
                "status": p4b_tak["status"],
                "comparison": p4b_cmp,
                "repoAHttpRequests": 0,
                "repoARsyncRequests": 0,
                "http404Count": 0,
                "bootstrapTalUnchanged": True,
            })

            elapsed_secs = round((datetime.now(timezone.utc) - started_at).total_seconds(), 2)
            report = {
                "schema": "panda-tak-real-rollover-e2e-v1",
                "ok": True,
                "acceptanceSecs": acceptance_secs,
                "elapsedWallSecs": elapsed_secs,
                "startedAt": started_at.isoformat(),
                "finishedAt": datetime.now(timezone.utc).isoformat(),
                "phases": phases,
            }
            if evidence_path is not None:
                evidence_path.parent.mkdir(parents=True, exist_ok=True)
                evidence_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            return report
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="Path to panda-rpki binary")
    parser.add_argument("--acceptance-secs", type=int, default=120, help="Configured TAK acceptance period in seconds (default: 120)")
    parser.add_argument("--evidence", type=Path, help="Optional JSON evidence output path")
    args = parser.parse_args()
    report = run(args.binary, acceptance_secs=args.acceptance_secs, evidence_path=args.evidence)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
