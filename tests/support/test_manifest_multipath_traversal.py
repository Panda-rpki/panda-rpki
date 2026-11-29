#!/usr/bin/env python3
"""Real-signed multipath manifest traversal regression suite (P01-P08).

Supports two modes:
  1. Fixture generation (`--generate-fixtures <dir>`): writes real-signed RPKI
     repositories (rsync directories + RRDP notification/snapshot XML + TAL/TA
     files + constraints) and a `scenarios.json` index consumed by Rust
     in-process serial/parallel (`stage_workers=0/2`) integration tests.
  2. Real CLI end-to-end driver (`<panda-rpki-binary>`): drives the compiled
     CLI over real HTTPS RRDP and rsync across process restarts for P01-P08.
"""
from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import http.server
import ipaddress
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import (
    AccessDescription,
    AuthorityInformationAccess,
    DistributionPoint,
    ExtendedKeyUsage,
    UniformResourceIdentifier,
)
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID, ObjectIdentifier

import generate_repository as g
from test_public_config import free_port, make_rsync_wrapper, read_json, run_checked


OID_KP_BGPSEC_ROUTER = ObjectIdentifier("1.3.6.1.5.5.7.3.30")
OID_TAK_ECONTENT = "1.2.840.113549.1.9.16.1.50"
VALIDATION_TIME = "2026-06-01T00:00:00Z"
VALIDATION_DT = datetime(2026, 6, 1, tzinfo=timezone.utc)
PRIMARY_PREFIX = ipaddress.ip_network("203.0.113.0/24")
GRANDCHILD_PREFIX = ipaddress.ip_network("203.0.113.128/25")
ALT_PREFIX = ipaddress.ip_network("198.51.100.0/24")
EXTRA_PREFIX = ipaddress.ip_network("203.0.114.0/24")
PRIMARY_ASN = 64496
ALT_ASN = 64500


def gen_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def spki_der(key: rsa.RSAPrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def make_tal(uris: list[str], key: rsa.RSAPrivateKey) -> bytes:
    encoded = base64.b64encode(spki_der(key)).decode("ascii")
    return ("\n".join(uris) + "\n\n" + encoded + "\n").encode("ascii")


def roa_content_for_asn(asn: int, prefix: ipaddress._BaseNetwork, max_length: int) -> bytes:
    length = (prefix.prefixlen + 7) // 8
    raw = prefix.network_address.packed[:length]
    address = g.seq(g.bit_string(raw, length * 8 - prefix.prefixlen), g.integer(max_length))
    family = g.seq(g.octet((1 if prefix.version == 4 else 2).to_bytes(2, "big")), g.seq(address))
    return g.seq(g.integer(asn), g.seq(family))


def safe_cn(label: str) -> x509.Name:
    return x509.Name([g.common_name(label.replace("_", "-"))])


def build_roa(
    out_path: Path,
    *,
    asn: int,
    prefix: ipaddress._BaseNetwork,
    max_length: int,
    issuer_name: x509.Name,
    issuer_key: rsa.RSAPrivateKey,
    signed_object_uri: str,
    crl_uri: str,
    ca_issuer_uri: str,
    work: Path,
    ee_key: rsa.RSAPrivateKey | None = None,
) -> bytes:
    key = ee_key or gen_rsa_key()
    cert = g.sign_cert(
        safe_cn(f"EE {out_path.name}"),
        issuer_name,
        key.public_key(),
        issuer_key,
        x509.random_serial_number(),
        False,
        key,
        issuer_key,
        ip_ext=g.ip_resources([prefix]),
        signed_object_uri=signed_object_uri,
        crl_uri=crl_uri,
        ca_issuer_uri=ca_issuer_uri,
        not_before=g.VALID_FROM + timedelta(days=31),
        not_after=g.VALID_TO - timedelta(days=31),
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    g.write_cms(roa_content_for_asn(asn, prefix, max_length), g.OID_ROA_ECONTENT, cert, key, out_path, work)
    return out_path.read_bytes()


def build_aspa(
    out_path: Path,
    *,
    customer_asn: int,
    providers: list[int],
    issuer_name: x509.Name,
    issuer_key: rsa.RSAPrivateKey,
    signed_object_uri: str,
    crl_uri: str,
    ca_issuer_uri: str,
    work: Path,
    ee_key: rsa.RSAPrivateKey | None = None,
) -> bytes:
    key = ee_key or gen_rsa_key()
    cert = g.sign_cert(
        safe_cn(f"EE {out_path.name}"),
        issuer_name,
        key.public_key(),
        issuer_key,
        x509.random_serial_number(),
        False,
        key,
        issuer_key,
        as_ext=g.as_resources([customer_asn]),
        signed_object_uri=signed_object_uri,
        crl_uri=crl_uri,
        ca_issuer_uri=ca_issuer_uri,
        not_before=g.VALID_FROM + timedelta(days=31),
        not_after=g.VALID_TO - timedelta(days=31),
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    g.write_cms(g.aspa_content(customer_asn, providers), g.OID_ASPA_ECONTENT, cert, key, out_path, work)
    return out_path.read_bytes()


def build_router_cert(
    out_path: Path,
    *,
    asn: int,
    issuer_name: x509.Name,
    issuer_key: rsa.RSAPrivateKey,
    crl_uri: str,
    ca_issuer_uri: str,
    router_key: ec.EllipticCurvePrivateKey | None = None,
) -> bytes:
    key = router_key or ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([g.common_name(f"ROUTER-{asn}")]))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(g.VALID_FROM + timedelta(days=31))
        .not_valid_after(g.VALID_TO - timedelta(days=31))
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(ExtendedKeyUsage([OID_KP_BGPSEC_ROUTER]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.CertificatePolicies([x509.PolicyInformation(g.OID_POLICY_IP_AS, None)]),
            critical=True,
        )
        .add_extension(
            x509.CRLDistributionPoints(
                [DistributionPoint([UniformResourceIdentifier(crl_uri)], None, None, None)]
            ),
            critical=False,
        )
        .add_extension(
            AuthorityInformationAccess(
                [AccessDescription(AuthorityInformationAccessOID.CA_ISSUERS, UniformResourceIdentifier(ca_issuer_uri))]
            ),
            critical=False,
        )
        .add_extension(x509.UnrecognizedExtension(g.OID_RESOURCES_AS, g.as_resources([asn])), critical=True)
    )
    cert = builder.sign(issuer_key, hashes.SHA256())
    der = cert.public_bytes(Encoding.DER)
    g.write(out_path, der)
    return der


def build_manifest(
    out_path: Path,
    *,
    number: int,
    files: list[tuple[str, bytes]],
    issuer_name: x509.Name,
    issuer_key: rsa.RSAPrivateKey,
    mft_uri: str,
    crl_uri: str,
    ca_issuer_uri: str,
    work: Path,
    stamp_offset: int | None = None,
    ee_key: rsa.RSAPrivateKey | None = None,
    ee_subject: x509.Name | None = None,
) -> bytes:
    key = ee_key or gen_rsa_key()
    cert = g.sign_cert(
        ee_subject if ee_subject is not None else safe_cn(f"MFT EE {out_path.name}"),
        issuer_name,
        key.public_key(),
        issuer_key,
        x509.random_serial_number(),
        False,
        key,
        issuer_key,
        ip_ext=g.ip_inherit(),
        as_ext=g.as_resources(None),
        signed_object_uri=mft_uri,
        crl_uri=crl_uri,
        ca_issuer_uri=ca_issuer_uri,
    )
    offset = number if stamp_offset is None else stamp_offset
    entries = [
        g.seq(g.tlv(0x16, name.encode("ascii")), g.bit_string(hashlib.sha256(content).digest()))
        for name, content in files
    ]
    content = g.seq(
        g.integer(number),
        g.generalized_time(g.VALID_FROM + timedelta(days=30, seconds=offset)),
        g.generalized_time(g.VALID_TO - timedelta(days=30)),
        g.oid(g.OID_SHA256),
        g.seq(*entries),
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    g.write_cms(content, g.OID_MANIFEST_ECONTENT, cert, key, out_path, work)
    return out_path.read_bytes()


def build_tak(
    out_path: Path,
    *,
    current_key: rsa.RSAPrivateKey,
    current_uri: str,
    predecessor_key: rsa.RSAPrivateKey | None = None,
    predecessor_uri: str | None = None,
    successor_key: rsa.RSAPrivateKey | None = None,
    successor_uri: str | None = None,
    issuer_name: x509.Name,
    issuer_key: rsa.RSAPrivateKey,
    signed_object_uri: str,
    crl_uri: str,
    ca_issuer_uri: str,
    work: Path,
) -> bytes:
    def takey(label: str, uri_value: str, key_value: rsa.RSAPrivateKey) -> bytes:
        return g.seq(
            g.seq(g.tlv(0x0C, label.encode("utf-8"))),
            g.seq(g.tlv(0x16, uri_value.encode("ascii"))),
            spki_der(key_value),
        )

    body = takey("Current TA", current_uri, current_key)
    if predecessor_key is not None and predecessor_uri is not None:
        body += g.tlv(0xA0, takey("Predecessor TA", predecessor_uri, predecessor_key))
    if successor_key is not None and successor_uri is not None:
        body += g.tlv(0xA1, takey("Successor TA", successor_uri, successor_key))
    ee_key = gen_rsa_key()
    cert = g.sign_cert(
        safe_cn(f"TAK EE {out_path.name}"),
        issuer_name,
        ee_key.public_key(),
        issuer_key,
        x509.random_serial_number(),
        False,
        ee_key,
        issuer_key,
        ip_ext=g.ip_inherit(),
        as_ext=g.as_resources(None),
        signed_object_uri=signed_object_uri,
        crl_uri=crl_uri,
        ca_issuer_uri=ca_issuer_uri,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    g.write_cms(g.seq(body), OID_TAK_ECONTENT, cert, ee_key, out_path, work)
    return out_path.read_bytes()


def write_rrdp_endpoint(
    http_root: Path,
    endpoint_rel: str,
    base_url: str,
    objects: list[tuple[str, Path]],
    *,
    serial: int = 1,
    session_id: str | None = None,
) -> None:
    sid = session_id or str(uuid.uuid4())
    body = "".join(g.publish(uri, path) for uri, path in objects)
    snap = (
        f'<snapshot xmlns="http://www.ripe.net/rpki/rrdp" version="1" '
        f'session_id="{sid}" serial="{serial}">\n{body}</snapshot>\n'
    ).encode("ascii")
    snap_hash = hashlib.sha256(snap).hexdigest()
    notif = (
        f'<notification xmlns="http://www.ripe.net/rpki/rrdp" version="1" '
        f'session_id="{sid}" serial="{serial}">\n'
        f'  <snapshot uri="{base_url}/{endpoint_rel}/snapshot.xml" hash="{snap_hash}"/>\n'
        f"</notification>\n"
    ).encode("ascii")
    ep_dir = http_root / endpoint_rel
    ep_dir.mkdir(parents=True, exist_ok=True)
    (ep_dir / "snapshot.xml").write_bytes(snap)
    (ep_dir / "notification.xml").write_bytes(notif)


def collect_repo_objects(repo_root: Path, rsync_prefix: str, exclude_dirs: set[str] | None = None) -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    excluded = exclude_dirs or set()
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if rel.parts and rel.parts[0] in excluded:
            continue
        items.append((f"{rsync_prefix}{rel.as_posix()}", path))
    return items


class SharedKeys:
    """Reusable RSA-2048 key pool to keep synthetic fixture generation fast."""

    def __init__(self) -> None:
        self._cache: dict[str, rsa.RSAPrivateKey] = {}
        self.ee_key = gen_rsa_key()
        self.router_key = ec.generate_private_key(ec.SECP256R1())

    def get(self, name: str) -> rsa.RSAPrivateKey:
        if name not in self._cache:
            self._cache[name] = gen_rsa_key()
        return self._cache[name]


def build_multipath_scenario(
    out_dir: Path,
    *,
    keys: SharedKeys,
    work: Path,
    rsync_base: str,
    http_base: str | None,
    mode: str,
    order: str,
    target_manifest_ee_subject: x509.Name | None = None,
) -> dict:
    """Build P01/P02 (Scenario A) or P03/P04 (Scenario B) real-signed repository.

    mode: "baseline" | "scenario_a" | "scenario_b"
    order: "alt_first" | "primary_first"
    """
    repo = out_dir / "repository"
    http = out_dir / "http"
    for sub in ("root", "aa_parent", "zz_parent", "target", "grandchild"):
        (repo / sub).mkdir(parents=True, exist_ok=True)

    main_notify = f"{http_base}/rrdp-main/notification.xml" if http_base else None
    target_notify = f"{http_base}/rrdp-target/notification.xml" if http_base else None

    root_key = keys.get("root")
    aa_key = keys.get("aa_parent")
    zz_key = keys.get("zz_parent")
    target_key = keys.get("target")
    gc_key = keys.get("grandchild")

    root_name = x509.Name([g.common_name("Multipath Root CA")])
    aa_name = x509.Name([g.common_name("AA Intermediate CA")])
    zz_name = x509.Name([g.common_name("ZZ Intermediate CA")])
    primary_target_name = x509.Name([g.common_name("Primary Target CA")])
    alt_subject_name = x509.Name([g.common_name("Alternate Target CA")])
    gc_name = x509.Name([g.common_name("Grandchild CA")])

    root_uri = f"{rsync_base}root/"
    aa_uri = f"{rsync_base}aa_parent/"
    zz_uri = f"{rsync_base}zz_parent/"
    target_uri = f"{rsync_base}target/"
    gc_uri = f"{rsync_base}grandchild/"

    ta_cert = g.sign_cert(
        root_name,
        root_name,
        root_key.public_key(),
        root_key,
        0x19400001,
        True,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, ALT_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN, ALT_ASN]),
        ca_repository=root_uri,
        manifest_uri=f"{root_uri}root.mft",
        notify_uri=main_notify,
    )
    ta_der = ta_cert.public_bytes(Encoding.DER)
    g.write(out_dir / "ta.cer", ta_der)
    g.write(repo / "ta.cer", ta_der)
    g.write(out_dir / "anchor.tal", make_tal([f"{rsync_base}ta.cer"], root_key))

    aa_cert = g.sign_cert(
        aa_name,
        root_name,
        aa_key.public_key(),
        root_key,
        0x19400002,
        True,
        aa_key,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, ALT_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN, ALT_ASN]),
        ca_repository=aa_uri,
        manifest_uri=f"{aa_uri}aa_parent.mft",
        notify_uri=main_notify,
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    )
    zz_cert = g.sign_cert(
        zz_name,
        root_name,
        zz_key.public_key(),
        root_key,
        0x19400003,
        True,
        zz_key,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, ALT_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN, ALT_ASN]),
        ca_repository=zz_uri,
        manifest_uri=f"{zz_uri}zz_parent.mft",
        notify_uri=main_notify,
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    )
    g.write(repo / "root/aa_parent.cer", aa_cert.public_bytes(Encoding.DER))
    g.write(repo / "root/zz_parent.cer", zz_cert.public_bytes(Encoding.DER))
    g.write(repo / "root/root.crl", g.make_crl(root_name, root_key, 1).public_bytes(Encoding.DER))
    build_manifest(
        repo / "root/root.mft",
        number=1,
        files=[
            ("root.crl", (repo / "root/root.crl").read_bytes()),
            ("aa_parent.cer", (repo / "root/aa_parent.cer").read_bytes()),
            ("zz_parent.cer", (repo / "root/zz_parent.cer").read_bytes()),
        ],
        issuer_name=root_name,
        issuer_key=root_key,
        mft_uri=f"{root_uri}root.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Grandchild publication point.
    gc_crl = g.make_crl(gc_name, gc_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "grandchild/grandchild.crl", gc_crl)
    gc_roa = build_roa(
        repo / "grandchild/grandchild.roa",
        asn=PRIMARY_ASN,
        prefix=GRANDCHILD_PREFIX,
        max_length=25,
        issuer_name=gc_name,
        issuer_key=gc_key,
        signed_object_uri=f"{gc_uri}grandchild.roa",
        crl_uri=f"{gc_uri}grandchild.crl",
        ca_issuer_uri=f"{target_uri}grandchild.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        repo / "grandchild/grandchild.mft",
        number=1,
        files=[("grandchild.crl", gc_crl), ("grandchild.roa", gc_roa)],
        issuer_name=gc_name,
        issuer_key=gc_key,
        mft_uri=f"{gc_uri}grandchild.mft",
        crl_uri=f"{gc_uri}grandchild.crl",
        ca_issuer_uri=f"{target_uri}grandchild.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Target publication point (owned by primary_target_name + target_key).
    target_crl = g.make_crl(primary_target_name, target_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "target/target.crl", target_crl)
    primary_parent_uri = zz_uri if order == "alt_first" else aa_uri
    primary_ca_uri = f"{primary_parent_uri}primary_ca.cer"
    target_roa = build_roa(
        repo / "target/target.roa",
        asn=PRIMARY_ASN,
        prefix=PRIMARY_PREFIX,
        max_length=24,
        issuer_name=primary_target_name,
        issuer_key=target_key,
        signed_object_uri=f"{target_uri}target.roa",
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=primary_ca_uri,
        work=work,
        ee_key=keys.ee_key,
    )
    target_aspa = build_aspa(
        repo / "target/target.asa",
        customer_asn=PRIMARY_ASN,
        providers=[64497, 64498],
        issuer_name=primary_target_name,
        issuer_key=target_key,
        signed_object_uri=f"{target_uri}target.asa",
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=primary_ca_uri,
        work=work,
        ee_key=keys.ee_key,
    )
    router_cer = build_router_cert(
        repo / "target/router.cer",
        asn=PRIMARY_ASN,
        issuer_name=primary_target_name,
        issuer_key=target_key,
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=primary_ca_uri,
        router_key=keys.router_key,
    )
    gc_cert = g.sign_cert(
        gc_name,
        primary_target_name,
        gc_key.public_key(),
        target_key,
        0x19400010,
        True,
        gc_key,
        target_key,
        ip_ext=g.ip_resources([GRANDCHILD_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=gc_uri,
        manifest_uri=f"{gc_uri}grandchild.mft",
        notify_uri=main_notify,
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=primary_ca_uri,
    )
    gc_der = gc_cert.public_bytes(Encoding.DER)
    g.write(repo / "target/grandchild.cer", gc_der)
    build_manifest(
        repo / "target/target.mft",
        number=1,
        files=[
            ("target.crl", target_crl),
            ("target.roa", target_roa),
            ("target.asa", target_aspa),
            ("router.cer", router_cer),
            ("grandchild.cer", gc_der),
        ],
        issuer_name=primary_target_name,
        issuer_key=target_key,
        mft_uri=f"{target_uri}target.mft",
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=primary_ca_uri,
        work=work,
        ee_key=keys.ee_key,
        ee_subject=target_manifest_ee_subject,
    )

    # Intermediate parents: issue primary_ca.cer and optional alt_ca.cer.
    parents = {
        "aa": (aa_name, aa_key, aa_uri, repo / "aa_parent", f"{root_uri}aa_parent.cer", "aa_parent.crl", "aa_parent.mft"),
        "zz": (zz_name, zz_key, zz_uri, repo / "zz_parent", f"{root_uri}zz_parent.cer", "zz_parent.crl", "zz_parent.mft"),
    }
    primary_slot = "zz" if order == "alt_first" else "aa"
    alt_slot = "aa" if order == "alt_first" else "zz"

    for slot, (p_name, p_key, p_uri, p_dir, p_cer_uri, p_crl_name, p_mft_name) in parents.items():
        p_crl = g.make_crl(p_name, p_key, 1).public_bytes(Encoding.DER)
        g.write(p_dir / p_crl_name, p_crl)
        files = [(p_crl_name, p_crl)]
        if slot == primary_slot:
            cert = g.sign_cert(
                primary_target_name,
                p_name,
                target_key.public_key(),
                p_key,
                0x19400020,
                True,
                target_key,
                p_key,
                ip_ext=g.ip_resources([PRIMARY_PREFIX]),
                as_ext=g.as_resources([PRIMARY_ASN]),
                ca_repository=target_uri,
                manifest_uri=f"{target_uri}target.mft",
                notify_uri=target_notify,
                crl_uri=f"{p_uri}{p_crl_name}",
                ca_issuer_uri=p_cer_uri,
            )
            der = cert.public_bytes(Encoding.DER)
            g.write(p_dir / "primary_ca.cer", der)
            files.append(("primary_ca.cer", der))
        elif slot == alt_slot and mode != "baseline":
            alt_subj = alt_subject_name if mode == "scenario_a" else primary_target_name
            alt_ip = g.ip_resources([PRIMARY_PREFIX] if mode == "scenario_a" else [ALT_PREFIX])
            alt_as = g.as_resources([PRIMARY_ASN] if mode == "scenario_a" else [ALT_ASN])
            cert = g.sign_cert(
                alt_subj,
                p_name,
                target_key.public_key(),
                p_key,
                0x19400021,
                True,
                target_key,
                p_key,
                ip_ext=alt_ip,
                as_ext=alt_as,
                ca_repository=target_uri,
                manifest_uri=f"{target_uri}target.mft",
                notify_uri=target_notify,
                crl_uri=f"{p_uri}{p_crl_name}",
                ca_issuer_uri=p_cer_uri,
            )
            der = cert.public_bytes(Encoding.DER)
            g.write(p_dir / "alt_ca.cer", der)
            files.append(("alt_ca.cer", der))
        build_manifest(
            p_dir / p_mft_name,
            number=1,
            files=files,
            issuer_name=p_name,
            issuer_key=p_key,
            mft_uri=f"{p_uri}{p_mft_name}",
            crl_uri=f"{p_uri}{p_crl_name}",
            ca_issuer_uri=p_cer_uri,
            work=work,
            ee_key=keys.ee_key,
        )

    if http_base:
        main_objs = collect_repo_objects(repo, rsync_base, exclude_dirs={"target"})
        target_objs = collect_repo_objects(repo / "target", target_uri)
        write_rrdp_endpoint(http, "rrdp-main", http_base, main_objs, serial=1)
        write_rrdp_endpoint(http, "rrdp-target", http_base, target_objs, serial=1)

    return {
        "tal": str(out_dir / "anchor.tal"),
        "ta": str(out_dir / "ta.cer"),
        "repo": str(repo),
        "http": str(http) if http_base else None,
        "grandchild_ski_hex": x509.SubjectKeyIdentifier.from_public_key(gc_key.public_key()).digest.hex(),
    }


def build_p05_cached_and_fresh(
    out_dir: Path,
    *,
    keys: SharedKeys,
    work: Path,
    rsync_base: str,
) -> dict:
    """Build P05 (Round 1 clean + Round 2 aa_parent failed / target v2 fresh)."""
    r1 = out_dir / "round1/repository"
    r2 = out_dir / "round2/repository"
    for sub in ("root", "aa_parent", "zz_parent", "target", "cached_only"):
        (r1 / sub).mkdir(parents=True, exist_ok=True)

    root_key = keys.get("p05_root")
    aa_key = keys.get("p05_aa")
    zz_key = keys.get("p05_zz")
    target_key = keys.get("p05_target")
    co_key = keys.get("p05_cached_only")

    root_name = x509.Name([g.common_name("P05 Root CA")])
    aa_name = x509.Name([g.common_name("P05 AA Parent")])
    zz_name = x509.Name([g.common_name("P05 ZZ Parent")])
    target_name = x509.Name([g.common_name("P05 Target CA")])
    co_name = x509.Name([g.common_name("P05 Cached Only CA")])

    root_uri = f"{rsync_base}root/"
    aa_uri = f"{rsync_base}aa_parent/"
    zz_uri = f"{rsync_base}zz_parent/"
    target_uri = f"{rsync_base}target/"
    co_uri = f"{rsync_base}cached_only/"

    ta_cert = g.sign_cert(
        root_name,
        root_name,
        root_key.public_key(),
        root_key,
        0x19450001,
        True,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, EXTRA_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=root_uri,
        manifest_uri=f"{root_uri}root.mft",
    )
    g.write(out_dir / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(r1 / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(out_dir / "anchor.tal", make_tal([f"{rsync_base}ta.cer"], root_key))

    aa_cert = g.sign_cert(
        aa_name,
        root_name,
        aa_key.public_key(),
        root_key,
        0x19450002,
        True,
        aa_key,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, EXTRA_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=aa_uri,
        manifest_uri=f"{aa_uri}aa_parent.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    )
    zz_cert = g.sign_cert(
        zz_name,
        root_name,
        zz_key.public_key(),
        root_key,
        0x19450003,
        True,
        zz_key,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=zz_uri,
        manifest_uri=f"{zz_uri}zz_parent.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    )
    g.write(r1 / "root/aa_parent.cer", aa_cert.public_bytes(Encoding.DER))
    g.write(r1 / "root/zz_parent.cer", zz_cert.public_bytes(Encoding.DER))
    root_crl = g.make_crl(root_name, root_key, 1).public_bytes(Encoding.DER)
    g.write(r1 / "root/root.crl", root_crl)
    build_manifest(
        r1 / "root/root.mft",
        number=1,
        files=[
            ("root.crl", root_crl),
            ("aa_parent.cer", (r1 / "root/aa_parent.cer").read_bytes()),
            ("zz_parent.cer", (r1 / "root/zz_parent.cer").read_bytes()),
        ],
        issuer_name=root_name,
        issuer_key=root_key,
        mft_uri=f"{root_uri}root.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # aa_parent issues target_a.cer and cached_only.cer.
    aa_crl = g.make_crl(aa_name, aa_key, 1).public_bytes(Encoding.DER)
    g.write(r1 / "aa_parent/aa_parent.crl", aa_crl)
    target_a_cer = g.sign_cert(
        target_name,
        aa_name,
        target_key.public_key(),
        aa_key,
        0x19450010,
        True,
        target_key,
        aa_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=target_uri,
        manifest_uri=f"{target_uri}target.mft",
        crl_uri=f"{aa_uri}aa_parent.crl",
        ca_issuer_uri=f"{root_uri}aa_parent.cer",
    ).public_bytes(Encoding.DER)
    co_cer = g.sign_cert(
        co_name,
        aa_name,
        co_key.public_key(),
        aa_key,
        0x19450011,
        True,
        co_key,
        aa_key,
        ip_ext=g.ip_resources([EXTRA_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=co_uri,
        manifest_uri=f"{co_uri}cached_only.mft",
        crl_uri=f"{aa_uri}aa_parent.crl",
        ca_issuer_uri=f"{root_uri}aa_parent.cer",
    ).public_bytes(Encoding.DER)
    g.write(r1 / "aa_parent/target_a.cer", target_a_cer)
    g.write(r1 / "aa_parent/cached_only.cer", co_cer)
    build_manifest(
        r1 / "aa_parent/aa_parent.mft",
        number=1,
        files=[("aa_parent.crl", aa_crl), ("target_a.cer", target_a_cer), ("cached_only.cer", co_cer)],
        issuer_name=aa_name,
        issuer_key=aa_key,
        mft_uri=f"{aa_uri}aa_parent.mft",
        crl_uri=f"{aa_uri}aa_parent.crl",
        ca_issuer_uri=f"{root_uri}aa_parent.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # zz_parent issues target_b.cer.
    zz_crl = g.make_crl(zz_name, zz_key, 1).public_bytes(Encoding.DER)
    g.write(r1 / "zz_parent/zz_parent.crl", zz_crl)
    target_b_cer = g.sign_cert(
        target_name,
        zz_name,
        target_key.public_key(),
        zz_key,
        0x19450012,
        True,
        target_key,
        zz_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=target_uri,
        manifest_uri=f"{target_uri}target.mft",
        crl_uri=f"{zz_uri}zz_parent.crl",
        ca_issuer_uri=f"{root_uri}zz_parent.cer",
    ).public_bytes(Encoding.DER)
    g.write(r1 / "zz_parent/target_b.cer", target_b_cer)
    build_manifest(
        r1 / "zz_parent/zz_parent.mft",
        number=1,
        files=[("zz_parent.crl", zz_crl), ("target_b.cer", target_b_cer)],
        issuer_name=zz_name,
        issuer_key=zz_key,
        mft_uri=f"{zz_uri}zz_parent.mft",
        crl_uri=f"{zz_uri}zz_parent.crl",
        ca_issuer_uri=f"{root_uri}zz_parent.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # cached_only publication point.
    co_crl = g.make_crl(co_name, co_key, 1).public_bytes(Encoding.DER)
    g.write(r1 / "cached_only/cached_only.crl", co_crl)
    co_roa = build_roa(
        r1 / "cached_only/cached_only.roa",
        asn=PRIMARY_ASN,
        prefix=EXTRA_PREFIX,
        max_length=24,
        issuer_name=co_name,
        issuer_key=co_key,
        signed_object_uri=f"{co_uri}cached_only.roa",
        crl_uri=f"{co_uri}cached_only.crl",
        ca_issuer_uri=f"{aa_uri}cached_only.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        r1 / "cached_only/cached_only.mft",
        number=1,
        files=[("cached_only.crl", co_crl), ("cached_only.roa", co_roa)],
        issuer_name=co_name,
        issuer_key=co_key,
        mft_uri=f"{co_uri}cached_only.mft",
        crl_uri=f"{co_uri}cached_only.crl",
        ca_issuer_uri=f"{aa_uri}cached_only.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # target publication point v1.
    target_crl = g.make_crl(target_name, target_key, 1).public_bytes(Encoding.DER)
    g.write(r1 / "target/target.crl", target_crl)
    roa_v1 = build_roa(
        r1 / "target/target_v1.roa",
        asn=PRIMARY_ASN,
        prefix=PRIMARY_PREFIX,
        max_length=24,
        issuer_name=target_name,
        issuer_key=target_key,
        signed_object_uri=f"{target_uri}target_v1.roa",
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=f"{zz_uri}target_b.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        r1 / "target/target.mft",
        number=1,
        files=[("target.crl", target_crl), ("target_v1.roa", roa_v1)],
        issuer_name=target_name,
        issuer_key=target_key,
        mft_uri=f"{target_uri}target.mft",
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=f"{zz_uri}target_b.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Round 2: corrupt aa_parent.mft, remove cached_only dir, advance target to v2.
    shutil.copytree(r1, r2)
    (r2 / "aa_parent/aa_parent.mft").write_bytes(b"corrupted parent manifest for failed-fetch")
    shutil.rmtree(r2 / "cached_only")
    roa_v2 = build_roa(
        r2 / "target/target_v2.roa",
        asn=PRIMARY_ASN,
        prefix=GRANDCHILD_PREFIX,
        max_length=25,
        issuer_name=target_name,
        issuer_key=target_key,
        signed_object_uri=f"{target_uri}target_v2.roa",
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=f"{zz_uri}target_b.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        r2 / "target/target.mft",
        number=2,
        files=[("target.crl", target_crl), ("target_v1.roa", roa_v1), ("target_v2.roa", roa_v2)],
        issuer_name=target_name,
        issuer_key=target_key,
        mft_uri=f"{target_uri}target.mft",
        crl_uri=f"{target_uri}target.crl",
        ca_issuer_uri=f"{zz_uri}target_b.cer",
        work=work,
        stamp_offset=20,
        ee_key=keys.ee_key,
    )

    return {
        "tal": str(out_dir / "anchor.tal"),
        "ta": str(out_dir / "ta.cer"),
        "repo_round1": str(r1),
        "repo_round2": str(r2),
    }


def build_p06_cycles(
    out_dir: Path,
    *,
    keys: SharedKeys,
    work: Path,
    rsync_base: str,
    http_base: str | None,
) -> dict:
    """Build P06: CA_A -> CA_B -> CA_A / CA_A_reissued cycles plus healthy sibling."""
    repo = out_dir / "repository"
    http = out_dir / "http"
    for sub in ("root", "ca_a", "ca_b", "healthy"):
        (repo / sub).mkdir(parents=True, exist_ok=True)
    notify = f"{http_base}/rrdp-p06/notification.xml" if http_base else None

    root_key = keys.get("p06_root")
    ca_a_key = keys.get("p06_a")
    ca_b_key = keys.get("p06_b")
    healthy_key = keys.get("p06_healthy")

    root_name = x509.Name([g.common_name("P06 Root CA")])
    ca_a_name = x509.Name([g.common_name("P06 Cycle CA A")])
    ca_b_name = x509.Name([g.common_name("P06 Cycle CA B")])
    healthy_name = x509.Name([g.common_name("P06 Healthy Sibling CA")])

    root_uri = f"{rsync_base}root/"
    a_uri = f"{rsync_base}ca_a/"
    b_uri = f"{rsync_base}ca_b/"
    h_uri = f"{rsync_base}healthy/"

    ta_cert = g.sign_cert(
        root_name,
        root_name,
        root_key.public_key(),
        root_key,
        0x19460001,
        True,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, ALT_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN, ALT_ASN]),
        ca_repository=root_uri,
        manifest_uri=f"{root_uri}root.mft",
        notify_uri=notify,
    )
    g.write(out_dir / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(repo / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(out_dir / "anchor.tal", make_tal([f"{rsync_base}ta.cer"], root_key))

    ca_a_cer = g.sign_cert(
        ca_a_name,
        root_name,
        ca_a_key.public_key(),
        root_key,
        0x19460002,
        True,
        ca_a_key,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=a_uri,
        manifest_uri=f"{a_uri}ca_a.mft",
        notify_uri=notify,
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    ).public_bytes(Encoding.DER)
    healthy_cer = g.sign_cert(
        healthy_name,
        root_name,
        healthy_key.public_key(),
        root_key,
        0x19460003,
        True,
        healthy_key,
        root_key,
        ip_ext=g.ip_resources([ALT_PREFIX]),
        as_ext=g.as_resources([ALT_ASN]),
        ca_repository=h_uri,
        manifest_uri=f"{h_uri}healthy.mft",
        notify_uri=notify,
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    ).public_bytes(Encoding.DER)
    root_crl = g.make_crl(root_name, root_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "root/root.crl", root_crl)
    g.write(repo / "root/ca_a.cer", ca_a_cer)
    g.write(repo / "root/healthy.cer", healthy_cer)
    build_manifest(
        repo / "root/root.mft",
        number=1,
        files=[("root.crl", root_crl), ("ca_a.cer", ca_a_cer), ("healthy.cer", healthy_cer)],
        issuer_name=root_name,
        issuer_key=root_key,
        mft_uri=f"{root_uri}root.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # CA_A publishes a valid ROA and CA_B.
    a_crl = g.make_crl(ca_a_name, ca_a_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "ca_a/ca_a.crl", a_crl)
    a_roa = build_roa(
        repo / "ca_a/ca_a.roa",
        asn=PRIMARY_ASN,
        prefix=GRANDCHILD_PREFIX,
        max_length=25,
        issuer_name=ca_a_name,
        issuer_key=ca_a_key,
        signed_object_uri=f"{a_uri}ca_a.roa",
        crl_uri=f"{a_uri}ca_a.crl",
        ca_issuer_uri=f"{root_uri}ca_a.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    ca_b_cer = g.sign_cert(
        ca_b_name,
        ca_a_name,
        ca_b_key.public_key(),
        ca_a_key,
        0x19460010,
        True,
        ca_b_key,
        ca_a_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=b_uri,
        manifest_uri=f"{b_uri}ca_b.mft",
        notify_uri=notify,
        crl_uri=f"{a_uri}ca_a.crl",
        ca_issuer_uri=f"{root_uri}ca_a.cer",
    ).public_bytes(Encoding.DER)
    g.write(repo / "ca_a/ca_b.cer", ca_b_cer)
    build_manifest(
        repo / "ca_a/ca_a.mft",
        number=1,
        files=[("ca_a.crl", a_crl), ("ca_a.roa", a_roa), ("ca_b.cer", ca_b_cer)],
        issuer_name=ca_a_name,
        issuer_key=ca_a_key,
        mft_uri=f"{a_uri}ca_a.mft",
        crl_uri=f"{a_uri}ca_a.crl",
        ca_issuer_uri=f"{root_uri}ca_a.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # CA_B publishes two back-edges pointing to CA_A's manifest URI (direct
    # back-edge and reissued back-edge with distinct serial/key) plus self-edge.
    b_crl = g.make_crl(ca_b_name, ca_b_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "ca_b/ca_b.crl", b_crl)
    back_a_cer = g.sign_cert(
        ca_a_name,
        ca_b_name,
        ca_a_key.public_key(),
        ca_b_key,
        0x19460020,
        True,
        ca_a_key,
        ca_b_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=a_uri,
        manifest_uri=f"{a_uri}ca_a.mft",
        notify_uri=notify,
        crl_uri=f"{b_uri}ca_b.crl",
        ca_issuer_uri=f"{a_uri}ca_b.cer",
    ).public_bytes(Encoding.DER)
    reissued_a_cer = g.sign_cert(
        x509.Name([g.common_name("P06 Reissued CA A")]),
        ca_b_name,
        ca_a_key.public_key(),
        ca_b_key,
        0x19460021,
        True,
        ca_a_key,
        ca_b_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=a_uri,
        manifest_uri=f"{a_uri}ca_a.mft",
        notify_uri=notify,
        crl_uri=f"{b_uri}ca_b.crl",
        ca_issuer_uri=f"{a_uri}ca_b.cer",
    ).public_bytes(Encoding.DER)
    g.write(repo / "ca_b/back_a.cer", back_a_cer)
    g.write(repo / "ca_b/reissued_a.cer", reissued_a_cer)
    build_manifest(
        repo / "ca_b/ca_b.mft",
        number=1,
        files=[("ca_b.crl", b_crl), ("back_a.cer", back_a_cer), ("reissued_a.cer", reissued_a_cer)],
        issuer_name=ca_b_name,
        issuer_key=ca_b_key,
        mft_uri=f"{b_uri}ca_b.mft",
        crl_uri=f"{b_uri}ca_b.crl",
        ca_issuer_uri=f"{a_uri}ca_b.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Healthy sibling CA.
    h_crl = g.make_crl(healthy_name, healthy_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "healthy/healthy.crl", h_crl)
    h_roa = build_roa(
        repo / "healthy/healthy.roa",
        asn=ALT_ASN,
        prefix=ALT_PREFIX,
        max_length=24,
        issuer_name=healthy_name,
        issuer_key=healthy_key,
        signed_object_uri=f"{h_uri}healthy.roa",
        crl_uri=f"{h_uri}healthy.crl",
        ca_issuer_uri=f"{root_uri}healthy.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    h_aspa = build_aspa(
        repo / "healthy/healthy.asa",
        customer_asn=ALT_ASN,
        providers=[64501],
        issuer_name=healthy_name,
        issuer_key=healthy_key,
        signed_object_uri=f"{h_uri}healthy.asa",
        crl_uri=f"{h_uri}healthy.crl",
        ca_issuer_uri=f"{root_uri}healthy.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        repo / "healthy/healthy.mft",
        number=1,
        files=[("healthy.crl", h_crl), ("healthy.roa", h_roa), ("healthy.asa", h_aspa)],
        issuer_name=healthy_name,
        issuer_key=healthy_key,
        mft_uri=f"{h_uri}healthy.mft",
        crl_uri=f"{h_uri}healthy.crl",
        ca_issuer_uri=f"{root_uri}healthy.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    if http_base:
        write_rrdp_endpoint(http, "rrdp-p06", http_base, collect_repo_objects(repo, rsync_base), serial=1)

    return {
        "tal": str(out_dir / "anchor.tal"),
        "ta": str(out_dir / "ta.cer"),
        "repo": str(repo),
        "http": str(http) if http_base else None,
    }


def build_p07_diamond(
    out_dir: Path,
    *,
    keys: SharedKeys,
    work: Path,
    rsync_base: str,
) -> dict:
    """Build P07a: 12-level inherit resource-splitting diamond DAG + healthy sibling."""
    repo = out_dir / "repository"
    (repo / "root").mkdir(parents=True, exist_ok=True)
    (repo / "healthy").mkdir(parents=True, exist_ok=True)
    for level in range(1, 13):
        (repo / f"lvl_{level:02d}").mkdir(parents=True, exist_ok=True)

    root_key = keys.get("p07d_root")
    healthy_key = keys.get("p07d_healthy")
    lvl_keys = {level: keys.get(f"p07d_lvl_{level:02d}") for level in range(1, 13)}

    root_name = x509.Name([g.common_name("P07 Diamond Root")])
    healthy_name = x509.Name([g.common_name("P07 Diamond Healthy")])
    lvl_names = {level: x509.Name([g.common_name(f"P07 Level {level:02d}")]) for level in range(1, 13)}

    root_uri = f"{rsync_base}root/"
    h_uri = f"{rsync_base}healthy/"

    ta_cert = g.sign_cert(
        root_name,
        root_name,
        root_key.public_key(),
        root_key,
        0x19470001,
        True,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, ALT_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN, ALT_ASN]),
        ca_repository=root_uri,
        manifest_uri=f"{root_uri}root.mft",
    )
    g.write(out_dir / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(repo / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(out_dir / "anchor.tal", make_tal([f"{rsync_base}ta.cer"], root_key))

    root_crl = g.make_crl(root_name, root_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "root/root.crl", root_crl)
    root_files = [("root.crl", root_crl)]

    # Healthy independent sibling under Root.
    h_cer = g.sign_cert(
        healthy_name,
        root_name,
        healthy_key.public_key(),
        root_key,
        0x19470002,
        True,
        healthy_key,
        root_key,
        ip_ext=g.ip_resources([ALT_PREFIX]),
        as_ext=g.as_resources([ALT_ASN]),
        ca_repository=h_uri,
        manifest_uri=f"{h_uri}healthy.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    ).public_bytes(Encoding.DER)
    g.write(repo / "root/healthy.cer", h_cer)
    root_files.append(("healthy.cer", h_cer))

    # 10 distinct /28 delegations from Root into lvl_01 so lvl_02 sees 10
    # distinct effective resource sets at the exact same cert slot (cap = 8).
    lvl1_uri = f"{rsync_base}lvl_01/"
    for idx in range(10):
        subnet = ipaddress.ip_network(f"203.0.113.{idx * 16}/28")
        cert = g.sign_cert(
            lvl_names[1],
            root_name,
            lvl_keys[1].public_key(),
            root_key,
            0x19470100 + idx,
            True,
            lvl_keys[1],
            root_key,
            ip_ext=g.ip_resources([subnet]),
            as_ext=g.as_resources([PRIMARY_ASN]),
            ca_repository=lvl1_uri,
            manifest_uri=f"{lvl1_uri}lvl_01.mft",
            crl_uri=f"{root_uri}root.crl",
            ca_issuer_uri=f"{rsync_base}ta.cer",
        ).public_bytes(Encoding.DER)
        fname = f"split_{idx:02d}.cer"
        g.write(repo / "root" / fname, cert)
        root_files.append((fname, cert))

    build_manifest(
        repo / "root/root.mft",
        number=1,
        files=root_files,
        issuer_name=root_name,
        issuer_key=root_key,
        mft_uri=f"{root_uri}root.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Levels 1..11: each publishes two inherit child certs (left.cer, right.cer)
    # pointing to lvl_{k+1}, forming a 12-level diamond DAG.
    def sign_diamond_child(
        subject: x509.Name,
        issuer: x509.Name,
        pub_key,
        signing_key: rsa.RSAPrivateKey,
        serial: int,
        ski_key: rsa.RSAPrivateKey,
        aki_key: rsa.RSAPrivateKey,
        ca_repo: str,
        mft_uri: str,
        crl_uri: str,
        aia_uris: list[str],
    ) -> bytes:
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(pub_key)
            .serial_number(serial)
            .not_valid_before(g.VALID_FROM)
            .not_valid_after(g.VALID_TO)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ski_key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(aki_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.CertificatePolicies([x509.PolicyInformation(g.OID_POLICY_IP_AS, None)]),
                critical=True,
            )
            .add_extension(
                x509.CRLDistributionPoints(
                    [DistributionPoint([UniformResourceIdentifier(crl_uri)], None, None, None)]
                ),
                critical=False,
            )
            .add_extension(
                AuthorityInformationAccess(
                    [
                        AccessDescription(AuthorityInformationAccessOID.CA_ISSUERS, UniformResourceIdentifier(u))
                        for u in aia_uris
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(
                    g.OID_SIA,
                    g.sia([(g.SIA_CA_REPOSITORY, ca_repo), (g.SIA_RPKI_MANIFEST, mft_uri)]),
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(
                    g.OID_RESOURCES_IP,
                    g.seq(g.seq(g.octet(b"\x00\x01"), g.tlv(0x05, b""))),
                ),
                critical=True,
            )
            .add_extension(
                x509.UnrecognizedExtension(g.OID_RESOURCES_AS, g.as_resources(None)),
                critical=True,
            )
        )
        return builder.sign(signing_key, hashes.SHA256()).public_bytes(Encoding.DER)

    for level in range(1, 13):
        l_dir = repo / f"lvl_{level:02d}"
        l_uri = f"{rsync_base}lvl_{level:02d}/"
        l_crl_name = f"lvl_{level:02d}.crl"
        l_mft_name = f"lvl_{level:02d}.mft"
        l_crl = g.make_crl(lvl_names[level], lvl_keys[level], 1).public_bytes(Encoding.DER)
        g.write(l_dir / l_crl_name, l_crl)
        issuer_ca_uri = (
            f"{root_uri}split_00.cer" if level == 1 else f"{rsync_base}lvl_{level - 1:02d}/left.cer"
        )
        aia_uris = (
            [f"{root_uri}split_{idx:02d}.cer" for idx in range(10)]
            if level == 1
            else [
                f"{rsync_base}lvl_{level - 1:02d}/left.cer",
                f"{rsync_base}lvl_{level - 1:02d}/right.cer",
            ]
        )
        files = [(l_crl_name, l_crl)]
        if level < 12:
            nxt = level + 1
            nxt_uri = f"{rsync_base}lvl_{nxt:02d}/"
            for branch_idx, side in enumerate(("left.cer", "right.cer")):
                child_der = sign_diamond_child(
                    lvl_names[nxt],
                    lvl_names[level],
                    lvl_keys[nxt].public_key(),
                    lvl_keys[level],
                    0x19471000 + level * 16 + branch_idx,
                    lvl_keys[nxt],
                    lvl_keys[level],
                    nxt_uri,
                    f"{nxt_uri}lvl_{nxt:02d}.mft",
                    f"{l_uri}{l_crl_name}",
                    aia_uris,
                )
                g.write(l_dir / side, child_der)
                files.append((side, child_der))
        build_manifest(
            l_dir / l_mft_name,
            number=1,
            files=files,
            issuer_name=lvl_names[level],
            issuer_key=lvl_keys[level],
            mft_uri=f"{l_uri}{l_mft_name}",
            crl_uri=f"{l_uri}{l_crl_name}",
            ca_issuer_uri=issuer_ca_uri,
            work=work,
            ee_key=keys.ee_key,
        )

    # Healthy sibling publishes a valid ROA.
    h_crl = g.make_crl(healthy_name, healthy_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "healthy/healthy.crl", h_crl)
    h_roa = build_roa(
        repo / "healthy/healthy.roa",
        asn=ALT_ASN,
        prefix=ALT_PREFIX,
        max_length=24,
        issuer_name=healthy_name,
        issuer_key=healthy_key,
        signed_object_uri=f"{h_uri}healthy.roa",
        crl_uri=f"{h_uri}healthy.crl",
        ca_issuer_uri=f"{root_uri}healthy.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        repo / "healthy/healthy.mft",
        number=1,
        files=[("healthy.crl", h_crl), ("healthy.roa", h_roa)],
        issuer_name=healthy_name,
        issuer_key=healthy_key,
        mft_uri=f"{h_uri}healthy.mft",
        crl_uri=f"{h_uri}healthy.crl",
        ca_issuer_uri=f"{root_uri}healthy.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    return {"tal": str(out_dir / "anchor.tal"), "ta": str(out_dir / "ta.cer"), "repo": str(repo)}


def build_p07_fanout(
    out_dir: Path,
    *,
    keys: SharedKeys,
    work: Path,
    rsync_base: str,
) -> dict:
    """Build P07b: 30 children from one parent to shared_target.mft + healthy parent."""
    repo = out_dir / "repository"
    for sub in ("root", "noisy_parent", "healthy_parent", "shared_target"):
        (repo / sub).mkdir(parents=True, exist_ok=True)

    root_key = keys.get("p07f_root")
    noisy_key = keys.get("p07f_noisy")
    healthy_key = keys.get("p07f_healthy")
    target_key = keys.get("p07f_target")

    root_name = x509.Name([g.common_name("P07 Fanout Root")])
    noisy_name = x509.Name([g.common_name("P07 Noisy Parent")])
    healthy_name = x509.Name([g.common_name("P07 Healthy Parent")])
    target_name = x509.Name([g.common_name("P07 Shared Target")])

    root_uri = f"{rsync_base}root/"
    noisy_uri = f"{rsync_base}noisy_parent/"
    healthy_uri = f"{rsync_base}healthy_parent/"
    target_uri = f"{rsync_base}shared_target/"

    ta_cert = g.sign_cert(
        root_name,
        root_name,
        root_key.public_key(),
        root_key,
        0x19480001,
        True,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX, ALT_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN, ALT_ASN]),
        ca_repository=root_uri,
        manifest_uri=f"{root_uri}root.mft",
    )
    g.write(out_dir / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(repo / "ta.cer", ta_cert.public_bytes(Encoding.DER))
    g.write(out_dir / "anchor.tal", make_tal([f"{rsync_base}ta.cer"], root_key))

    noisy_cer = g.sign_cert(
        noisy_name,
        root_name,
        noisy_key.public_key(),
        root_key,
        0x19480002,
        True,
        noisy_key,
        root_key,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=noisy_uri,
        manifest_uri=f"{noisy_uri}noisy_parent.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    ).public_bytes(Encoding.DER)
    healthy_cer = g.sign_cert(
        healthy_name,
        root_name,
        healthy_key.public_key(),
        root_key,
        0x19480003,
        True,
        healthy_key,
        root_key,
        ip_ext=g.ip_resources([ALT_PREFIX]),
        as_ext=g.as_resources([ALT_ASN]),
        ca_repository=healthy_uri,
        manifest_uri=f"{healthy_uri}healthy_parent.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
    ).public_bytes(Encoding.DER)
    root_crl = g.make_crl(root_name, root_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "root/root.crl", root_crl)
    g.write(repo / "root/noisy_parent.cer", noisy_cer)
    g.write(repo / "root/healthy_parent.cer", healthy_cer)
    build_manifest(
        repo / "root/root.mft",
        number=1,
        files=[("root.crl", root_crl), ("noisy_parent.cer", noisy_cer), ("healthy_parent.cer", healthy_cer)],
        issuer_name=root_name,
        issuer_key=root_key,
        mft_uri=f"{root_uri}root.mft",
        crl_uri=f"{root_uri}root.crl",
        ca_issuer_uri=f"{rsync_base}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Noisy parent publishes 30 distinct child certs pointing to shared_target.mft.
    noisy_crl = g.make_crl(noisy_name, noisy_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "noisy_parent/noisy_parent.crl", noisy_crl)
    noisy_files = [("noisy_parent.crl", noisy_crl)]
    for idx in range(30):
        der = g.sign_cert(
            target_name,
            noisy_name,
            target_key.public_key(),
            noisy_key,
            0x19480100 + idx,
            True,
            target_key,
            noisy_key,
            ip_ext=g.ip_resources([PRIMARY_PREFIX]),
            as_ext=g.as_resources([PRIMARY_ASN]),
            ca_repository=target_uri,
            manifest_uri=f"{target_uri}shared_target.mft",
            crl_uri=f"{noisy_uri}noisy_parent.crl",
            ca_issuer_uri=f"{root_uri}noisy_parent.cer",
        ).public_bytes(Encoding.DER)
        fname = f"fan_{idx:02d}.cer"
        g.write(repo / "noisy_parent" / fname, der)
        noisy_files.append((fname, der))
    build_manifest(
        repo / "noisy_parent/noisy_parent.mft",
        number=1,
        files=noisy_files,
        issuer_name=noisy_name,
        issuer_key=noisy_key,
        mft_uri=f"{noisy_uri}noisy_parent.mft",
        crl_uri=f"{noisy_uri}noisy_parent.crl",
        ca_issuer_uri=f"{root_uri}noisy_parent.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Independent healthy parent publishes primary_ca.cer pointing to shared_target.mft.
    healthy_crl = g.make_crl(healthy_name, healthy_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "healthy_parent/healthy_parent.crl", healthy_crl)
    primary_cer = g.sign_cert(
        target_name,
        healthy_name,
        target_key.public_key(),
        healthy_key,
        0x19480200,
        True,
        target_key,
        healthy_key,
        ip_ext=g.ip_resources([ALT_PREFIX]),
        as_ext=g.as_resources([ALT_ASN]),
        ca_repository=target_uri,
        manifest_uri=f"{target_uri}shared_target.mft",
        crl_uri=f"{healthy_uri}healthy_parent.crl",
        ca_issuer_uri=f"{root_uri}healthy_parent.cer",
    ).public_bytes(Encoding.DER)
    g.write(repo / "healthy_parent/primary_ca.cer", primary_cer)
    build_manifest(
        repo / "healthy_parent/healthy_parent.mft",
        number=1,
        files=[("healthy_parent.crl", healthy_crl), ("primary_ca.cer", primary_cer)],
        issuer_name=healthy_name,
        issuer_key=healthy_key,
        mft_uri=f"{healthy_uri}healthy_parent.mft",
        crl_uri=f"{healthy_uri}healthy_parent.crl",
        ca_issuer_uri=f"{root_uri}healthy_parent.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    # Shared target publishes a ROA for the healthy parent's prefix.
    target_crl = g.make_crl(target_name, target_key, 1).public_bytes(Encoding.DER)
    g.write(repo / "shared_target/shared_target.crl", target_crl)
    primary_roa = build_roa(
        repo / "shared_target/primary.roa",
        asn=ALT_ASN,
        prefix=ALT_PREFIX,
        max_length=24,
        issuer_name=target_name,
        issuer_key=target_key,
        signed_object_uri=f"{target_uri}primary.roa",
        crl_uri=f"{target_uri}shared_target.crl",
        ca_issuer_uri=f"{healthy_uri}primary_ca.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        repo / "shared_target/shared_target.mft",
        number=1,
        files=[("shared_target.crl", target_crl), ("primary.roa", primary_roa)],
        issuer_name=target_name,
        issuer_key=target_key,
        mft_uri=f"{target_uri}shared_target.mft",
        crl_uri=f"{target_uri}shared_target.crl",
        ca_issuer_uri=f"{healthy_uri}primary_ca.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    return {"tal": str(out_dir / "anchor.tal"), "ta": str(out_dir / "ta.cer"), "repo": str(repo)}


def build_p08_cross_ta(
    out_dir: Path,
    *,
    keys: SharedKeys,
    work: Path,
    rsync_base: str,
    http_base: str | None,
) -> dict:
    """Build P08a (dual-root depth==0 shared URI + TAK + constraints) & P08b (cross-TA child shared URI)."""
    # --- P08a: Dual-root depth == 0 same manifest URI ---
    p08a_dir = out_dir / "dual_root"
    repo_a = p08a_dir / "repository"
    http_a = p08a_dir / "http"
    (repo_a / "a").mkdir(parents=True, exist_ok=True)
    (repo_a / "b").mkdir(parents=True, exist_ok=True)
    notify_a = f"{http_base}/rrdp-p08a/notification.xml" if http_base else None

    key_a = keys.get("p08a_a")
    key_b = keys.get("p08a_b")
    name_a = x509.Name([g.common_name("P08A Root A")])
    name_b = x509.Name([g.common_name("P08A Root B")])
    uri_a = f"{rsync_base}a/"
    uri_b = f"{rsync_base}b/"

    ta_a = g.sign_cert(
        name_a,
        name_a,
        key_a.public_key(),
        key_a,
        0x19490001,
        True,
        key_a,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=uri_a,
        manifest_uri=f"{uri_a}root.mft",
        notify_uri=notify_a,
    ).public_bytes(Encoding.DER)
    ta_b = g.sign_cert(
        name_b,
        name_b,
        key_b.public_key(),
        key_b,
        0x19490002,
        True,
        key_b,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=uri_b,
        manifest_uri=f"{uri_b}root.mft",
        notify_uri=notify_a,
    ).public_bytes(Encoding.DER)
    g.write(repo_a / "a/ta.cer", ta_a)
    g.write(repo_a / "b/ta.cer", ta_b)
    g.write(p08a_dir / "ta.cer", ta_a)
    tal_bytes = make_tal([f"{uri_a}ta.cer"], key_a)
    g.write(p08a_dir / "tal_alpha.tal", tal_bytes)
    g.write(p08a_dir / "tal_beta.tal", tal_bytes)
    (p08a_dir / "tal_alpha.constraints").write_text("allow 0.0.0.0/0\ndeny 203.0.113.0/24\n", encoding="utf-8")

    crl_a = g.make_crl(name_a, key_a, 1).public_bytes(Encoding.DER)
    g.write(repo_a / "a/root.crl", crl_a)
    roa_a = build_roa(
        repo_a / "a/valid.roa",
        asn=PRIMARY_ASN,
        prefix=PRIMARY_PREFIX,
        max_length=24,
        issuer_name=name_a,
        issuer_key=key_a,
        signed_object_uri=f"{uri_a}valid.roa",
        crl_uri=f"{uri_a}root.crl",
        ca_issuer_uri=f"{uri_a}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    tak_a = build_tak(
        repo_a / "a/root.tak",
        current_key=key_a,
        current_uri=f"{uri_a}ta.cer",
        successor_key=key_b,
        successor_uri=f"{uri_b}ta.cer",
        issuer_name=name_a,
        issuer_key=key_a,
        signed_object_uri=f"{uri_a}root.tak",
        crl_uri=f"{uri_a}root.crl",
        ca_issuer_uri=f"{uri_a}ta.cer",
        work=work,
    )
    build_manifest(
        repo_a / "a/root.mft",
        number=1,
        files=[("root.crl", crl_a), ("valid.roa", roa_a), ("root.tak", tak_a)],
        issuer_name=name_a,
        issuer_key=key_a,
        mft_uri=f"{uri_a}root.mft",
        crl_uri=f"{uri_a}root.crl",
        ca_issuer_uri=f"{uri_a}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    crl_b = g.make_crl(name_b, key_b, 1).public_bytes(Encoding.DER)
    g.write(repo_a / "b/root.crl", crl_b)
    roa_b = build_roa(
        repo_a / "b/valid.roa",
        asn=PRIMARY_ASN,
        prefix=GRANDCHILD_PREFIX,
        max_length=25,
        issuer_name=name_b,
        issuer_key=key_b,
        signed_object_uri=f"{uri_b}valid.roa",
        crl_uri=f"{uri_b}root.crl",
        ca_issuer_uri=f"{uri_b}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    tak_b = build_tak(
        repo_a / "b/root.tak",
        current_key=key_b,
        current_uri=f"{uri_b}ta.cer",
        predecessor_key=key_a,
        predecessor_uri=f"{uri_a}ta.cer",
        issuer_name=name_b,
        issuer_key=key_b,
        signed_object_uri=f"{uri_b}root.tak",
        crl_uri=f"{uri_b}root.crl",
        ca_issuer_uri=f"{uri_b}ta.cer",
        work=work,
    )
    build_manifest(
        repo_a / "b/root.mft",
        number=1,
        files=[("root.crl", crl_b), ("valid.roa", roa_b), ("root.tak", tak_b)],
        issuer_name=name_b,
        issuer_key=key_b,
        mft_uri=f"{uri_b}root.mft",
        crl_uri=f"{uri_b}root.crl",
        ca_issuer_uri=f"{uri_b}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    if http_base:
        write_rrdp_endpoint(http_a, "rrdp-p08a", http_base, collect_repo_objects(repo_a, rsync_base), serial=1)

    # --- P08b: Cross-TA subordinate shared manifest URI ---
    p08b_dir = out_dir / "shared_child"
    repo_b = p08b_dir / "repository"
    http_b = p08b_dir / "http"
    for sub in ("ta_one", "ta_two", "shared"):
        (repo_b / sub).mkdir(parents=True, exist_ok=True)
    notify_b = f"{http_base}/rrdp-p08b/notification.xml" if http_base else None

    k1 = keys.get("p08b_ta1")
    k2 = keys.get("p08b_ta2")
    ks = keys.get("p08b_shared")
    n1 = x509.Name([g.common_name("P08B TA One")])
    n2 = x509.Name([g.common_name("P08B TA Two")])
    ns = x509.Name([g.common_name("P08B Shared Subordinate")])

    u1 = f"{rsync_base}ta_one/"
    u2 = f"{rsync_base}ta_two/"
    us = f"{rsync_base}shared/"

    ta1_der = g.sign_cert(
        n1,
        n1,
        k1.public_key(),
        k1,
        0x19490101,
        True,
        k1,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=u1,
        manifest_uri=f"{u1}root1.mft",
        notify_uri=notify_b,
    ).public_bytes(Encoding.DER)
    ta2_der = g.sign_cert(
        n2,
        n2,
        k2.public_key(),
        k2,
        0x19490102,
        True,
        k2,
        ip_ext=g.ip_resources([ALT_PREFIX]),
        as_ext=g.as_resources([ALT_ASN]),
        ca_repository=u2,
        manifest_uri=f"{u2}root2.mft",
        notify_uri=notify_b,
    ).public_bytes(Encoding.DER)
    g.write(p08b_dir / "ta_one.cer", ta1_der)
    g.write(p08b_dir / "ta_two.cer", ta2_der)
    g.write(repo_b / "ta_one/ta.cer", ta1_der)
    g.write(repo_b / "ta_two/ta.cer", ta2_der)
    g.write(p08b_dir / "tal_one.tal", make_tal([f"{u1}ta.cer"], k1))
    g.write(p08b_dir / "tal_two.tal", make_tal([f"{u2}ta.cer"], k2))

    c1_crl = g.make_crl(n1, k1, 1).public_bytes(Encoding.DER)
    c1_child = g.sign_cert(
        ns,
        n1,
        ks.public_key(),
        k1,
        0x19490110,
        True,
        ks,
        k1,
        ip_ext=g.ip_resources([PRIMARY_PREFIX]),
        as_ext=g.as_resources([PRIMARY_ASN]),
        ca_repository=us,
        manifest_uri=f"{us}shared.mft",
        notify_uri=notify_b,
        crl_uri=f"{u1}root1.crl",
        ca_issuer_uri=f"{u1}ta.cer",
    ).public_bytes(Encoding.DER)
    g.write(repo_b / "ta_one/root1.crl", c1_crl)
    g.write(repo_b / "ta_one/child_one.cer", c1_child)
    build_manifest(
        repo_b / "ta_one/root1.mft",
        number=1,
        files=[("root1.crl", c1_crl), ("child_one.cer", c1_child)],
        issuer_name=n1,
        issuer_key=k1,
        mft_uri=f"{u1}root1.mft",
        crl_uri=f"{u1}root1.crl",
        ca_issuer_uri=f"{u1}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    c2_crl = g.make_crl(n2, k2, 1).public_bytes(Encoding.DER)
    c2_child = g.sign_cert(
        ns,
        n2,
        ks.public_key(),
        k2,
        0x19490111,
        True,
        ks,
        k2,
        ip_ext=g.ip_resources([ALT_PREFIX]),
        as_ext=g.as_resources([ALT_ASN]),
        ca_repository=us,
        manifest_uri=f"{us}shared.mft",
        notify_uri=notify_b,
        crl_uri=f"{u2}root2.crl",
        ca_issuer_uri=f"{u2}ta.cer",
    ).public_bytes(Encoding.DER)
    g.write(repo_b / "ta_two/root2.crl", c2_crl)
    g.write(repo_b / "ta_two/child_two.cer", c2_child)
    build_manifest(
        repo_b / "ta_two/root2.mft",
        number=1,
        files=[("root2.crl", c2_crl), ("child_two.cer", c2_child)],
        issuer_name=n2,
        issuer_key=k2,
        mft_uri=f"{u2}root2.mft",
        crl_uri=f"{u2}root2.crl",
        ca_issuer_uri=f"{u2}ta.cer",
        work=work,
        ee_key=keys.ee_key,
    )

    s_crl = g.make_crl(ns, ks, 1).public_bytes(Encoding.DER)
    g.write(repo_b / "shared/shared.crl", s_crl)
    roa1 = build_roa(
        repo_b / "shared/roa_one.roa",
        asn=PRIMARY_ASN,
        prefix=PRIMARY_PREFIX,
        max_length=24,
        issuer_name=ns,
        issuer_key=ks,
        signed_object_uri=f"{us}roa_one.roa",
        crl_uri=f"{us}shared.crl",
        ca_issuer_uri=f"{u1}child_one.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    roa2 = build_roa(
        repo_b / "shared/roa_two.roa",
        asn=ALT_ASN,
        prefix=ALT_PREFIX,
        max_length=24,
        issuer_name=ns,
        issuer_key=ks,
        signed_object_uri=f"{us}roa_two.roa",
        crl_uri=f"{us}shared.crl",
        ca_issuer_uri=f"{u2}child_two.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    build_manifest(
        repo_b / "shared/shared.mft",
        number=1,
        files=[("shared.crl", s_crl), ("roa_one.roa", roa1), ("roa_two.roa", roa2)],
        issuer_name=ns,
        issuer_key=ks,
        mft_uri=f"{us}shared.mft",
        crl_uri=f"{us}shared.crl",
        ca_issuer_uri=f"{u1}child_one.cer",
        work=work,
        ee_key=keys.ee_key,
    )
    if http_base:
        write_rrdp_endpoint(http_b, "rrdp-p08b", http_base, collect_repo_objects(repo_b, rsync_base), serial=1)

    return {
        "dual_root": {
            "tal_alpha": str(p08a_dir / "tal_alpha.tal"),
            "tal_beta": str(p08a_dir / "tal_beta.tal"),
            "ta": str(p08a_dir / "ta.cer"),
            "constraints_alpha": str(p08a_dir / "tal_alpha.constraints"),
            "repo": str(repo_a),
            "http": str(http_a) if http_base else None,
        },
        "shared_child": {
            "tal_one": str(p08b_dir / "tal_one.tal"),
            "ta_one": str(p08b_dir / "ta_one.cer"),
            "tal_two": str(p08b_dir / "tal_two.tal"),
            "ta_two": str(p08b_dir / "ta_two.cer"),
            "repo": str(repo_b),
            "http": str(http_b) if http_base else None,
        },
    }


def generate_all_fixtures(output_dir: Path, *, http_port: int | None = None) -> dict:
    g.STRICT_NAMES = True
    output_dir.mkdir(parents=True, exist_ok=True)
    rsync_base = "rsync://127.0.0.1:873/custom/"
    http_base = f"https://127.0.0.1:{http_port}" if http_port is not None else None
    keys = SharedKeys()
    with tempfile.TemporaryDirectory(prefix="panda-multipath-work-") as tmp:
        work = Path(tmp)
        scenarios = {
            "baseline": build_multipath_scenario(
                output_dir / "baseline",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=http_base,
                mode="baseline",
                order="alt_first",
            ),
            "p01_alt_first": build_multipath_scenario(
                output_dir / "p01_alt_first",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=http_base,
                mode="scenario_a",
                order="alt_first",
            ),
            "p02_primary_first": build_multipath_scenario(
                output_dir / "p02_primary_first",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=http_base,
                mode="scenario_a",
                order="primary_first",
            ),
            "p03_alt_first": build_multipath_scenario(
                output_dir / "p03_alt_first",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=http_base,
                mode="scenario_b",
                order="alt_first",
            ),
            "p03_primary_first": build_multipath_scenario(
                output_dir / "p03_primary_first",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=http_base,
                mode="scenario_b",
                order="primary_first",
            ),
            "p05_cached_fresh": build_p05_cached_and_fresh(
                output_dir / "p05_cached_fresh",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
            ),
            "p06_cycles": build_p06_cycles(
                output_dir / "p06_cycles",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=http_base,
            ),
            "p07_diamond": build_p07_diamond(
                output_dir / "p07_diamond",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
            ),
            "p07_fanout": build_p07_fanout(
                output_dir / "p07_fanout",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
            ),
            "p08_cross_ta": build_p08_cross_ta(
                output_dir / "p08_cross_ta",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=http_base,
            ),
        }
        if http_port is None:
            scenarios["strict_name_drop"] = build_multipath_scenario(
                output_dir / "strict_name_drop",
                keys=keys,
                work=work,
                rsync_base=rsync_base,
                http_base=None,
                mode="baseline",
                order="alt_first",
                target_manifest_ee_subject=x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, "Target Manifest EE")]
                ),
            )
    (output_dir / "scenarios.json").write_text(json.dumps(scenarios, indent=2) + "\n", encoding="utf-8")
    return scenarios


def write_cli_config(
    config_path: Path,
    *,
    out_dir: Path,
    state_dir: Path,
    mirror_dir: Path,
    wrapper: Path,
    sync_preference: str,
    anchors: list[dict],
    ca_cert: Path | None = None,
    tak_state_dir: Path | None = None,
    require_complete: bool = False,
    object_workers: int = 2,
) -> None:
    lines = [
        "config-version = 1",
        'mode = "validate"',
        f"out = {json.dumps(str(out_dir))}",
        f"rrdp-state-dir = {json.dumps(str(state_dir))}",
        'rrdp-sync-mode = "auto"',
        f"ccr-out = {json.dumps(str(out_dir / 'result.ccr'))}",
        "http-timeout-secs = 5",
        f"require-complete = {'true' if require_complete else 'false'}",
        "parallel-max-repo-sync-workers-global = 2",
        f"parallel-phase2-object-workers = {object_workers}",
        'log-level = "info"',
        'log-format = "json"',
        'resource-validation-mode = "rfc6487"',
        f'validation-time = "{VALIDATION_TIME}"',
        f'sync-preference = "{sync_preference}"',
        "rsync-timeout-secs = 30",
        f"rsync-command = {json.dumps(str(wrapper))}",
        f"rsync-mirror-root = {json.dumps(str(mirror_dir))}",
        'rsync-scope = "publication-point"',
    ]
    if ca_cert is not None:
        lines.append(f"http-root-cert = [{json.dumps(str(ca_cert))}]")
    if tak_state_dir is not None:
        lines.append(f"tak-state-dir = {json.dumps(str(tak_state_dir))}")
    lines.extend(["", "[strict]", "name = true", "cms-der = true", "signed-attrs = true"])
    for anchor in anchors:
        lines.append("")
        lines.append("[[anchors]]")
        lines.append(f"id = {json.dumps(anchor['id'])}")
        lines.append(f"tal = {json.dumps(anchor['tal'])}")
        if anchor.get("ta"):
            lines.append(f"ta = {json.dumps(anchor['ta'])}")
    config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_vrps(out_dir: Path) -> set[tuple[str, str, str]]:
    lines = (out_dir / "vrps.csv").read_text(encoding="utf-8").splitlines()
    return {tuple(line.split(",")[:3]) for line in lines[1:] if line.strip()}


def parse_vaps(out_dir: Path) -> set[str]:
    lines = (out_dir / "vaps.csv").read_text(encoding="utf-8").splitlines()
    return {line.strip() for line in lines[1:] if line.strip()}


def run_cli_e2e(binary: str) -> dict:
    proof: dict = {"cases": []}
    with tempfile.TemporaryDirectory(prefix="panda-multipath-cli-") as tmp:
        base = Path(tmp)
        port = free_port()
        g.RRDP_HOST = "127.0.0.1"
        g.RRDP_PORT = port
        g.make_https_certificates(base)
        ca_cert = base / "certs/rrdp-ca.pem"
        fixtures_dir = base / "fixtures"
        scenarios = generate_all_fixtures(fixtures_dir, http_port=port)

        active_http = base / "active-http"
        active_http.symlink_to(Path(scenarios["baseline"]["http"]), target_is_directory=True)
        fail_prefixes: set[str] = set()
        http_requests: list[str] = []

        class FaultableHandler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self) -> None:
                http_requests.append(self.path)
                if any(self.path.startswith(prefix) for prefix in fail_prefixes):
                    self.send_response(500)
                    self.end_headers()
                    return
                super().do_GET()

            def log_message(self, format: str, *args) -> None:
                pass

        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", port),
            functools.partial(FaultableHandler, directory=str(active_http)),
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(base / "certs/rrdp-server.pem", base / "certs/rrdp-server.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        active_repo = base / "active-repo"
        wrapper = base / "rsync.py"
        wrapper_log = base / "rsync.log"
        make_rsync_wrapper(wrapper, base, wrapper_log)
        wrapper.write_text(
            wrapper.read_text(encoding="utf-8").replace(
                str(base / "cases/baseline-v1/repository"), str(active_repo)
            ),
            encoding="utf-8",
        )
        wrapper.chmod(0o755)

        def switch_repo(repo_path: Path, http_path: Path | None = None) -> None:
            if active_repo.is_symlink():
                active_repo.unlink()
            active_repo.symlink_to(repo_path, target_is_directory=True)
            if http_path is not None:
                if active_http.is_symlink():
                    active_http.unlink()
                active_http.symlink_to(http_path, target_is_directory=True)

        def invoke(
            name: str,
            *,
            state_dir: Path,
            mirror_dir: Path,
            sync_preference: str,
            anchors: list[dict],
            tak_state_dir: Path | None = None,
            require_complete: bool = False,
        ) -> tuple[dict, subprocess.CompletedProcess[str], Path, list[str]]:
            out_dir = base / "out" / name
            cfg = base / "cfg" / f"{name}.toml"
            cfg.parent.mkdir(parents=True, exist_ok=True)
            write_cli_config(
                cfg,
                out_dir=out_dir,
                state_dir=state_dir,
                mirror_dir=mirror_dir,
                wrapper=wrapper,
                sync_preference=sync_preference,
                anchors=anchors,
                ca_cert=ca_cert,
                tak_state_dir=tak_state_dir,
                require_complete=require_complete,
            )
            log_start = len(wrapper_log.read_text(encoding="utf-8").splitlines()) if wrapper_log.exists() else 0
            res = subprocess.run([binary, "validate", "--config", str(cfg)], capture_output=True, text=True, timeout=120)
            assert res.returncode in (0, 3), (name, res.returncode, res.stderr[-4000:])
            summary = read_json(out_dir / "summary.json")
            rsync_calls = wrapper_log.read_text(encoding="utf-8").splitlines()[log_start:] if wrapper_log.exists() else []
            return summary, res, out_dir, rsync_calls

        try:
            expected_primary_vrps = {
                (f"AS{PRIMARY_ASN}", str(PRIMARY_PREFIX), "24"),
                (f"AS{PRIMARY_ASN}", str(GRANDCHILD_PREFIX), "25"),
            }
            # --- P01, P02, P03 over both RRDP and rsync ---
            for transport in ("rrdp-then-rsync", "rsync-only"):
                base_sc = scenarios["baseline"]
                switch_repo(Path(base_sc["repo"]), Path(base_sc["http"]))
                s_base, r_base, out_base, _ = invoke(
                    f"baseline-{transport}",
                    state_dir=base / f"st-base-{transport}",
                    mirror_dir=base / f"mr-base-{transport}",
                    sync_preference=transport,
                    anchors=[{"id": "custom", "tal": base_sc["tal"], "ta": base_sc["ta"]}],
                    require_complete=True,
                )
                assert r_base.returncode == 0 and s_base["resultStatus"] == "success", (s_base, r_base.stderr[-2000:])
                assert parse_vrps(out_base) == expected_primary_vrps, parse_vrps(out_base)
                assert len(parse_vaps(out_base)) == 1, parse_vaps(out_base)
                assert (out_base / "result.ccr").stat().st_size > 0

                for sc_key, expect_complete in (
                    ("p01_alt_first", False),
                    ("p02_primary_first", False),
                    ("p03_alt_first", True),
                    ("p03_primary_first", True),
                ):
                    sc = scenarios[sc_key]
                    switch_repo(Path(sc["repo"]), Path(sc["http"]))
                    summary, res, out_dir, _ = invoke(
                        f"{sc_key}-{transport}",
                        state_dir=base / f"st-{sc_key}-{transport}",
                        mirror_dir=base / f"mr-{sc_key}-{transport}",
                        sync_preference=transport,
                        anchors=[{"id": "custom", "tal": sc["tal"], "ta": sc["ta"]}],
                        require_complete=expect_complete,
                    )
                    assert res.returncode == 0, (sc_key, transport, res.stderr[-3000:])
                    assert parse_vrps(out_dir) == expected_primary_vrps, (sc_key, transport, parse_vrps(out_dir))
                    assert parse_vaps(out_dir) == parse_vaps(out_base), (sc_key, transport)
                    assert (out_dir / "result.ccr").stat().st_size > 0
                    proof["cases"].append({"case": f"{sc_key}:{transport}", "vrps": summary["vrps"]})

            # --- P04: Scenario B + cross-restart failed-fetch recovery (both orders, RRDP & rsync) ---
            for transport in ("rrdp-then-rsync", "rsync-only"):
                for sc_key in ("p03_alt_first", "p03_primary_first"):
                    sc = scenarios[sc_key]
                    state_dir = base / f"st-p04-{sc_key}-{transport}"
                    mirror_dir = base / f"mr-p04-{sc_key}-{transport}"
                    # Round 1: healthy publication point populates both contexts.
                    switch_repo(Path(sc["repo"]), Path(sc["http"]))
                    fail_prefixes.clear()
                    s1, r1, out1, _ = invoke(
                        f"p04-r1-{sc_key}-{transport}",
                        state_dir=state_dir,
                        mirror_dir=mirror_dir,
                        sync_preference=transport,
                        anchors=[{"id": "custom", "tal": sc["tal"], "ta": sc["ta"]}],
                        require_complete=True,
                    )
                    assert r1.returncode == 0 and parse_vrps(out1) == expected_primary_vrps, (s1, r1.stderr[-2000:])

                    # Round 2: fault target publication point across process restart.
                    fault_repo = base / f"fault-repo-{sc_key}-{transport}"
                    shutil.copytree(Path(sc["repo"]), fault_repo)
                    (fault_repo / "target/target.mft").write_bytes(b"corrupted target manifest")
                    switch_repo(fault_repo, Path(sc["http"]))
                    fail_prefixes.add("/rrdp-target/")
                    try:
                        s2, r2, out2, _ = invoke(
                            f"p04-r2-{sc_key}-{transport}",
                            state_dir=state_dir,
                            mirror_dir=mirror_dir,
                            sync_preference=transport,
                            anchors=[{"id": "custom", "tal": sc["tal"], "ta": sc["ta"]}],
                            require_complete=False,
                        )
                    finally:
                        fail_prefixes.clear()
                    assert r2.returncode == 0, (sc_key, transport, r2.stderr[-3000:])
                    assert s2["resultStatus"] == "partial", (sc_key, transport, s2)
                    assert parse_vrps(out2) == expected_primary_vrps, (sc_key, transport, parse_vrps(out2))
                    assert parse_vaps(out2) == parse_vaps(out1), (sc_key, transport)
                    proof["cases"].append({"case": f"p04:{sc_key}:{transport}", "vrps": s2["vrps"], "status": s2["resultStatus"]})

            # --- P05: CachedDer (zero network) + InlineDer Fresh (v2 content) ---
            p05 = scenarios["p05_cached_fresh"]
            p05_state = base / "st-p05"
            p05_mirror = base / "mr-p05"
            switch_repo(Path(p05["repo_round1"]))
            s5_1, r5_1, out5_1, _ = invoke(
                "p05-r1",
                state_dir=p05_state,
                mirror_dir=p05_mirror,
                sync_preference="rsync-only",
                anchors=[{"id": "custom", "tal": p05["tal"], "ta": p05["ta"]}],
                require_complete=True,
            )
            assert r5_1.returncode == 0 and parse_vrps(out5_1) == {
                (f"AS{PRIMARY_ASN}", str(PRIMARY_PREFIX), "24"),
                (f"AS{PRIMARY_ASN}", str(EXTRA_PREFIX), "24"),
            }, parse_vrps(out5_1)
            switch_repo(Path(p05["repo_round2"]))
            s5_2, r5_2, out5_2, r5_calls = invoke(
                "p05-r2",
                state_dir=p05_state,
                mirror_dir=p05_mirror,
                sync_preference="rsync-only",
                anchors=[{"id": "custom", "tal": p05["tal"], "ta": p05["ta"]}],
                require_complete=False,
            )
            assert r5_2.returncode == 0 and s5_2["resultStatus"] == "partial", (s5_2, r5_2.stderr[-3000:])
            assert not any("cached_only" in call for call in r5_calls), ("CachedDer triggered network fetch", r5_calls)
            vrps_p05_r2 = parse_vrps(out5_2)
            assert (f"AS{PRIMARY_ASN}", str(EXTRA_PREFIX), "24") in vrps_p05_r2, vrps_p05_r2
            assert (f"AS{PRIMARY_ASN}", str(GRANDCHILD_PREFIX), "25") in vrps_p05_r2, ("Fresh v2 blocked by CachedDer", vrps_p05_r2)
            proof["cases"].append({"case": "p05:rsync-only", "vrps": s5_2["vrps"], "rsync_calls": len(r5_calls)})

            # --- P06: Cycles + healthy sibling (RRDP & rsync) ---
            p06 = scenarios["p06_cycles"]
            for transport in ("rrdp-then-rsync", "rsync-only"):
                switch_repo(Path(p06["repo"]), Path(p06["http"]))
                s6, r6, out6, _ = invoke(
                    f"p06-{transport}",
                    state_dir=base / f"st-p06-{transport}",
                    mirror_dir=base / f"mr-p06-{transport}",
                    sync_preference=transport,
                    anchors=[{"id": "custom", "tal": p06["tal"], "ta": p06["ta"]}],
                    require_complete=False,
                )
                assert r6.returncode == 0, (transport, r6.stderr[-3000:])
                assert "ca_traversal_skipped" in r6.stderr and "ancestor manifest URI repeated" in r6.stderr, r6.stderr[-3000:]
                vrps6 = parse_vrps(out6)
                assert (f"AS{ALT_ASN}", str(ALT_PREFIX), "24") in vrps6, vrps6
                assert (f"AS{PRIMARY_ASN}", str(GRANDCHILD_PREFIX), "25") in vrps6, vrps6
                assert len(parse_vaps(out6)) == 1
                proof["cases"].append({"case": f"p06:{transport}", "vrps": s6["vrps"]})

            # --- P07: 12-level diamond DAG + 30-child single-parent fanout cap ---
            p07d = scenarios["p07_diamond"]
            switch_repo(Path(p07d["repo"]))
            t0 = time.monotonic()
            s7d, r7d, out7d, _ = invoke(
                "p07-diamond",
                state_dir=base / "st-p07d",
                mirror_dir=base / "mr-p07d",
                sync_preference="rsync-only",
                anchors=[{"id": "custom", "tal": p07d["tal"], "ta": p07d["ta"]}],
                require_complete=False,
            )
            elapsed_d = time.monotonic() - t0
            assert r7d.returncode == 0 and elapsed_d < 30.0, (elapsed_d, r7d.stderr[-3000:])
            assert "resource variant limit (8) reached" in r7d.stderr, r7d.stderr[-3000:]
            assert parse_vrps(out7d) == {(f"AS{ALT_ASN}", str(ALT_PREFIX), "24")}, parse_vrps(out7d)

            p07f = scenarios["p07_fanout"]
            switch_repo(Path(p07f["repo"]))
            s7f, r7f, out7f, _ = invoke(
                "p07-fanout",
                state_dir=base / "st-p07f",
                mirror_dir=base / "mr-p07f",
                sync_preference="rsync-only",
                anchors=[{"id": "custom", "tal": p07f["tal"], "ta": p07f["ta"]}],
                require_complete=False,
            )
            assert r7f.returncode == 0, r7f.stderr[-3000:]
            assert parse_vrps(out7f) == {(f"AS{ALT_ASN}", str(ALT_PREFIX), "24")}, parse_vrps(out7f)
            proof["cases"].append({"case": "p07:diamond+fanout", "diamond_secs": round(elapsed_d, 2), "vrps": s7f["vrps"]})

            # --- P08: Dual-root depth==0 shared URI (TAK + constraints) & cross-TA subordinate shared URI ---
            p08a = scenarios["p08_cross_ta"]["dual_root"]
            for transport in ("rrdp-then-rsync", "rsync-only"):
                switch_repo(Path(p08a["repo"]), Path(p08a["http"]))
                s8a, r8a, out8a, _ = invoke(
                    f"p08a-{transport}",
                    state_dir=base / f"st-p08a-{transport}",
                    mirror_dir=base / f"mr-p08a-{transport}",
                    sync_preference=transport,
                    anchors=[
                        {"id": "tal_alpha", "tal": p08a["tal_alpha"]},
                        {"id": "tal_beta", "tal": p08a["tal_beta"]},
                    ],
                    tak_state_dir=base / f"tak-p08a-{transport}",
                    require_complete=True,
                )
                assert r8a.returncode == 0, (transport, r8a.stderr[-3000:])
                transitions = {row["id"]: row["status"] for row in s8a["trustAnchorKeyTransitions"]}
                assert transitions == {"tal_alpha": "pending", "tal_beta": "pending"}, transitions
                assert s8a["taConstraintsApplied"] == [{"id": "tal_alpha", "path": p08a["constraints_alpha"]}], s8a
                assert s8a["vrps"] == 1 and parse_vrps(out8a) == {(f"AS{PRIMARY_ASN}", str(PRIMARY_PREFIX), "24")}, s8a

            p08b = scenarios["p08_cross_ta"]["shared_child"]
            for transport in ("rrdp-then-rsync", "rsync-only"):
                switch_repo(Path(p08b["repo"]), Path(p08b["http"]))
                s8b, r8b, out8b, _ = invoke(
                    f"p08b-{transport}",
                    state_dir=base / f"st-p08b-{transport}",
                    mirror_dir=base / f"mr-p08b-{transport}",
                    sync_preference=transport,
                    anchors=[
                        {"id": "tal_one", "tal": p08b["tal_one"], "ta": p08b["ta_one"]},
                        {"id": "tal_two", "tal": p08b["tal_two"], "ta": p08b["ta_two"]},
                    ],
                    require_complete=True,
                )
                assert r8b.returncode == 0, (transport, r8b.stderr[-3000:])
                assert parse_vrps(out8b) == {
                    (f"AS{PRIMARY_ASN}", str(PRIMARY_PREFIX), "24"),
                    (f"AS{ALT_ASN}", str(ALT_PREFIX), "24"),
                }, parse_vrps(out8b)
                proof["cases"].append({"case": f"p08:{transport}", "vrps": s8b["vrps"]})
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
    return proof


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", help="Path to panda-rpki binary for CLI E2E mode")
    parser.add_argument("--generate-fixtures", type=Path, help="Generate real-signed P01-P08 fixtures into directory")
    args = parser.parse_args()
    if args.generate_fixtures:
        generate_all_fixtures(args.generate_fixtures)
        print(json.dumps({"ok": True, "fixtures": str(args.generate_fixtures)}))
        return
    if not args.binary:
        parser.error("provide either a panda-rpki binary path or --generate-fixtures <dir>")
    proof = run_cli_e2e(args.binary)
    print(json.dumps(proof, indent=2))


if __name__ == "__main__":
    main()
