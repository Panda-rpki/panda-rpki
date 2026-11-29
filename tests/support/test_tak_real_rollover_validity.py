"""Verify the real-clock TAK fixture uses its configured validity window."""

from datetime import datetime, timezone
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

import generate_repository as g
from test_tak_real_rollover_e2e import (
    ASN_A,
    ASN_A_PROVIDER,
    PREFIX_A1,
    PREFIX_A_NET,
    RSYNC_BASE,
    build_root_publication,
)


class RolloverValidityTest(unittest.TestCase):
    def test_publication_uses_configured_validity_window(self) -> None:
        not_before = datetime(2028, 1, 1, tzinfo=timezone.utc)
        not_after = datetime(2028, 6, 1, tzinfo=timezone.utc)
        with TemporaryDirectory() as tmp, patch.multiple(
            g, VALID_FROM=not_before, VALID_TO=not_after
        ):
            base = Path(tmp)
            repo = build_root_publication(
                base / "publication",
                base,
                repo_name="repo-a",
                ta_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
                ta_uris=[f"{RSYNC_BASE}repo-a/ta.cer"],
                ta_ip_nets=[PREFIX_A_NET],
                ta_asns=[ASN_A],
                roas=[("test.roa", ASN_A, PREFIX_A1)],
                aspa=("test.asa", ASN_A, [ASN_A_PROVIDER]),
                mft_number=1,
            )
            certificates = {
                "ta.cer": x509.load_der_x509_certificate((repo / "ta.cer").read_bytes())
            }
            for name in ("test.roa", "test.asa", "root.tak", "root.mft"):
                signer = base / f"{name}.embedded-signer.pem"
                subprocess.run(
                    [
                        "openssl", "cms", "-verify", "-noverify", "-binary",
                        "-inform", "DER", "-in", str(repo / name),
                        "-signer", str(signer),
                    ],
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                certificates[name] = x509.load_pem_x509_certificate(signer.read_bytes())

            for name, certificate in certificates.items():
                with self.subTest(name=name):
                    try:
                        validity = (certificate.not_valid_before_utc, certificate.not_valid_after_utc)
                    except AttributeError:
                        validity = (
                            certificate.not_valid_before.replace(tzinfo=timezone.utc),
                            certificate.not_valid_after.replace(tzinfo=timezone.utc),
                        )
                    self.assertEqual(validity, (not_before, not_after))


if __name__ == "__main__":
    unittest.main()
