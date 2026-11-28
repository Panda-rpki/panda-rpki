"""Offline regression checks for release-maintenance failure handling."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_notices as notices


class NoticeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "tools").mkdir()
        (self.root / "package").mkdir()
        (self.root / "tools/license_supplements.json").write_text("{}")
        (self.root / "docs").mkdir()
        self.tals = self.root / "tals"
        self.tals.mkdir()
        self.tal_readme = self.tals / "README.md"
        self.tal_readme.write_text(f"Pinned commit: {notices.OPENBSD_RPKI_COMMIT}\n")
        self.arin_disclaimer = "# ARIN fixture disclaimer\n# Second line of the disclaimer"
        for name in notices.EXPECTED_TAL_FILES:
            contents = f"fixture for {name}\n"
            if name == "arin.tal":
                contents = f"{self.arin_disclaimer}\n{contents}# Comment outside the header\n"
            (self.tals / name).write_text(contents)
        self.checksums = self.tals / "SHA256SUMS"
        self.write_tal_checksums()
        self.apnic_license = self.root / notices.APNIC_LICENSE_PATH
        self.apnic_license.parent.mkdir(parents=True)
        self.apnic_text = "APNIC fixture license\n\nOriginal spacing  \n"
        self.apnic_license.write_text(self.apnic_text)
        self.package_license = self.root / "package/LICENSE"
        self.markdown = self.root / "THIRD_PARTY_NOTICES.md"
        self.license_texts = self.root / "docs/third-party-licenses.txt"
        self.metadata = json.dumps({"workspace_members": [], "packages": [{
            "id": "example", "name": "example", "version": "1.0.0", "license": "MIT",
            "manifest_path": str(self.root / "package/Cargo.toml"),
        }]}).encode()
        self.patch = patch.object(notices, "ROOT", self.root)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def write_tal_checksums(self):
        # Reverse the input order to exercise canonical output ordering.
        self.checksums.write_text("".join(
            f"{hashlib.sha256((self.tals / name).read_bytes()).hexdigest()}  {name}\n"
            for name in reversed(notices.EXPECTED_TAL_FILES)
        ))

    def test_missing_license_fails(self):
        with patch.object(notices.subprocess, "check_output", return_value=self.metadata):
            with self.assertRaisesRegex(RuntimeError, "Missing license"):
                notices.generate()

    def test_license_text_is_preserved(self):
        original = "Copyright Example  \n\nMIT license text\n"
        (self.root / "package/LICENSE").write_text(original)
        with patch.object(notices.subprocess, "check_output", return_value=self.metadata):
            outputs = notices.generate()
        self.assertIn(original, outputs[self.root / "docs/third-party-licenses.txt"])
        self.assertFalse((self.root / "THIRD_PARTY_NOTICES.md").exists())

    def test_supplement_checksum_mismatch_fails(self):
        (self.root / "tools/license_supplements.json").write_text(json.dumps({
            "example@1.0.0": {"url": "https://example.invalid/LICENSE", "sha256": "0" * 64}
        }))
        with patch.object(notices.subprocess, "check_output", side_effect=[self.metadata, b"bad"]):
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                notices.generate()

    def test_check_does_not_overwrite_outdated_file(self):
        path = self.root / "THIRD_PARTY_NOTICES.md"
        path.write_text("old")
        with patch.object(notices, "generate", return_value={path: "new"}):
            with patch("sys.argv", ["dependency_notices.py", "--check"]):
                with self.assertRaisesRegex(SystemExit, "Outdated notices"):
                    notices.main()
        self.assertEqual(path.read_text(), "old")

    def test_vendored_tals_notices_included_and_false_claim_absent(self):
        original = "Copyright Example  \n\nMIT license text\n"
        self.package_license.write_text(original)
        with patch.object(notices.subprocess, "check_output", return_value=self.metadata):
            outputs = notices.generate()
        markdown = outputs[self.markdown]
        paths = [line.split("`")[1] for line in markdown.splitlines() if line.startswith("| `tals/")]
        self.assertEqual(paths, [f"tals/{name}" for name in notices.EXPECTED_TAL_FILES])
        self.assertIn(notices.OPENBSD_REPO_URL, markdown)
        self.assertIn(notices.OPENBSD_RPKI_COMMIT, markdown)
        self.assertIn(notices.OPENBSD_POLICY_URL, markdown)
        self.assertIn("| example | 1.0.0 | MIT |", markdown)
        self.assertNotIn("No production trust-anchor or repository data", markdown)
        texts = outputs[self.license_texts]
        self.assertIn(original, texts)
        self.assertIn(self.arin_disclaimer, texts)
        self.assertNotIn("# Comment outside the header", texts)

    def test_vendored_tals_validation_failures(self):
        arin = self.tals / "arin.tal"
        afrinic = self.tals / "afrinic.tal"
        original = self.checksums.read_text()
        first_line = original.splitlines()[0]
        cases = [
            (afrinic, None, "checksum mismatch"),
            (afrinic, "tampered", "checksum mismatch"),
            (self.checksums, original + first_line + "\n", "duplicate filename"),
            (self.checksums, original + "0" * 64 + "  ../arin.tal\n", "Unexpected"),
            (self.checksums, original + "invalid record\n", "Invalid checksum record"),
            (self.checksums, original.removeprefix(first_line + "\n"), "Missing files"),
            (self.tal_readme, "Missing revision", "provenance mismatch"),
            (arin, "https://example.invalid/ARIN.cer\n", "Missing ARIN disclaimer"),
        ]
        self.package_license.write_text("MIT license text\n")
        with patch.object(notices.subprocess, "check_output", return_value=self.metadata):
            for path, contents, error in cases:
                with self.subTest(path=path.name, error=error):
                    saved = path.read_bytes()
                    try:
                        if contents is None:
                            path.unlink()
                        else:
                            path.write_text(contents)
                        if path == arin:
                            self.write_tal_checksums()
                        with patch("sys.argv", ["dependency_notices.py"]):
                            with self.assertRaisesRegex(RuntimeError, error):
                                notices.main()
                        self.assertFalse(self.markdown.exists())
                        self.assertFalse(self.license_texts.exists())
                    finally:
                        path.write_bytes(saved)
                        self.checksums.write_text(original)

    def test_historical_tak_fixture_license_included_and_missing_fails(self):
        self.package_license.write_text("MIT license text\n")
        with patch.object(notices.subprocess, "check_output", return_value=self.metadata):
            outputs = notices.generate()
            self.assertTrue(outputs[self.license_texts].endswith(self.apnic_text))
            self.assertIn(notices.OPENBSD_TAK_COMMIT, outputs[self.markdown])
            self.assertIn(notices.APNIC_TAK_COMMIT, outputs[self.markdown])
            self.apnic_license.write_text(" \n")
            with self.assertRaisesRegex(RuntimeError, "Empty license"):
                notices.generate()
            self.apnic_license.unlink()
            with self.assertRaisesRegex(RuntimeError, "Cannot read.*APNIC-LICENSE"):
                notices.generate()

    def test_generate_is_deterministic_and_check_handles_both_files(self):
        self.package_license.write_text("MIT license text\n")
        with patch.object(notices.subprocess, "check_output", return_value=self.metadata):
            expected = notices.generate()
            self.assertEqual(expected, notices.generate())
            with patch("sys.argv", ["dependency_notices.py"]):
                notices.main()
            with patch("sys.argv", ["dependency_notices.py", "--check"]):
                notices.main()
                for path, content in expected.items():
                    for stale in (b"old text\n", None):
                        with self.subTest(path=path.name, stale=stale):
                            if stale is None:
                                path.unlink()
                            else:
                                path.write_bytes(stale)
                            with self.assertRaisesRegex(SystemExit, f"Outdated notices: {path.name}"):
                                notices.main()
                            for current, original in expected.items():
                                wanted = stale if current == path else original.encode("utf-8")
                                actual = current.read_bytes() if current.exists() else None
                                self.assertEqual(actual, wanted)
                            path.write_bytes(content.encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
