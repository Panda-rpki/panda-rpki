import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from check_audit_report import main


class CheckAuditReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.report = Path(directory.name) / "report.json"
        self.summary = Path(directory.name) / "summary.md"
        self.scan = {
            "database": {"advisory-count": 42, "last-commit": "database-revision"},
            "lockfile": {"dependency-count": 10},
            "vulnerabilities": {"count": 0, "list": []},
            "warnings": {},
        }
        self.item = {
            "advisory": {"id": "RUSTSEC-2021-0127", "title": "Unmaintained | details"},
            "package": {"name": "serde_cbor", "version": "0.11.2"},
            "versions": None,
        }

    def run_report(self, exit_code=0):
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            status = main([
                "--report", str(self.report),
                "--audit-exit-code", str(exit_code),
                "--tool-version", "0.22.0",
                "--lockfile-sha256", "lock-hash",
                "--commit", "source-commit",
                "--step-summary", str(self.summary),
            ])
        output = stdout.getvalue()
        self.assertTrue(self.summary.read_text().endswith(output))
        return status, output

    def test_clean_report_and_reviewed_warning(self):
        for warnings in ({}, {"unmaintained": [self.item]}):
            with self.subTest(warnings=warnings):
                self.scan["warnings"] = warnings
                self.report.write_text(json.dumps(self.scan))
                status, output = self.run_report()
                self.assertEqual(status, 0)
                for value in ("PASS", "database-revision", "0.22.0", "lock-hash", "source-commit"):
                    self.assertIn(value, output)
                if warnings:
                    self.assertIn("RUSTSEC-2021-0127", output)
                    self.assertIn("serde_cbor@0.11.2", output)
                    self.assertIn("Unmaintained &#124; details", output)

    def test_yanked_warning_without_advisory_passes(self):
        self.scan["warnings"]["yanked"] = [{
            "advisory": None,
            "package": {"name": "example", "version": "1.2.3"},
            "versions": None,
        }]
        self.report.write_text(json.dumps(self.scan))
        status, output = self.run_report()
        self.assertEqual(status, 0)
        for line in (
            "## Cargo dependency audit — PASS",
            "- Advisory database revision: database-revision",
            "- Database advisories: 42",
            "- Locked dependencies: 10",
            "- Vulnerabilities: 0",
            "- Unsound warnings: 0",
            "| yanked | — | example@1.2.3 | — | — |",
        ):
            self.assertIn(line, output)

    def test_vulnerability_requires_advisory(self):
        for fields in ({}, {"advisory": None}):
            with self.subTest(fields=fields):
                entry = {"package": self.item["package"], "versions": None, **fields}
                self.scan["vulnerabilities"] = {"count": 1, "list": [entry]}
                self.report.write_text(json.dumps(self.scan))
                status, output = self.run_report()
                self.assertEqual(status, 1)
                self.assertIn("Cannot read a valid cargo-audit JSON report", output)

    def test_vulnerability_blocks_even_if_exit_code_is_zero(self):
        self.item["versions"] = {"patched": [">= 1.0.0"]}
        for count, entries in ((1, []), (0, [self.item]), (1, [self.item])):
            for exit_code in (0, 1):
                with self.subTest(count=count, entries=entries, exit_code=exit_code):
                    self.scan["vulnerabilities"] = {"count": count, "list": entries}
                    self.report.write_text(json.dumps(self.scan))
                    status, output = self.run_report(exit_code)
                    self.assertEqual(status, 1)
                    self.assertIn("FAIL", output)
                    if entries:
                        self.assertIn("RUSTSEC-2021-0127", output)
                        self.assertIn("serde_cbor@0.11.2", output)
                        self.assertIn("&gt;= 1.0.0", output)

    def test_unsound_blocks_even_if_exit_code_is_zero(self):
        self.scan["warnings"]["unsound"] = [self.item]
        self.report.write_text(json.dumps(self.scan))
        status, output = self.run_report()
        self.assertEqual(status, 1)
        self.assertIn("Unsound warnings: 1", output)

    def test_missing_empty_invalid_and_incomplete_reports_block(self):
        for contents in (None, "", "{", "{}", "null"):
            with self.subTest(contents=contents):
                if contents is not None:
                    self.report.write_text(contents)
                status, output = self.run_report()
                self.assertEqual(status, 1)
                self.assertIn("Cannot read a valid cargo-audit JSON report", output)

    def test_scan_error_blocks_even_with_clean_json(self):
        self.report.write_text(json.dumps(self.scan))
        status, output = self.run_report(exit_code=3)
        self.assertEqual(status, 1)
        self.assertIn("See audit-stderr.log for diagnostics", output)


if __name__ == "__main__":
    unittest.main()
