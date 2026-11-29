"""Summarize a cargo-audit JSON report and enforce its security gate."""

import argparse
import json
from html import escape
from pathlib import Path


def cell(value):
    """Render external report data as literal text in a Markdown table."""
    return escape(" ".join(str(value).split())).replace("|", "&#124;").replace(
        "`", "&#96;"
    ).replace("\\", "&#92;")


def finding(category, entry, *, allow_null_advisory=False):
    advisory = entry["advisory"]
    package = entry["package"]
    patched = (entry.get("versions") or {}).get("patched", [])
    if advisory is None and allow_null_advisory:
        advisory_id, title = "—", "—"
    else:
        advisory_id, title = advisory["id"], advisory["title"]
    return (
        category,
        advisory_id,
        f"{package['name']}@{package['version']}",
        ", ".join(patched) or "—",
        title,
    )


def render_report(report, lines, failures):
    database = report["database"]
    lockfile = report["lockfile"]
    vulnerabilities = report["vulnerabilities"]
    count = vulnerabilities["count"]
    entries = vulnerabilities["list"]
    warnings = report["warnings"]
    if type(count) is not int or count < 0 or not isinstance(entries, list):
        raise ValueError("invalid vulnerability count or list")
    if not isinstance(warnings, dict) or any(
        not isinstance(items, list) for items in warnings.values()
    ):
        raise ValueError("invalid warning lists")
    unsound_count = len(warnings.get("unsound", []))
    if count != len(entries):
        failures.append("The vulnerability count differs from the findings list.")
    if count or entries:
        failures.append("The lockfile contains affected vulnerabilities.")
    if unsound_count:
        failures.append("The lockfile contains unsound dependencies.")

    rows = [finding("vulnerability", item) for item in entries]
    for category, items in sorted(warnings.items()):
        rows.extend(finding(category, item, allow_null_advisory=True) for item in items)

    lines.extend([
        f"- Advisory database revision: {cell(database['last-commit'])}",
        f"- Database advisories: {cell(database['advisory-count'])}",
        f"- Locked dependencies: {cell(lockfile['dependency-count'])}",
        f"- Vulnerabilities: {count}",
        f"- Unsound warnings: {unsound_count}",
    ])
    if rows:
        lines.extend([
            "",
            "| Category | Advisory | Package | Patched versions | Title |",
            "| --- | --- | --- | --- | --- |",
        ])
        lines.extend("| " + " | ".join(map(cell, row)) + " |" for row in rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--audit-exit-code", type=int, required=True)
    parser.add_argument("--tool-version", required=True)
    parser.add_argument("--lockfile-sha256", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--step-summary", type=Path)
    args = parser.parse_args(argv)

    lines = [
        f"- cargo-audit version: {cell(args.tool_version)}",
        f"- Checked commit: {cell(args.commit)}",
        f"- Cargo.lock SHA-256: {cell(args.lockfile_sha256)}",
        f"- cargo-audit exit code: {args.audit_exit_code}",
    ]
    failures = []
    if args.audit_exit_code:
        failures.append("cargo-audit failed. See audit-stderr.log for diagnostics.")
    try:
        render_report(json.loads(args.report.read_text(encoding="utf-8")), lines, failures)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        failures.append(f"Cannot read a valid cargo-audit JSON report: {exc}")

    outcome = "FAIL" if failures else "PASS"
    if failures:
        lines.append("")
        lines.extend(f"- {cell(reason)}" for reason in failures)
    summary = "\n".join([f"## Cargo dependency audit — {outcome}", "", *lines])
    print(summary)
    if args.step_summary:
        with args.step_summary.open("a", encoding="utf-8") as output:
            output.write(summary + "\n")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
