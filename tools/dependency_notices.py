"""Reproduce notices for locked Cargo dependencies and vendored RPKI data."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPENBSD_REPO_URL = "https://github.com/openbsd/src"
OPENBSD_RPKI_COMMIT = "c10aa57bf0a6504676d00e24f531b5a0f3fa19de"
OPENBSD_RPKI_TREE_URL = f"{OPENBSD_REPO_URL}/tree/{OPENBSD_RPKI_COMMIT}/etc/rpki"
OPENBSD_POLICY_URL = "https://www.openbsd.org/policy.html"
OPENBSD_RETRIEVED_DATE = "2026-09-18 (UTC)"
VENDORED_RIRS = ("afrinic", "apnic", "arin", "lacnic", "ripe")
EXPECTED_TAL_FILES = tuple(f"{rir}.{ext}" for rir in VENDORED_RIRS for ext in ("tal", "constraints"))
OPENBSD_TAK_COMMIT = "786d8dfee889ad0f4c583d99b935f004a1ba1012"
APNIC_TAK_COMMIT = "0b5ea04c943177445394de81e030b8e6bef2788f"
APNIC_LICENSE_PATH = Path("tests/fixtures/tak/APNIC-LICENSE")
SEPARATOR = "=" * 72

HEADER = """# Third-party notices

Panda RPKI is distributed under BSD-3-Clause; dependencies retain their own
licenses.

The accompanying [license texts](docs/third-party-licenses.txt) retain notices
from package archives, including bundled native code. These files must accompany
binary distributions. Container OS package notices remain under
`/usr/share/doc/` and `/usr/share/common-licenses/` in the Debian image.

Python cryptography and OpenSSL are external test tools, not bundled source.
Consult their installed license notices when distributing a test environment.
No production trust-anchor certificates or production RPKI repository data are
included in this source tree. Vendored RIR trust-anchor locators (TALs), resource
constraints, and historical test fixtures are listed in their own sections below.
"""


def load_vendored_tals(root: Path) -> tuple[list[tuple[str, str]], str]:
    tals = root / "tals"
    try:
        readme = (tals / "README.md").read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError("Vendored TAL provenance mismatch: cannot read tals/README.md") from exc
    if OPENBSD_RPKI_COMMIT not in readme:
        raise RuntimeError("Vendored TAL provenance mismatch: tals/README.md lacks the pinned commit")

    try:
        manifest = (tals / "SHA256SUMS").read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError("Cannot read tals/SHA256SUMS") from exc
    checksums = {}
    for line_number, line in enumerate(manifest.splitlines(), 1):
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 2 or not re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            raise RuntimeError(f"Invalid checksum record in tals/SHA256SUMS at line {line_number}")
        digest, name = fields
        if name not in EXPECTED_TAL_FILES or name in checksums:
            raise RuntimeError(f"Unexpected or duplicate filename in tals/SHA256SUMS: {name}")
        checksums[name] = digest
    if missing := sorted(set(EXPECTED_TAL_FILES) - checksums.keys()):
        raise RuntimeError(f"Missing files from tals/SHA256SUMS: {', '.join(missing)}")

    entries = []
    arin_tal = b""
    for name in EXPECTED_TAL_FILES:
        try:
            data = (tals / name).read_bytes()
        except OSError as exc:
            raise RuntimeError(f"Vendored TAL checksum mismatch: cannot read tals/{name}") from exc
        if hashlib.sha256(data).hexdigest() != checksums[name]:
            raise RuntimeError(f"Vendored TAL checksum mismatch: tals/{name}")
        entries.append((name, checksums[name]))
        if name == "arin.tal":
            arin_tal = data

    try:
        lines = arin_tal.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise RuntimeError("Cannot decode tals/arin.tal disclaimer") from exc
    comments = []
    for line in lines:
        if not line.startswith("#"):
            break
        comments.append(line.rstrip())
    disclaimer = "\n".join(comments)
    if "ARIN" not in disclaimer:
        raise RuntimeError("Missing ARIN disclaimer at the start of tals/arin.tal")
    return entries, disclaimer


def load_tak_fixture_notice(root: Path) -> str:
    try:
        notice = (root / APNIC_LICENSE_PATH).read_bytes().decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError(f"Cannot read {APNIC_LICENSE_PATH}") from exc
    if not notice.strip():
        raise RuntimeError(f"Empty license: {APNIC_LICENSE_PATH}")
    return notice


def render_vendored_tal_notices(entries: list[tuple[str, str]]) -> str:
    rows = "\n".join(f"| `tals/{name}` | `etc/rpki/{name}` | `{digest}` |" for name, digest in entries)
    return f"""
## Vendored RIR trust anchors and constraints

The five TALs and five matching resource constraints files are unmodified
copies from [OpenBSD src/etc/rpki]({OPENBSD_RPKI_TREE_URL}) at commit
`{OPENBSD_RPKI_COMMIT}`, retrieved {OPENBSD_RETRIEVED_DATE}.
The upstream [copyright policy]({OPENBSD_POLICY_URL}) and each file's
original comments and terms apply. These third-party files retain their
own terms under the source distribution. Read the ARIN disclaimer in
`tals/arin.tal` before using that TAL. The full disclaimer is included in the
[license texts](docs/third-party-licenses.txt).

| File | Upstream path | SHA-256 |
| --- | --- | --- |
{rows}

## Historical test fixtures

`tests/fixtures/tak/` contains historical APNIC public testbed objects.
The signed TAKs come from [OpenBSD's rpki-client tests]({OPENBSD_REPO_URL}/tree/{OPENBSD_TAK_COMMIT}/regress/usr.sbin/rpki-client/tak)
at commit `{OPENBSD_TAK_COMMIT}`. The TALs come from
[APNIC-net/rpki-signed-tal-demo](https://github.com/APNIC-net/rpki-signed-tal-demo/tree/{APNIC_TAK_COMMIT})
at commit `{APNIC_TAK_COMMIT}` and retain the BSD-3-Clause
[APNIC license]({APNIC_LICENSE_PATH}). These fixtures use historical validation
times and are supplied for tests only.
"""


CARGO_HEADER = """
## Locked Cargo dependencies

The table records the locked Cargo dependency graph, including build-time and
platform-specific packages that may not be linked on Linux. Upstream license
expressions are reproduced as declared by each package.

| Package | Locked version | Declared license |
| --- | --- | --- |
"""


def generate():
    tal_entries, arin_disclaimer = load_vendored_tals(ROOT)
    apnic_license = load_tak_fixture_notice(ROOT)
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT))
    supplements = json.loads((ROOT / "tools/license_supplements.json").read_text())
    rows, texts = [], []
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if package["id"] in metadata["workspace_members"]:
            continue
        name, version = package["name"], package["version"]
        source = Path(package["manifest_path"]).parent
        candidates = sorted(p for p in source.rglob("*") if p.is_file()
            and (p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "AUTHORS"))
                 or "LICENSES" in p.relative_to(source).parts)
            and p.stat().st_size < 500_000)
        contents = []
        for path in candidates:
            try:
                contents.append((str(path.relative_to(source)), path.read_text(encoding="utf-8")))
            except UnicodeDecodeError:
                continue
        if not contents:
            entry = supplements.get(f"{name}@{version}")
            if entry is None:
                raise RuntimeError(f"Missing license texts: {name}@{version}; review upstream sources")
            data = subprocess.check_output([
                "curl", "--fail", "--silent", "--show-error", "--location",
                "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "15",
                "--max-time", "120", entry["url"]])
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise RuntimeError(f"Supplement checksum mismatch: {name}@{version}")
            contents.append(("LICENSE (upstream package revision)", data.decode("utf-8")))
        rows.append(f"| {name} | {version} | {package['license'] or 'See upstream license'} |")
        for label, content in contents:
            texts.append(f"\n{SEPARATOR}\n{name} {version} — {label}\n{SEPARATOR}\n{content}\n")
    tal_checksums = "\n".join(f"{digest}  tals/{name}" for name, digest in tal_entries)
    texts.append(
        f"\n{SEPARATOR}\nOpenBSD src/etc/rpki ({OPENBSD_RPKI_COMMIT}) — tals/ provenance & arin.tal notice\n"
        f"{SEPARATOR}\n{OPENBSD_RPKI_TREE_URL}\n"
        f"Retrieved: {OPENBSD_RETRIEVED_DATE}\nOpenBSD copyright policy: {OPENBSD_POLICY_URL}\n"
        f"\nSHA-256 checksums\n{tal_checksums}\n\n{arin_disclaimer}\n"
    )
    texts.append(
        f"\n{SEPARATOR}\nAPNIC-net/rpki-signed-tal-demo ({APNIC_TAK_COMMIT}) — {APNIC_LICENSE_PATH}\n"
        f"{SEPARATOR}\n{apnic_license}"
    )
    return {
        ROOT / "THIRD_PARTY_NOTICES.md":
            HEADER + render_vendored_tal_notices(tal_entries) + CARGO_HEADER + "\n".join(rows) + "\n",
        ROOT / "docs/third-party-licenses.txt":
            "Third-party license texts from locked package archives.\n" + "".join(texts),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if tracked notices differ; do not write files")
    args = parser.parse_args()
    outputs = generate()  # Resolve everything before writing any output.
    for path, content in outputs.items():
        if args.check:
            if not path.exists() or path.read_bytes() != content.encode("utf-8"):
                raise SystemExit(f"Outdated notices: {path.name}; run tools/dependency_notices.py")
        else:
            path.write_bytes(content.encode("utf-8"))
    print("Dependency notices are current." if args.check else "Dependency notices generated.")


if __name__ == "__main__":
    main()
