# Historical APNIC testbed TAKs

These are public testbed objects, not production RIR objects. The original DER,
signatures and validity periods are unchanged. Tests use explicit historical
validation times from `cases.json`.

The three TAK files were retrieved from OpenBSD src commit
`786d8dfee889ad0f4c583d99b935f004a1ba1012`, path
`regress/usr.sbin/rpki-client/tak/`. They were first added in commit
`2eda2404144735f3a57ad645e0c87770411a399b` on 2022-11-02.
Identical bytes were independently recovered from Internet Archive captures of
APNIC's original `https://rpki-testbed.apnic.net/repository/` publication point.
The `wayback/<directory>/<timestamp>/<filename>` paths retain capture timestamps.

TALs were extracted from APNIC-net/rpki-signed-tal-demo commit
`0b5ea04c943177445394de81e030b8e6bef2788f`, `testbed-tas.md`.
The upstream BSD 3-Clause license is retained as `APNIC-LICENSE`.
Acquisition date: 2026-11-19. File hashes: `SHA256SUMS`.

demo1 has only current; demo2 advertises the same SPKI at an unreachable URI;
demo3 advertises a different successor. Only demo1 and demo3 have recovered
current TA/manifest/CRL/member sets. No successor closure or complete rollover
is claimed for these historical fixtures. Generated test PKIs cover those cases
separately.

Verify fixture integrity with `cd tests/fixtures/tak && sha256sum --check SHA256SUMS`.
