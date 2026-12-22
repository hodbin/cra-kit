"""The OSV attribution table must be backed by the committed evidence."""

from cra_kit.report.attribution import osv_sources

from helpers import TESTS

EVIDENCE = TESTS / "data" / "osv-attribution"


def test_every_prefix_and_licence_is_in_the_evidence():
    prefixes = (EVIDENCE / "osv-schema-database-prefixes.md").read_text()
    data = (EVIDENCE / "osv.dev-docs-data.md").read_text()
    for prefix, entry in osv_sources().items():
        assert (
            f"| {prefix} |" in prefixes or f"| {prefix}/" in prefixes or f"/{prefix} |" in prefixes
        )
        assert entry["licence_url"] in data, prefix
        assert f"[{entry['licence']}]({entry['licence_url']})" in data, prefix
