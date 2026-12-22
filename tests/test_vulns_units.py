"""Units of `cra-kit vulns` with a fake transport (no network)."""

import json

from cra_kit.vulns import euvd, nvd
from cra_kit.vulns.fetch import Fetcher
from cra_kit.vulns.model import (
    ComponentResult,
    ComponentStatus,
    Finding,
    SourceResult,
    SourceStatus,
    Target,
)


def target(**kw):
    base = dict(
        spdx_id="x",
        name="lib",
        version="1.0",
        purl=None,
        cpe=None,
        download_location=None,
        usage="built",
    )
    base.update(kw)
    return Target(**base)


def fake(responses):
    calls = []

    def transport(method, url, body, headers):
        calls.append((method, url, headers))
        for prefix, payload in responses:
            if url.startswith(prefix) or prefix in url:
                return 200, json.dumps(payload).encode()
        return 404, b"{}"

    return transport, calls


def test_nvd_pages_through_results(tmp_path):
    cpe = "cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*"
    page = lambda ids, total: {  # noqa: E731
        "totalResults": total,
        "vulnerabilities": [{"cve": {"id": i, "descriptions": [], "metrics": {}}} for i in ids],
    }
    transport, calls = fake(
        [
            ("cpeMatchString=", {"totalResults": 1}),
            ("startIndex=2", page(["CVE-3"], 3)),
            ("cpeName=", page(["CVE-1", "CVE-2"], 3)),
        ]
    )
    fetcher = Fetcher(tmp_path, transport=transport, sleep=lambda s: None)
    result, findings = nvd.query(fetcher, target(cpe=cpe))
    assert result.status == SourceStatus.OK and result.count == 3
    assert [f.id for f in findings] == ["CVE-1", "CVE-2", "CVE-3"]


def test_nvd_waits_between_live_requests_and_never_caches_the_key(tmp_path, monkeypatch):
    monkeypatch.setenv(nvd.KEY_ENV, "secret-value")
    waits = []
    transport, calls = fake([("cpeMatchString=", {"totalResults": 0})])
    fetcher = Fetcher(
        tmp_path,
        transport=transport,
        sleep=waits.append,
        min_interval={nvd.HOST: nvd.min_interval()},
    )
    nvd.query(fetcher, target(cpe="cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*"))
    nvd.query(fetcher, target(cpe="cpe:2.3:a:v:q:1.0:*:*:*:*:*:*:*"))
    assert calls[0][2]["apiKey"] == "secret-value"
    assert len(waits) == 1 and 0 < waits[0] <= 0.6
    assert "secret-value" not in "".join(p.read_text() for p in tmp_path.glob("*.json"))


def test_kev_and_euvd_enrichment():
    f = Finding(id="GHSA-x", aliases={"CVE-2024-1"}, sources={"osv"})
    euvd.enrich(
        [f],
        {"CVE-2024-1": "EUVD-2024-9"},
        {"CVE-2024-1": {"sources": ["eukev_kev"], "date_added": "2025-01-01"}},
    )
    assert f.euvd_id == "EUVD-2024-9"
    assert f.kev == {"sources": ["eukev_kev"], "date_added": "2025-01-01"}


def test_some_sources_ran_but_others_could_not_is_incomplete():
    result = ComponentResult(
        target(),
        {
            "osv": SourceResult("osv", SourceStatus.OK),
            "nvd": SourceResult(
                "nvd", SourceStatus.NOT_IN_DICTIONARY, reason="nvd:cpe-not-in-dictionary"
            ),
        },
        [],
    )
    assert result.status == ComponentStatus.INCOMPLETE


def test_osv_zero_alone_is_not_no_records():
    """OSV GIT-by-tag also answers 0 for libraries it does not index."""
    result = ComponentResult(
        target(),
        {
            "osv": SourceResult("osv", SourceStatus.OK),
            "nvd": SourceResult("nvd", SourceStatus.NOT_APPLICABLE, reason="nvd:no-cpe"),
        },
        [],
    )
    assert result.status == ComponentStatus.INCOMPLETE


def test_no_records_needs_a_successful_nvd_query():
    result = ComponentResult(
        target(),
        {
            "nvd": SourceResult("nvd", SourceStatus.OK),
            "osv": SourceResult("osv", SourceStatus.NOT_APPLICABLE, reason="osv:no-purl"),
        },
        [],
    )
    assert result.status == ComponentStatus.NO_RECORDS


def test_transient_failures_are_retried_with_a_pause(tmp_path):
    """NVD answers 403/503 when rate limited or busy."""
    answers = [(503, b"busy"), (403, b"slow down"), (200, b'{"totalResults": 0}')]
    waits = []

    def transport(method, url, body, headers):
        return answers.pop(0)

    fetcher = Fetcher(tmp_path, transport=transport, sleep=waits.append)
    assert fetcher.get("https://services.nvd.nist.gov/x").status == 200
    assert len(waits) == 2 and all(w > 0 for w in waits)


def test_a_permanent_failure_is_reported_after_the_retries(tmp_path):
    calls = []

    def transport(method, url, body, headers):
        calls.append(url)
        return 503, b"busy"

    fetcher = Fetcher(tmp_path, transport=transport, sleep=lambda s: None)
    assert fetcher.get("https://services.nvd.nist.gov/x").status == 503
    assert len(calls) == 3
    assert list(tmp_path.glob("*.json")) == []
