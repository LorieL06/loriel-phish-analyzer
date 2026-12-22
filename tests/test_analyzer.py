from __future__ import annotations

import io
import json

import pytest

from phish_analyzer.analyzer import analyze_bytes, default_matcher
from phish_analyzer.vt import VtClient

EXPECTED = {
    "benign_newsletter.eml": ("clean", set()),
    "credential_phish_lookalike.eml": (
        "likely_phishing",
        {"URL-006", "URL-009", "HDR-004", "AUTH-004", "BODY-005"},
    ),
    "fake_invoice_double_ext.eml": ("likely_phishing", {"ATT-001", "ATT-002", "ATT-005", "ATT-009"}),
    "bec_reply_to.eml": ("likely_phishing", {"HDR-001", "AUTH-004", "BODY-001", "BODY-003"}),
    "idn_homograph.eml": ("likely_phishing", {"URL-004", "URL-005", "URL-013", "HDR-004"}),
}


def analyze_sample(samples, name, **kwargs):
    return analyze_bytes((samples / name).read_bytes(), name, **kwargs)


@pytest.mark.parametrize(("name", "expected"), sorted(EXPECTED.items()))
def test_sample_verdicts(samples, name, expected):
    verdict, rules = expected
    result = analyze_sample(samples, name)
    assert result.verdict == verdict
    assert rules <= {item.rule for item in result.findings}
    json.dumps(result.to_dict())


def test_benign_newsletter_scores_zero_and_flags_nothing(samples):
    result = analyze_sample(samples, "benign_newsletter.eml")
    assert result.score == 0
    assert result.auth.dmarc == "pass"
    assert not any(ioc.flagged for ioc in result.iocs)
    assert len(result.hops) == 2


def test_bec_does_not_flag_spoofed_internal_sender(samples):
    result = analyze_sample(samples, "bec_reply_to.eml")
    flags = {(ioc.kind, ioc.value): ioc.flagged for ioc in result.iocs}
    assert flags[("email-addr", "mehmet.yilmaz@example.com")] is False
    assert flags[("email-addr", "mehmet.yilmaz.ceo@example.net")] is True
    assert flags[("ipv4-addr", "198.51.100.77")] is True
    assert flags[("ipv4-addr", "198.51.100.10")] is False


def test_official_brand_link_is_never_flagged(samples):
    result = analyze_sample(samples, "credential_phish_lookalike.eml")
    official = [ioc for ioc in result.iocs if "akbank.com" in ioc.value and "example" not in ioc.value]
    assert official
    assert not any(ioc.flagged for ioc in official)


def test_invoice_hashes_are_iocs(samples):
    result = analyze_sample(samples, "fake_invoice_double_ext.eml")
    kinds = [ioc.kind for ioc in result.iocs if ioc.flagged]
    assert kinds.count("sha256") == 2
    assert result.attachments[1].archive_members == ["fatura_detay.pdf.scr"]


def test_ip_url_becomes_ip_ioc(eml):
    result = analyze_bytes(eml(text="go to http://203.0.113.50/login now"))
    assert ("ipv4-addr", "203.0.113.50") in {(ioc.kind, ioc.value) for ioc in result.iocs}


def test_vt_mode_adds_findings(eml):
    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def make_opener(stats):
        def opener(request, timeout):
            return Response(json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}}).encode())

        return opener

    raw = eml(attachments=[("a.pdf", b"%PDF-1.4 harmless", "application/pdf")])
    bad = analyze_bytes(raw, vt=VtClient("k", opener=make_opener({"malicious": 3})))
    assert "VT-001" in {item.rule for item in bad.findings}
    assert bad.attachments[0].vt["malicious"] == 3
    meh = analyze_bytes(raw, vt=VtClient("k", opener=make_opener({"suspicious": 2})))
    assert "VT-002" in {item.rule for item in meh.findings}
    fine = analyze_bytes(raw, vt=VtClient("k", opener=make_opener({"harmless": 60})))
    assert not {"VT-001", "VT-002"} & {item.rule for item in fine.findings}


def test_structure_findings():
    raw = b"From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed\r\n\r\nbody\r\n"
    result = analyze_bytes(raw)
    assert "MIME-001" in {item.rule for item in result.findings}
    parts = b"".join(b"--b\r\nContent-Type: text/plain\r\n\r\np\r\n" for _ in range(300))
    raw = (
        b"From: a@example.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
        + parts
    )
    assert "MIME-002" in {item.rule for item in analyze_bytes(raw).findings}


def test_oversized_header_values_are_capped():
    raw = b"From: a@example.com\r\nSubject: " + b"A" * 200_000 + b"\r\n\r\nbody"
    result = analyze_bytes(raw)
    assert len(result.headers.subject) <= 4096


def test_many_headers_are_capped():
    raw = b"".join(b"X-Junk: %d\r\n" % i for i in range(5000)) + b"From: a@example.com\r\n\r\nbody"
    result = analyze_bytes(raw)
    assert result.headers.sender.address == ""


def test_default_matcher_is_cached():
    assert default_matcher() is default_matcher()
