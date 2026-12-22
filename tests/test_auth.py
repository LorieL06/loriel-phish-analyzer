from __future__ import annotations

from phish_analyzer.auth import (
    AuthSummary,
    auth_findings,
    parse_authentication_results,
    strip_comments,
    summarize,
)
from phish_analyzer.parser import parse_email


def test_parse_full_header():
    header = (
        "mx.example.org; spf=pass (sender ok (nested)) smtp.mailfrom=a@example.com; "
        'dkim=fail header.d=example.com header.s="s1"; dmarc=fail (p=reject) header.from=example.com'
    )
    authserv, results = parse_authentication_results(header)
    assert authserv == "mx.example.org"
    assert [(item.method, item.result) for item in results] == [
        ("spf", "pass"),
        ("dkim", "fail"),
        ("dmarc", "fail"),
    ]
    assert results[1].properties["header.s"] == "s1"


def test_header_without_authserv_id():
    authserv, results = parse_authentication_results("spf=softfail smtp.mailfrom=example.net")
    assert authserv == ""
    assert results[0].result == "softfail"


def test_garbage_parts_are_skipped():
    _, results = parse_authentication_results("mx; ???; ; spf")
    assert results == []


def test_strip_comments_nested():
    assert strip_comments("a (b (c) d) e") == "a  e"


def test_summary_prefers_aligned_passing_dkim(eml):
    auth = (
        "mx.example.org; spf=pass smtp.mailfrom=example.com; dkim=fail header.d=other.example; "
        "dkim=pass header.d=mail.example.com; dmarc=pass header.from=example.com"
    )
    summary = summarize(parse_email(eml(auth=auth)), "example.com")
    assert summary.dkim == "pass"
    assert summary.dkim_domain == "mail.example.com"
    assert summary.spf_domain == "example.com"
    assert summary.dmarc_domain == "example.com"
    assert summary.to_dict()["source"] == "authentication-results"


def test_received_spf_fallback(eml):
    raw = eml(auth=None, headers={"Received-SPF": "Fail (mailfrom) client-ip=203.0.113.5"})
    summary = summarize(parse_email(raw), "example.com")
    assert summary.source == "received-spf"
    assert summary.spf == "fail"


def test_missing_auth_headers(eml):
    summary = summarize(parse_email(eml(auth=None)), "example.com")
    assert summary.source == "missing"
    assert [item.rule for item in auth_findings(summary, "example.com")] == ["AUTH-007"]


def rule_set(**fields):
    return {
        item.rule
        for item in auth_findings(AuthSummary(source="authentication-results", **fields), "example.com")
    }


def test_auth_findings_matrix():
    assert rule_set(spf="fail", dkim="fail", dmarc="fail") == {"AUTH-001", "AUTH-003", "AUTH-004"}
    assert rule_set(spf="softfail", dkim="none", dmarc="none") == {"AUTH-002", "AUTH-005"}
    assert rule_set(spf="permerror", dkim="pass", dkim_domain="example.com", dmarc="pass") == {"AUTH-008"}
    assert rule_set(spf="pass", dkim="pass", dkim_domain="esp.example.net", dmarc="pass") == {"AUTH-006"}
    assert rule_set(spf="pass", dkim="pass", dkim_domain="example.com", dmarc="pass") == set()
