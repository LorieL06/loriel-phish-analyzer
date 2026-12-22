from __future__ import annotations

from phish_analyzer.models import Finding
from phish_analyzer.scoring import at_least, counted_findings, score, verdict_for


def test_each_rule_counts_once_with_highest_points():
    findings = [
        Finding("URL-006", "url", 30, "a"),
        Finding("URL-006", "url", 30, "b"),
        Finding("HDR-001", "header", 20, "c"),
        Finding("RCV-001", "received", 3, "d"),
    ]
    counted = counted_findings(findings)
    assert [item.rule for item in counted] == ["URL-006", "HDR-001", "RCV-001"]
    assert score(findings) == 53


def test_score_is_capped():
    findings = [Finding(f"R-{i}", "x", 40, "y") for i in range(5)]
    assert score(findings) == 100


def test_verdict_thresholds():
    assert verdict_for(0) == "clean"
    assert verdict_for(24) == "clean"
    assert verdict_for(25) == "suspicious"
    assert verdict_for(59) == "suspicious"
    assert verdict_for(60) == "likely_phishing"


def test_at_least():
    assert at_least("likely_phishing", "suspicious")
    assert at_least("suspicious", "suspicious")
    assert not at_least("clean", "suspicious")
