from __future__ import annotations

from .models import Finding

SUSPICIOUS_AT = 25
PHISHING_AT = 60
MAX_SCORE = 100

VERDICT_LABELS = {"clean": "clean", "suspicious": "suspicious", "likely_phishing": "likely phishing"}
VERDICT_ORDER = ("clean", "suspicious", "likely_phishing")


def counted_findings(findings: list[Finding]) -> list[Finding]:
    best: dict[str, Finding] = {}
    for finding in findings:
        current = best.get(finding.rule)
        if current is None or finding.points > current.points:
            best[finding.rule] = finding
    return sorted(best.values(), key=lambda item: (-item.points, item.rule))


def score(findings: list[Finding]) -> int:
    return min(MAX_SCORE, sum(finding.points for finding in counted_findings(findings)))


def verdict_for(total: int) -> str:
    if total >= PHISHING_AT:
        return "likely_phishing"
    if total >= SUSPICIOUS_AT:
        return "suspicious"
    return "clean"


def at_least(verdict: str, threshold: str) -> bool:
    return VERDICT_ORDER.index(verdict) >= VERDICT_ORDER.index(threshold)
