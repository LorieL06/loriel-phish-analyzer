from __future__ import annotations

import re

from .brands import fold
from .html_scan import HtmlScan
from .models import Finding

MAX_SCAN_CHARS = 500_000
ZERO_WIDTH = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")

KEYWORDS = {
    "urgency": (
        "BODY-001",
        10,
        "Urgent or threatening language",
        (
            "urgent",
            "immediately",
            "within 24 hours",
            "within 48 hours",
            "act now",
            "final notice",
            "last warning",
            "will be suspended",
            "will be closed",
            "account suspended",
            "expires today",
            "acil",
            "hemen",
            "derhal",
            "24 saat icinde",
            "48 saat icinde",
            "son uyari",
            "askiya alin",
            "askiya alindi",
            "kapatilacak",
            "son gun",
            "suresi doluyor",
            "gizli tutun",
        ),
    ),
    "credential": (
        "BODY-002",
        15,
        "Asks for credentials or account verification",
        (
            "verify your account",
            "confirm your identity",
            "confirm your password",
            "your password",
            "log in to your account",
            "sign in to your account",
            "update your information",
            "unusual activity",
            "unusual sign-in",
            "security check",
            "reset your password",
            "hesabinizi dogrula",
            "kimliginizi dogrula",
            "sifrenizi",
            "parolanizi",
            "giris yapin",
            "bilgilerinizi guncelleyin",
            "olagandisi",
            "guvenlik dogrulamasi",
            "tek kullanimlik sifre",
        ),
    ),
    "payment": (
        "BODY-003",
        10,
        "Payment, invoice or money transfer request",
        (
            "invoice",
            "wire transfer",
            "bank details",
            "payment overdue",
            "outstanding payment",
            "iban",
            "gift card",
            "refund",
            "remittance",
            "swift",
            "fatura",
            "havale",
            "eft",
            "odeme",
            "borcunuz",
            "gecikme",
            "iade",
            "hediye karti",
            "hesap numarasi",
        ),
    ),
}


def _phrase_pattern(phrase: str) -> re.Pattern[str]:
    tail = r"(?![a-z0-9])" if len(phrase) <= 4 else ""
    return re.compile(rf"(?<![a-z0-9]){re.escape(phrase)}{tail}")


_PATTERNS = {
    category: [_phrase_pattern(phrase) for phrase in phrases]
    for category, (_, _, _, phrases) in KEYWORDS.items()
}
_PHRASES = {category: phrases for category, (_, _, _, phrases) in KEYWORDS.items()}


def match_keywords(text: str) -> dict[str, list[str]]:
    folded = " ".join(fold(text[:MAX_SCAN_CHARS]).split())
    matches: dict[str, list[str]] = {}
    for category, patterns in _PATTERNS.items():
        hits = [
            phrase
            for phrase, pattern in zip(_PHRASES[category], patterns, strict=True)
            if pattern.search(folded)
        ]
        if hits:
            matches[category] = hits
    return matches


def body_findings(text_body: str, html: HtmlScan | None) -> list[Finding]:
    combined = text_body
    if html:
        combined = f"{text_body}\n{html.visible_text}"
    findings: list[Finding] = []
    for category, hits in match_keywords(combined).items():
        rule, points, summary, _ = KEYWORDS[category]
        findings.append(Finding(rule, "body", points, summary, ", ".join(hits[:5])))
    zero_width = sum(combined.count(char) for char in ZERO_WIDTH)
    if html:
        zero_width += sum(html.hidden_text.count(char) for char in ZERO_WIDTH)
    if zero_width >= 3:
        findings.append(
            Finding("BODY-004", "body", 10, "Zero width characters inside the text", f"{zero_width} found")
        )
    if html is None:
        return findings
    if html.hidden_text.strip():
        snippet = html.hidden_text.strip()[:80]
        findings.append(Finding("BODY-005", "body", 10, "HTML contains hidden text", repr(snippet)))
    if html.scripts:
        findings.append(
            Finding("BODY-006", "body", 10, "HTML body contains script tags", f"{html.scripts} script")
        )
    if html.iframes:
        findings.append(
            Finding("BODY-007", "body", 10, "HTML body contains iframes", f"{html.iframes} iframe")
        )
    if html.meta_refresh:
        findings.append(Finding("BODY-008", "body", 10, "Meta refresh redirect", html.meta_refresh[:120]))
    return findings
