from __future__ import annotations

import re
from dataclasses import dataclass, field

from .addresses import EMAIL_PATTERN, Address, parse_address
from .brands import BrandMatcher
from .domains import defang_domain, defang_text, same_organization
from .models import Finding, ParsedEmail

SUSPICIOUS_MAILERS = (
    "phpmailer",
    "php/",
    "king phisher",
    "gophish",
    "atomic mail sender",
    "sendblaster",
    "gammadyne",
    "mass mailer",
    "massmailer",
    "turbo-mailer",
    "super mailer",
    "emkei",
)

_MESSAGE_ID_DOMAIN = re.compile(r"@([^>\s]+)>?\s*$")


@dataclass
class HeaderSummary:
    sender: Address
    reply_to: Address
    return_path: Address
    to: str
    subject: str
    date: str
    message_id: str
    mailer: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "from": str(self.sender),
            "reply_to": str(self.reply_to),
            "return_path": self.return_path.address,
            "to": self.to,
            "subject": self.subject,
            "date": self.date,
            "message_id": self.message_id,
            "x_mailer": self.mailer,
        }


def message_id_domain(message_id: str) -> str:
    match = _MESSAGE_ID_DOMAIN.search(message_id)
    return match.group(1).strip(".").lower() if match else ""


def analyze_headers(email: ParsedEmail, matcher: BrandMatcher) -> HeaderSummary:
    summary = HeaderSummary(
        sender=parse_address(email.header("From")),
        reply_to=parse_address(email.header("Reply-To")),
        return_path=parse_address(email.header("Return-Path")),
        to=email.header("To"),
        subject=email.header("Subject"),
        date=email.header("Date"),
        message_id=email.header("Message-ID"),
        mailer=email.header("X-Mailer") or email.header("User-Agent"),
    )
    summary.findings.extend(_sender_findings(summary, matcher))
    summary.findings.extend(_misc_findings(summary, email))
    return summary


def _sender_findings(summary: HeaderSummary, matcher: BrandMatcher) -> list[Finding]:
    findings: list[Finding] = []
    sender = summary.sender
    if not sender.address:
        findings.append(Finding("HDR-008", "header", 10, "From header is missing or unparsable"))
        return findings
    if summary.reply_to.domain and not same_organization(summary.reply_to.domain, sender.domain):
        findings.append(
            Finding(
                "HDR-001",
                "header",
                20,
                "Reply-To points to a different domain than From",
                f"from={defang_domain(sender.domain)} reply-to={defang_domain(summary.reply_to.domain)}",
                summary.reply_to.domain,
            )
        )
    if summary.return_path.domain and not same_organization(summary.return_path.domain, sender.domain):
        findings.append(
            Finding(
                "HDR-002",
                "header",
                10,
                "Return-Path domain differs from From",
                f"from={defang_domain(sender.domain)} "
                f"return-path={defang_domain(summary.return_path.domain)}",
                summary.return_path.domain,
            )
        )
    embedded = [
        item for item in EMAIL_PATTERN.findall(sender.display_name) if item.lower() != sender.address.lower()
    ]
    if embedded:
        findings.append(
            Finding(
                "HDR-003",
                "header",
                25,
                "Display name contains a different email address",
                f"shown={defang_domain(embedded[0])} real={defang_domain(sender.address)}",
                sender.domain,
            )
        )
    brand = matcher.brand_in_text(sender.display_name)
    if brand and matcher.official_brand(sender.domain) is not brand:
        findings.append(
            Finding(
                "HDR-004",
                "header",
                20,
                f"Display name uses the {brand.name} brand from a non-{brand.name} domain",
                f"name={sender.display_name!r} domain={defang_domain(sender.domain)}",
                sender.domain,
            )
        )
    hit = matcher.match_host(sender.domain)
    if hit:
        findings.append(
            Finding(
                "HDR-009",
                "header",
                25,
                f"Sender domain imitates {hit.brand.name} ({hit.kind})",
                defang_domain(sender.domain),
                sender.domain,
            )
        )
    return findings


def _misc_findings(summary: HeaderSummary, email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    if not summary.message_id:
        findings.append(Finding("HDR-006", "header", 5, "Message-ID header is missing"))
    else:
        id_domain = message_id_domain(summary.message_id)
        if id_domain and summary.sender.domain and not same_organization(id_domain, summary.sender.domain):
            findings.append(
                Finding(
                    "HDR-005",
                    "header",
                    5,
                    "Message-ID domain differs from From",
                    f"message-id={defang_domain(id_domain)} from={defang_domain(summary.sender.domain)}",
                )
            )
    mailer = summary.mailer.lower()
    matched = next((name for name in SUSPICIOUS_MAILERS if name in mailer), "")
    if matched:
        findings.append(
            Finding(
                "HDR-007", "header", 10, "Bulk or phishing kit mailer in headers", defang_text(summary.mailer)
            )
        )
    if len(email.header_all("From")) > 1:
        findings.append(Finding("HDR-010", "header", 15, "Multiple From headers"))
    return findings
