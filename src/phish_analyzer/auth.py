from __future__ import annotations

import re
from dataclasses import dataclass, field

from .domains import same_organization
from .models import Finding, ParsedEmail

_METHOD = re.compile(r"^\s*([a-z0-9_-]+)\s*=\s*([a-z0-9_-]+)(.*)$", re.IGNORECASE | re.DOTALL)
_PROPERTY = re.compile(r"([a-z0-9_-]+\.[a-z0-9_.-]+)\s*=\s*(\"[^\"]*\"|[^\s;]+)", re.IGNORECASE)
_COMMENT = re.compile(r"\([^()]*\)")


@dataclass(frozen=True)
class MethodResult:
    method: str
    result: str
    properties: dict[str, str] = field(default_factory=dict)


@dataclass
class AuthSummary:
    source: str = "missing"
    authserv_id: str = ""
    spf: str = "missing"
    dkim: str = "missing"
    dmarc: str = "missing"
    spf_domain: str = ""
    dkim_domain: str = ""
    dmarc_domain: str = ""

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "authserv_id": self.authserv_id,
            "spf": self.spf,
            "dkim": self.dkim,
            "dmarc": self.dmarc,
            "spf_domain": self.spf_domain,
            "dkim_domain": self.dkim_domain,
            "dmarc_domain": self.dmarc_domain,
        }


def strip_comments(value: str) -> str:
    for _ in range(10):
        stripped = _COMMENT.sub("", value)
        if stripped == value:
            break
        value = stripped
    return value


def parse_authentication_results(value: str) -> tuple[str, list[MethodResult]]:
    parts = [part.strip() for part in strip_comments(value).split(";")]
    authserv_id = ""
    if parts and not _METHOD.match(parts[0]):
        authserv_id = parts.pop(0).split()[0] if parts[0].split() else ""
    results: list[MethodResult] = []
    for part in parts:
        match = _METHOD.match(part)
        if not match:
            continue
        properties = {key.lower(): raw.strip('"') for key, raw in _PROPERTY.findall(match.group(3))}
        results.append(MethodResult(match.group(1).lower(), match.group(2).lower(), properties))
    return authserv_id, results


def _domain_of(value: str) -> str:
    return value.rpartition("@")[2].strip().strip(".").lower()


def summarize(email: ParsedEmail, from_domain: str) -> AuthSummary:
    summary = AuthSummary()
    header = email.header("Authentication-Results") or email.header("ARC-Authentication-Results")
    if header:
        summary.source = "authentication-results"
        summary.authserv_id, results = parse_authentication_results(header)
        _apply(summary, results, from_domain)
    received_spf = email.header("Received-SPF")
    if summary.spf == "missing" and received_spf:
        summary.spf = received_spf.split()[0].lower() if received_spf.split() else "missing"
        if summary.source == "missing":
            summary.source = "received-spf"
    return summary


def _apply(summary: AuthSummary, results: list[MethodResult], from_domain: str) -> None:
    for item in results:
        if item.method == "spf" and summary.spf == "missing":
            summary.spf = item.result
            summary.spf_domain = _domain_of(
                item.properties.get("smtp.mailfrom", item.properties.get("smtp.helo", ""))
            )
        elif item.method == "dmarc" and summary.dmarc == "missing":
            summary.dmarc = item.result
            summary.dmarc_domain = _domain_of(item.properties.get("header.from", ""))
    dkim = [item for item in results if item.method == "dkim"]
    if dkim:
        aligned = [
            item
            for item in dkim
            if item.result == "pass" and same_organization(item.properties.get("header.d", ""), from_domain)
        ]
        passing = [item for item in dkim if item.result == "pass"]
        chosen = (aligned or passing or dkim)[0]
        summary.dkim = chosen.result
        summary.dkim_domain = chosen.properties.get("header.d", "").lower()


def auth_findings(summary: AuthSummary, from_domain: str) -> list[Finding]:
    findings: list[Finding] = []
    if summary.source == "missing":
        findings.append(Finding("AUTH-007", "auth", 5, "No Authentication-Results or Received-SPF header"))
        return findings
    if summary.spf == "fail":
        findings.append(Finding("AUTH-001", "auth", 15, "SPF failed", f"spf={summary.spf}"))
    elif summary.spf == "softfail":
        findings.append(Finding("AUTH-002", "auth", 8, "SPF soft fail", f"spf={summary.spf}"))
    elif summary.spf in {"permerror", "temperror"}:
        findings.append(Finding("AUTH-008", "auth", 5, "SPF evaluation error", f"spf={summary.spf}"))
    if summary.dkim in {"fail", "permerror"}:
        findings.append(Finding("AUTH-003", "auth", 15, "DKIM signature failed", f"dkim={summary.dkim}"))
    if summary.dmarc == "fail":
        findings.append(Finding("AUTH-004", "auth", 25, "DMARC failed", f"dmarc={summary.dmarc}"))
    elif summary.dmarc in {"none", "missing"}:
        findings.append(
            Finding("AUTH-005", "auth", 5, "No DMARC result for the sender", f"dmarc={summary.dmarc}")
        )
    if summary.dkim == "pass" and from_domain and not same_organization(summary.dkim_domain, from_domain):
        findings.append(
            Finding(
                "AUTH-006",
                "auth",
                5,
                "DKIM passed for a domain that is not the From domain",
                f"d={summary.dkim_domain} from={from_domain}",
            )
        )
    return findings
