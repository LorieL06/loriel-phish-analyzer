from __future__ import annotations

from dataclasses import dataclass, field
from functools import cache

from .attachments import AttachmentReport, analyze_attachment
from .auth import AuthSummary, auth_findings, summarize
from .body import body_findings
from .brands import BrandMatcher, load_brands
from .domains import is_internal_ip, parse_ip
from .headers import HeaderSummary, analyze_headers
from .html_scan import scan_html
from .iocs import Ioc, dedupe
from .models import Finding, ParsedEmail
from .parser import MAX_EMAIL_BYTES, parse_email
from .received import Hop, build_chain, origin_ip, received_findings
from .scoring import VERDICT_LABELS, counted_findings, score, verdict_for
from .urls import UrlInfo, analyze_url, collect_urls
from .vt import VtClient


@dataclass
class AnalysisResult:
    source: str
    headers: HeaderSummary
    auth: AuthSummary
    hops: list[Hop]
    urls: list[UrlInfo]
    attachments: list[AttachmentReport]
    findings: list[Finding]
    score: int
    verdict: str
    iocs: list[Ioc] = field(default_factory=list)
    defects: list[str] = field(default_factory=list)

    @property
    def counted(self) -> list[Finding]:
        return counted_findings(self.findings)

    @property
    def verdict_label(self) -> str:
        return VERDICT_LABELS[self.verdict]

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "verdict": self.verdict,
            "score": self.score,
            "headers": self.headers.to_dict(),
            "authentication": self.auth.to_dict(),
            "received": [hop.to_dict() for hop in self.hops],
            "factors": [finding.to_dict() for finding in self.counted],
            "findings": [finding.to_dict() for finding in self.findings],
            "urls": [item.to_dict() for item in self.urls],
            "attachments": [item.to_dict() for item in self.attachments],
            "iocs": [ioc.to_dict() for ioc in self.iocs],
            "mime_defects": self.defects,
        }


@cache
def default_matcher() -> BrandMatcher:
    return BrandMatcher(load_brands())


def analyze_bytes(
    raw: bytes,
    source: str = "<stdin>",
    matcher: BrandMatcher | None = None,
    known_bad: frozenset[str] = frozenset(),
    vt: VtClient | None = None,
    max_bytes: int = MAX_EMAIL_BYTES,
) -> AnalysisResult:
    return analyze_parsed(parse_email(raw, max_bytes), source, matcher, known_bad, vt)


def analyze_parsed(
    email: ParsedEmail,
    source: str = "<stdin>",
    matcher: BrandMatcher | None = None,
    known_bad: frozenset[str] = frozenset(),
    vt: VtClient | None = None,
) -> AnalysisResult:
    matcher = matcher or default_matcher()
    headers = analyze_headers(email, matcher)
    auth = summarize(email, headers.sender.domain)
    hops = build_chain(email.header_all("Received"))
    html = scan_html(email.html_body) if email.html_body.strip() else None
    urls = [analyze_url(item, matcher) for item in collect_urls(email.text_body, html)]
    attachments = [analyze_attachment(item, known_bad) for item in email.attachments]
    if vt:
        for report in attachments:
            _vt_check(report, vt)
    findings: list[Finding] = [*headers.findings]
    findings.extend(auth_findings(auth, headers.sender.domain))
    findings.extend(received_findings(hops))
    for item in urls:
        findings.extend(item.findings)
    for report in attachments:
        findings.extend(report.findings)
    findings.extend(body_findings(email.text_body, html))
    findings.extend(_structure_findings(email))
    total = score(findings)
    result = AnalysisResult(
        source=source,
        headers=headers,
        auth=auth,
        hops=hops,
        urls=urls,
        attachments=attachments,
        findings=findings,
        score=total,
        verdict=verdict_for(total),
        defects=sorted(set(email.defects)),
    )
    result.iocs = build_iocs(result, matcher)
    return result


def _vt_check(report: AttachmentReport, vt: VtClient) -> None:
    outcome = vt.lookup(report.sha256)
    report.vt = outcome.to_dict()
    if outcome.malicious:
        report.findings.append(
            Finding(
                "VT-001",
                "attachment",
                40,
                "VirusTotal engines flag the attachment as malicious",
                f"{report.filename}: {outcome.malicious} malicious",
                report.sha256,
            )
        )
    elif outcome.suspicious:
        report.findings.append(
            Finding(
                "VT-002",
                "attachment",
                15,
                "VirusTotal engines flag the attachment as suspicious",
                f"{report.filename}: {outcome.suspicious} suspicious",
                report.sha256,
            )
        )


def _structure_findings(email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    if email.defects:
        names = ", ".join(sorted(set(email.defects))[:4])
        findings.append(Finding("MIME-001", "structure", 5, "Malformed MIME structure", names))
    if email.truncated_parts:
        findings.append(Finding("MIME-002", "structure", 10, "Too many MIME parts, analysis truncated"))
    return findings


def build_iocs(result: AnalysisResult, matcher: BrandMatcher) -> list[Ioc]:
    indicators = {finding.indicator.lower() for finding in result.findings if finding.indicator}
    phishing = result.verdict == "likely_phishing"
    iocs: list[Ioc] = []

    def is_flagged(value: str, host: str = "") -> bool:
        if value.lower() in indicators:
            return True
        return phishing and not (host and matcher.official_brand(host))

    for label, address in (
        ("From", result.headers.sender),
        ("Reply-To", result.headers.reply_to),
        ("Return-Path", result.headers.return_path),
    ):
        if address.address:
            iocs.append(
                Ioc(
                    "email-addr",
                    address.address,
                    f"{label} address",
                    is_flagged(address.domain, address.domain),
                )
            )
        if address.domain:
            iocs.append(
                Ioc(
                    "domain-name",
                    address.domain,
                    f"{label} domain",
                    is_flagged(address.domain, address.domain),
                )
            )
    for item in result.urls:
        if not item.host:
            continue
        official = matcher.official_brand(item.host) is not None
        flagged = not official and (bool(item.findings) or is_flagged(item.url, item.host))
        iocs.append(Ioc("url", item.url, f"link ({item.source})", flagged))
        ip = parse_ip(item.host)
        if ip:
            iocs.append(Ioc(f"ipv{ip.version}-addr", item.host.strip("[]"), "URL host", flagged))
        else:
            iocs.append(Ioc("domain-name", item.host, "URL host", flagged))
    origin = origin_ip(result.hops)
    for hop in result.hops:
        ip = parse_ip(hop.ip) if hop.ip else None
        if ip and not is_internal_ip(ip):
            context = "sending server (first external hop)" if hop.ip == origin else f"relay hop {hop.index}"
            iocs.append(Ioc(f"ipv{ip.version}-addr", hop.ip, context, phishing and hop.ip == origin))
    for report in result.attachments:
        flagged = bool(report.findings) or phishing
        for kind in ("sha256", "sha1", "md5"):
            iocs.append(Ioc(kind, getattr(report, kind), f"attachment {report.filename}", flagged))
    return dedupe(iocs)
